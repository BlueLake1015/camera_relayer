#ifdef __linux__
#include <fcntl.h>
#include <linux/videodev2.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <map>
#include <set>
#include <stdexcept>

#include "capture/Devices.h"
#include "media/Ffmpeg.h"

namespace relay::capture {
namespace {

class Handle {
 public:
  explicit Handle(const std::string& path) : fd_(::open(path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC)), error_(errno) {}
  ~Handle() {
    if (fd_ >= 0) ::close(fd_);
  }
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  bool ok() const { return fd_ >= 0; }
  int error() const { return error_; }
  template <class T>
  bool ask(unsigned long request, T* value) {
    int rc;
    do rc = ::ioctl(fd_, request, value);
    while (rc < 0 && errno == EINTR);
    error_ = rc < 0 ? errno : 0;
    return rc >= 0;
  }

 private:
  int fd_, error_;
};

template <size_t N>
std::string str(const __u8 (&s)[N]) {
  return util::plainText({reinterpret_cast<const char*>(s), strnlen(reinterpret_cast<const char*>(s), N)});
}

std::string why(int error) {
  if (error == EACCES || error == EPERM) return "The relay may not use this device: its user must be in the group 'video'";
  if (error == ENOENT || error == ENODEV || error == ENXIO) return "The device is not connected";
  if (error == EBUSY) return "Another program is using the device";
  return std::string("The device cannot be used: ") + std::strerror(error);
}

// The formats that FFmpeg reads
std::string formatName(__u32 f) {
  static const std::map<__u32, std::string> names = {
      {V4L2_PIX_FMT_YUYV, "yuyv422"}, {V4L2_PIX_FMT_UYVY, "uyvy422"},  {V4L2_PIX_FMT_NV12, "nv12"},     {V4L2_PIX_FMT_NV16, "nv16"},  {V4L2_PIX_FMT_NV24, "nv24"},
      {V4L2_PIX_FMT_YUV420, "yuv420p"}, {V4L2_PIX_FMT_YUV422P, "yuv422p"}, {V4L2_PIX_FMT_MJPEG, "mjpeg"}, {V4L2_PIX_FMT_JPEG, "mjpeg"}, {V4L2_PIX_FMT_H264, "h264"},
      {V4L2_PIX_FMT_BGR24, "bgr24"},  {V4L2_PIX_FMT_RGB24, "rgb24"},   {V4L2_PIX_FMT_XBGR32, "bgr0"},   {V4L2_PIX_FMT_BGR32, "bgr0"}, {V4L2_PIX_FMT_GREY, "gray"}};
  const auto it = names.find(f);
  return it == names.end() ? "" : it->second;
}

// Devices that scale take any size in a range. These are the usual ones.
constexpr std::pair<int, int> kSizes[] = {{320, 240}, {640, 360}, {640, 480}, {720, 480}, {720, 576}, {800, 600}, {1024, 768}, {1280, 720}, {1280, 1024}, {1920, 1080}, {2560, 1440}, {3840, 2160}};

std::vector<double> rates(Handle& h, __u32 format, int width, int height) {
  std::vector<double> out;
  v4l2_frmivalenum v{};
  v.pixel_format = format;
  v.width = static_cast<__u32>(width);
  v.height = static_cast<__u32>(height);
  const auto fps = [](const v4l2_fract& f) { return f.numerator ? static_cast<double>(f.denominator) / f.numerator : 0; };
  for (; v.index < 100 && h.ask(VIDIOC_ENUM_FRAMEINTERVALS, &v); ++v.index) {
    if (v.type == V4L2_FRMIVAL_TYPE_DISCRETE) {
      if (const double f = fps(v.discrete); f > 0) out.push_back(f);
      continue;
    }
    for (const double f : {5., 10., 15., 25., 30., 50., 60.})
      if (f <= fps(v.stepwise.min) + 0.01 && f >= fps(v.stepwise.max) - 0.01) out.push_back(f);
    break;
  }
  std::sort(out.rbegin(), out.rend());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}

__u32 capabilities(Handle& h, v4l2_capability* cap) {
  if (!h.ask(VIDIOC_QUERYCAP, cap)) return 0;
  const auto c = cap->capabilities & V4L2_CAP_DEVICE_CAPS ? cap->device_caps : cap->capabilities;
  return c & V4L2_CAP_STREAMING && c & (V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_VIDEO_CAPTURE_MPLANE) ? c : 0;
}

std::vector<Mode> modesOf(Handle& h, __u32 caps) {
  std::vector<Mode> out;
  v4l2_fmtdesc d{};
  d.type = caps & V4L2_CAP_VIDEO_CAPTURE ? V4L2_BUF_TYPE_VIDEO_CAPTURE : V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
  for (; d.index < 100 && h.ask(VIDIOC_ENUM_FMT, &d); ++d.index) {
    const auto name = formatName(d.pixelformat);
    if (name.empty()) continue;
    const auto add = [&](int w, int ht, std::vector<double> fps) {
      if (std::none_of(out.begin(), out.end(), [&](auto& m) { return m.format == name && m.width == w && m.height == ht; })) out.push_back({name, w, ht, std::move(fps)});
    };
    v4l2_frmsizeenum s{};
    s.pixel_format = d.pixelformat;
    bool any = false;
    for (; s.index < 200 && h.ask(VIDIOC_ENUM_FRAMESIZES, &s); ++s.index) {
      any = true;
      if (s.type == V4L2_FRMSIZE_TYPE_DISCRETE) {
        const int w = static_cast<int>(s.discrete.width), ht = static_cast<int>(s.discrete.height);
        add(w, ht, rates(h, d.pixelformat, w, ht));
        continue;
      }
      const auto& r = s.stepwise;
      const auto fits = [](int v, __u32 min, __u32 max, __u32 step) { return v >= static_cast<int>(min) && v <= static_cast<int>(max) && (step < 2 || (v - min) % step == 0); };
      for (const auto& [w, ht] : kSizes)
        if (fits(w, r.min_width, r.max_width, r.step_width) && fits(ht, r.min_height, r.max_height, r.step_height)) add(w, ht, rates(h, d.pixelformat, w, ht));
      break;
    }
    // Capture cards have the size of the signal.
    v4l2_format f{};
    f.type = d.type;
    if (!any && h.ask(VIDIOC_G_FMT, &f)) {
      const bool planes = d.type == V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
      add(static_cast<int>(planes ? f.fmt.pix_mp.width : f.fmt.pix.width), static_cast<int>(planes ? f.fmt.pix_mp.height : f.fmt.pix.height), {});
    }
  }
  return out;
}

std::vector<Connector> connectorsOf(Handle& h) {
  std::vector<Connector> out;
  v4l2_input in{};
  for (; in.index < 64 && h.ask(VIDIOC_ENUMINPUT, &in); ++in.index) out.push_back({static_cast<int>(in.index), str(in.name)});
  return out;
}

// /dev/video0 can be another camera after the next start. These names belong to the device or its place.
std::map<std::string, std::string> stableNames() {
  std::map<std::string, std::string> out;
  for (const char* dir : {"/dev/v4l/by-id", "/dev/v4l/by-path"}) {
    std::error_code ec;
    std::set<std::string> links;
    for (const auto& e : fs::directory_iterator(dir, ec)) links.insert(e.path().string());
    for (const auto& l : links)
      if (const auto to = fs::canonical(l, ec); !ec) out.emplace(to.string(), l);
  }
  return out;
}

}  // namespace

std::vector<Device> devices() {
  std::vector<Device> out;
  if (testDevice()) out.push_back({kTestDevice, "Test picture", "", "", {{"yuv420p", 1280, 720, {25, 10}}, {"yuv420p", 640, 480, {25}}}, {}});
  const auto stable = stableNames();
  std::vector<std::pair<int, std::string>> nodes;
  std::error_code ec;
  for (const auto& e : fs::directory_iterator("/dev", ec)) {
    const auto n = e.path().filename().string();
    if (n.rfind("video", 0) == 0 && n.size() > 5 && n.find_first_not_of("0123456789", 5) == n.npos) nodes.emplace_back(std::atoi(n.c_str() + 5), e.path().string());
  }
  std::sort(nodes.begin(), nodes.end());
  for (const auto& [number, path] : nodes) {
    Device d;
    const auto it = stable.find(path);
    d.id = it == stable.end() ? path : it->second;
    d.name = "video" + std::to_string(number);
    Handle h(path);
    if (!h.ok()) {
      d.error = why(h.error());
      if (const auto name = util::readFile("/sys/class/video4linux/video" + std::to_string(number) + "/name")) d.name = util::plainText(*name);
      out.push_back(std::move(d));
      continue;
    }
    v4l2_capability cap{};
    const auto caps = capabilities(h, &cap);
    if (!caps) continue;  // an output, a decoder, or the node of a camera for its other data
    d.name = str(cap.card);
    d.place = str(cap.bus_info);
    d.modes = modesOf(h, caps);
    d.connectors = connectorsOf(h);
    if (d.connectors.size() < 2) d.connectors.clear();
    if (d.modes.empty()) continue;
    out.push_back(std::move(d));
  }
  return out;
}

Opening prepare(const std::string& id, const Wish& wish) {
  if (id == kTestDevice && testDevice()) {
    const auto m = choose(devices().front().modes, wish);
    if (!m) throw std::runtime_error("The device does not have this size or format");
    return {"lavfi", std::format("testsrc2=size={}x{}:rate={}[out0];sine=frequency=440:beep_factor=2:sample_rate=48000[out1]", m->width, m->height, m->fps[0])};
  }
  if (id.rfind("/dev/", 0) != 0) throw std::runtime_error("The device is not connected");
  Handle h(id);
  if (!h.ok()) throw std::runtime_error(why(h.error()));
  v4l2_capability cap{};
  const auto caps = capabilities(h, &cap);
  if (!caps) throw std::runtime_error("This device has no pictures");
  if (wish.connector >= 0) {
    int n = wish.connector;
    if (!h.ask(VIDIOC_S_INPUT, &n)) throw std::runtime_error(h.error() == EINVAL ? "The device does not have this connector" : why(h.error()));
  }
  int now = 0;
  v4l2_input in{};
  if (h.ask(VIDIOC_G_INPUT, &now)) {
    in.index = static_cast<__u32>(now);
    if (!h.ask(VIDIOC_ENUMINPUT, &in)) in = {};
  }
  if (in.status & (V4L2_IN_ST_NO_POWER | V4L2_IN_ST_NO_SIGNAL)) throw std::runtime_error("There is no signal at " + str(in.name));
  int width = 0, height = 0;                       // of the signal, if the device can tell
  if (in.capabilities & V4L2_IN_CAP_DV_TIMINGS) {  // HDMI, SDI, DVI: take over what arrives
    v4l2_dv_timings t{};
    if (h.ask(VIDIOC_QUERY_DV_TIMINGS, &t)) {
      h.ask(VIDIOC_S_DV_TIMINGS, &t);
      width = static_cast<int>(t.bt.width), height = static_cast<int>(t.bt.height);
    }
    else if (h.error() == ENOLINK || h.error() == ENOLCK) throw std::runtime_error("There is no signal at " + str(in.name));
    else if (h.error() == ERANGE) throw std::runtime_error("The device does not know the signal at " + str(in.name));
  } else if (in.capabilities & V4L2_IN_CAP_STD) {  // PAL, NTSC
    v4l2_std_id seen = 0;
    if (h.ask(VIDIOC_QUERYSTD, &seen) && seen && (seen & in.std) && seen != V4L2_STD_ALL) h.ask(VIDIOC_S_STD, &seen);
    if (h.ask(VIDIOC_G_STD, &seen)) width = 720, height = seen & V4L2_STD_525_60 ? 480 : 576;
  }
  auto modes = modesOf(h, caps);
  auto want = wish;
  if (width && !want.width) {
    want.width = width, want.height = height;
    std::set<std::string> formats;
    for (const auto& x : modes) formats.insert(x.format);
    for (const auto& f : formats)
      if (std::none_of(modes.begin(), modes.end(), [&](auto& x) { return x.format == f && x.width == width && x.height == height; })) modes.push_back({f, width, height, {}});
  }
  const auto m = choose(modes, want);
  if (!m) throw std::runtime_error("The device does not have this size or format");
  Opening o{"video4linux2", id, {{"input_format", m->format}, {"video_size", std::format("{}x{}", m->width, m->height)}}};
  if (!m->fps.empty()) o.options["framerate"] = std::format("{:.3f}", m->fps[0]);
  return o;
}

int fieldOrder(const std::string& id) {
  Handle h(id);
  v4l2_capability cap{};
  const auto caps = h.ok() ? capabilities(h, &cap) : 0;
  if (!caps) return AV_FIELD_UNKNOWN;
  const bool planes = !(caps & V4L2_CAP_VIDEO_CAPTURE);
  v4l2_format f{};
  f.type = planes ? V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE : V4L2_BUF_TYPE_VIDEO_CAPTURE;
  if (!h.ask(VIDIOC_G_FMT, &f)) return AV_FIELD_UNKNOWN;
  switch (planes ? f.fmt.pix_mp.field : f.fmt.pix.field) {
    case V4L2_FIELD_INTERLACED: return (planes ? f.fmt.pix_mp.height : f.fmt.pix.height) == 480 ? AV_FIELD_BB : AV_FIELD_TT;  // NTSC begins below
    case V4L2_FIELD_INTERLACED_TB: return AV_FIELD_TT;
    case V4L2_FIELD_INTERLACED_BT: return AV_FIELD_BB;
    default: return AV_FIELD_PROGRESSIVE;
  }
}

}  // namespace relay::capture
#endif
