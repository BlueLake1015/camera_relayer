#include "ndi/Source.h"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace relay::ndi {

using namespace vss::media;

static constexpr int64_t kSilenceMs = 3000;
static constexpr int64_t kSoundWaitMs = 700;  // for the first sound, before the stream begins without
static constexpr int kPositions = 9;

Source::Source(vss::hub::StreamHub& hub, const std::string& stream, const std::string& camera, std::string name, std::string address)
    : camera_(camera), name_(std::move(name)), address_(std::move(address)), publisher_(hub, stream, {"ndi", name_, camera, json::object()}) {}

void Source::start() {
  thread_ = std::thread([this] { run(); });
}

void Source::stop() {
  stop_ = true;
  if (thread_.joinable()) thread_.join();
}

json Source::status() const {
  json j = publisher_.status();
  std::lock_guard lock(mu_);
  j["state"] = running_ ? "running" : "retrying";
  j["error"] = error_;
  return j;
}

void Source::setError(const std::string& error) {
  std::lock_guard lock(mu_);
  if (!error.empty() && error != error_) LOGW("ndi", "[{}] {}", camera_, error);
  error_ = error;
  running_ = error.empty();
}

bool Source::with(const std::function<bool(const NDIlib_v5&, NDIlib_recv_instance_t)>& fn) {
  std::lock_guard lock(receiverMu_);
  return receiver_ && fn(*lib_, receiver_);
}

void Source::run() {
  util::setThreadName("ndi");
  while (!stop_) {
    std::string err;
    try {
      if (const auto* lib = library(&err)) session(*lib);
      else setError(err);
    } catch (const std::exception& e) {
      setError(e.what());
    }
    for (int i = 0; i < 30 && !stop_; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
}

void Source::session(const NDIlib_v5& lib) {
  auto address = address_;
  if (!address.empty() && address.find(':') == address.npos) {  // only the computer: it says where the source is
    address.clear();
    for (const auto& s : find(address_))
      if (s["name"] == name_) address = s["address"];
    if (address.empty()) return setError("There is no NDI source with this name at " + address_);
  }
  const NDIlib_source_t from(name_.c_str(), address.empty() ? nullptr : address.c_str());
  // Pictures arrive as UYVY, or BGRA if they are transparent. The library makes whole ones of fields.
  const NDIlib_recv_create_v3_t c(from, NDIlib_recv_color_format_UYVY_BGRA, NDIlib_recv_bandwidth_highest, false, "Camera Relayer");
  const auto receiver = lib.recv_create_v3(&c);
  if (!receiver) return setError("NDI cannot receive");
  {
    std::lock_guard lock(receiverMu_);
    lib_ = &lib;
    receiver_ = receiver;
  }
  int64_t last = util::steadyMs();
  while (!stop_) {
    NDIlib_video_frame_v2_t video;
    NDIlib_audio_frame_v2_t audio;
    const auto kind = lib.recv_capture_v2(receiver, &video, &audio, nullptr, 200);
    if (kind == NDIlib_frame_type_video) {
      last = util::steadyMs();
      picture(video);
      lib.recv_free_video_v2(receiver, &video);
    } else if (kind == NDIlib_frame_type_audio) {
      sound(audio);
      lib.recv_free_audio_v2(receiver, &audio);
    } else if (kind == NDIlib_frame_type_status_change) {
      movable_ = lib.recv_ptz_is_supported(receiver);
    } else if (kind == NDIlib_frame_type_error) {
      break;
    }
    if (util::steadyMs() - last > kSilenceMs) {
      if (open_) publisher_.close();
      open_ = false;
      video_.reset();
      audio_.reset();
      movable_ = false;
      setError(lib.recv_get_no_connections(receiver) > 0 ? "The NDI source sends no pictures" : "There is no NDI source with this name in the network");
      last = util::steadyMs();
      if (address != address_) break;  // it may have another port now
    }
  }
  publisher_.close();
  open_ = false;
  video_.reset();
  audio_.reset();
  movable_ = false;
  {
    std::lock_guard lock(receiverMu_);
    receiver_ = nullptr;
  }
  lib.recv_destroy(receiver);
}

static int64_t microseconds(int64_t timestamp, int64_t timecode) { return (timestamp && timestamp != NDIlib_recv_timestamp_undefined ? timestamp : timecode) / 10; }

void Source::picture(const NDIlib_video_frame_v2_t& f) {
  const int64_t arrived = av_gettime_relative();
  const bool plain = f.FourCC == NDIlib_FourCC_video_type_UYVY || f.FourCC == NDIlib_FourCC_video_type_UYVA;  // the transparency comes behind the picture
  if ((!plain && f.FourCC != NDIlib_FourCC_video_type_BGRA && f.FourCC != NDIlib_FourCC_video_type_BGRX) || f.xres < 2 || f.yres < 2 || f.xres > 16384 || f.yres > 16384 || !f.p_data) return;
  const int format = plain ? AV_PIX_FMT_UYVY422 : AV_PIX_FMT_BGR0;
  if (open_ && (video_->par->width != f.xres || video_->par->height != f.yres || video_->par->format != format)) {
    publisher_.close();
    open_ = false;
    video_.reset();
  }
  if (!video_) {
    video_.emplace();
    video_->type = AVMEDIA_TYPE_VIDEO;
    video_->par = copyCodecPar(nullptr);
    auto& p = *video_->par;
    p.codec_type = AVMEDIA_TYPE_VIDEO;
    p.codec_id = AV_CODEC_ID_RAWVIDEO;
    p.format = format;
    p.codec_tag = plain ? MKTAG('U', 'Y', 'V', 'Y') : MKTAG('B', 'G', 'R', '0');
    p.width = f.xres;
    p.height = f.yres;
    video_->frameRate = {std::max(1, f.frame_rate_N), std::max(1, f.frame_rate_D)};
    firstMs_ = util::steadyMs();
  }
  if (!open_) {
    if (!audio_ && util::steadyMs() - firstMs_ < kSoundWaitMs) return;
    const auto err = publisher_.open(&*video_, audio_ ? &*audio_ : nullptr);
    setError(err);
    if (!err.empty()) {
      video_.reset();  // tries again
      return;
    }
    open_ = true;
    LOGI("ndi", "[{}] {} {}x{} at {:.2f}{}", camera_, name_, f.xres, f.yres, av_q2d(video_->frameRate), audio_ ? " with sound" : "");
  }
  const size_t row = static_cast<size_t>(f.xres) * (plain ? 2 : 4), stride = f.line_stride_in_bytes > 0 ? static_cast<size_t>(f.line_stride_in_bytes) : row;
  if (stride < row) return;
  AVPacket* p = av_packet_alloc();
  if (av_new_packet(p, static_cast<int>(row * static_cast<size_t>(f.yres))) < 0) return av_packet_free(&p);
  for (int y = 0; y < f.yres; ++y) std::memcpy(p->data + row * static_cast<size_t>(y), f.p_data + stride * static_cast<size_t>(y), row);
  p->flags = AV_PKT_FLAG_KEY;
  publisher_.video(p, microseconds(f.timestamp, f.timecode), arrived);
}

void Source::sound(const NDIlib_audio_frame_v2_t& f) {
  if (f.no_channels < 1 || f.no_samples < 1 || f.no_samples > 200000 || f.sample_rate < 8000 || f.sample_rate > 192000 || !f.p_data) return;
  const int channels = std::min(f.no_channels, 2);
  if (audio_ && (audio_->par->sample_rate != f.sample_rate || audio_->par->ch_layout.nb_channels != channels)) audio_.reset();
  if (!audio_) {
    if (open_) {  // begins later than the pictures, or has changed: a new stream
      publisher_.close();
      open_ = false;
    }
    audio_.emplace();
    audio_->type = AVMEDIA_TYPE_AUDIO;
    audio_->par = copyCodecPar(nullptr);
    auto& p = *audio_->par;
    p.codec_type = AVMEDIA_TYPE_AUDIO;
    p.codec_id = AV_CODEC_ID_PCM_F32LE;
    p.format = AV_SAMPLE_FMT_FLT;
    p.sample_rate = f.sample_rate;
    av_channel_layout_default(&p.ch_layout, channels);
  }
  if (!open_) return;
  AVPacket* p = av_packet_alloc();
  if (av_new_packet(p, f.no_samples * channels * static_cast<int>(sizeof(float))) < 0) return av_packet_free(&p);
  auto* out = reinterpret_cast<float*>(p->data);
  for (int c = 0; c < channels; ++c) {
    const auto* in = reinterpret_cast<const float*>(reinterpret_cast<const uint8_t*>(f.p_data) + static_cast<ptrdiff_t>(c) * f.channel_stride_in_bytes);
    for (int i = 0; i < f.no_samples; ++i) out[i * channels + c] = in[i];
  }
  publisher_.audio(p, microseconds(f.timestamp, f.timecode), av_gettime_relative(), f.no_samples);
}

// ---------------------------------------------------------------- Control

Control::Control(std::shared_ptr<Source> source) : source_(std::move(source)) {}

void Control::start() {
  PlainControl::start();
  set("state", "ready");
  look_ = std::thread([this] {
    util::setThreadName("control");
    for (bool was = false; !stop_; std::this_thread::sleep_for(std::chrono::milliseconds(200))) {
      const bool now = source_->movable();
      if (now == was) continue;
      was = now;
      json ptz;
      if (now) {
        json presets = json::array();
        for (int i = 1; i <= kPositions; ++i) presets.push_back({{"token", std::to_string(i)}, {"name", "Position " + std::to_string(i)}});
        ptz = {{"pan_tilt", true}, {"zoom", true}, {"home", false}, {"save", true}, {"presets", presets}};
      }
      set("ptz", ptz);
    }
  });
}

void Control::stop() {
  PlainControl::stop();
  if (look_.joinable()) look_.join();
}

void Control::drive(double x, double y, double zoom) {
  // For NDI, left is positive.
  if (!source_->with([&](const NDIlib_v5& lib, NDIlib_recv_instance_t r) {
        const bool moved = lib.recv_ptz_pan_tilt_speed(r, static_cast<float>(-x), static_cast<float>(y));
        return lib.recv_ptz_zoom_speed(r, static_cast<float>(zoom)) || moved;
      }))
    onvif::bad("The camera is not connected");
}

void Control::position(const std::string& action, const std::string& preset, const std::string&) {
  const int n = preset.size() == 1 ? preset[0] - '0' : 0;
  if (n < 1 || n > kPositions) onvif::bad("NDI cameras number their positions: save it as Position 1 to Position " + std::to_string(kPositions));
  if (action == "delete") onvif::bad("Positions of an NDI camera cannot be deleted, only replaced");
  if (!source_->with([&](const NDIlib_v5& lib, NDIlib_recv_instance_t r) { return action == "save" ? lib.recv_ptz_store_preset(r, n) : lib.recv_ptz_recall_preset(r, n, 1.0f); }))
    onvif::bad("The camera is not connected");
}

}  // namespace relay::ndi
