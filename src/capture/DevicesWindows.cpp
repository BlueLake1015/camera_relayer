#ifdef _WIN32
// clang-format off
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <strmif.h>
#include <uuids.h>
#include <amvideo.h>
#include <dvdmedia.h>
// clang-format on

#include <algorithm>
#include <cmath>
#include <stdexcept>

#include "capture/Devices.h"
#include "media/Ffmpeg.h"

namespace relay::capture {
namespace {

template <class T>
class Com {  // one reference
 public:
  Com() = default;
  ~Com() { reset(); }
  Com(const Com&) = delete;
  Com& operator=(const Com&) = delete;
  T** out() {
    reset();
    return &p_;
  }
  T* operator->() const { return p_; }
  T* get() const { return p_; }
  explicit operator bool() const { return p_ != nullptr; }

 private:
  void reset() {
    if (p_) p_->Release();
    p_ = nullptr;
  }
  T* p_ = nullptr;
};

struct ComThread {
  const HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
  ~ComThread() {
    if (SUCCEEDED(hr)) CoUninitialize();
  }
};

std::string utf8(const wchar_t* w) {
  if (!w) return {};
  const int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
  std::string s(n > 0 ? static_cast<size_t>(n) : 1, 0);
  WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
  s.pop_back();
  return s;
}

std::string property(IPropertyBag* bag, const wchar_t* name) {
  VARIANT v;
  VariantInit(&v);
  std::string s;
  if (SUCCEEDED(bag->Read(name, &v, nullptr)) && v.vt == VT_BSTR) s = utf8(v.bstrVal);
  VariantClear(&v);
  return s;
}

std::string formatName(const AM_MEDIA_TYPE& t) {
  if (t.subtype == MEDIASUBTYPE_RGB24) return "bgr24";
  if (t.subtype == MEDIASUBTYPE_RGB32) return "bgr0";
  // The others begin with a FourCC.
  switch (t.subtype.Data1) {
    case MAKEFOURCC('Y', 'U', 'Y', '2'): return "yuyv422";
    case MAKEFOURCC('U', 'Y', 'V', 'Y'):
    case MAKEFOURCC('H', 'D', 'Y', 'C'): return "uyvy422";
    case MAKEFOURCC('N', 'V', '1', '2'): return "nv12";
    case MAKEFOURCC('I', '4', '2', '0'):
    case MAKEFOURCC('I', 'Y', 'U', 'V'): return "yuv420p";
    case MAKEFOURCC('M', 'J', 'P', 'G'): return "mjpeg";
    case MAKEFOURCC('H', '2', '6', '4'): return "h264";
    default: return "";
  }
}

void clear(AM_MEDIA_TYPE* t) {
  if (!t) return;
  if (t->cbFormat) CoTaskMemFree(t->pbFormat);
  if (t->pUnk) t->pUnk->Release();
  CoTaskMemFree(t);
}

// Cameras also have pins for a preview and for single pictures, with formats of their own.
bool isCapture(IPin* pin) {
  static const GUID set = {0x9b00f101, 0x1567, 0x11d1, {0xb3, 0xf1, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5}};  // AMPROPSETID_Pin
  Com<IKsPropertySet> p;
  GUID category{};
  DWORD size = 0;
  return SUCCEEDED(pin->QueryInterface(IID_IKsPropertySet, reinterpret_cast<void**>(p.out()))) &&
         p->Get(set, AMPROPERTY_PIN_CATEGORY, nullptr, 0, &category, sizeof(category), &size) == S_OK && category == PIN_CATEGORY_CAPTURE;
}

std::vector<Mode> modesOf(IBaseFilter* filter) {
  std::vector<Mode> out;
  Com<IEnumPins> pins;
  if (FAILED(filter->EnumPins(pins.out()))) return out;
  Com<IPin> pin;
  while (pins->Next(1, pin.out(), nullptr) == S_OK) {
    PIN_DIRECTION direction;
    Com<IAMStreamConfig> config;
    if (FAILED(pin->QueryDirection(&direction)) || direction != PINDIR_OUTPUT || !isCapture(pin.get()) || FAILED(pin->QueryInterface(IID_IAMStreamConfig, reinterpret_cast<void**>(config.out())))) continue;
    int count = 0, size = 0;
    if (FAILED(config->GetNumberOfCapabilities(&count, &size)) || size != sizeof(VIDEO_STREAM_CONFIG_CAPS)) continue;
    for (int i = 0; i < count; ++i) {
      AM_MEDIA_TYPE* t = nullptr;
      VIDEO_STREAM_CONFIG_CAPS caps;
      if (config->GetStreamCaps(i, &t, reinterpret_cast<BYTE*>(&caps)) != S_OK) continue;
      const BITMAPINFOHEADER* b = nullptr;
      if (t->formattype == FORMAT_VideoInfo && t->cbFormat >= sizeof(VIDEOINFOHEADER)) b = &reinterpret_cast<VIDEOINFOHEADER*>(t->pbFormat)->bmiHeader;
      else if (t->formattype == FORMAT_VideoInfo2 && t->cbFormat >= sizeof(VIDEOINFOHEADER2)) b = &reinterpret_cast<VIDEOINFOHEADER2*>(t->pbFormat)->bmiHeader;
      const auto name = formatName(*t);
      if (b && !name.empty() && b->biWidth > 0 && b->biHeight) {
        const int w = static_cast<int>(b->biWidth), h = std::abs(static_cast<int>(b->biHeight));
        auto m = std::find_if(out.begin(), out.end(), [&](auto& x) { return x.format == name && x.width == w && x.height == h; });
        if (m == out.end()) m = out.insert(out.end(), {name, w, h, {}});
        // From the longest to the shortest time between pictures, in 100 ns
        if (caps.MinFrameInterval > 0) {
          const double max = 1e7 / static_cast<double>(caps.MinFrameInterval), min = caps.MaxFrameInterval > 0 ? 1e7 / static_cast<double>(caps.MaxFrameInterval) : max;
          const auto add = [&](double f) {
            if (std::none_of(m->fps.begin(), m->fps.end(), [&](double x) { return std::abs(x - f) < 0.05; })) m->fps.push_back(f);
          };
          add(max);
          for (const double f : {60., 50., 30., 25., 15., 10., 5.})
            if (f < max && f >= min) add(f);
        }
      }
      clear(t);
    }
  }
  for (auto& m : out) std::sort(m.fps.rbegin(), m.fps.rend());
  return out;
}

}  // namespace

std::vector<Device> devices() {
  std::vector<Device> out;
  if (testDevice()) out.push_back({kTestDevice, "Test picture", "", "", {{"yuv420p", 1280, 720, {25, 10}}, {"yuv420p", 640, 480, {25}}}, {}});
  ComThread com;
  Com<ICreateDevEnum> all;
  Com<IEnumMoniker> list;
  // S_FALSE: there is no device
  if (FAILED(CoCreateInstance(CLSID_SystemDeviceEnum, nullptr, CLSCTX_INPROC_SERVER, IID_ICreateDevEnum, reinterpret_cast<void**>(all.out()))) ||
      all->CreateClassEnumerator(CLSID_VideoInputDeviceCategory, list.out(), 0) != S_OK)
    return out;
  Com<IMoniker> moniker;
  while (list->Next(1, moniker.out(), nullptr) == S_OK) {
    Device d;
    LPOLESTR text = nullptr;
    if (FAILED(moniker->GetDisplayName(nullptr, nullptr, &text))) continue;
    d.id = utf8(text);
    CoTaskMemFree(text);
    Com<IPropertyBag> bag;
    if (SUCCEEDED(moniker->BindToStorage(nullptr, nullptr, IID_IPropertyBag, reinterpret_cast<void**>(bag.out())))) {
      d.name = property(bag.get(), L"FriendlyName");
      d.place = property(bag.get(), L"Description");
    }
    if (d.name.empty()) d.name = d.id;
    Com<IBaseFilter> filter;
    if (SUCCEEDED(moniker->BindToObject(nullptr, nullptr, IID_IBaseFilter, reinterpret_cast<void**>(filter.out())))) d.modes = modesOf(filter.get());
    else d.error = "The device cannot be opened";
    out.push_back(std::move(d));
  }
  return out;
}

Opening prepare(const std::string& id, const Wish& wish) {
  const auto all = devices();
  const auto d = std::find_if(all.begin(), all.end(), [&](auto& x) { return x.id == id; });
  if (d == all.end()) throw std::runtime_error("The device is not connected");
  if (!d->error.empty()) throw std::runtime_error(d->error);
  const auto m = choose(d->modes, wish);
  if (id == kTestDevice && m) return {"lavfi", std::format("testsrc2=size={}x{}:rate={}[out0];sine=frequency=440:beep_factor=2:sample_rate=48000[out1]", m->width, m->height, m->fps[0])};
  if (!m && !d->modes.empty()) throw std::runtime_error("The device does not have this size or format");
  auto name = id;
  std::replace(name.begin(), name.end(), ':', '_');  // so FFmpeg writes it
  Opening o{"dshow", "video=" + name, {{"rtbufsize", 256 << 20}}};
  if (!m) return o;  // a device that does not say what it can do
  o.options["video_size"] = std::format("{}x{}", m->width, m->height);
  // FFmpeg makes whole units of 100 ns of it, and the device refuses even one too few.
  if (!m->fps.empty()) o.options["framerate"] = std::format("{:.6f}", 1e7 / (std::round(1e7 / m->fps[0]) + 0.5));
  if (m->format == "mjpeg") o.codec = AV_CODEC_ID_MJPEG;
  else if (m->format == "h264") o.codec = AV_CODEC_ID_H264;
  else o.options["pixel_format"] = m->format;
  return o;
}

int fieldOrder(const std::string&) { return AV_FIELD_UNKNOWN; }

}  // namespace relay::capture
#endif
