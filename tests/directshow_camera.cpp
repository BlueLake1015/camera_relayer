// Windows only: a DirectShow camera for directshow.cpp. It is found by the manifest of that program and
// is not registered on the computer.
// clang-format off
#include <windows.h>
#include <objbase.h>
#include <strmif.h>
#include <uuids.h>
#include <amvideo.h>
#include <dvdmedia.h>
#include <evcode.h>
#include <vfwmsgs.h>
#include <ks.h>
#include <ksproxy.h>
// clang-format on

#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <utility>

// {3C1F3A0E-7C57-4B0B-9A55-6C1D4E0F1A21}
static const GUID kCamera = {0x3c1f3a0e, 0x7c57, 0x4b0b, {0x9a, 0x55, 0x6c, 0x1d, 0x4e, 0x0f, 0x1a, 0x21}};
static const GUID kPinSet = {0x9b00f101, 0x1567, 0x11d1, {0xb3, 0xf1, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5}};  // AMPROPSETID_Pin
static constexpr LONGLONG kSecond = 10000000;

struct Size {
  int width, height, fps;
};
static constexpr Size kSizes[] = {{640, 480, 30}, {1280, 720, 10}};

static AM_MEDIA_TYPE* newType(const Size& s) {
  auto* t = static_cast<AM_MEDIA_TYPE*>(CoTaskMemAlloc(sizeof(AM_MEDIA_TYPE)));
  auto* v = static_cast<VIDEOINFOHEADER*>(CoTaskMemAlloc(sizeof(VIDEOINFOHEADER)));
  ZeroMemory(t, sizeof(*t));
  ZeroMemory(v, sizeof(*v));
  v->AvgTimePerFrame = kSecond / s.fps;
  v->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  v->bmiHeader.biWidth = s.width;
  v->bmiHeader.biHeight = s.height;
  v->bmiHeader.biPlanes = 1;
  v->bmiHeader.biBitCount = 16;
  v->bmiHeader.biCompression = MAKEFOURCC('Y', 'U', 'Y', '2');
  v->bmiHeader.biSizeImage = static_cast<DWORD>(s.width * s.height * 2);
  t->majortype = MEDIATYPE_Video;
  t->subtype = MEDIASUBTYPE_YUY2;
  t->bFixedSizeSamples = TRUE;
  t->lSampleSize = v->bmiHeader.biSizeImage;
  t->formattype = FORMAT_VideoInfo;
  t->cbFormat = sizeof(*v);
  t->pbFormat = reinterpret_cast<BYTE*>(v);
  return t;
}

// The camera lives as long as the program, so references are not counted.
#define STATIC_OBJECT                                  \
  ULONG STDMETHODCALLTYPE AddRef() override { return 2; } \
  ULONG STDMETHODCALLTYPE Release() override { return 1; }
#define NOT_USED(call) \
  HRESULT STDMETHODCALLTYPE call override { return E_NOTIMPL; }

struct Camera;
static std::atomic<bool> present{true};
static std::atomic<int> opened{0};

struct Pin : IPin, IAMStreamConfig, IKsPropertySet {
  explicit Pin(Camera& c) : camera(c) {}
  Camera& camera;
  Size size = kSizes[0];
  IPin* peer = nullptr;
  IMemInputPin* input = nullptr;
  IMemAllocator* memory = nullptr;
  std::thread thread;
  std::atomic<bool> running{false};

  STATIC_OBJECT
  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id, void** out) override {
    if (id == IID_IUnknown || id == IID_IPin) *out = static_cast<IPin*>(this);
    else if (id == IID_IAMStreamConfig) *out = static_cast<IAMStreamConfig*>(this);
    else if (id == __uuidof(IKsPropertySet)) *out = static_cast<IKsPropertySet*>(this);
    else return *out = nullptr, E_NOINTERFACE;
    return S_OK;
  }
  // IPin
  HRESULT STDMETHODCALLTYPE Connect(IPin* to, const AM_MEDIA_TYPE*) override {
    if (peer) return VFW_E_ALREADY_CONNECTED;
    auto* t = newType(size);
    HRESULT hr = to->ReceiveConnection(this, t);
    CoTaskMemFree(t->pbFormat);
    CoTaskMemFree(t);
    if (FAILED(hr) || FAILED(hr = to->QueryInterface(IID_IMemInputPin, reinterpret_cast<void**>(&input))) ||
        FAILED(hr = CoCreateInstance(CLSID_MemoryAllocator, nullptr, CLSCTX_INPROC_SERVER, IID_IMemAllocator, reinterpret_cast<void**>(&memory))))
      return hr;
    ALLOCATOR_PROPERTIES want = {4, size.width * size.height * 2, 1, 0}, got;
    if (FAILED(hr = memory->SetProperties(&want, &got)) || FAILED(hr = input->NotifyAllocator(memory, FALSE))) return hr;
    (peer = to)->AddRef();
    return S_OK;
  }
  HRESULT STDMETHODCALLTYPE Disconnect() override {
    if (input) input->Release();
    if (memory) memory->Release();
    if (peer) peer->Release();
    input = nullptr, memory = nullptr;
    return std::exchange(peer, nullptr) ? S_OK : S_FALSE;
  }
  HRESULT STDMETHODCALLTYPE ConnectedTo(IPin** p) override {
    if (!(*p = peer)) return VFW_E_NOT_CONNECTED;
    peer->AddRef();
    return S_OK;
  }
  HRESULT STDMETHODCALLTYPE ConnectionMediaType(AM_MEDIA_TYPE* t) override {
    if (!peer) return VFW_E_NOT_CONNECTED;
    auto* n = newType(size);
    *t = *n;
    CoTaskMemFree(n);
    return S_OK;
  }
  HRESULT STDMETHODCALLTYPE QueryPinInfo(PIN_INFO* i) override;
  HRESULT STDMETHODCALLTYPE QueryDirection(PIN_DIRECTION* d) override { return *d = PINDIR_OUTPUT, S_OK; }
  HRESULT STDMETHODCALLTYPE QueryId(LPWSTR* id) override {
    *id = static_cast<LPWSTR>(CoTaskMemAlloc(4 * sizeof(wchar_t)));
    return wcscpy_s(*id, 4, L"Out"), S_OK;
  }
  HRESULT STDMETHODCALLTYPE QueryAccept(const AM_MEDIA_TYPE* t) override { return t->subtype == MEDIASUBTYPE_YUY2 ? S_OK : S_FALSE; }
  HRESULT STDMETHODCALLTYPE EnumMediaTypes(IEnumMediaTypes** out) override;
  NOT_USED(ReceiveConnection(IPin*, const AM_MEDIA_TYPE*))
  NOT_USED(QueryInternalConnections(IPin**, ULONG*))
  NOT_USED(EndOfStream())
  NOT_USED(BeginFlush())
  NOT_USED(EndFlush())
  NOT_USED(NewSegment(REFERENCE_TIME, REFERENCE_TIME, double))
  // IAMStreamConfig
  HRESULT STDMETHODCALLTYPE SetFormat(AM_MEDIA_TYPE* t) override {
    const auto& b = reinterpret_cast<VIDEOINFOHEADER*>(t->pbFormat)->bmiHeader;
    for (const auto& s : kSizes)
      if (b.biWidth == s.width && b.biHeight == s.height) return size = s, S_OK;
    return VFW_E_INVALIDMEDIATYPE;
  }
  HRESULT STDMETHODCALLTYPE GetFormat(AM_MEDIA_TYPE** t) override { return *t = newType(size), S_OK; }
  HRESULT STDMETHODCALLTYPE GetNumberOfCapabilities(int* n, int* bytes) override { return *n = static_cast<int>(std::size(kSizes)), *bytes = sizeof(VIDEO_STREAM_CONFIG_CAPS), S_OK; }
  HRESULT STDMETHODCALLTYPE GetStreamCaps(int i, AM_MEDIA_TYPE** t, BYTE* caps) override {
    if (i >= static_cast<int>(std::size(kSizes))) return S_FALSE;
    auto* c = reinterpret_cast<VIDEO_STREAM_CONFIG_CAPS*>(caps);
    ZeroMemory(c, sizeof(*c));
    c->guid = FORMAT_VideoInfo;
    c->MinOutputSize = c->MaxOutputSize = c->InputSize = {kSizes[i].width, kSizes[i].height};
    c->MinFrameInterval = kSecond / kSizes[i].fps;
    c->MaxFrameInterval = kSecond / 5;
    return *t = newType(kSizes[i]), S_OK;
  }
  // IKsPropertySet: this pin is the one for recording
  HRESULT STDMETHODCALLTYPE Set(REFGUID, DWORD, LPVOID, DWORD, LPVOID, DWORD) override { return E_NOTIMPL; }
  HRESULT STDMETHODCALLTYPE Get(REFGUID set, DWORD, LPVOID, DWORD, LPVOID data, DWORD, DWORD* returned) override {
    if (set != kPinSet) return E_PROP_SET_UNSUPPORTED;
    if (returned) *returned = sizeof(GUID);
    if (data) *static_cast<GUID*>(data) = PIN_CATEGORY_CAPTURE;
    return S_OK;
  }
  HRESULT STDMETHODCALLTYPE QuerySupported(REFGUID set, DWORD, DWORD* s) override { return set == kPinSet ? (s ? *s = KSPROPERTY_SUPPORT_GET : 0, S_OK) : E_PROP_SET_UNSUPPORTED; }

  void start();
  void stop() {
    running = false;
    if (memory) memory->Decommit();
    if (thread.joinable()) thread.join();
  }
};

template <class I, class Item, class Get>
struct List : I {  // of pins, or of formats
  List(Get g, ULONG n) : get(g), count(n) {}
  Get get;
  ULONG count, at = 0;
  std::atomic<ULONG> references{1};
  ULONG STDMETHODCALLTYPE AddRef() override { return ++references; }
  ULONG STDMETHODCALLTYPE Release() override {
    const ULONG n = --references;
    if (!n) delete this;
    return n;
  }
  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id, void** out) override {
    if (id != IID_IUnknown && id != __uuidof(I)) return *out = nullptr, E_NOINTERFACE;
    AddRef();
    return *out = static_cast<I*>(this), S_OK;
  }
  HRESULT STDMETHODCALLTYPE Next(ULONG n, Item** out, ULONG* got) override {
    ULONG i = 0;
    for (; i < n && at < count; ++i, ++at) out[i] = get(at);
    if (got) *got = i;
    return i == n ? S_OK : S_FALSE;
  }
  HRESULT STDMETHODCALLTYPE Skip(ULONG n) override { return at += n, at <= count ? S_OK : S_FALSE; }
  HRESULT STDMETHODCALLTYPE Reset() override { return at = 0, S_OK; }
  HRESULT STDMETHODCALLTYPE Clone(I** out) override {
    auto* c = new List(get, count);
    c->at = at;
    return *out = c, S_OK;
  }
};

struct Camera : IBaseFilter {
  Pin pin{*this};
  FILTER_STATE state = State_Stopped;
  IFilterGraph* graph = nullptr;  // without a reference, as it is demanded
  IReferenceClock* clock = nullptr;
  std::wstring name = L"Virtual camera";

  STATIC_OBJECT
  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id, void** out) override {
    if (id == IID_IUnknown || id == IID_IPersist || id == IID_IMediaFilter || id == IID_IBaseFilter) return *out = static_cast<IBaseFilter*>(this), S_OK;
    return *out = nullptr, E_NOINTERFACE;
  }
  HRESULT STDMETHODCALLTYPE GetClassID(CLSID* id) override { return *id = kCamera, S_OK; }
  HRESULT STDMETHODCALLTYPE Stop() override { return pin.stop(), state = State_Stopped, S_OK; }
  HRESULT STDMETHODCALLTYPE Pause() override {
    if (state == State_Stopped) pin.start();
    return state = State_Paused, S_OK;
  }
  HRESULT STDMETHODCALLTYPE Run(REFERENCE_TIME) override {
    if (state == State_Stopped) pin.start();
    return state = State_Running, S_OK;
  }
  HRESULT STDMETHODCALLTYPE GetState(DWORD, FILTER_STATE* s) override { return *s = state, state == State_Paused ? VFW_S_CANT_CUE : S_OK; }
  HRESULT STDMETHODCALLTYPE SetSyncSource(IReferenceClock* c) override {
    if (c) c->AddRef();
    if (clock) clock->Release();
    return clock = c, S_OK;
  }
  HRESULT STDMETHODCALLTYPE GetSyncSource(IReferenceClock** c) override {
    if ((*c = clock)) clock->AddRef();
    return S_OK;
  }
  HRESULT STDMETHODCALLTYPE EnumPins(IEnumPins** out) override {
    const auto get = [this](ULONG) -> IPin* { return &pin; };
    return *out = new List<IEnumPins, IPin, decltype(get)>(get, 1), S_OK;
  }
  HRESULT STDMETHODCALLTYPE FindPin(LPCWSTR, IPin** p) override { return *p = &pin, S_OK; }
  HRESULT STDMETHODCALLTYPE QueryFilterInfo(FILTER_INFO* i) override {
    wcscpy_s(i->achName, name.c_str());
    if ((i->pGraph = graph)) graph->AddRef();
    return S_OK;
  }
  HRESULT STDMETHODCALLTYPE JoinFilterGraph(IFilterGraph* g, LPCWSTR n) override {
    graph = g;
    if (n) name = std::wstring(n).substr(0, 100);
    return S_OK;
  }
  NOT_USED(QueryVendorInfo(LPWSTR*))
};

HRESULT Pin::QueryPinInfo(PIN_INFO* i) {
  i->pFilter = &camera;
  i->dir = PINDIR_OUTPUT;
  return wcscpy_s(i->achName, L"Capture"), S_OK;
}
HRESULT Pin::EnumMediaTypes(IEnumMediaTypes** out) {
  const auto get = [this](ULONG) { return newType(size); };
  return *out = new List<IEnumMediaTypes, AM_MEDIA_TYPE, decltype(get)>(get, 1), S_OK;
}
void Pin::start() {
  if (!memory || running.exchange(true)) return;
  ++opened;
  memory->Commit();
  thread = std::thread([this] {
    const auto begun = std::chrono::steady_clock::now();
    for (int i = 0; running; ++i) {
      std::this_thread::sleep_until(begun + std::chrono::microseconds(i * int64_t{1000000} / size.fps));
      if (!present) {  // pulled out
        IMediaEventSink* sink = nullptr;
        if (camera.graph && SUCCEEDED(camera.graph->QueryInterface(IID_IMediaEventSink, reinterpret_cast<void**>(&sink)))) {
          sink->Notify(EC_DEVICE_LOST, reinterpret_cast<LONG_PTR>(static_cast<IUnknown*>(static_cast<IBaseFilter*>(&camera))), 0);
          sink->Release();
        }
        return;
      }
      IMediaSample* s = nullptr;
      if (FAILED(memory->GetBuffer(&s, nullptr, nullptr, 0))) return;
      BYTE* d = nullptr;
      s->GetPointer(&d);
      for (int y = 0; y < size.height; ++y)
        for (int x = 0; x < size.width; ++x) {
          BYTE* p = d + (y * size.width + x) * 2;
          p[0] = static_cast<BYTE>(x + y + i * 4), p[1] = 128;
        }
      s->SetActualDataLength(size.width * size.height * 2);
      REFERENCE_TIME from = i * kSecond / size.fps + 1, to = from + kSecond / size.fps;
      s->SetTime(&from, &to);
      s->SetSyncPoint(TRUE);
      input->Receive(s);
      s->Release();
    }
  });
}

static Camera& camera() {
  static Camera c;
  return c;
}

struct Factory : IClassFactory {
  STATIC_OBJECT
  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id, void** out) override {
    if (id != IID_IUnknown && id != IID_IClassFactory) return *out = nullptr, E_NOINTERFACE;
    return *out = static_cast<IClassFactory*>(this), S_OK;
  }
  HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown*, REFIID id, void** out) override { return present ? camera().QueryInterface(id, out) : E_FAIL; }
  HRESULT STDMETHODCALLTYPE LockServer(BOOL) override { return S_OK; }
};

STDAPI DllGetClassObject(REFCLSID id, REFIID wanted, void** out) {
  static Factory f;
  return id == kCamera ? f.QueryInterface(wanted, out) : CLASS_E_CLASSNOTAVAILABLE;
}
// For the test: whether the camera is plugged in, and how often it was started
extern "C" __declspec(dllexport) void plug(bool in) { present = in; }
extern "C" __declspec(dllexport) int starts() { return opened; }
