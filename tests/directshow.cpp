// Windows only: captures from the DirectShow camera in directshow_camera.cpp, because computers for tests
// have none. The list of cameras is read from the registry; this process gets a
// view of it with one more entry, other programs do not notice.
#include <windows.h>
#include <objbase.h>

#include <atomic>
#include <cmath>
#include <iostream>
#include <thread>

#include "capture/DeviceSource.h"
#include "media/Ffmpeg.h"

using namespace relay;

static int failures = 0;
#define CHECK(x) \
  do {           \
    if (!(x)) ++failures, std::cerr << __FILE__ << ":" << __LINE__ << ": failed: " #x << std::endl; \
  } while (0)

// Counts what the relay makes of the pictures
struct Counter : vss::hub::IStreamSink {
  std::atomic<int> pictures{0}, width{0}, starts{0};
  void onStart(const vss::media::StreamInfoPtr& i) override { width = i->tracks[0].par->width, ++starts; }
  void onPacket(const vss::media::PacketPtr& p) override { pictures += p->isVideo(); }
  void onEnd() override {}
};

int main() {
  CoInitializeEx(nullptr, COINIT_MULTITHREADED);
  vss::log::init(vss::log::Level::Warn);
  vss::media::initFFmpeg();
  const HMODULE dll = LoadLibraryW(L"directshow_camera.dll");
  CHECK(dll);
  if (!dll) return 1;
  const auto plug = reinterpret_cast<void (*)(bool)>(reinterpret_cast<void*>(GetProcAddress(dll, "plug")));
  const auto starts = reinterpret_cast<int (*)()>(reinterpret_cast<void*>(GetProcAddress(dll, "starts")));

  // An own part of the registry, with only the list of cameras. It takes the place of
  // HKEY_CLASSES_ROOT for this process.
  const std::wstring place = L"Software\\camera-relayer-test-" + std::to_wstring(GetCurrentProcessId());
  HKEY own = nullptr, entry = nullptr;
  CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, place.c_str(), 0, nullptr, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, nullptr, &own, nullptr) == ERROR_SUCCESS);
  const wchar_t* list = L"CLSID\\{860BB310-5D01-11D0-BD3B-00A0C911CE86}\\Instance\\{3C1F3A0E-7C57-4B0B-9A55-6C1D4E0F1A21}";
  CHECK(RegCreateKeyExW(own, list, 0, nullptr, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, nullptr, &entry, nullptr) == ERROR_SUCCESS);
  const auto text = [&](const wchar_t* key, const std::wstring& v) { RegSetValueExW(entry, key, 0, REG_SZ, reinterpret_cast<const BYTE*>(v.c_str()), static_cast<DWORD>((v.size() + 1) * sizeof(wchar_t))); };
  text(L"FriendlyName", L"Virtual camera");
  text(L"CLSID", L"{3C1F3A0E-7C57-4B0B-9A55-6C1D4E0F1A21}");
  RegCloseKey(entry);
  CHECK(RegOverridePredefKey(HKEY_CLASSES_ROOT, own) == ERROR_SUCCESS);

  const auto found = capture::devices();
  for (const auto& d : found) std::cout << d.toJson().dump() << std::endl;
  const auto d = std::find_if(found.begin(), found.end(), [](auto& x) { return x.name == "Virtual camera"; });
  if (d != found.end()) {
    CHECK(d->modes.size() == 2 && d->modes[0].format == "yuyv422" && d->modes[0].width == 640 && std::round(d->modes[0].fps.front()) == 30 && d->modes[1].height == 720);
    vss::hub::StreamHub hub;
    const auto run = [&](const capture::Wish& wish, int width, int fps) {
      const auto counter = std::make_shared<Counter>();
      hub.subscribe("live/test", counter);
      capture::DeviceSource source(hub, "live/test", "test", {d->id, wish, ""});
      source.start();
      for (int i = 0; i < 100 && !counter->pictures; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
      const int before = counter->pictures;
      std::this_thread::sleep_for(std::chrono::seconds(2));
      const int got = counter->pictures - before;
      std::cout << counter->width << " wide, " << got / 2.0 << " pictures per second, " << source.status().dump() << std::endl;
      CHECK(counter->width == width && got > fps * 2 * 0.8 && got < fps * 2 * 1.2);
      if (fps == 30) {  // pull it out and plug it in again
        plug(false);
        for (int i = 0; i < 40 && source.status()["error"] == ""; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
        std::cout << source.status()["error"] << std::endl;
        CHECK(source.status()["error"] != "");
        plug(true);
        const int announced = counter->starts;
        for (int i = 0; i < 120 && counter->starts == announced; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
        CHECK(counter->starts > announced);
      }
      source.stop();
      hub.unsubscribe("live/test", counter.get());
    };
    run({}, 640, 30);
    run({.width = 1280, .height = 720}, 1280, 10);
    CHECK(starts() == 3);
    std::string error;
    try {
      capture::prepare(d->id, {.width = 800, .height = 600});
    } catch (const std::exception& e) {
      error = e.what();
    }
    CHECK(error == "The device does not have this size or format");
    try {
      capture::prepare("@device:sw:{nothing}", {});
    } catch (const std::exception& e) {
      error = e.what();
    }
    CHECK(error == "The device is not connected");
  }
  CHECK(d != found.end());

  RegOverridePredefKey(HKEY_CLASSES_ROOT, nullptr);
  RegCloseKey(own);
  RegDeleteTreeW(HKEY_CURRENT_USER, place.c_str());
  std::cout << (failures ? "FAILED" : "ok") << std::endl;
  _exit(failures ? 1 : 0);  // the static camera must not be released after COM has ended
}
