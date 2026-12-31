#include "ndi/Library.h"

#include <cstdlib>
#include <mutex>
#include <stdexcept>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace relay::ndi {
namespace {

using Load = const NDIlib_v5* (*)();

Load open(const std::string& path) {
#ifdef _WIN32
  const auto h = LoadLibraryExW(fs::path(reinterpret_cast<const char8_t*>(path.c_str())).c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
  return h ? reinterpret_cast<Load>(reinterpret_cast<void*>(GetProcAddress(h, "NDIlib_v5_load"))) : nullptr;
#else
  void* h = dlopen(path.c_str(), RTLD_LOCAL | RTLD_LAZY);
  return h ? reinterpret_cast<Load>(dlsym(h, "NDIlib_v5_load")) : nullptr;
#endif
}

// Only complete paths and the folders of the system, never the current one.
std::vector<std::string> places() {
  std::vector<std::string> out;
#ifdef _WIN32
  const char *names[] = {"Processing.NDI.Lib.x64.dll"}, *sep = "\\";
#else
  const char *names[] = {"libndi.so.6", "libndi.so.5"}, *sep = "/";
#endif
  if (const char* file = std::getenv("CAMERA_RELAYER_NDI")) out.emplace_back(file);
  for (const char* folder : {"NDI_RUNTIME_DIR_V6", "NDI_RUNTIME_DIR_V5"})
    if (const char* d = std::getenv(folder); d && *d)
      for (const char* n : names) out.push_back(std::string(d) + sep + n);
#ifdef _WIN32
  for (const char* d : {"C:\\Program Files\\NDI\\NDI 6 Runtime\\v6\\", "C:\\Program Files\\NDI\\NDI 5 Runtime\\v5\\"}) out.push_back(std::string(d) + names[0]);
#else
  for (const char* n : names)
    for (const char* d : {"", "/usr/local/lib/", "/usr/lib/"}) out.push_back(std::string(d) + n);
#endif
  return out;
}

}  // namespace

const NDIlib_v5* library(std::string* err) {
  static std::mutex mu;
  static const NDIlib_v5* found = nullptr;
  static int64_t lookedMs = 0;
  static std::string problem;
  std::lock_guard lock(mu);
  if (!found && (!lookedMs || util::steadyMs() - lookedMs > 5000)) {
    lookedMs = util::steadyMs();
    problem = "The NDI library is not installed on the computer of the relay. It is free at https://ndi.video";
    for (const auto& path : places()) {
      const auto load = open(path);
      const auto* lib = load ? load() : nullptr;
      if (!lib) continue;
      if (!lib->initialize()) {
        problem = "This processor is too old for NDI";
        break;
      }
      found = lib;
      LOGI("ndi", "{} from {}", lib->version(), path);
      break;
    }
  }
  if (!found && err) *err = problem;
  return found;
}

std::string version() {
  const auto* lib = library();
  return lib ? lib->version() : "";
}

json find(const std::string& hosts) {
  std::string err;
  const auto* lib = library(&err);
  if (!lib) throw std::invalid_argument(err);
  NDIlib_find_create_t c(true, nullptr, hosts.empty() ? nullptr : hosts.c_str());
  const auto finder = lib->find_create_v2(&c);
  if (!finder) throw std::invalid_argument("NDI cannot search the network");
  // Until nothing new has come for a while
  const int64_t end = util::steadyMs() + 2500;
  for (int64_t left; (left = end - util::steadyMs()) > 0;) lib->find_wait_for_sources(finder, static_cast<uint32_t>(left));
  uint32_t n = 0;
  const auto* list = lib->find_get_current_sources(finder, &n);
  json out = json::array();
  for (uint32_t i = 0; i < n; ++i) out.push_back({{"name", util::plainText(list[i].p_ndi_name ? list[i].p_ndi_name : "", 250)}, {"address", list[i].p_url_address ? list[i].p_url_address : ""}});
  lib->find_destroy(finder);
  return out;
}

}  // namespace relay::ndi
