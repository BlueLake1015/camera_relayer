#include "Paths.h"

#include <cstdlib>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace relay {

namespace fs = std::filesystem;

fs::path programDir() {
#ifdef _WIN32
  wchar_t p[MAX_PATH];
  GetModuleFileNameW(nullptr, p, MAX_PATH);
  return fs::path(p).parent_path();
#else
  std::error_code ec;
  const auto p = fs::read_symlink("/proc/self/exe", ec);
  return ec ? fs::current_path() : p.parent_path();
#endif
}

fs::path defaultDataDir() {
  if (const char* own = std::getenv("CAMERA_RELAYER_DATA"); own && *own) return own;
#ifdef _WIN32
  const char* p = std::getenv("ProgramData");
  return fs::path(p ? p : "C:\\ProgramData") / "CameraRelayer";
#else
  if (geteuid() == 0) return "/var/lib/camera-relayer";
  const char* h = std::getenv("HOME");
  return fs::path(h ? h : ".") / ".local" / "share" / "camera-relayer";
#endif
}

}  // namespace relay
