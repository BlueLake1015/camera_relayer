// camera-relayer                       runs the relay
// camera-relayer --verify <file|url>   checks the signatures of a recording or stream
// See usage() for the options.
#include <atomic>
#include <csignal>
#include <iostream>

#include "Paths.h"
#include "VerifyTool.h"
#include "http/WebServer.h"

#ifdef _WIN32
#include <aclapi.h>
#include <sddl.h>
#include <windows.h>
#include <dbghelp.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

using namespace relay;

namespace {

std::atomic<bool> g_stop{false}, g_restart{false};

struct Args {
  fs::path data, web;
  std::string logFile;
  bool service = false, install = false, uninstall = false, setPassword = false;
  VerifyOptions verify;
};

const char* usage() {
  return "camera-relayer [--data DIR] [--web DIR] [--log FILE]\n"
         "    Runs the relay. DIR/settings.json is created on the first start.\n"
         "camera-relayer --set-password [--data DIR]\n"
         "    Reads a new password for the interface from the standard input.\n"
         "camera-relayer --verify FILE_OR_URL [--root FILE] [--seconds N] [--insecure] [--quiet]\n"
         "    Checks ONVIF media signatures. --root: root certificate of the signer (/root.pem).\n"
#ifdef _WIN32
         "camera-relayer --install-service | --uninstall-service [--data DIR]\n"
#endif
         "camera-relayer --version\n";
}

// The web page is next to the program, or in the source tree while developing.
fs::path findWeb() {
  std::error_code ec;
  for (auto dir = programDir(); !dir.empty(); dir = dir.parent_path()) {
    for (const auto& p : {dir / "web", dir / "share" / "camera-relayer" / "web"})
      if (fs::exists(p / "index.html", ec)) return p;
    if (dir == dir.parent_path()) break;
  }
  return "web";
}

// The data folder contains keys: only administrators, the system and its owner may use it.
void protectFolder(const fs::path& dir) {
#ifdef _WIN32
  PSECURITY_DESCRIPTOR sd = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)", SDDL_REVISION_1, &sd, nullptr)) return;
  PACL acl = nullptr;
  BOOL present = FALSE, defaulted = FALSE;
  GetSecurityDescriptorDacl(sd, &present, &acl, &defaulted);
  auto name = dir.wstring();
  SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr);
  LocalFree(sd);
#else
  std::error_code ec;
  fs::permissions(dir, fs::perms::owner_all, ec);
#endif
}

Args parse(int argc, char** argv) {
  Args a;
  const auto fail = [](const std::string& text) {
    std::cerr << text << "\n\n" << usage();
    std::exit(2);
  };
  for (int i = 1; i < argc; ++i) {
    const std::string s = argv[i];
    const auto value = [&]() -> std::string {
      if (++i >= argc) fail(s + " needs a value");
      return argv[i];
    };
    if (s == "--data") a.data = value();
    else if (s == "--web") a.web = value();
    else if (s == "--log") a.logFile = value();
    else if (s == "--set-password") a.setPassword = true;
    else if (s == "--verify") a.verify.input = value();
    else if (s == "--root") a.verify.rootFile = value();
    else if (s == "--seconds") a.verify.seconds = std::atoi(value().c_str());
    else if (s == "--insecure") a.verify.insecure = true;
    else if (s == "--quiet") a.verify.quiet = true;
#ifdef _WIN32
    else if (s == "--service") a.service = true;
    else if (s == "--install-service") a.install = true;
    else if (s == "--uninstall-service") a.uninstall = true;
#endif
    else if (s == "--version") {
      std::cout << "camera-relayer " << kVersion << "\n";
      std::exit(0);
    } else if (s == "--help" || s == "-h") {
      std::cout << usage();
      std::exit(0);
    } else fail("unknown option " + s);
  }
  if (a.data.empty()) a.data = defaultDataDir();
  if (a.web.empty()) a.web = findWeb();
  a.data = fs::absolute(a.data);
  a.web = fs::absolute(a.web);
  return a;
}

#ifdef _WIN32
fs::path g_crashFile;
#endif

int runOnce(const Args& a) {
  try {
#ifndef _WIN32
    umask(0077);
#endif
    std::error_code ec;
    const bool fresh = !fs::exists(a.data, ec);
    fs::create_directories(a.data);
    if (fresh) protectFolder(a.data);
#ifdef _WIN32
    g_crashFile = a.data / "crash.txt";
#endif
    vss::net::initSockets();
    Relay relay(a.data);
    vss::log::init(vss::log::parseLevel(relay.settings().server().logLevel), a.service && a.logFile.empty() ? (a.data / "relay.log").string() : a.logFile);
    const auto first = a.data / kFirstPasswordFile;
    if (a.setPassword) {
      std::string p;
      std::getline(std::cin, p);
      if (!p.empty() && p.back() == '\r') p.pop_back();
      if (p.size() < 10) throw std::runtime_error("use at least 10 characters");
      relay.settings().setPassword(p);
      fs::remove(first, ec);
      std::cout << "Password changed.\n";
      return 0;
    }
    if (!relay.settings().hasPassword()) {
      const auto p = crypto::randomToken(12);
      relay.settings().setPassword(p);
      writePrivateFile(first, p + "\n");
      std::cout << "The password for the interface is in " << first.string() << "\n";
    }
    if (!fs::exists(a.web / "index.html", ec)) LOGW("relay", "no web page in {}", a.web.string());
    WebServer web(relay, a.web, [](bool restart) {
      g_restart = restart;
      g_stop = true;
    });
    relay.start();
    std::string err;
    if (!web.start(&err)) {
      LOGE("relay", "{}", err);
      relay.stop();
      return 1;
    }
    const auto s = relay.settings().server();
    LOGI("relay", "Camera Relayer {} is running. Interface: port {} (HTTPS){}", kVersion, s.ports.at("https"),
         s.ports.at("http") ? std::format(", port {} (HTTP on {})", s.ports.at("http"), s.httpBind) : "");
    while (!g_stop) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    LOGI("relay", "stopping");
    web.stop();
    relay.stop();
    return 0;
  } catch (const std::exception& e) {
    LOGE("relay", "{}", e.what());
    std::cerr << e.what() << std::endl;
    return 1;
  }
}

int run(const Args& a) {
  for (;;) {
    const int code = runOnce(a);
    if (code || !g_restart.exchange(false)) return code;
    g_stop = false;
  }
}

#ifdef _WIN32
// A crash of a service leaves no trace otherwise: writes the call stack to stderr and crash.txt.
LONG WINAPI onCrash(EXCEPTION_POINTERS* e) {
  static std::atomic<bool> once{false};
  if (once.exchange(true)) return EXCEPTION_CONTINUE_SEARCH;
  const HANDLE process = GetCurrentProcess();
  SymSetOptions(SYMOPT_LOAD_LINES | SYMOPT_UNDNAME);
  SymInitialize(process, nullptr, TRUE);
  std::string text = std::format("camera-relayer {} crashed with code {:#x}\n", kVersion, e->ExceptionRecord->ExceptionCode);
  CONTEXT c = *e->ContextRecord;
  STACKFRAME64 f{};
  f.AddrPC = {c.Rip, 0, AddrModeFlat};
  f.AddrFrame = {c.Rbp, 0, AddrModeFlat};
  f.AddrStack = {c.Rsp, 0, AddrModeFlat};
  for (int i = 0; i < 40 && StackWalk64(IMAGE_FILE_MACHINE_AMD64, process, GetCurrentThread(), &f, &c, nullptr, SymFunctionTableAccess64, SymGetModuleBase64, nullptr) && f.AddrPC.Offset; ++i) {
    alignas(SYMBOL_INFO) char buffer[sizeof(SYMBOL_INFO) + 300] = {};
    auto* symbol = reinterpret_cast<SYMBOL_INFO*>(buffer);
    symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
    symbol->MaxNameLen = 299;
    DWORD64 offset = 0;
    DWORD column = 0;
    IMAGEHLP_LINE64 line{sizeof(IMAGEHLP_LINE64)};
    IMAGEHLP_MODULE64 module{sizeof(IMAGEHLP_MODULE64)};
    const bool named = SymFromAddr(process, f.AddrPC.Offset, &offset, symbol);
    const bool known = SymGetModuleInfo64(process, f.AddrPC.Offset, &module);
    text += std::format("  {}!{}+{:#x}", known ? module.ModuleName : "?", named ? symbol->Name : "?", named ? offset : f.AddrPC.Offset - (known ? module.BaseOfImage : 0));
    if (SymGetLineFromAddr64(process, f.AddrPC.Offset, &column, &line)) text += std::format("  {}:{}", line.FileName, line.LineNumber);
    text += "\n";
  }
  std::fputs(text.c_str(), stderr);
  std::fflush(stderr);
  if (!g_crashFile.empty()) util::writeFile(g_crashFile, text);
  return EXCEPTION_CONTINUE_SEARCH;
}

constexpr const wchar_t* kService = L"CameraRelayer";
SERVICE_STATUS_HANDLE g_handle = nullptr;
Args g_args;

void setState(DWORD state, DWORD code = 0) {
  SERVICE_STATUS s{};
  s.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  s.dwCurrentState = state;
  s.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
  s.dwWin32ExitCode = code ? ERROR_SERVICE_SPECIFIC_ERROR : NO_ERROR;
  s.dwServiceSpecificExitCode = code;
  s.dwWaitHint = state == SERVICE_STOP_PENDING ? 20000 : 0;
  SetServiceStatus(g_handle, &s);
}

DWORD WINAPI control(DWORD c, DWORD, LPVOID, LPVOID) {
  if (c == SERVICE_CONTROL_STOP || c == SERVICE_CONTROL_SHUTDOWN) {
    setState(SERVICE_STOP_PENDING);
    g_stop = true;
  }
  return NO_ERROR;
}

void WINAPI serviceMain(DWORD, LPWSTR*) {
  g_handle = RegisterServiceCtrlHandlerExW(kService, control, nullptr);
  setState(SERVICE_RUNNING);
  setState(SERVICE_STOPPED, static_cast<DWORD>(run(g_args)));
}

int manageService(const Args& a) {
  SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
  if (!scm) {
    std::cerr << "Run this as administrator\n";
    return 1;
  }
  bool ok = false;
  if (a.install) {
    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    const std::wstring cmd = L"\"" + std::wstring(exe) + L"\" --service --data \"" + a.data.wstring() + L"\" --web \"" + a.web.wstring() + L"\"";
    SC_HANDLE s = CreateServiceW(scm, kService, L"Camera Relayer", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                 SERVICE_ERROR_NORMAL, cmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    ok = s != nullptr;
    if (s) CloseServiceHandle(s);
  } else if (SC_HANDLE s = OpenServiceW(scm, kService, SERVICE_ALL_ACCESS)) {
    ok = DeleteService(s);
    CloseServiceHandle(s);
  }
  const DWORD e = GetLastError();
  CloseServiceHandle(scm);
  if (ok) std::cout << (a.install ? "Service installed. Start it with: sc start CameraRelayer\n" : "Service removed.\n");
  else std::cerr << "Failed, Windows error " << e << "\n";
  return ok ? 0 : 1;
}

BOOL WINAPI consoleHandler(DWORD) {
  g_stop = true;
  Sleep(5000);  // the process ends when this returns
  return TRUE;
}
#endif

}  // namespace

int main(int argc, char** argv) {
  const Args a = parse(argc, argv);
#ifdef _WIN32
  SetUnhandledExceptionFilter(onCrash);
  // Same way for errors of C++ and the C runtime, instead of a silent exit.
  std::set_terminate([] { RaiseException(0xE0000001, EXCEPTION_NONCONTINUABLE, 0, nullptr); });
  _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
  if (!a.verify.input.empty()) return verifyInput(a.verify);
#ifdef _WIN32
  if (a.install || a.uninstall) return manageService(a);
  if (a.service) {
    g_args = a;
    SERVICE_TABLE_ENTRYW table[] = {{const_cast<wchar_t*>(kService), serviceMain}, {nullptr, nullptr}};
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
  }
  SetConsoleCtrlHandler(consoleHandler, TRUE);
#else
  std::signal(SIGPIPE, SIG_IGN);
#endif
  std::signal(SIGINT, [](int) { g_stop = true; });
  std::signal(SIGTERM, [](int) { g_stop = true; });
  return run(a);
}
