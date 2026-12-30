#include "core/TlsTrust.h"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <system_error>

#include "core/Log.h"

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#endif

namespace fs = std::filesystem;

namespace vss::tls {

namespace {

bool usableFile(const fs::path& p) {
  std::error_code ec;
  if (!fs::is_regular_file(p, ec)) return false;
  auto size = fs::file_size(p, ec);
  return !ec && size > 0;
}

#ifdef _WIN32
std::wstring widen(const std::string& s) {
  if (s.empty()) return {};
  int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
  std::wstring w(n > 0 ? n : 0, L'\0');
  if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
  return w;
}

std::string narrow(const std::wstring& w) {
  if (w.empty()) return {};
  int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
  std::string s(n > 0 ? n : 0, '\0');
  if (n > 0) WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
  return s;
}

fs::path fromUtf8(const std::string& s) { return fs::path(widen(s)); }
std::string utf8(const fs::path& p) { return narrow(p.wstring()); }

bool envPresent(const wchar_t* name) { return GetEnvironmentVariableW(name, nullptr, 0) > 1; }

std::string envValue(const wchar_t* name) {
  DWORD n = GetEnvironmentVariableW(name, nullptr, 0);
  if (!n) return {};
  std::wstring w(n, L'\0');
  w.resize(GetEnvironmentVariableW(name, w.data(), n));
  return narrow(w);
}

// OpenSSL is built with MinGW against msvcrt.dll and normally reads variables through that C
// runtime's private copy of the environment, which a process built with another CRT (MSVC's UCRT)
// cannot update. With OPENSSL_WIN32_UTF8 set it reads the Win32 process environment
// (GetEnvironmentVariableW) instead, which every module shares; it also makes non-ASCII paths work.
void setCertFile(const fs::path& p) {
  SetEnvironmentVariableW(L"OPENSSL_WIN32_UTF8", L"1");
  SetEnvironmentVariableW(L"SSL_CERT_FILE", p.wstring().c_str());
}
#else
bool envPresent(const char* name) {
  const char* v = std::getenv(name);
  return v && *v;
}

std::string envValue(const char* name) {
  const char* v = std::getenv(name);
  return v ? v : "";
}

fs::path fromUtf8(const std::string& s) { return fs::path(s); }
std::string utf8(const fs::path& p) { return p.string(); }

void setCertFile(const fs::path& p) { setenv("SSL_CERT_FILE", p.string().c_str(), 1); }

// Well-known CA bundles of Linux distributions and BSD/macOS (same list as Go's crypto/x509).
const char* const kSystemBundles[] = {
    "/etc/ssl/certs/ca-certificates.crt",                 // Debian, Ubuntu, Arch, Gentoo
    "/etc/pki/tls/certs/ca-bundle.crt",                   // Fedora, RHEL 6
    "/etc/ssl/ca-bundle.pem",                             // openSUSE
    "/etc/pki/tls/cacert.pem",                            // OpenELEC
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",  // CentOS, RHEL 7+
    "/etc/ssl/cert.pem",                                  // Alpine, macOS, FreeBSD
};
#endif

#ifdef _WIN32
#define VSS_ENV(name) L##name
#else
#define VSS_ENV(name) name
#endif

}  // namespace

int exportWindowsRootStore(const fs::path& file) {
#ifdef _WIN32
  HCERTSTORE store = CertOpenSystemStoreW(0, L"ROOT");
  if (!store) return 0;
  std::string pem;
  int count = 0;
  PCCERT_CONTEXT cert = nullptr;
  while ((cert = CertEnumCertificatesInStore(store, cert)) != nullptr) {
    if (!(cert->dwCertEncodingType & X509_ASN_ENCODING)) continue;
    DWORD len = 0;
    if (!CryptBinaryToStringA(cert->pbCertEncoded, cert->cbCertEncoded, CRYPT_STRING_BASE64HEADER, nullptr,
                              &len))
      continue;
    std::string block(static_cast<size_t>(len) + 1, '\0');
    if (!CryptBinaryToStringA(cert->pbCertEncoded, cert->cbCertEncoded, CRYPT_STRING_BASE64HEADER,
                              block.data(), &len))
      continue;
    // The returned length may or may not count the terminating NUL (it does on some versions); a
    // NUL inside the bundle makes OpenSSL stop reading there, so cut at the terminator.
    block.resize(std::strlen(block.c_str()));
    pem += block;
    ++count;
  }
  CertCloseStore(store, 0);
  if (!count) return 0;
  std::error_code ec;
  fs::create_directories(file.parent_path(), ec);
  fs::path tmp = file;
  tmp += ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out.write(pem.data(), static_cast<std::streamsize>(pem.size()))) return 0;
  }
  fs::rename(tmp, file, ec);
  return ec ? 0 : count;
#else
  (void)file;
  return 0;
#endif
}

TrustStore configureTrustStore(const std::string& configured, const fs::path& exportFile) {
  TrustStore out;
  if (!configured.empty()) {
    fs::path p = fromUtf8(configured);
    if (!usableFile(p))
      LOGW("tls", "server.ca_file '{}' does not exist or is empty: outgoing TLS connections will fail "
                  "certificate verification", configured);
    setCertFile(p);
    out = {utf8(p), "config"};
  } else if (envPresent(VSS_ENV("SSL_CERT_FILE")) || envPresent(VSS_ENV("SSL_CERT_DIR"))) {
    std::string v = envValue(VSS_ENV("SSL_CERT_FILE"));
    out = {v.empty() ? envValue(VSS_ENV("SSL_CERT_DIR")) : v, "environment"};
  } else {
#ifdef _WIN32
    int n = exportWindowsRootStore(exportFile);
    if (n > 0) {
      setCertFile(exportFile);
      out = {utf8(exportFile), "windows-store"};
      LOGI("tls", "exported {} certificates of the Windows ROOT store", n);
    }
#else
    (void)exportFile;
    for (const char* bundle : kSystemBundles) {
      if (!usableFile(bundle)) continue;
      setCertFile(bundle);
      out = {bundle, "system"};
      break;
    }
#endif
  }
  if (out.source.empty())
    LOGW("tls", "no CA certificate bundle found: outgoing https/rtmps/tls connections will fail certificate "
                "verification; set server.ca_file (or SSL_CERT_FILE)");
  else
    LOGI("tls", "outgoing TLS trusts the CA certificates in {} ({})", out.caFile, out.source);
  return out;
}

}  // namespace vss::tls
