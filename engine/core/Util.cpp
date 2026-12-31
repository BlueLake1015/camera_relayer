#include <charconv>
#include "core/Util.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <random>
#include <sstream>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <pthread.h>
#include <unistd.h>
#endif

namespace vss::util {

int64_t nowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

int64_t steadyMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

static std::tm utcTm(int64_t ms) {
  std::time_t t = static_cast<std::time_t>(ms / 1000);
  std::tm tm{};
#ifdef _WIN32
  gmtime_s(&tm, &t);
#else
  gmtime_r(&t, &tm);
#endif
  return tm;
}

std::string isoTime(int64_t ms) {
  std::tm tm = utcTm(ms);
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900,
                tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec,
                static_cast<int>(ms % 1000));
  return buf;
}

std::string httpDate(int64_t ms) {
  static const char* days[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
  static const char* mons[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                               "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  std::tm tm = utcTm(ms);
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%s, %02d %s %04d %02d:%02d:%02d GMT", days[tm.tm_wday],
                tm.tm_mday, mons[tm.tm_mon], tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
  return buf;
}

std::string uuid() {
  thread_local std::mt19937_64 rng{std::random_device{}() ^
                                   static_cast<uint64_t>(steadyMs()) << 20};
  uint64_t a = rng(), b = rng();
  a = (a & 0xFFFFFFFFFFFF0FFFULL) | 0x0000000000004000ULL;
  b = (b & 0x3FFFFFFFFFFFFFFFULL) | 0x8000000000000000ULL;
  char buf[40];
  std::snprintf(buf, sizeof(buf), "%08x-%04x-%04x-%04x-%012llx", static_cast<unsigned>(a >> 32),
                static_cast<unsigned>((a >> 16) & 0xFFFF), static_cast<unsigned>(a & 0xFFFF),
                static_cast<unsigned>(b >> 48),
                static_cast<unsigned long long>(b & 0xFFFFFFFFFFFFULL));
  return buf;
}

std::string toLower(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return s;
}

std::string trim(std::string_view s) {
  size_t b = 0, e = s.size();
  while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
  while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
  return std::string(s.substr(b, e - b));
}

std::vector<std::string> split(std::string_view s, char sep, bool skipEmpty) {
  std::vector<std::string> out;
  size_t start = 0;
  while (start <= s.size()) {
    size_t pos = s.find(sep, start);
    if (pos == std::string_view::npos) pos = s.size();
    std::string_view part = s.substr(start, pos - start);
    if (!part.empty() || !skipEmpty) out.emplace_back(part);
    start = pos + 1;
  }
  return out;
}

std::string join(const std::vector<std::string>& v, std::string_view sep) {
  std::string out;
  for (size_t i = 0; i < v.size(); ++i) {
    if (i) out += sep;
    out += v[i];
  }
  return out;
}

std::string replaceAll(std::string s, std::string_view from, std::string_view to) {
  if (from.empty()) return s;
  size_t pos = 0;
  while ((pos = s.find(from, pos)) != std::string::npos) {
    s.replace(pos, from.size(), to);
    pos += to.size();
  }
  return s;
}

size_t utf8Length(std::string_view s) {
  const auto at = [&](size_t i) { return i < s.size() ? static_cast<uint8_t>(s[i]) : 0; };
  const auto next = [&](size_t i, int from = 0x80, int to = 0xBF) { return at(i) >= from && at(i) <= to; };
  const int c = at(0);
  if (s.empty()) return 0;
  if (c < 0x80) return 1;
  if (c >= 0xC2 && c <= 0xDF) return next(1) ? 2 : 0;
  if (c >= 0xE0 && c <= 0xEF) return next(1, c == 0xE0 ? 0xA0 : 0x80, c == 0xED ? 0x9F : 0xBF) && next(2) ? 3 : 0;
  if (c >= 0xF0 && c <= 0xF4) return next(1, c == 0xF0 ? 0x90 : 0x80, c == 0xF4 ? 0x8F : 0xBF) && next(2) && next(3) ? 4 : 0;
  return 0;
}

std::string plainText(std::string_view s, size_t most) {
  std::string out;
  while (!s.empty()) {
    const size_t n = utf8Length(s);
    const auto c = static_cast<uint8_t>(s[0]);
    const auto piece = !n ? std::string_view("?") : c < 0x20 || c == 0x7F ? std::string_view(" ") : s.substr(0, n);
    if (out.size() + piece.size() > most) break;
    out += piece;
    s.remove_prefix(n ? n : 1);
  }
  return trim(out);
}

std::string urlEncode(std::string_view s, bool keepSlash) {
  static const char* hex = "0123456789ABCDEF";
  std::string out;
  out.reserve(s.size() * 3);
  for (unsigned char c : s) {
    if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~' || (keepSlash && c == '/')) {
      out += static_cast<char>(c);
    } else {
      out += '%';
      out += hex[c >> 4];
      out += hex[c & 15];
    }
  }
  return out;
}

std::string urlDecode(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size() && std::isxdigit(static_cast<unsigned char>(s[i + 1])) &&
        std::isxdigit(static_cast<unsigned char>(s[i + 2]))) {
      out += static_cast<char>(std::stoi(std::string(s.substr(i + 1, 2)), nullptr, 16));
      i += 2;
    } else if (s[i] == '+') {
      out += ' ';
    } else {
      out += s[i];
    }
  }
  return out;
}

std::map<std::string, std::string> parseQuery(std::string_view q) {
  std::map<std::string, std::string> out;
  if (!q.empty() && q.front() == '?') q.remove_prefix(1);
  for (auto& kv : split(q, '&')) {
    auto eq = kv.find('=');
    if (eq == std::string::npos)
      out[urlDecode(kv)] = "";
    else
      out[urlDecode(kv.substr(0, eq))] = urlDecode(kv.substr(eq + 1));
  }
  return out;
}

std::string buildQuery(const std::map<std::string, std::string>& q) {
  std::string out;
  for (auto& [k, v] : q) {
    if (!out.empty()) out += '&';
    out += urlEncode(k) + "=" + urlEncode(v);
  }
  return out;
}

std::optional<Url> Url::parse(const std::string& url) {
  Url u;
  auto se = url.find("://");
  if (se == std::string::npos) return std::nullopt;
  u.scheme = toLower(url.substr(0, se));
  std::string rest = url.substr(se + 3);
  auto slash = rest.find_first_of("/?");
  std::string authority = rest.substr(0, slash);
  std::string pathq = slash == std::string::npos ? "/" : rest.substr(slash);
  if (auto at = authority.rfind('@'); at != std::string::npos) {
    std::string ui = authority.substr(0, at);
    authority = authority.substr(at + 1);
    auto c = ui.find(':');
    u.user = urlDecode(ui.substr(0, c));
    if (c != std::string::npos) u.password = urlDecode(ui.substr(c + 1));
  }
  if (!authority.empty() && authority[0] == '[') {  // IPv6 literal
    auto rb = authority.find(']');
    if (rb == std::string::npos) return std::nullopt;
    u.host = authority.substr(1, rb - 1);
    if (rb + 1 < authority.size() && authority[rb + 1] == ':')
      u.port = std::atoi(authority.c_str() + rb + 2);
  } else {
    auto c = authority.rfind(':');
    u.host = authority.substr(0, c);
    if (c != std::string::npos) u.port = std::atoi(authority.c_str() + c + 1);
  }
  auto qm = pathq.find('?');
  u.path = pathq.substr(0, qm);
  if (u.path.empty()) u.path = "/";
  if (qm != std::string::npos) u.query = pathq.substr(qm + 1);
  return u;
}

// Service traffic may use cleartext only on a literal loopback address.
bool secureServiceUrl(const std::string& url) {
  auto u = Url::parse(url);
  if (!u || u->host.empty() || url.find_first_of(" \r\n\t") != std::string::npos) return false;
  auto start = u->scheme.size() + 3;
  auto authority = url.substr(start, url.find_first_of("/?", start) - start);
  if (authority.find('@') != std::string::npos || url.find('\\') != std::string::npos) return false;
  if (u->scheme == "https") return true;
  if (u->scheme != "http" || u->host != "127.0.0.1") return false;
  return authority == u->host || (u->port > 0 && u->port <= 65535 &&
                                  authority == u->host + ":" + std::to_string(u->port));
}

int subnetMatch(std::string_view network,std::string_view ip) {
  auto number=[](std::string_view s,unsigned& n) {
    auto parsed=std::from_chars(s.data(),s.data()+s.size(),n);
    return parsed.ec==std::errc{} && parsed.ptr==s.data()+s.size();
  };
  auto ipv4=[&](std::string_view s,uint32_t& result) {
    for (int i=0;i<4;++i) {
      auto dot=s.find('.');
      unsigned n=0;
      if ((dot==s.npos)!=(i==3) || !number(s.substr(0,dot),n) || n>255) return false;
      result=(result<<8)|n;
      if (i<3) s.remove_prefix(dot+1);
    }
    return true;
  };
  auto slash=network.find('/');
  unsigned bits=0;
  uint32_t first=0,second=0;
  if (slash==network.npos || !number(network.substr(slash+1),bits) || bits>32 ||
      !ipv4(network.substr(0,slash),first) || !ipv4(ip,second)) return -1;
  if (bits && ((first^second)>>(32-bits))) return -1;
  return static_cast<int>(bits);
}

bool isValidStreamName(std::string_view name) {
  if (name.empty() || name.size() > 200) return false;
  for (auto& seg : split(name, '/', false)) {
    if (seg.empty() || seg == "." || seg == "..") return false;
    for (unsigned char c : seg)
      if (!(std::isalnum(c) || c == '_' || c == '-' || c == '.' || c == '@')) return false;
  }
  return true;
}

bool isCanonicalPath(std::string_view path) {
  if (path.empty() || path.front() != '/') return false;
  for (auto& seg : split(path.substr(1), '/', false)) {
    if (seg.empty() || seg == "." || seg == "..") return false;
    for (unsigned char c : seg)
      if (c < 0x20 || c == 0x7f || c == '\\') return false;
#ifdef _WIN32
    if (seg.back() == '.' || seg.back() == ' ' || seg.find(':') != std::string::npos) return false;
#endif
  }
  return true;
}

std::string normalizeStreamName(std::string_view name) {
  auto q = name.find('?');
  if (q != std::string_view::npos) name = name.substr(0, q);
  while (!name.empty() && name.front() == '/') name.remove_prefix(1);
  while (!name.empty() && name.back() == '/') name.remove_suffix(1);
  return std::string(name);
}

std::optional<std::string> readFile(const std::filesystem::path& p) {
  std::ifstream f(p, std::ios::binary);
  if (!f) return std::nullopt;
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

bool writeFile(const std::filesystem::path& p, std::string_view data) {
  std::error_code ec;
  if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
  auto tmp = p;
  tmp += ".tmp";
  {
    std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(data.data(), static_cast<std::streamsize>(data.size()));
    if (!f) return false;
  }
  std::filesystem::rename(tmp, p, ec);
  if (ec) {  // Windows: rename over an open file can fail; fall back to copy
    std::filesystem::copy_file(tmp, p, std::filesystem::copy_options::overwrite_existing, ec);
    std::filesystem::remove(tmp);
  }
  return !ec;
}

std::filesystem::path safeJoin(const std::filesystem::path& root, std::string_view rel) {
  std::string r(rel);
  for (auto& c : r)
    if (c == '\\') c = '/';
  for (auto& seg : split(r, '/'))
    if (seg == "..") return {};
  while (!r.empty() && r.front() == '/') r.erase(0, 1);
  const std::filesystem::path tail(r);
  // "C:/x" or "C:x" would replace the root instead of extending it on Windows.
  if (tail.has_root_path()) return {};
  return (root / tail).lexically_normal();
}

std::string mimeType(std::string_view path) {
  auto dot = path.rfind('.');
  std::string ext = dot == std::string_view::npos ? "" : toLower(std::string(path.substr(dot + 1)));
  static const std::map<std::string, std::string> types = {
      {"m3u8", "application/vnd.apple.mpegurl"},
      {"mpd", "application/dash+xml"},
      {"ts", "video/mp2t"},
      {"m4s", "video/iso.segment"},
      {"mp4", "video/mp4"},
      {"m4a", "audio/mp4"},
      {"m4v", "video/mp4"},
      {"cmfv", "video/mp4"},
      {"cmfa", "audio/mp4"},
      {"aac", "audio/aac"},
      {"vtt", "text/vtt"},
      {"flv", "video/x-flv"},
      {"sdp", "application/sdp"},
      {"jpg", "image/jpeg"},
      {"jpeg", "image/jpeg"},
      {"png", "image/png"},
      {"svg", "image/svg+xml"},
      {"ico", "image/x-icon"},
      {"webp", "image/webp"},
      {"html", "text/html; charset=utf-8"},
      {"css", "text/css; charset=utf-8"},
      {"js", "application/javascript; charset=utf-8"},
      {"json", "application/json"},
      {"webmanifest", "application/manifest+json"},
      {"xml", "application/xml"},
      {"txt", "text/plain; charset=utf-8"},
  };
  auto it = types.find(ext);
  return it == types.end() ? "application/octet-stream" : it->second;
}

void setThreadName(const char* name) {
#if defined(__linux__)
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%s", name);
  pthread_setname_np(pthread_self(), buf);
#elif defined(_WIN32)
  // SetThreadDescription exists from Windows 10 1607; resolve at runtime so the
  // binary still starts on older systems and builds with any SDK.
  using SetDescFn = HRESULT(WINAPI*)(HANDLE, PCWSTR);
  static SetDescFn fn = reinterpret_cast<SetDescFn>(
      reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetThreadDescription")));
  if (fn) {
    wchar_t wbuf[64];
    std::mbstowcs(wbuf, name, 63);
    wbuf[63] = 0;
    fn(GetCurrentThread(), wbuf);
  }
#else
  (void)name;
#endif
}

std::string hostname() {
  char buf[256] = {0};
#ifdef _WIN32
  DWORD n = sizeof(buf);
  GetComputerNameA(buf, &n);
#else
  gethostname(buf, sizeof(buf) - 1);
#endif
  return buf;
}

}  // namespace vss::util
