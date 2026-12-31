#pragma once
// RTSP/1.0 message parsing helpers (header-only so tests can exercise them).
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "core/Util.h"

namespace vss::rtsp::proto {

struct Request {
  std::string method;
  std::string url;
  std::string version;
  std::map<std::string, std::string> headers;  // lower-case keys
  std::string body;
  int cseq = 0;

  std::string header(const std::string& lowerKey) const {
    auto it = headers.find(lowerKey);
    return it == headers.end() ? std::string() : it->second;
  }
};

enum class ParseStatus { NeedMore, Request, Interleaved, Garbage, Error };

struct ParseResult {
  ParseStatus status = ParseStatus::NeedMore;
  size_t consumed = 0;  // bytes to drop from the input buffer
  Request request;      // when status == Request
  int channel = -1;     // when status == Interleaved
  std::string payload;  // interleaved payload
};

// Parses one item ('$' interleaved frame or RTSP request) from the front of `buf`.
inline ParseResult parseOne(const std::string& buf, size_t maxHeader = 64 * 1024) {
  ParseResult r;
  if (buf.empty()) return r;
  if (buf[0] == '$') {
    if (buf.size() < 4) return r;
    size_t len = (static_cast<uint8_t>(buf[2]) << 8) | static_cast<uint8_t>(buf[3]);
    if (buf.size() < 4 + len) return r;
    r.status = ParseStatus::Interleaved;
    r.channel = static_cast<uint8_t>(buf[1]);
    r.payload = buf.substr(4, len);
    r.consumed = 4 + len;
    return r;
  }
  if (!std::isalpha(static_cast<unsigned char>(buf[0]))) {
    // Skip stray bytes (e.g. CRLF keep-alives) up to the next plausible start.
    size_t i = 1;
    while (i < buf.size() && buf[i] != '$' && !std::isalpha(static_cast<unsigned char>(buf[i]))) ++i;
    r.status = ParseStatus::Garbage;
    r.consumed = i;
    return r;
  }
  size_t end = buf.find("\r\n\r\n");
  size_t sepLen = 4;
  if (end == std::string::npos) {
    end = buf.find("\n\n");
    sepLen = 2;
  }
  if (end == std::string::npos) {
    if (buf.size() > maxHeader) r.status = ParseStatus::Error;
    return r;
  }
  std::string head = buf.substr(0, end);
  std::vector<std::string> lines;
  for (auto& l : util::split(head, '\n', false)) {
    std::string s = l;
    if (!s.empty() && s.back() == '\r') s.pop_back();
    lines.push_back(s);
  }
  if (lines.empty()) {
    r.status = ParseStatus::Error;
    return r;
  }
  auto parts = util::split(lines[0], ' ');
  if (parts.size() < 3) {
    r.status = ParseStatus::Error;
    r.consumed = end + sepLen;
    return r;
  }
  Request& q = r.request;
  q.method = parts[0];
  q.url = parts[1];
  q.version = parts[2];
  for (size_t i = 1; i < lines.size(); ++i) {
    auto c = lines[i].find(':');
    if (c == std::string::npos) continue;
    q.headers[util::toLower(util::trim(lines[i].substr(0, c)))] = util::trim(lines[i].substr(c + 1));
  }
  size_t bodyLen = 0;
  if (auto cl = q.header("content-length"); !cl.empty()) bodyLen = static_cast<size_t>(std::strtoul(cl.c_str(), nullptr, 10));
  if (bodyLen > 1024 * 1024) {
    r.status = ParseStatus::Error;
    return r;
  }
  size_t total = end + sepLen + bodyLen;
  if (buf.size() < total) return r;  // need body
  q.body = buf.substr(end + sepLen, bodyLen);
  q.cseq = std::atoi(q.header("cseq").c_str());
  r.status = ParseStatus::Request;
  r.consumed = total;
  return r;
}

// Request target: stream name, optional track ("/streamid=N" or "/trackID=N") and query params.
struct Target {
  std::string stream;
  int track = -1;
  std::map<std::string, std::string> params;
  std::string hostPort;  // as sent by the client (for Content-Base)
  std::string scheme = "rtsp";
};

inline std::optional<Target> parseTarget(std::string url) {
  Target t;
  // Extract a control suffix wherever it appears (some clients append it after the query).
  for (const char* key : {"/streamid=", "/trackID=", "/trackid="}) {
    auto p = url.find(key);
    if (p == std::string::npos) continue;
    size_t numStart = p + std::char_traits<char>::length(key);
    size_t numEnd = numStart;
    while (numEnd < url.size() && std::isdigit(static_cast<unsigned char>(url[numEnd]))) ++numEnd;
    if (numEnd == numStart) continue;
    t.track = std::atoi(url.substr(numStart, numEnd - numStart).c_str());
    url.erase(p, numEnd - p);
    break;
  }
  std::string path, query;
  if (auto u = util::Url::parse(url)) {
    t.scheme = u->scheme;
    std::string host = u->host.find(':') != std::string::npos ? "[" + u->host + "]" : u->host;
    t.hostPort = u->port > 0 ? host + ":" + std::to_string(u->port) : host;
    path = u->path;
    query = u->query;
  } else {
    auto q = url.find('?');
    path = url.substr(0, q);
    if (q != std::string::npos) query = url.substr(q + 1);
  }
  // Tolerate a stray trailing control part inside the query ("?token=x/streamid=0" handled above).
  while (!query.empty() && query.back() == '/') query.pop_back();
  t.params = util::parseQuery(query);
  t.stream = util::normalizeStreamName(util::urlDecode(path));
  if (t.stream.empty() || !util::isValidStreamName(t.stream)) return std::nullopt;
  return t;
}

struct Transport {
  bool tcp = false;
  bool multicast = false;
  int ch0 = -1, ch1 = -1;            // interleaved channels
  int clientRtp = -1, clientRtcp = -1;
};

inline std::optional<Transport> parseTransport(const std::string& header) {
  // Several alternatives may be offered, comma separated: take the first we support.
  for (auto& alt : util::split(header, ',')) {
    Transport t;
    std::string a = util::trim(alt);
    std::string lower = util::toLower(a);
    if (lower.rfind("rtp/avp", 0) != 0) continue;
    t.tcp = lower.rfind("rtp/avp/tcp", 0) == 0;
    bool ok = true;
    for (auto& p : util::split(a, ';')) {
      std::string kv = util::trim(p);
      std::string k = util::toLower(kv.substr(0, kv.find('=')));
      std::string v = kv.find('=') == std::string::npos ? "" : kv.substr(kv.find('=') + 1);
      auto range = [&](int& lo, int& hi) {
        auto d = v.find('-');
        lo = std::atoi(v.substr(0, d).c_str());
        hi = d == std::string::npos ? lo + 1 : std::atoi(v.substr(d + 1).c_str());
      };
      if (k == "multicast") t.multicast = true;
      else if (k == "interleaved") range(t.ch0, t.ch1);
      else if (k == "client_port") range(t.clientRtp, t.clientRtcp);
    }
    if (t.multicast) ok = false;
    if (!t.tcp && t.clientRtp <= 0) ok = false;
    if (ok) return t;
  }
  return std::nullopt;
}

inline std::string statusText(int code) {
  switch (code) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 415: return "Unsupported Media Type";
    case 453: return "Not Enough Bandwidth";
    case 454: return "Session Not Found";
    case 455: return "Method Not Valid in This State";
    case 459: return "Aggregate Operation Not Allowed";
    case 461: return "Unsupported Transport";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 503: return "Service Unavailable";
    case 505: return "RTSP Version Not Supported";
    case 551: return "Option not supported";
    default: return "Error";
  }
}

}  // namespace vss::rtsp::proto
