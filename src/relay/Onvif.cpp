#include "relay/Onvif.h"

#include <algorithm>
#include <ctime>
#include <map>
#include <stdexcept>
#include <thread>

#include "core/Xml.h"
#include "net/Socket.h"
#include "relay/Dash.h"
#include "relay/Http.h"

namespace relay::onvif {
namespace {

using vss::xml::Node;

constexpr const char* kGroup = "239.255.255.250";
constexpr int kPort = 3702;
constexpr const char* kMedia1 = "http://www.onvif.org/ver10/media/wsdl";
constexpr const char* kMedia2 = "http://www.onvif.org/ver20/media/wsdl";
constexpr size_t kMaxProfiles = 16;

[[noreturn]] void bad(const std::string& text) { throw std::invalid_argument(text); }

std::string uuid() {
  std::string r = crypto::randomBytes(16);
  r[6] = static_cast<char>((r[6] & 0x0F) | 0x40);
  r[8] = static_cast<char>((r[8] & 0x3F) | 0x80);
  const std::string h = crypto::hex(r);
  return h.substr(0, 8) + "-" + h.substr(8, 4) + "-" + h.substr(12, 4) + "-" + h.substr(16, 4) + "-" + h.substr(20);
}

struct Refused : std::invalid_argument {
  Refused() : std::invalid_argument("The camera refuses the user name or password") {}
};
struct Unreachable : std::invalid_argument {
  using std::invalid_argument::invalid_argument;
};

// Calls to the services of one camera.
class Soap {
 public:
  Soap(std::string user, std::string password, bool verifyTls) : user_(std::move(user)), password_(std::move(password)), http_(verifyTls) {}
  int64_t clockOffsetMs = 0;  // clock of the camera minus ours: it only accepts requests of "now"

  // The element in the body of the answer.
  Node call(const std::string& url, const std::string& request, bool login = true) {
    const auto u = util::Url::parse(url);
    if (!u) bad("Not an address: " + url);
    // Some cameras want a digest login of HTTP in addition; HttpClient uses it if it is asked for.
    const std::string address = login && !user_.empty() ? withLogin(url, user_, password_) : url;
    const auto r = http_.send("POST", address,
                              "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Header>" +
                                  (login ? security() : "") + "</s:Header><s:Body xmlns:tt=\"http://www.onvif.org/ver10/schema\">" + request + "</s:Body></s:Envelope>",
                              "application/soap+xml; charset=utf-8");
    if (!r.status) throw Unreachable(u->host + " does not answer: " + r.error);
    if (r.body.size() > (4u << 20)) bad("The answer of " + u->host + " is too large");
    const auto doc = vss::xml::parse(r.body);
    const Node* body = doc ? doc->find("Body") : nullptr;
    if (const Node* fault = body ? body->child("Fault") : nullptr) {
      auto reason = fault->path({"Reason", "Text"});
      if (reason.empty()) reason = fault->path({"faultstring"});
      const auto code = fault->path({"Subcode", "Value"});
      if (r.status == 401 || code.find("NotAuthorized") != code.npos || reason.find("uthori") != reason.npos) throw Refused();
      bad("The camera reports: " + (reason.empty() ? code : reason));
    }
    if (r.status == 401) throw Refused();
    if (!r.ok() || !body || body->children.empty()) bad(u->host + " does not answer like an ONVIF camera (HTTP " + std::to_string(r.status) + ")");
    return body->children.front();
  }

  static std::string withLogin(const std::string& url, const std::string& user, const std::string& password) {
    const auto at = url.find("://");
    if (user.empty() || at == url.npos) return url;
    const auto end = url.find_first_of("/?", at + 3);
    if (url.substr(0, end).find('@') != url.npos) return url;  // the camera has put it in already
    return url.substr(0, at + 3) + util::urlEncode(user) + ":" + util::urlEncode(password) + "@" + url.substr(at + 3);
  }

 private:
  std::string security() const {  // WS-Security, UsernameToken with a digest
    if (user_.empty()) return "";
    const std::string nonce = crypto::randomBytes(16);
    std::string created = util::isoTime(util::nowMs() + clockOffsetMs);
    created = created.substr(0, 19) + "Z";
    static const std::string oasis = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-";
    return "<w:Security s:mustUnderstand=\"1\" xmlns:w=\"" + oasis + "wssecurity-secext-1.0.xsd\" xmlns:u=\"" + oasis + "wssecurity-utility-1.0.xsd\"><w:UsernameToken><w:Username>" +
           vss::xml::escape(user_) + "</w:Username><w:Password Type=\"" + oasis + "username-token-profile-1.0#PasswordDigest\">" +
           crypto::base64(crypto::sha1(nonce + created + password_)) + "</w:Password><w:Nonce EncodingType=\"" + oasis + "soap-message-security-1.0#Base64Binary\">" +
           crypto::base64(nonce) + "</w:Nonce><u:Created>" + created + "</u:Created></w:UsernameToken></w:Security>";
  }

  const std::string user_, password_;
  HttpClient http_;
};

std::string scope(const std::vector<std::string>& scopes, const std::string& kind) {
  const std::string prefix = "onvif://www.onvif.org/" + kind + "/";
  for (const auto& s : scopes)
    if (s.rfind(prefix, 0) == 0) return util::urlDecode(s.substr(prefix.size()));
  return "";
}

int number(const Node* n, std::initializer_list<std::string_view> path) {
  return n ? static_cast<int>(std::strtod(n->path(path).c_str(), nullptr)) : 0;
}

// Behind a router with port forwarding, cameras report their inner address: keep the one that works.
std::string sameHost(const std::string& reported, const std::string& reached) {
  const auto a = util::Url::parse(reported), b = util::Url::parse(reached);
  if (!a || !b || a->host == b->host) return reported;
  return b->scheme + "://" + b->host + (b->port ? ":" + std::to_string(b->port) : "") + a->pathAndQuery();
}

std::string codecName(std::string c) {
  for (char& x : c) x = static_cast<char>(std::toupper(static_cast<unsigned char>(x)));
  return c == "H264" ? "H.264" : c == "H265" ? "H.265" : c == "JPEG" ? "MJPEG" : c == "MP4A-LATM" ? "AAC" : c == "PCMU" || c == "PCMA" || c == "G711" ? "G.711" : c == "G726" ? "G.726" : c;
}

}  // namespace

json discover(const std::vector<std::string>& from, int timeoutMs) {
  const std::string probe =
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?><e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
      "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\"><e:Header><w:MessageID>uuid:" + uuid() +
      "</w:MessageID><w:To e:mustUnderstand=\"true\">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action e:mustUnderstand=\"true\">"
      "http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>";
  std::vector<std::unique_ptr<vss::net::UdpSocket>> sockets;
  for (const auto& a : from) {
    auto s = std::make_unique<vss::net::UdpSocket>();
    if (s->bind(a, 0) && s->setMulticastInterface(a)) sockets.push_back(std::move(s));
  }
  if (sockets.empty()) bad("There is no network connection to search in");

  std::map<std::string, json> found;
  std::vector<char> buf(65536);
  const int64_t begin = util::steadyMs();
  for (int sent = 0; util::steadyMs() < begin + timeoutMs;) {
    if (sent < 2 && util::steadyMs() >= begin + sent * 400) {  // twice, a datagram may get lost
      for (auto& s : sockets) s->sendTo(kGroup, kPort, probe.data(), probe.size());
      ++sent;
    }
    bool any = false;
    for (auto& s : sockets) {
      std::string ip;
      const int n = s->recvFrom(buf.data(), buf.size(), &ip, nullptr, 0);
      if (n <= 0) continue;
      any = true;
      const auto doc = vss::xml::parse(std::string_view(buf.data(), static_cast<size_t>(n)));
      if (!doc) continue;
      for (const Node* m : doc->findAll("ProbeMatch")) {
        // A camera with several addresses: the one it has answered from is reachable.
        std::string url;
        for (const auto& x : util::split(m->path({"XAddrs"}), ' '))
          if (const auto u = util::Url::parse(x); u && u->scheme.rfind("http", 0) == 0 && (url.empty() || u->host == ip)) url = x;
        if (url.empty()) url = "http://" + ip + "/onvif/device_service";
        std::string id = m->path({"EndpointReference", "Address"});
        const auto scopes = util::split(m->path({"Scopes"}), ' ');
        found.emplace(id.empty() ? ip : id, json{{"address", ip}, {"url", url}, {"name", scope(scopes, "name")}, {"hardware", scope(scopes, "hardware")}, {"location", scope(scopes, "location")}});
      }
    }
    if (!any) std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  std::vector<json> list;
  for (auto& [id, d] : found) list.push_back(std::move(d));
  std::sort(list.begin(), list.end(), [](auto& a, auto& b) { return a["url"] < b["url"]; });
  return list;
}

json probe(const std::string& deviceText, const std::string& user, const std::string& password, bool verifyTls) {
  std::string device = util::trim(deviceText);
  if (device.find("://") == device.npos) device = "http://" + device;
  auto u = util::Url::parse(device);
  if (!u || u->host.empty() || u->scheme.rfind("http", 0) != 0) bad("Enter the address of the camera");
  if (u->path == "/") device = u->scheme + "://" + u->host + (u->port ? ":" + std::to_string(u->port) : "") + "/onvif/device_service";

  Soap soap(user, password, verifyTls);
  try {
    const Node t = soap.call(device, "<GetSystemDateAndTime xmlns=\"http://www.onvif.org/ver10/device/wsdl\"/>", false);
    if (const Node* utc = t.find("UTCDateTime")) {
      const auto part = [&](const char* a, const char* b) { return std::atoi(utc->path({a, b}).c_str()); };
      const auto ms = isoDate(std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", part("Date", "Year"), part("Date", "Month"), part("Date", "Day"), part("Time", "Hour"), part("Time", "Minute"), part("Time", "Second")));
      if (ms && part("Date", "Year") > 1970) soap.clockOffsetMs = *ms - util::nowMs();
    }
  } catch (const Unreachable&) {
    throw;
  } catch (const std::invalid_argument&) {  // not every camera tells the time
  }
  const auto deviceCall = [&](const std::string& name, const std::string& content = "") {
    return soap.call(device, "<" + name + " xmlns=\"http://www.onvif.org/ver10/device/wsdl\">" + content + "</" + name + ">");
  };
  const Node info = deviceCall("GetDeviceInformation");
  json out = {{"device", {{"manufacturer", info.path({"Manufacturer"})}, {"model", info.path({"Model"})}, {"firmware", info.path({"FirmwareVersion"})}, {"serial", info.path({"SerialNumber"})}}},
              {"profiles", json::array()}};

  // Media2 knows H.265, but older cameras only have the first media service.
  std::string media1, media2;
  try {
    const Node services = deviceCall("GetServices", "<IncludeCapability>false</IncludeCapability>");
    for (const Node* s : services.findAll("Service")) {
      if (s->path({"Namespace"}) == kMedia1) media1 = s->path({"XAddr"});
      if (s->path({"Namespace"}) == kMedia2) media2 = s->path({"XAddr"});
    }
  } catch (const Refused&) {
    throw;
  } catch (const std::invalid_argument&) {
  }
  if (media1.empty() && media2.empty()) {
    const Node caps = deviceCall("GetCapabilities", "<Category>All</Category>");
    if (const Node* m = caps.find("Media")) media1 = m->path({"XAddr"});
  }
  if (media1.empty() && media2.empty()) bad("The camera has no ONVIF media service");

  std::string problem;
  const auto collect = [&](const std::string& service, const char* ns, bool second) {
    const std::string url = sameHost(service, device);
    const auto call = [&](const std::string& name, const std::string& content) { return soap.call(url, "<" + name + " xmlns=\"" + ns + "\">" + content + "</" + name + ">"); };
    const Node answer = call("GetProfiles", second ? "<Type>VideoEncoder</Type><Type>AudioEncoder</Type>" : "");
    for (const Node* p : answer.findAll("Profiles")) {
      if (out["profiles"].size() >= kMaxProfiles) break;
      const std::string token = p->attr("token");
      const Node* video = p->find(second ? "VideoEncoder" : "VideoEncoderConfiguration");
      if (token.empty() || !video) continue;
      const Node* audio = p->find(second ? "AudioEncoder" : "AudioEncoderConfiguration");
      std::string stream;
      const std::string profile = "<ProfileToken>" + vss::xml::escape(token) + "</ProfileToken>";
      try {
        if (second) {
          stream = call("GetStreamUri", "<Protocol>RTSP</Protocol>" + profile).path({"Uri"});
        } else {
          stream = call("GetStreamUri", "<StreamSetup><tt:Stream>RTP-Unicast</tt:Stream><tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></StreamSetup>" + profile).path({"MediaUri", "Uri"});
        }
      } catch (const std::invalid_argument& e) {
        problem = e.what();
      }
      const auto r = util::Url::parse(stream);
      if (!r || r->scheme.rfind("rtsp", 0) != 0) continue;
      if (const auto d = util::Url::parse(device); r->host != d->host)
        stream = r->scheme + "://" + d->host + (r->port ? ":" + std::to_string(r->port) : "") + r->pathAndQuery();
      out["profiles"].push_back({{"token", token}, {"name", p->path({"Name"})}, {"codec", codecName(video->path({"Encoding"}))},
                                 {"width", number(video, {"Resolution", "Width"})}, {"height", number(video, {"Resolution", "Height"})},
                                 {"fps", number(video, {"RateControl", "FrameRateLimit"})}, {"kbps", number(video, {"RateControl", "BitrateLimit"})},
                                 {"audio", audio ? codecName(audio->path({"Encoding"})) : ""}, {"url", Soap::withLogin(stream, user, password)}});
    }
  };
  if (!media2.empty()) {
    try {
      collect(media2, kMedia2, true);
    } catch (const std::invalid_argument& e) {
      problem = e.what();
    }
  }
  if (out["profiles"].empty() && !media1.empty()) collect(media1, kMedia1, false);
  if (out["profiles"].empty()) bad("The camera does not offer an RTSP stream" + (problem.empty() ? "" : ": " + problem));
  return out;
}

}  // namespace relay::onvif
