#include "control/Onvif.h"

#include <algorithm>
#include <map>
#include <thread>

#include "control/Soap.h"
#include "net/Socket.h"

namespace relay::onvif {
namespace {

constexpr const char* kGroup = "239.255.255.250";
constexpr int kPort = 3702;
constexpr size_t kMaxProfiles = 16;

std::string scope(const std::vector<std::string>& scopes, const std::string& kind) {
  const std::string prefix = "onvif://www.onvif.org/" + kind + "/";
  for (const auto& s : scopes)
    if (s.rfind(prefix, 0) == 0) return util::urlDecode(s.substr(prefix.size()));
  return "";
}

int number(const Node* n, std::initializer_list<std::string_view> path) {
  return n ? static_cast<int>(std::strtod(n->path(path).c_str(), nullptr)) : 0;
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
        bool reached = false;
        for (const auto& x : util::split(m->path({"XAddrs"}), ' '))
          if (const auto u = util::Url::parse(x); u && u->scheme.rfind("http", 0) == 0 && !reached && (url.empty() || u->host == ip)) url = x, reached = u->host == ip;
        if (url.empty()) url = "http://" + ip + "/onvif/device_service";
        std::string id = m->path({"EndpointReference", "Address"});
        const auto scopes = util::split(m->path({"Scopes"}), ' ');
        found.emplace(id.empty() ? ip : id, json{{"id", id}, {"address", ip}, {"url", url}, {"name", scope(scopes, "name")}, {"hardware", scope(scopes, "hardware")}, {"location", scope(scopes, "location")}});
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
  const std::string device = deviceUrl(deviceText);
  Soap soap(user, password, verifyTls);
  soap.readClock(device);
  const auto deviceCall = [&](const std::string& name, const std::string& content = "") { return soap.call(device, kDevice, name, content); };
  const Node info = deviceCall("GetDeviceInformation");
  json out = {{"url", device},
              {"device", {{"manufacturer", info.path({"Manufacturer"})}, {"model", info.path({"Model"})}, {"firmware", info.path({"FirmwareVersion"})}, {"serial", info.path({"SerialNumber"})}}},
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
    const auto call = [&](const std::string& name, const std::string& content) { return soap.call(url, ns, name, content); };
    const Node answer = call("GetProfiles", second ? "<Type>VideoEncoder</Type><Type>AudioEncoder</Type><Type>PTZ</Type>" : "");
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
                                 {"audio", audio ? codecName(audio->path({"Encoding"})) : ""}, {"ptz", p->find(second ? "PTZ" : "PTZConfiguration") != nullptr}, {"url", Soap::withLogin(stream, user, password)}});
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
