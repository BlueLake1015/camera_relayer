#include "onvif/Announcer.h"

#include <algorithm>

#include "control/Soap.h"
#include "net/Socket.h"
#include "onvif/Message.h"
#include "relay/Relay.h"

namespace relay::onvif {

static constexpr const char* kGroup = "239.255.255.250";
static constexpr int kPort = 3702;
static constexpr const char* kDiscovery = "http://schemas.xmlsoap.org/ws/2005/04/discovery";

void Announcer::start() {
  stop_ = false;
  thread_ = std::thread([this] { run(); });
}

void Announcer::stop() {
  stop_ = true;
  if (thread_.joinable()) thread_.join();
}

std::vector<std::string> Announcer::scopes(const std::string& name) {
  const std::string root = "onvif://www.onvif.org/";
  return {root + "type/Network_Video_Transmitter", root + "type/video_encoder", root + "type/ptz", root + "Profile/Streaming", root + "name/" + util::urlEncode(name), root + "hardware/Camera%20Relayer", root + "location/"};
}

bool Announcer::matches(const std::string& types, const std::string& wanted, const std::vector<std::string>& own) {
  const auto words = [](std::string s) {
    std::replace_if(s.begin(), s.end(), [](unsigned char c) { return std::isspace(c); }, ' ');
    return util::split(s, ' ');
  };
  for (auto type : words(types)) {
    type.erase(0, type.find(':') + 1);
    if (type != "NetworkVideoTransmitter" && type != "Device") return false;
  }
  for (auto w : words(wanted)) {  // the beginning of one of ours, up to a "/"
    while (w.ends_with('/')) w.pop_back();
    w = util::toLower(w);
    if (std::none_of(own.begin(), own.end(), [&](const auto& s) { return util::toLower(s).rfind(w, 0) == 0 && (s.size() == w.size() || s[w.size()] == '/'); })) return false;
  }
  return true;
}

std::string Announcer::addresses(const std::string& host) const {
  const auto ports = relay_.settings().server().ports;
  std::string out;
  if (ports.at("onvif")) out = std::format("http://{}:{}/onvif/device_service", host, ports.at("onvif"));
  if (ports.at("https")) out += std::format("{}https://{}:{}/onvif/device_service", out.empty() ? "" : " ", host, ports.at("https"));
  return out;
}

std::string Announcer::message(const char* kind, const std::string& relatesTo, const std::string& host) {
  const auto s = relay_.settings().server();
  const bool reply = !relatesTo.empty(), bye = std::string_view(kind) == "Bye";
  std::string scopeText;
  for (const auto& x : scopes(s.name)) scopeText += (scopeText.empty() ? "" : " ") + x;
  std::string body = element("a:EndpointReference", element("a:Address", endpoint(s.id)));
  if (!bye) body += "<d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>" + textElement("d:Scopes", scopeText) + textElement("d:XAddrs", addresses(host)) + "<d:MetadataVersion>1</d:MetadataVersion>";
  if (reply) body = element("d:ProbeMatch", body);
  static const auto instance = util::nowMs() / 1000;
  return std::string("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" xmlns:d=\"") + kDiscovery +
         "\" xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\" xmlns:tds=\"" + kDevice + "\"><s:Header><a:MessageID>urn:uuid:" + uuid() + "</a:MessageID>" + (reply ? textElement("a:RelatesTo", relatesTo) : "") +
         "<a:To>" + (reply ? "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous" : "urn:schemas-xmlsoap-org:ws:2005:04:discovery") + "</a:To><a:Action>" + kDiscovery + "/" + kind + "</a:Action>" +
         std::format("<d:AppSequence InstanceId=\"{}\" MessageNumber=\"{}\"/>", instance, ++sent_) + "</s:Header>" + element("s:Body", element(std::string("d:") + kind, body)) + "</s:Envelope>";
}

// An answer is larger than the question. It only goes to addresses of local networks: a relay that is
// reachable from the internet must not be used to flood somebody there.
static bool local(const std::string& ip) {
  if (vss::net::hostScope(ip) == vss::net::HostScope::Private) return true;
  const auto net = ip.substr(0, ip.rfind('.') + 1);
  for (const auto& own : vss::net::localAddresses())
    if (own.rfind(net, 0) == 0) return true;
  return false;
}

void Announcer::answer(const std::string& data, const std::string& ip, int port) {
  const auto doc = vss::xml::parse(data);
  const Node* body = doc ? doc->child("Body") : nullptr;
  const Node* probe = body ? body->child("Probe") : nullptr;
  const Node* header = doc ? doc->child("Header") : nullptr;
  const auto id = header ? header->path({"MessageID"}) : "";
  if (!probe || id.empty() || id.size() > 200 || !local(ip)) return;
  if (!matches(probe->path({"Types"}), probe->path({"Scopes"}), scopes(relay_.settings().server().name))) return;
  const auto host = vss::net::localAddressFor(ip);
  vss::net::UdpSocket out;
  if (host.empty() || !out.bind(relay_.settings().server().bind, 0)) return;
  const auto text = message("ProbeMatches", id, host);
  out.sendTo(ip, port, text.data(), text.size());
}

void Announcer::run() {
  util::setThreadName("onvif-search");
  std::unique_ptr<vss::net::UdpSocket> in;
  std::set<std::string> joined;
  int64_t looked = 0, second = 0;
  int answers = 0;
  bool complained = false;
  std::vector<char> buf(65536);
  const auto tell = [&](const char* kind, const std::string& ip) {
    vss::net::UdpSocket out;
    const auto text = message(kind, "", ip);
    if (out.bind(ip, 0) && out.setMulticastInterface(ip)) out.sendTo(kGroup, kPort, text.data(), text.size());
  };
  const auto leave = [&] {
    for (const auto& ip : joined) tell("Bye", ip);
    joined.clear();
    in.reset();
  };
  while (!stop_) {
    const auto s = relay_.settings().server();
    const bool wanted = s.discovery && (s.ports.at("onvif") || s.ports.at("https"));
    if (!wanted) {
      if (in) leave();
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
      looked = 0;
      continue;
    }
    if (!in || util::steadyMs() - looked > 10000) {
      looked = util::steadyMs();
      if (!in) {
        in = std::make_unique<vss::net::UdpSocket>();
#ifdef _WIN32
        const char* address = "0.0.0.0";
#else
        const char* address = kGroup;  // nothing that was sent to this computer alone
#endif
        if (!in->bind(address, kPort, true)) {
          if (!complained) LOGW("onvif", "the relay cannot be found by a search: UDP port {} is not available", kPort);
          complained = true;
          in.reset();
          std::this_thread::sleep_for(std::chrono::milliseconds(200));
          continue;
        }
      }
      // Networks come and go. The computer itself may have programs that search as well.
      std::vector<std::string> now;
      if (!s.bind.empty() && s.bind != "0.0.0.0") now = {s.bind};
      else now = vss::net::localAddresses(), now.push_back("127.0.0.1");
      std::erase_if(joined, [&](const auto& ip) { return std::find(now.begin(), now.end(), ip) == now.end(); });
      for (const auto& ip : now)
        if (!joined.count(ip) && in->joinMulticast(kGroup, ip)) {
          joined.insert(ip);
          tell("Hello", ip);
        }
    }
    std::string ip;
    int port = 0;
    const int n = in->recvFrom(buf.data(), buf.size(), &ip, &port, 200);
    if (n <= 0) continue;
    if (const int64_t t = util::steadyMs() / 1000; t != second) second = t, answers = 0;
    if (++answers <= 50) answer(std::string(buf.data(), static_cast<size_t>(n)), ip, port);
  }
  leave();
}

}  // namespace relay::onvif
