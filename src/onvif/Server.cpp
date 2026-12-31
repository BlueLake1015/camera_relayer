#include "onvif/Server.h"

#include "media/Snapshot.h"
#include "onvif/Services.h"
#include "relay/Relay.h"

namespace relay::onvif {

static constexpr int64_t kPictureMs = 1000;  // so long the same one is good enough
static constexpr int kPictures = 4;          // at the same time

void Server::start() {
  events_.start();
  announcer_.start();
}

void Server::stop() {
  announcer_.stop();
  events_.stop();
}

namespace {

struct Message {
  bool old = false;  // SOAP 1.1
  std::string action, id;  // WS-Addressing
};

Answer envelope(const Message& m, int status, const std::string& action, const std::string& body) {
  std::string header;
  if (!m.action.empty() || !m.id.empty()) {
    header = textElement("wsa:Action", action);
    if (!m.id.empty()) header += textElement("wsa:RelatesTo", m.id);
  }
  Answer a;
  a.status = status;
  if (m.old) a.type = "text/xml; charset=utf-8";
  a.body = std::string("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<s:Envelope xmlns:s=\"") + (m.old ? "http://schemas.xmlsoap.org/soap/envelope/" : "http://www.w3.org/2003/05/soap-envelope") +
           "\" xmlns:wsa=\"http://www.w3.org/2005/08/addressing\" xmlns:tt=\"http://www.onvif.org/ver10/schema\" xmlns:tds=\"" + kDevice + "\" xmlns:trt=\"" + kMedia1 + "\" xmlns:tr2=\"" + kMedia2 + "\" xmlns:tptz=\"" + kPtz +
           "\" xmlns:tev=\"" + kEvents + "\" xmlns:wsnt=\"http://docs.oasis-open.org/wsn/b-2\" xmlns:wstop=\"http://docs.oasis-open.org/wsn/t-1\" xmlns:tns1=\"http://www.onvif.org/ver10/topics\" xmlns:ter=\"http://www.onvif.org/ver10/error\"" +
           " xmlns:xs=\"http://www.w3.org/2001/XMLSchema\">" + (header.empty() ? "" : element("s:Header", header)) + element("s:Body", body) + "</s:Envelope>";
  return a;
}

Answer refusal(const Message& m, const Fault& f) {
  const auto text = escaped(f.text);
  std::string body;
  if (m.old) {
    body = std::string("<s:Fault><faultcode>") + (f.sender ? "s:Client" : "s:Server") + "</faultcode><faultstring>" + text + "</faultstring></s:Fault>";
  } else {
    const auto detail = f.detail.empty() ? "" : "<s:Subcode><s:Value>ter:" + f.detail + "</s:Value></s:Subcode>";
    body = std::string("<s:Fault><s:Code><s:Value>") + (f.sender ? "s:Sender" : "s:Receiver") + "</s:Value><s:Subcode><s:Value>ter:" + f.code + "</s:Value>" + detail + "</s:Subcode></s:Code><s:Reason><s:Text xml:lang=\"en\">" + text + "</s:Text></s:Reason></s:Fault>";
  }
  return envelope(m, f.sender ? 400 : 500, "http://www.w3.org/2005/08/addressing/soap/fault", body);
}

}  // namespace

Answer Server::call(const Request& r) {
  Message m;
  const auto doc = r.body.size() <= 65536 ? vss::xml::parse(r.body) : std::nullopt;
  const Node* body = doc && doc->name == "Envelope" ? doc->child("Body") : nullptr;
  if (!body || body->children.empty()) return refusal(m, {true, "WellFormed", "", "This is not a SOAP request"});
  m.old = r.body.find("http://schemas.xmlsoap.org/soap/envelope/") != std::string::npos;
  if (const Node* header = doc->child("Header")) {
    if (const Node* a = header->child("Action")) m.action = a->text;
    if (const Node* i = header->child("MessageID")) m.id = i->text;
  }
  const Node& in = body->children.front();
  Call c{relay_, events_, r, in, "", "", "", {}};
  // /onvif/<service>, /onvif/subscription/<id>, and the same below /onvif/camera/<id>
  auto parts = util::split(r.path, '/');
  if (parts.size() > 3 && parts[1] == "camera") {
    c.only = parts[2];
    parts.erase(parts.begin() + 1, parts.begin() + 3);
  }
  if (parts.size() == 3 && parts[1] == "subscription") c.service = parts[1], c.subscription = parts[2];
  else if (parts.size() == 2 && parts[1].ends_with("_service")) c.service = parts[1].substr(0, parts[1].size() - 8);
  else return refusal(m, {true, "InvalidArgVal", "", "There is no service at this address"});
  if (!c.only.empty() && !relay_.settings().camera(c.only)) return refusal(m, {true, "InvalidArgVal", "", "There is no camera with this address"});

  const auto* operation = findOperation(c.service, in.name);
  if (operation && !operation->open) {
    const auto login = access_.check(r, &*doc);
    if (!login.token) {
      auto a = refusal(m, {true, "NotAuthorized", "", "Wrong user name or password"});
      if (login.tried && !login.stale && r.authorization.empty()) return a;  // WS-Security
      a.status = 401;
      a.challenge = access_.challenge(login.stale);
      return a;
    }
    c.token = *login.token;
  }
  if (!operation) {
    LOGD("onvif", "{} asks for {} of the service {}, which the relay does not have", r.remote, in.name.substr(0, 60), c.service);
    return refusal(m, {false, "ActionNotSupported", "", "This device does not support " + in.name.substr(0, 60)});
  }
  LOGT("onvif", "{} {} {}", r.remote, r.path, in.name);
  if (c.service != "subscription") c.service = operation->service;
  try {
    const auto name = std::string(prefixOf(*operation)) + ":" + operation->name + "Response";
    const auto content = operation->run(c);
    const auto action = m.action.ends_with("Request") ? m.action.substr(0, m.action.size() - 7) : m.action;
    return envelope(m, 200, action + "Response", element(name, content));
  } catch (const Fault& f) {
    LOGD("onvif", "{} {}: {}", r.remote, in.name, f.text);
    return refusal(m, f);
  } catch (const std::exception& e) {
    LOGE("onvif", "{}: {}", in.name, e.what());
    return refusal(m, {false, "Action", "", "Internal error"});
  }
}

Answer Server::picture(const Request& r, const std::string& id) {
  const auto text = [](int status, const std::string& s) { return Answer{status, "text/plain", s, ""}; };
  const auto login = access_.check(r, nullptr);
  if (!login.token) {
    auto a = text(401, "Wrong user name or password");
    a.challenge = access_.challenge(login.stale);
    return a;
  }
  const auto cam = relay_.settings().camera(id);
  if (!cam || !cam->enabled || !cam->outputs.at("rtsp") || !login.token->allows(id, util::nowMs())) return text(404, "unknown camera");
  if (cam->encrypt && !r.tls && r.remote != "127.0.0.1") return text(403, "this camera is encrypted, use HTTPS");
  std::unique_lock lock(mu_);
  const auto known = [&]() -> const std::string* {
    const auto it = pictures_.find(id);
    return it != pictures_.end() && util::steadyMs() - it->second.first < kPictureMs ? &it->second.second : nullptr;
  };
  if (const auto* p = known()) return {200, "image/jpeg", *p, ""};
  if (!free_.wait_for(lock, std::chrono::seconds(5), [&] { return busy_ < kPictures; })) return text(503, "busy");
  if (const auto* p = known()) return {200, "image/jpeg", *p, ""};
  ++busy_;
  lock.unlock();
  std::string err, jpeg;
  if (const auto stream = relay_.output(id)) jpeg = snapshot(*stream, 5000, &err);
  lock.lock();
  --busy_;
  free_.notify_one();
  if (jpeg.empty()) return text(503, err.empty() ? "no picture" : err);
  std::erase_if(pictures_, [&](auto& p) { return util::steadyMs() - p.second.first >= kPictureMs; });
  pictures_[id] = {util::steadyMs(), jpeg};
  return {200, "image/jpeg", jpeg, ""};
}

}  // namespace relay::onvif
