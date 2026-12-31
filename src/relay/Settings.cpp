#include "relay/Settings.h"

#include <algorithm>
#include <set>
#include <stdexcept>

#include "control/Soap.h"

namespace relay {
namespace {

[[noreturn]] void bad(const std::string& text) { throw std::invalid_argument(text); }

std::string text(const json& j, const char* key, const std::string& def = {}) {
  if (!j.contains(key) || j[key].is_null()) return def;
  if (!j[key].is_string()) bad(std::string("'") + key + "' must be a text");
  return util::trim(j[key].get<std::string>());
}
bool flag(const json& j, const char* key, bool def) { return j.contains(key) && j[key].is_boolean() ? j[key].get<bool>() : def; }
double number(const json& j, const char* key, double def, double min, double max, const char* label) {
  if (!j.contains(key) || j[key].is_null()) return def;
  const double v = j[key].is_number() ? j[key].get<double>() : min - 1;
  if (v < min || v > max) bad(std::format("{} must be between {} and {}", label, min, max));
  return v;
}

std::string mask(const std::string& secret) { return secret.empty() ? "" : kMask; }
std::string unmask(const std::string& v, const std::string& old) { return v == kMask ? old : v; }

// The password in rtsp://user:password@host, and the value of key parameters.
std::pair<size_t, size_t> passwordAt(const std::string& url) {
  const auto start = url.find("://");
  if (start == std::string::npos) return {0, 0};
  const auto at = url.rfind('@', url.find_first_of("/?", start + 3));
  const auto colon = url.find(':', start + 3);
  return at == std::string::npos || colon == std::string::npos || colon > at ? std::pair<size_t, size_t>{0, 0} : std::pair{colon + 1, at - colon - 1};
}
std::string maskUrl(std::string url) {
  if (const auto [at, n] = passwordAt(url); n) url.replace(at, n, kMask);
  return url;
}
std::string hostOf(const std::string& url);
std::string unmaskUrl(std::string url, const std::string& old) {
  const auto [at, n] = passwordAt(url);
  if (n && url.substr(at, n) == kMask) {
    const auto [oldAt, oldN] = passwordAt(old);
    // Only for the same server: a stored password must not be sent anywhere else.
    if (!oldN || hostOf(old) != hostOf(url)) bad("enter the password again for the new address");
    url.replace(at, n, old.substr(oldAt, oldN));
  }
  return url;
}

std::string onvifAddress(const std::string& url) {
  try {
    return url.empty() ? "" : onvif::deviceUrl(url);
  } catch (const std::invalid_argument&) {
    return "";
  }
}
std::string hostOf(const std::string& url) {
  const auto u = util::Url::parse(url);
  return u ? u->host : "";
}
std::string scheme(const std::string& url) {
  const auto p = url.find("://");
  return p == std::string::npos ? "" : util::toLower(url.substr(0, p));
}

}  // namespace

// ---------------------------------------------------------------- Camera

json Camera::toJson(bool s) const {
  json targets = json::array();
  for (const auto& p : push)
    targets.push_back({{"id", p.id}, {"url", s ? p.url : maskUrl(p.url)}, {"passphrase", s ? p.passphrase : mask(p.passphrase)},
                       {"stream_id", p.streamId}, {"verify_tls", p.verifyTls}, {"enabled", p.enabled}});
  return {{"id", id},
          {"name", name},
          {"enabled", enabled},
          {"input",
           {{"type", inputType}, {"url", s ? url : maskUrl(url)}, {"transport", transport}, {"sdp", s ? sdp : (sdp.find("a=crypto") == sdp.npos ? sdp : kMask)},
            {"verify_tls", verifyTls}, {"publish_key", publishKey}, {"publish_passphrase", publishPassphrase}, {"camera", relayCamera},
            {"token", s ? relayToken : mask(relayToken)}, {"protocol", relayProtocol}, {"rtp_port", rtpPort}}},
          {"security", {{"encrypt", encrypt}, {"rotate_seconds", rotateSeconds}, {"sign", sign}, {"verify", verify}, {"require_token", requireToken}}},
          {"control", {{"url", onvifUrl}, {"user", onvifUser}, {"password", s ? onvifPassword : mask(onvifPassword)}, {"profile", onvifProfile}, {"events", onvifEvents}, {"talk", talk}}},
          {"outputs", outputs},
          {"segment_seconds", segmentSeconds},
          {"push", targets}};
}

Camera Camera::fromJson(const json& j, const Camera* old) {
  if (!j.is_object()) bad("expected a camera");
  static const Camera none;
  const Camera& o = old ? *old : none;
  Camera c;
  c.id = text(j, "id");
  c.name = text(j, "name", c.id);
  c.enabled = flag(j, "enabled", true);
  const json in = j.value("input", json::object()), sec = j.value("security", json::object());
  c.inputType = text(in, "type", "pull");
  c.url = unmaskUrl(text(in, "url"), o.url);
  c.transport = text(in, "transport", "tcp");
  c.sdp = unmask(text(in, "sdp"), o.sdp);
  c.verifyTls = flag(in, "verify_tls", true);
  c.publishKey = text(in, "publish_key");
  c.publishPassphrase = text(in, "publish_passphrase");
  c.relayCamera = text(in, "camera");
  c.relayToken = text(in, "token");
  if (c.relayToken == kMask) {
    if (hostOf(c.url) != hostOf(o.url)) bad("enter the access token again for the new address");
    c.relayToken = o.relayToken;
  }
  c.relayProtocol = text(in, "protocol", "srt");
  c.rtpPort = static_cast<int>(number(in, "rtp_port", 0, 0, 65532, "The RTP port"));
  c.encrypt = flag(sec, "encrypt", true);
  c.rotateSeconds = static_cast<int>(number(sec, "rotate_seconds", 3600, 0, 31 * 86400, "The time between key changes"));
  c.sign = text(sec, "sign", "relay");
  c.verify = text(sec, "verify", "report");
  c.requireToken = flag(sec, "require_token", true);
  const json con = j.value("control", json::object());
  c.onvifUrl = text(con, "url");
  c.onvifUser = text(con, "user");
  c.onvifPassword = text(con, "password");
  if (c.onvifPassword == kMask) {
    if (hostOf(onvifAddress(c.onvifUrl)) != hostOf(onvifAddress(o.onvifUrl))) bad("enter the ONVIF password again for the new address");
    c.onvifPassword = o.onvifPassword;
  }
  c.onvifProfile = text(con, "profile");
  c.onvifEvents = flag(con, "events", true);
  c.talk = flag(con, "talk", true);
  if (j.contains("outputs"))
    for (auto& [name, on] : c.outputs) on = flag(j["outputs"], name.c_str(), on);
  c.segmentSeconds = number(j, "segment_seconds", 2, 0.5, 20, "The segment length");
  for (const auto& p : j.value("push", json::array())) {
    PushTarget t;
    t.id = text(p, "id");
    if (t.id.empty()) t.id = crypto::hex(crypto::randomBytes(4));
    const auto was = std::find_if(o.push.begin(), o.push.end(), [&](auto& x) { return x.id == t.id; });
    t.url = unmaskUrl(text(p, "url"), was == o.push.end() ? "" : was->url);
    t.passphrase = unmask(text(p, "passphrase"), was == o.push.end() ? "" : was->passphrase);
    t.streamId = text(p, "stream_id");
    t.verifyTls = flag(p, "verify_tls", true);
    t.enabled = flag(p, "enabled", true);
    c.push.push_back(std::move(t));
  }
  if (c.inputType == "push" && c.publishKey.empty()) c.publishKey = crypto::randomToken(12);
  c.check();
  return c;
}

void Camera::check() const {
  if (id.empty() || id.size() > 40 || id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != id.npos)
    bad("The id must have 1 to 40 letters, digits, '-' or '_'");
  if (name.size() > 100) bad("The name is too long");
  if (inputType == "pull") {
    static const std::set<std::string> known = {"rtsp", "rtsps", "rtmp", "rtmps", "srt", "http", "https", "udp", "rtp", "whep", "wheps"};
    const auto u = util::Url::parse(url);
    if (!u || u->host.empty() || !known.count(scheme(url))) bad("The address must start with rtsp, rtsps, rtmp, rtmps, srt, http, https, udp, rtp, whep or wheps");
  } else if (inputType == "relay") {
    if (scheme(url) != "https" && scheme(url) != "http") bad("The address of the other relay must be like https://host:8443");
    const auto host = hostOf(url);
    if (host.empty()) bad("The address of the other relay must be like https://host:8443");
    if (scheme(url) == "http" && host != "127.0.0.1" && host != "localhost") bad("Use https for the other relay: its answers contain keys");
    if (relayCamera.empty() || relayToken.empty()) bad("Enter the camera id and an access token of the other relay");
    if (!std::set<std::string>{"rtsp", "rtmp", "srt", "hls", "dash", "rtp"}.count(relayProtocol)) bad("Unknown protocol " + relayProtocol);
    if (relayProtocol == "rtp" && rtpPort < 1024) bad("Enter the local port (1024 or above) to which the other relay sends RTP");
  } else if (inputType == "rtp") {
    if (sdp.find("m=") == std::string::npos) bad("Paste the SDP that describes the RTP stream");
  } else if (inputType != "push") {
    bad("Unknown input type " + inputType);
  }
  if (!std::set<std::string>{"tcp", "udp", "multicast", "http"}.count(transport)) bad("The RTSP transport must be tcp, udp, multicast or http");
  if (!onvifUrl.empty() && onvifAddress(onvifUrl).empty()) bad("The ONVIF address must be a host or like http://192.168.1.20/onvif/device_service");
  if (publishKey.size() > 100 || publishKey.find_first_of(" ,=&?/#") != publishKey.npos) bad("The publish key must not contain spaces or , = & ? / #");
  if (!publishPassphrase.empty() && (publishPassphrase.size() < 10 || publishPassphrase.size() > 79)) bad("An SRT passphrase must have 10 to 79 characters");
  if (rotateSeconds && rotateSeconds < 10) bad("Keys can be changed every 10 seconds at most");
  if (!std::set<std::string>{"relay", "keep", "off"}.count(sign)) bad("Unknown signing mode " + sign);
  if (!std::set<std::string>{"report", "require", "off"}.count(verify)) bad("Unknown verification mode " + verify);
  for (const auto& p : push) {
    const auto u = util::Url::parse(p.url);
    const auto s = scheme(p.url);
    if (!u || u->host.empty() || !std::set<std::string>{"rtmp", "rtmps", "rtsp", "rtsps", "srt", "rtp", "whip", "whips"}.count(s))
      bad("A push address must start with rtmps, rtsps, srt, whips, rtp, rtmp, rtsp or whip");
    if ((s == "srt" || s == "rtp") && !u->port) bad("The push address needs a port: " + s + "://" + u->host + ":port");
    if (!p.passphrase.empty() && (p.passphrase.size() < 10 || p.passphrase.size() > 79)) bad("An SRT passphrase must have 10 to 79 characters");
    // WebRTC is always encrypted, but its keys are only safe if they are agreed on over HTTPS.
    if (encrypt && (s == "rtmp" || s == "rtsp" || s == "whip" || (s == "srt" && p.passphrase.empty())))
      bad(s == "srt" ? "This camera is encrypted: the SRT push needs a passphrase" : "This camera is encrypted: push with " + s + "s instead of " + s);
  }
}

// ---------------------------------------------------------------- AccessToken

bool AccessToken::allows(const std::string& camera, int64_t now) const {
  return (!expiresMs || now < expiresMs) && (cameras.empty() || std::find(cameras.begin(), cameras.end(), camera) != cameras.end());
}

json AccessToken::toJson() const {
  return {{"id", id}, {"name", name}, {"secret", secret}, {"cameras", cameras}, {"created", createdMs}, {"expires", expiresMs}, {"control", control}};
}

Proof knows(std::string secret) {
  return [secret = std::move(secret)](const std::string& own) { return crypto::constantTimeEquals(own, secret); };
}

// ---------------------------------------------------------------- Server

json Server::toJson(bool s) const {
  return {{"id", id}, {"name", name}, {"public_host", publicHost}, {"http_bind", httpBind}, {"bind", bind}, {"ports", ports}, {"discovery", discovery}, {"srt_latency_ms", srtLatencyMs},
          {"signing_hours", signingHours}, {"certificate_days", certificateDays}, {"tls_cert", certPem}, {"tls_key", s ? keyPem : mask(keyPem)},
          {"trusted_roots", trustedRoots}, {"log_level", logLevel}};
}

Server Server::fromJson(const json& j, const Server* old) {
  Server s = old ? *old : Server{};
  s.name = text(j, "name", s.name);
  if (s.name.empty() || s.name.size() > 40) bad("The name of the relay must have 1 to 40 characters");
  s.publicHost = text(j, "public_host", s.publicHost);
  if (s.publicHost.find_first_of("/ :,") != s.publicHost.npos) bad("The public host is only a name or IPv4 address");
  s.httpBind = text(j, "http_bind", s.httpBind);
  s.bind = text(j, "bind", s.bind);
  std::set<int> used;
  if (j.contains("ports"))
    for (auto& [name, port] : s.ports) port = static_cast<int>(number(j["ports"], name.c_str(), port, 0, 65535, "A port"));
  for (const auto& [name, port] : s.ports)
    if (port && name != "srt" && name != "webrtc" && !used.insert(port).second) bad("Port " + std::to_string(port) + " is used twice");
  if (s.ports["srt"] && s.ports["srt"] == s.ports["webrtc"]) bad("SRT and WebRTC cannot use the same UDP port");
  if (!s.ports["https"] && !s.ports["http"]) bad("The web page needs a port");
  s.discovery = flag(j, "discovery", s.discovery);
  s.srtLatencyMs = static_cast<int>(number(j, "srt_latency_ms", s.srtLatencyMs, 20, 10000, "The SRT latency"));
  s.signingHours = static_cast<int>(number(j, "signing_hours", s.signingHours, 0, 24 * 366, "The life of a signing key"));
  s.certificateDays = static_cast<int>(number(j, "certificate_days", s.certificateDays, 1, 360, "The life of the server certificate"));
  s.certPem = text(j, "tls_cert", s.certPem);
  s.keyPem = unmask(text(j, "tls_key", s.keyPem), old ? old->keyPem : "");
  if (s.certPem.empty() != s.keyPem.empty()) bad("A server certificate needs its private key");
  s.trustedRoots = text(j, "trusted_roots", s.trustedRoots);
  if (!s.trustedRoots.empty() && s.trustedRoots.find("-----BEGIN CERTIFICATE-----") == s.trustedRoots.npos) bad("Trusted certificates must be in PEM format");
  s.logLevel = text(j, "log_level", s.logLevel);
  return s;
}

// ---------------------------------------------------------------- Settings

Settings::Settings(const Vault& vault, fs::path file) : vault_(vault), file_(std::move(file)) {
  const auto content = util::readFile(file_);
  server_.id = crypto::hex(crypto::randomBytes(16));
  if (!content) {
    server_.name = util::hostname().substr(0, 40);
    if (server_.name.empty()) server_.name = "relay";
    std::lock_guard lock(mu_);
    save();
    return;
  }
  const auto j = json::parse(*content, nullptr, false);
  if (!j.is_object()) throw std::runtime_error(file_.string() + " is not valid JSON");
  // Values may also be written into the file by hand without sealing them; save() seals them.
  const auto open = [&](const json& v, const std::string& label) {
    const auto s = v.is_string() ? v.get<std::string>() : std::string();
    if (!Vault::sealed(s)) return s;
    auto plain = vault_.open(s, label);
    if (!plain) throw std::runtime_error("cannot decrypt " + label + " in " + file_.string() + ": wrong master key");
    return *plain;
  };
  try {
    json server = j.value("server", json::object());
    if (server.contains("tls_key")) server["tls_key"] = open(server["tls_key"], "tls_key");
    Server base;
    base.name = "relay";
    const auto id = server.value("id", "");
    base.id = id.size() == 32 && id.find_first_not_of("0123456789abcdef") == id.npos ? id : server_.id;
    server_ = Server::fromJson(server, &base);
    for (json c : j.value("cameras", json::array())) {
      auto& in = c["input"];
      for (const char* k : {"url", "publish_key", "publish_passphrase", "token", "sdp"})
        if (in.contains(k)) in[k] = open(in[k], k);
      if (c.contains("control") && c["control"].contains("password")) c["control"]["password"] = open(c["control"]["password"], "onvif_password");
      if (c.contains("push"))
        for (auto& p : c["push"])
          for (const char* k : {"url", "passphrase"})
            if (p.contains(k)) p[k] = open(p[k], k);
      cameras_.push_back(Camera::fromJson(c, nullptr));
    }
    for (const auto& t : j.value("tokens", json::array()))
      tokens_.push_back({t.value("id", ""), t.value("name", ""), open(t.value("secret", json("")), "access_token"),
                         t.value("cameras", std::vector<std::string>{}), t.value("created", int64_t{0}), t.value("expires", int64_t{0}), t.value("control", false)});
    passwordHash_ = j.value("password", "");
  } catch (const std::invalid_argument& e) {
    throw std::runtime_error(file_.string() + ": " + e.what());
  } catch (const json::exception& e) {
    throw std::runtime_error(file_.string() + ": " + e.what());
  }
  std::lock_guard lock(mu_);
  save();
}

void Settings::save() {
  const auto seal = [&](json& v, const std::string& label) {
    if (v.is_string() && !v.get_ref<const std::string&>().empty()) v = vault_.seal(v.get<std::string>(), label);
  };
  json server = server_.toJson(true), cams = json::array(), tokens = json::array();
  seal(server["tls_key"], "tls_key");
  for (const auto& c : cameras_) {
    json j = c.toJson(true);
    for (const char* k : {"url", "publish_key", "publish_passphrase", "token", "sdp"}) seal(j["input"][k], k);
    seal(j["control"]["password"], "onvif_password");
    for (auto& p : j["push"])
      for (const char* k : {"url", "passphrase"}) seal(p[k], k);
    cams.push_back(std::move(j));
  }
  for (const auto& t : tokens_) {
    json j = t.toJson();
    seal(j["secret"], "access_token");
    tokens.push_back(std::move(j));
  }
  const json all = {{"server", server}, {"cameras", cams}, {"tokens", tokens}, {"password", passwordHash_}};
  if (!writePrivateFile(file_, all.dump(2))) throw std::runtime_error("cannot write " + file_.string());
}

Server Settings::server() const {
  std::lock_guard lock(mu_);
  return server_;
}
std::vector<Camera> Settings::cameras() const {
  std::lock_guard lock(mu_);
  return cameras_;
}
std::optional<Camera> Settings::camera(const std::string& id) const {
  std::lock_guard lock(mu_);
  for (const auto& c : cameras_)
    if (c.id == id) return c;
  return std::nullopt;
}
std::vector<AccessToken> Settings::tokens() const {
  std::lock_guard lock(mu_);
  return tokens_;
}

std::optional<AccessToken> Settings::authorize(const Proof& proof, const std::string& camera) const {
  const int64_t now = util::nowMs();
  std::lock_guard lock(mu_);
  std::optional<AccessToken> hit;
  for (const auto& t : tokens_)
    if (proof(t.secret) && (camera.empty() ? !t.expiresMs || now < t.expiresMs : t.allows(camera, now))) hit = t;
  return hit;
}

void Settings::setServer(Server s) {
  std::lock_guard lock(mu_);
  server_ = std::move(s);
  save();
}

void Settings::putCamera(Camera c) {
  std::lock_guard lock(mu_);
  for (auto& old : cameras_)
    if (old.id == c.id) {
      old = std::move(c);
      return save();
    }
  cameras_.push_back(std::move(c));
  save();
}

void Settings::removeCamera(const std::string& id) {
  std::lock_guard lock(mu_);
  std::erase_if(cameras_, [&](auto& c) { return c.id == id; });
  save();
}

AccessToken Settings::addToken(const std::string& name, std::vector<std::string> cameras, int64_t expiresMs, bool control) {
  // 95 bits. Only 16 letters and digits, because some video recorders do not take more as a password.
  static constexpr std::string_view kLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  std::string secret;
  while (secret.size() < 16)
    for (const char c : crypto::randomBytes(32))
      if (const auto n = static_cast<uint8_t>(c); n < 4 * kLetters.size() && secret.size() < 16) secret += kLetters[n % kLetters.size()];
  std::lock_guard lock(mu_);
  tokens_.push_back({crypto::hex(crypto::randomBytes(4)), name, secret, std::move(cameras), util::nowMs(), expiresMs, control});
  save();
  return tokens_.back();
}

bool Settings::removeToken(const std::string& id) {
  std::lock_guard lock(mu_);
  const bool any = std::erase_if(tokens_, [&](auto& t) { return t.id == id; }) > 0;
  if (any) save();
  return any;
}

bool Settings::checkPassword(const std::string& password) const {
  std::string hash;
  {
    std::lock_guard lock(mu_);
    hash = passwordHash_;
  }
  return !hash.empty() && crypto::verifyPassword(password, hash);
}

bool Settings::hasPassword() const {
  std::lock_guard lock(mu_);
  return !passwordHash_.empty();
}

void Settings::setPassword(const std::string& password) {
  const auto hash = crypto::hashPassword(password);
  std::lock_guard lock(mu_);
  passwordHash_ = hash;
  save();
}

}  // namespace relay
