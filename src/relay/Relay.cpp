#include "relay/Relay.h"

#include <algorithm>
#include <cmath>
#include <set>
#include <stdexcept>

#include "Paths.h"
#include "capture/DeviceSource.h"
#include "capture/Sound.h"
#include "control/Onvif.h"
#include "core/TlsTrust.h"
#include "gb28181/Source.h"
#include "media/Ffmpeg.h"
#include "ndi/Output.h"
#include "ndi/Source.h"

namespace relay {

using vss::hub::Action;
using vss::hub::AuthRequest;
using vss::hub::AuthResult;

static constexpr int64_t kSampleMs = 2000;
static constexpr size_t kSamples = 900;  // half an hour

struct Relay::Runtime {
  Camera config;
  std::string stream;  // live/<id>
  std::shared_ptr<KeyRing> keys;
  std::shared_ptr<vss::hub::Stream> out, web, rtc;  // audio: original, AAC, for WebRTC
  std::shared_ptr<SecureStage> secure;
  std::shared_ptr<AudioStage> audio, rtcAudio;
  std::shared_ptr<Packager> packager;
  std::vector<std::shared_ptr<PushOutput>> pushes;
  std::unique_ptr<vss::ingest::FFmpegSource> source;
  std::unique_ptr<Upstream> upstream;
  std::unique_ptr<webrtc::WhepSource> whep;
  std::unique_ptr<capture::DeviceSource> device;
  std::shared_ptr<ndi::Source> ndi;
  std::shared_ptr<ndi::Output> ndiOutput;
  std::unique_ptr<gb::Source> gb;
  std::shared_ptr<CameraControl> control;
  std::shared_ptr<Voice> voice;

  // Used by the monitoring thread, history also by readers (statMu_).
  std::deque<Sample> history;
  bool online = false;
  std::string signatureState;
};

// ---------------------------------------------------------------- start and stop

Relay::Relay(fs::path dataDir)
    : data_(std::move(dataDir)),
      vault_(data_ / "master.key"),
      settings_(vault_, data_ / "settings.json"),
      identity_(vault_, data_ / "identity.json", settings_.server().name) {
  gb::Host host{hub_,
                [this](const std::string& id) -> std::optional<gb::CameraInfo> {
                  const auto r = find(id);
                  if (!r || !r->config.enabled || r->config.encrypt) return std::nullopt;
                  return gb::CameraInfo{r->config.name, r->out && r->out->live()};
                },
                [this](const std::string& id) { return control(id); }, [this](const std::string& id) { return voice(id); },
                [this](const std::string& id, const std::string& who) { return speak(id, who); }};
  gb_ = std::make_shared<gb::Service>(data_ / "gb28181.json", std::move(host), [this](const std::string& level, const std::string& text) { event(level, "", text); });
}

Relay::~Relay() { stop(); }

void Relay::start() {
  vss::media::initFFmpeg();
  writeTrust();
  const auto s = settings_.server();
  identity_.tick(util::nowMs(), s.signingHours, s.certificateDays, hostNames());
  applyCertificate();
  hub_.setAuthorizer([this](const AuthRequest& r) { return authorize(r); });
  startServers();
  startGb();
  for (const auto& c : settings_.cameras()) startCamera(c);
  thread_ = std::thread([this] { loop(); });
}

void Relay::stop() {
  stop_ = true;
  if (thread_.joinable()) thread_.join();
  stopServers();
  std::vector<std::string> ids;
  {
    std::lock_guard lock(mu_);
    for (const auto& [id, r] : cameras_) ids.push_back(id);
  }
  gb_->hurry();
  for (const auto& id : ids) stopCamera(id);
  gb_->stop();  // after the cameras have ended their calls
}

// FFmpeg and our own requests accept the roots of the system and those of the settings.
void Relay::writeTrust() {
  static std::string system = [&] {
    const auto t = vss::tls::configureTrustStore("", data_ / "system-roots.pem");
    return t.caFile.empty() ? std::string() : util::readFile(t.caFile).value_or("");
  }();
  const auto file = data_ / "trusted-roots.pem";
  util::writeFile(file, system + "\n" + settings_.server().trustedRoots + "\n" + identity_.rootPem());
  vss::tls::configureTrustStore(file.string(), {});
  HttpClient::setTrustFile(file.string());
}

ServerCert Relay::serverCert() const {
  const auto s = settings_.server();
  return s.certPem.empty() ? identity_.serverCert() : ServerCert{s.certPem, s.keyPem};
}

void Relay::onServerCert(std::function<void(const ServerCert&)> fn) { certFn_ = std::move(fn); }

void Relay::applyCertificate() {
  std::string err;
  const auto c = serverCert();
  if (!tls_->load(c.certPem, c.keyPem, &err)) event("error", "", "The server certificate cannot be used: " + err);
  else if (certFn_) certFn_(c);
}

std::vector<std::string> Relay::hostNames() const {
  std::vector<std::string> out;
  const auto add = [&](const std::string& h) {
    if (!h.empty() && h.find('%') == h.npos && std::find(out.begin(), out.end(), h) == out.end()) out.push_back(h);
  };
  add(settings_.server().publicHost);
  const auto host = util::hostname();
  add(host);
  add("localhost");
  add("127.0.0.1");
  auto addresses = vss::net::localAddresses();
  std::sort(addresses.begin(), addresses.end());
  for (const auto& a : addresses) add(a);
  return out;
}

void Relay::startServers() {
  const auto s = settings_.server();
  json errors = json::object();
  const auto section = [&](const char* server, const std::string& port) {
    const int p = s.ports.at(port);
    return vss::Config(json{{server, {{"enabled", p > 0}, {"bind", s.bind.empty() ? "0.0.0.0" : s.bind}, {"port", p}, {"latency_ms", s.srtLatencyMs}}}});
  };
  const auto run = [&](auto& server, const std::string& name) {
    if (!server->start()) errors[name] = "Port " + std::to_string(s.ports.at(name)) + " is not available";
  };
  std::lock_guard lock(mu_);
  rtsp_ = std::make_unique<vss::rtsp::RtspServer>(section("rtsp", "rtsp"), hub_);
  rtsps_ = std::make_unique<vss::rtsp::RtspServer>(section("rtsp", "rtsps"), hub_, tls_);
  for (auto* server : {rtsp_.get(), rtsps_.get()}) server->onSpeak([this](const AuthRequest& r) { return listener(r); });
  rtmp_ = std::make_unique<vss::rtmp::RtmpServer>(section("rtmp", "rtmp"), hub_);
  rtmps_ = std::make_unique<vss::rtmp::RtmpServer>(section("rtmp", "rtmps"), hub_, tls_);
  srt_ = std::make_unique<vss::srt::SrtServer>(section("srt", "srt"), hub_,
                                               [this](const std::string& stream, bool publish, const auto& params) { return srtKey(stream, publish, params); });
  run(rtsp_, "rtsp");
  run(rtsps_, "rtsps");
  run(rtmp_, "rtmp");
  run(rtmps_, "rtmps");
  run(srt_, "srt");
  if (const int p = s.ports.at("webrtc")) {
    webrtc_ = std::make_shared<webrtc::Server>(hub_, s.bind, p);
    run(webrtc_, "webrtc");
    if (errors.contains("webrtc")) webrtc_.reset();
  }
  serverErrors_ = errors;
  for (const auto& [name, text] : errors.items()) event("error", "", name + ": " + text.get<std::string>());
}

void Relay::startGb() {
  const auto s = settings_.server();
  const int port = s.ports.at("sip");
  // What a camera or platform out there has to know is not the address in the own network.
  auto names = std::make_shared<std::pair<std::mutex, std::pair<int64_t, std::string>>>();
  const auto address = [bind = s.bind, host = s.publicHost, names](const std::string& remote) -> std::string {
    if (!bind.empty() && bind != "0.0.0.0") return bind;
    if (!host.empty() && vss::net::hostScope(remote) == vss::net::HostScope::Public) {
      std::lock_guard lock(names->first);
      auto& [until, found] = names->second;
      if (util::steadyMs() > until) {
        until = util::steadyMs() + 60000;
        found.clear();
        for (const auto& a : vss::net::resolve(host))
          if (found.empty() && a.find(':') == a.npos) found = a;
      }
      if (!found.empty()) return found;
    }
    const auto own = vss::net::localAddressFor(remote);
    return own.empty() ? "127.0.0.1" : own;
  };
  const bool ok = gb_->start(s.gb, s.bind, port, address);
  {
    std::lock_guard lock(mu_);
    serverErrors_.erase("sip");
    if (!ok) serverErrors_["sip"] = "Port " + std::to_string(port) + " is not available";
  }
  if (!ok) event("error", "", "GB/T 28181: port " + std::to_string(port) + " is not available");
}

void Relay::stopServers() {
  std::unique_ptr<vss::rtsp::RtspServer> a, b;
  std::unique_ptr<vss::rtmp::RtmpServer> c, d;
  std::unique_ptr<vss::srt::SrtServer> e;
  std::shared_ptr<webrtc::Server> f;
  {
    std::lock_guard lock(mu_);
    a.swap(rtsp_), b.swap(rtsps_), c.swap(rtmp_), d.swap(rtmps_), e.swap(srt_), f.swap(webrtc_);
  }  // they stop without the lock: their threads may be asking for authorization
  if (f) f->stop();
}

// ---------------------------------------------------------------- cameras

std::shared_ptr<Relay::Runtime> Relay::find(const std::string& id) const {
  std::lock_guard lock(mu_);
  const auto it = cameras_.find(id);
  return it == cameras_.end() ? nullptr : it->second;
}

void Relay::saveKeys(const Runtime& r) const {
  if (!writePrivateFile(data_ / "keys" / (r.config.id + ".json"), r.keys->save().dump(1))) LOGE("keys", "[{}] cannot save the keys", r.config.id);
}

// FFmpeg's DASH reader stops at the live edge of most servers: there is an own one.
static bool isDash(const Camera& c) {
  const auto u = util::Url::parse(c.url);
  return c.inputType == "pull" && u && u->scheme.rfind("http", 0) == 0 && (u->path.find(".mpd") != u->path.npos || u->pathAndQuery().find("format=mpd") != u->path.npos);
}

static gb::Address gbAddress(const Camera& c) { return {c.device, c.channel, c.media == "tcp" ? gb::Way::Listen : c.media == "tcp-active" ? gb::Way::Connect : gb::Way::Udp, c.stream}; }

void Relay::startCamera(const Camera& c) {
  auto r = std::make_shared<Runtime>();
  r->config = c;
  r->stream = "live/" + c.id;
  const auto saved = util::readFile(data_ / "keys" / (c.id + ".json"));
  r->keys = std::make_shared<KeyRing>(vault_, saved ? json::parse(*saved, nullptr, false) : json(), c.rotateSeconds);
  r->keys->tick(util::nowMs());
  saveKeys(*r);
  if (c.enabled) {
    const std::string input = r->stream + "~in", web = r->stream + "~web", rtc = r->stream + "~rtc";
    r->out = hub_.acquire(r->stream, {"relay", "", c.id, json::object()}, true);
    r->web = hub_.acquire(web, {"relay", "", c.id, json::object()}, true);
    const auto ring = c.encrypt ? r->keys : nullptr;
    if (c.outputs.at("hls") || c.outputs.at("dash")) {
      r->packager = std::make_shared<Packager>(c.id, PackagerOptions{c.outputs.at("hls"), c.outputs.at("dash"), c.segmentSeconds}, ring);
      r->packager->startWorker();
      hub_.subscribe(web, r->packager);
    }
    bool whip = false;
    for (const auto& p : c.push) {
      if (!p.enabled) continue;
      auto push = std::make_shared<PushOutput>(c.id, PushConfig{p.id, p.url, p.passphrase, p.streamId, p.verifyTls}, ring, c.rotateSeconds);
      push->startWorker();
      // RTP and RTSP carry the original audio, WebRTC has formats of its own, the others need AAC.
      whip |= p.url.rfind("whip", 0) == 0;
      hub_.subscribe(p.url.rfind("whip", 0) == 0 ? rtc : p.url.rfind("rt", 0) == 0 && p.url.rfind("rtmp", 0) != 0 ? r->stream : web, push);
      r->pushes.push_back(std::move(push));
    }
    if (c.outputs.at("ndi")) {
      r->ndiOutput = std::make_shared<ndi::Output>(c.id, c.name);
      r->ndiOutput->startWorker();
      hub_.subscribe(r->stream, r->ndiOutput);
    }
    r->audio = std::make_shared<AudioStage>(r->web);
    r->audio->startWorker();
    hub_.subscribe(r->stream, r->audio);
    if (c.outputs.at("webrtc") || whip) {
      r->rtc = hub_.acquire(rtc, {"relay", "", c.id, json::object()}, true);
      r->rtcAudio = std::make_shared<AudioStage>(r->rtc, true);
      r->rtcAudio->startWorker();
      hub_.subscribe(r->stream, r->rtcAudio);
    }

    SecurityPolicy policy;
    policy.sign = c.sign == "relay" ? SecurityPolicy::Sign::Relay : c.sign == "keep" ? SecurityPolicy::Sign::Keep : SecurityPolicy::Sign::Off;
    policy.verify = c.verify == "require" ? SecurityPolicy::Verify::Require : c.verify == "off" ? SecurityPolicy::Verify::Off : SecurityPolicy::Verify::Report;
    const auto server = settings_.server();
    policy.trustedRoots = server.trustedRoots + "\n" + identity_.rootPem();
    r->secure = std::make_shared<SecureStage>(r->out, policy, [this] { return identity_.signingKey(); }, server.name, c.id);
    r->secure->startWorker();
    hub_.subscribe(input, r->secure);

    if (c.inputType == "relay") {
      r->upstream = std::make_unique<Upstream>(hub_, input, UpstreamConfig{c.url, c.relayCamera, c.relayToken, c.relayProtocol, c.verifyTls, c.rtpPort});
      r->upstream->start();
    } else if (isDash(c)) {
      r->upstream = std::make_unique<Upstream>(hub_, input, UpstreamConfig{.url = c.url, .protocol = "dash", .verifyTls = c.verifyTls, .direct = true});
      r->upstream->start();
    } else if (c.inputType == "pull" && c.url.rfind("whep", 0) == 0) {
      r->whep = std::make_unique<webrtc::WhepSource>(hub_, input, c.url, c.verifyTls);
      r->whep->start();
    } else if (c.inputType == "device") {
      r->device = std::make_unique<capture::DeviceSource>(hub_, input, c.id, capture::DeviceConfig{c.device, {c.width, c.height, c.fps, c.format, c.connector}, c.sound});
      r->device->start();
    } else if (c.inputType == "ndi") {
      r->ndi = std::make_shared<ndi::Source>(hub_, input, c.id, c.device, c.ndiAddress);
      r->ndi->start();
    } else if (c.inputType == "gb28181") {
      r->gb = std::make_unique<gb::Source>(gb_, hub_, input, c.id, gbAddress(c));
      r->gb->start();
    } else if (c.inputType != "push") {
      vss::ingest::SourceConfig s;
      s.stream = input;
      s.takeover = true;
      s.reconnectDelayMs = 3000;
      s.realtime = 0;
      s.id = c.id;
      const auto u = util::Url::parse(c.url);
      s.protocol = u ? u->scheme : c.inputType;
      if (c.inputType == "rtp") {
        s.url = "data:application/sdp;base64," + crypto::base64(c.sdp);
        s.format = "sdp";
        s.options["protocol_whitelist"] = "data,udp,rtp";
      } else {
        s.url = c.url;
        if (s.protocol == "rtsp" || s.protocol == "rtsps")
          s.options["rtsp_transport"] = c.transport == "multicast" ? "udp_multicast" : c.transport == "http" && s.protocol == "rtsps" ? "https" : c.transport;
        if (!c.verifyTls && (s.protocol == "rtsps" || s.protocol == "rtmps" || s.protocol == "https")) s.options["tls_verify"] = 0;
        // Manifests of a web server must not make FFmpeg read local files.
        if (s.protocol == "http" || s.protocol == "https") s.options["protocol_whitelist"] = "http,https,tcp,tls,crypto";
      }
      r->source = std::make_unique<vss::ingest::FFmpegSource>(hub_, s);
      r->source->start();
    }
  }
  if (c.enabled) {
    // Many NDI cameras can be moved over ONVIF as well, which has more functions.
    r->control = r->ndi && c.onvifUrl.empty() ? std::make_shared<ndi::Control>(r->ndi) : makeControl(c);
    r->control->start();
    r->voice = std::make_shared<Voice>([control = r->control](std::string* err) { return control->voice(err); });
  }
  std::lock_guard lock(mu_);
  cameras_[c.id] = std::move(r);
}

std::shared_ptr<CameraControl> Relay::makeControl(const Camera& c) const {
  if (c.inputType == "gb28181") return std::make_shared<gb::Control>(gb_, gbAddress(c), c.onvifEvents, c.talk);
  if (c.inputType == "relay") return std::make_shared<RemoteControl>(c.url, c.relayCamera, c.relayToken, c.verifyTls);
  ControlConfig k;
  if (!c.onvifUrl.empty()) k.device = onvif::deviceUrl(c.onvifUrl);
  k.user = c.onvifUser;
  k.password = c.onvifPassword;
  k.profile = c.onvifProfile;
  k.events = c.onvifEvents;
  k.talk = c.talk;
  k.verifyTls = c.verifyTls;
  if (const auto u = util::Url::parse(c.url); u && c.inputType == "pull" && u->scheme.rfind("rtsp", 0) == 0) {
    k.stream = c.url;
    if (k.user.empty()) k.user = u->user, k.password = u->password;
  }
  return std::make_shared<LocalControl>(k);
}

void Relay::stopCamera(const std::string& id) {
  std::shared_ptr<Runtime> r;
  {
    std::lock_guard lock(mu_);
    if (const auto it = cameras_.find(id); it != cameras_.end()) {
      r = std::move(it->second);
      cameras_.erase(it);
    }
  }
  if (!r || !r->config.enabled) return;
  r->voice->stop();
  r->control->stop();
  if (r->upstream) r->upstream->stop();
  if (r->source) r->source->stop();
  if (r->whep) r->whep->stop();
  if (r->device) r->device->stop();
  if (r->ndi) r->ndi->stop();
  if (r->gb) r->gb->stop();
  hub_.kick(r->stream + "~in");  // a camera that pushes
  const auto drop = [&](const std::string& stream, auto& sink) {
    if (!sink) return;
    hub_.unsubscribe(stream, sink.get());
    sink->stopWorker();
  };
  drop(r->stream + "~in", r->secure);
  drop(r->stream, r->audio);
  drop(r->stream, r->rtcAudio);
  drop(r->stream, r->ndiOutput);
  if (const auto s = webrtcServer()) {
    s->kick(r->stream + "~rtc");
    s->kick(r->stream + "~voice");
  }
  drop(r->stream + "~web", r->packager);
  for (auto& p : r->pushes) {
    hub_.unsubscribe(r->stream, p.get());
    hub_.unsubscribe(r->stream + "~rtc", p.get());
    drop(r->stream + "~web", p);
  }
  hub_.release(r->web);
  if (r->rtc) hub_.release(r->rtc);
  hub_.release(r->out);
  hub_.gc();
}

void Relay::putCamera(const json& config, bool create) {
  std::lock_guard admin(adminMu_);
  const auto id = config.is_object() && config.contains("id") && config["id"].is_string() ? config["id"].get<std::string>() : "";
  const auto old = settings_.camera(id);
  if (create && old) throw std::invalid_argument("There is already a camera with the id " + id);
  if (!create && !old) throw std::invalid_argument("There is no camera with the id " + id);
  const auto c = Camera::fromJson(config, old ? &*old : nullptr);
  settings_.putCamera(c);
  if (old && *old == c) return;
  stopCamera(c.id);
  startCamera(c);
  event("info", c.id, old ? "Configuration changed" : "Camera added");
  if (c.encrypt)
    for (const auto& p : settings_.server().gb.platforms)
      if (std::any_of(p.channels.begin(), p.channels.end(), [&](auto& x) { return x.camera == c.id; })) event("warn", c.id, "The platform " + p.name + " does not get this camera: GB/T 28181 is not encrypted, but the camera is");
}

void Relay::removeCamera(const std::string& id) {
  std::lock_guard admin(adminMu_);
  if (!settings_.camera(id)) throw std::invalid_argument("There is no camera with the id " + id);
  stopCamera(id);
  settings_.removeCamera(id);
  std::error_code ec;
  fs::remove(data_ / "keys" / (id + ".json"), ec);
  auto server = settings_.server();
  const auto before = server.gb;
  for (auto& p : server.gb.platforms) std::erase_if(p.channels, [&](auto& c) { return c.camera == id; });
  if (server.gb != before) {
    settings_.setServer(server);
    startGb();
  }
  event("info", id, "Camera removed");
}

bool Relay::putServer(const json& config) {
  std::lock_guard admin(adminMu_);
  const auto old = settings_.server();
  const auto s = Server::fromJson(config, &old);
  if (!s.certPem.empty()) {
    std::string err;
    if (!vss::net::TlsContext().load(s.certPem, s.keyPem, &err)) throw std::invalid_argument("The server certificate cannot be used: " + err);
  }
  settings_.setServer(s);
  vss::log::setLevel(vss::log::parseLevel(s.logLevel));
  writeTrust();
  identity_.tick(util::nowMs(), s.signingHours, s.certificateDays, hostNames());
  applyCertificate();
  auto a = old.ports, b = s.ports;
  const bool web = a["http"] != b["http"] || a["https"] != b["https"] || a["onvif"] != b["onvif"] || old.httpBind != s.httpBind || old.bind != s.bind;
  for (const char* k : {"http", "https", "onvif"}) a.erase(k), b.erase(k);
  const bool sip = a["sip"] != b["sip"] || old.gb != s.gb || old.bind != s.bind || old.publicHost != s.publicHost;
  a.erase("sip"), b.erase("sip");
  if (a != b || old.bind != s.bind || old.srtLatencyMs != s.srtLatencyMs) {
    stopServers();
    startServers();
  }
  if (sip) startGb();
  if (old.trustedRoots != s.trustedRoots || old.name != s.name)
    for (const auto& c : settings_.cameras()) {
      stopCamera(c.id);
      startCamera(c);
    }
  event("info", "", "Settings changed");
  return web;
}

void Relay::changePassword(const std::string& password) {
  settings_.setPassword(password);
  std::error_code ec;
  fs::remove(data_ / kFirstPasswordFile, ec);
}

json Relay::findCameras() const {
  // In every network this relay is part of, or only in the one it is limited to.
  std::vector<std::string> from;
  if (const auto bind = settings_.server().bind; !bind.empty() && bind != "0.0.0.0") {
    from = {bind};
  } else {
    from = vss::net::localAddresses();
    from.push_back("127.0.0.1");  // a program on this computer that acts as a camera
  }
  json list = onvif::discover(from, 2000), others = json::array();
  const auto own = onvif::endpoint(settings_.server().id);
  for (auto& c : list)
    if (c["id"] != own) others.push_back(std::move(c));  // not this relay itself
  return others;
}

json Relay::findDevices() const {
  json devices = json::array(), sounds = json::array();
  for (const auto& d : capture::devices()) devices.push_back(d.toJson());
  for (const auto& m : capture::microphones()) sounds.push_back({{"id", m.id}, {"name", m.name}});
  return {{"devices", devices}, {"microphones", sounds}};
}

json Relay::findNdi(const std::string& hosts) const { return ndi::find(hosts); }
json Relay::findGb() const { return gb_->find(); }

json Relay::askCamera(const json& j) const {
  if (!j.contains("control")) return onvif::probe(j.value("device", ""), j.value("user", ""), j.value("password", ""), j.value("verify_tls", true));
  const auto id = j.value("camera", "");
  const auto old = settings_.camera(id);
  json c = {{"id", old ? id : "check"}, {"control", j["control"]}, {"input", j.value("input", json::object())}};
  // Only the address and the login matter here, not whether everything else is filled in already.
  if (c["input"].value("type", "") != "pull" || !util::Url::parse(c["input"].value("url", ""))) c["input"] = {{"type", "push"}, {"publish_key", "check"}};
  const auto k = Camera::fromJson(c, old ? &*old : nullptr);
  const auto u = util::Url::parse(k.url);
  const bool same = k.onvifUser.empty() && u;
  return onvif::probe(k.onvifUrl, same ? u->user : k.onvifUser, same ? u->password : k.onvifPassword, k.verifyTls);
}

// ---------------------------------------------------------------- keys

void Relay::newKeys(Runtime& r, bool revoke, const char* why) {
  saveKeys(r);
  const auto e = r.keys->current();
  if (!r.config.enabled) return;
  if (r.config.encrypt) event("info", r.config.id, std::format("New encryption key {} ({})", e->id, why));
  std::lock_guard lock(mu_);
  // HLS, DASH and SRTP take the key from the ring. SRT renews its stream keys by itself and uses
  // the new passphrase for new connections. TLS connections get new traffic keys in place.
  if (rtsps_) rtsps_->updateKeys();
  if (rtmps_) rtmps_->updateKeys();
  // WebRTC cannot change the keys of a connection. Players have the time until the next change to
  // connect again by themselves; then the relay ends connections with keys that are too old.
  if (webrtc_ && r.config.encrypt) {
    if (revoke) webrtc_->kick(r.stream + "~rtc");
    else webrtc_->expire(r.stream + "~rtc", e->id - 1);
  }
  if (!revoke) return;
  for (const auto& name : {r.stream, r.stream + "~web"}) {
    if (rtsp_) rtsp_->kick(name);
    if (rtsps_) rtsps_->kick(name);
    if (rtmp_) rtmp_->kick(name);
    if (rtmps_) rtmps_->kick(name);
    if (srt_) srt_->kick(name);
  }
}

void Relay::rotateKeys(const std::string& id, bool revoke) {
  const auto r = find(id);
  if (!r) throw std::invalid_argument("There is no camera with the id " + id);
  r->keys->rotate(util::nowMs(), revoke);
  newKeys(*r, revoke, revoke ? "by hand, old key revoked" : "by hand");
}

void Relay::rotateSigning() {
  identity_.rotateSigning(util::nowMs());
  event("info", "", "New signing key " + identity_.signingKey()->serial.substr(0, 16) + " (by hand)");
}

bool Relay::importRoot(const std::string& cert, const std::string& key, std::string* err) {
  if (!identity_.importRoot(cert, key, err)) return false;
  writeTrust();
  applyCertificate();
  event("warn", "", "The root certificate was replaced. Receivers have to trust the new one");
  return true;
}

// ---------------------------------------------------------------- access

static constexpr const char* kWrongToken = "invalid access token";

static std::string cameraOf(const std::string& stream) {
  if (stream.rfind("live/", 0) != 0) return {};
  return stream.substr(5, stream.find('~') - 5);
}

std::string Relay::authorizePlay(const std::string& id, const std::string& protocol, const std::string& token, const Proof& proof) const {
  const auto r = find(id);
  if (!r || !r->config.enabled) return "unknown camera";
  const auto& c = r->config;
  if (protocol.rfind("rtsp", 0) == 0 && (!c.encrypt || protocol == "rtsps")) {
    std::lock_guard lock(statMu_);
    std::erase_if(previews_, [](auto& p) { return p.second.second < util::steadyMs(); });
    if (const auto p = previews_.find(crypto::sha256(token)); p != previews_.end() && p->second.first == id) return "";
  }
  if (c.requireToken && !settings_.authorize(proof ? proof : knows(token), id)) return kWrongToken;
  if (protocol == "pull") return "";
  const bool tls = protocol == "rtsps" || protocol == "rtmps";
  const auto it = c.outputs.find(tls ? protocol.substr(0, 4) : protocol);
  if (it == c.outputs.end() || !it->second) return "output is switched off";
  if (c.encrypt && (protocol == "rtsp" || protocol == "rtmp")) return "this camera is encrypted, use " + protocol + "s";
  return "";
}

std::string Relay::previewToken(const std::string& id) {
  if (!find(id)) throw std::invalid_argument("There is no camera with the id " + id);
  const auto token = crypto::randomToken(24);
  std::lock_guard lock(statMu_);
  previews_[crypto::sha256(token)] = {id, util::steadyMs() + 30000};
  return token;
}

AuthResult Relay::authorize(const AuthRequest& r) const {
  const auto id = cameraOf(r.stream);
  const auto value = [&](const char* k) {
    const auto it = r.params.find(k);
    return it == r.params.end() ? std::string() : it->second;
  };
  if (r.action == Action::Publish) {
    const auto rt = find(id);
    if (!rt || !rt->config.enabled || rt->config.inputType != "push") return AuthResult::deny("no camera with this name takes a push");
    bool right = r.knows && r.knows(rt->config.publishKey);
    for (const char* k : {"key", "password", "token"}) right |= crypto::constantTimeEquals(value(k), rt->config.publishKey);
    if (!right) return AuthResult::deny("wrong publish key", true);
    AuthResult ok;
    ok.stream = rt->stream + "~in";
    return ok;
  }
  auto reason = authorizePlay(id, r.protocol, value(r.params.count("token") ? "token" : "password"), r.params.count("token") ? Proof() : r.knows);
  if (!reason.empty()) return AuthResult::deny(reason, reason == kWrongToken);
  AuthResult ok;
  ok.stream = "live/" + id + (r.protocol.rfind("rtsp", 0) == 0 ? "" : "~web");
  return ok;
}

vss::srt::SrtKey Relay::srtKey(const std::string& stream, bool publish, const std::map<std::string, std::string>& params) const {
  const auto r = find(cameraOf(stream));
  if (!r) return {};
  if (publish) return {r->config.publishPassphrase, 0, 0};  // the camera chooses the key length
  if (!r->config.encrypt) return {};
  const auto k = params.find("k");
  const auto epoch = r->keys->forConnection(k == params.end() ? 0 : static_cast<uint32_t>(std::strtoul(k->second.c_str(), nullptr, 10)), util::nowMs());
  // libsrt replaces the stream key after a number of packets: estimate it from the bit rate.
  int packets = 0;
  if (r->config.rotateSeconds) {
    const double kbps = r->web ? r->web->toJson().value("bitrate_kbps", 0.0) : 0.0;
    packets = static_cast<int>(std::clamp(std::max(kbps, 200.0) * 1000 / 8 / 1316 * r->config.rotateSeconds, 256.0, 16777216.0));
  }
  return {epoch->srtPassphrase(), 32, packets};
}

std::shared_ptr<webrtc::Server> Relay::webrtcServer() const {
  std::lock_guard lock(mu_);
  return webrtc_;
}

std::vector<std::string> Relay::webrtcHosts(std::vector<std::string> hosts) const {
  const auto s = settings_.server();
  for (auto& h : hosts)
    if (h == "localhost") h = "127.0.0.1";
  if (!s.bind.empty() && s.bind != "0.0.0.0") return {s.bind};
  if (!s.publicHost.empty())
    for (const auto& a : vss::net::resolve(s.publicHost)) hosts.push_back(a);
  for (const auto& a : vss::net::localAddresses()) hosts.push_back(a);
  return hosts;
}

webrtc::Server::Answer Relay::webrtcPlay(const std::string& id, const std::string& sdp, const std::string& token, bool admin, const std::string& remote, std::vector<std::string> hosts) {
  auto why = authorizePlay(id, "webrtc", token);
  if (admin && why == kWrongToken) why.clear();
  if (!why.empty()) return {why == "unknown camera" ? 404 : 403, why, ""};
  const auto server = webrtcServer();
  if (!server) return {503, "WebRTC is switched off", ""};
  const auto r = find(id);
  if (r && r->rtcAudio && r->rtcAudio->reordered()) return {406, "WebRTC cannot carry the B-frames of this camera: switch them off in the camera, or use another protocol", ""};
  auto a = server->play({"live/" + id + "~rtc", sdp, remote, webrtcHosts(std::move(hosts)), r && r->config.encrypt ? r->keys->current()->id : 0});
  if (a.status == 406) LOGW("webrtc", "[{}] {}: {}", id, remote, a.text);
  return a;
}

webrtc::Server::Answer Relay::webrtcPublish(const std::string& id, const std::string& sdp, const std::string& key, const std::string& remote, std::vector<std::string> hosts) {
  const auto ok = authorize({Action::Publish, "webrtc", "live/" + id, {{"key", key}}, remote});
  if (!ok.allowed) return {403, ok.reason, ""};
  const auto server = webrtcServer();
  if (!server) return {503, "WebRTC is switched off", ""};
  auto a = server->publish({ok.stream, sdp, remote, webrtcHosts(std::move(hosts)), 0});
  if (a.status != 201) LOGW("webrtc", "[{}] camera {}: {}", id, remote, a.text);
  return a;
}

bool Relay::webrtcEnd(const std::string& session) {
  const auto server = webrtcServer();
  return server && server->end(session);
}

// ---------------------------------------------------------------- control

std::shared_ptr<CameraControl> Relay::control(const std::string& id) const {
  const auto r = find(id);
  return r ? r->control : nullptr;
}

std::shared_ptr<Voice> Relay::voice(const std::string& id) const {
  const auto r = find(id);
  return r ? r->voice : nullptr;
}

std::string Relay::mayControl(const std::string& id, const std::string& token) const {
  const auto t = settings_.authorize(token, id);
  return t && t->control ? t->name : "";
}

std::string Relay::speak(const std::string& id, const std::string& who) {
  const auto v = voice(id);
  if (!v) throw std::invalid_argument("There is no camera with the id " + id);
  const auto session = v->begin(who);
  event("info", id, who + " speaks through the camera");
  return session;
}

webrtc::Server::Answer Relay::webrtcSpeak(const std::string& id, const std::string& sdp, const std::string& who, const std::string& remote, std::vector<std::string> hosts) {
  const auto server = webrtcServer();
  if (!server) return {503, "WebRTC is switched off", ""};
  const auto v = voice(id);
  if (!v) return {404, "unknown camera", ""};
  std::string session;
  try {
    session = speak(id, who);
  } catch (const std::invalid_argument& e) {
    return {409, e.what(), ""};
  }
  auto a = server->listen({"live/" + id + "~voice", sdp, remote, webrtcHosts(std::move(hosts)), 0},
                          [v, session](const webrtc::Codec& c, const uint8_t* d, size_t n) {
                            const int codec = c.is("opus") ? AV_CODEC_ID_OPUS : c.is("PCMA") ? AV_CODEC_ID_PCM_ALAW : AV_CODEC_ID_PCM_MULAW;
                            return v->sound(session, codec, c.clock, c.channels, d, n);
                          },
                          [v, session] { v->end(session); });
  if (a.status != 201) v->end(session);
  return a;
}

// Video management systems open the way to the loudspeaker with every connection. The conversation
// only begins with the first sound, so that others can speak as well.
vss::rtsp::RtspServer::Listener Relay::listener(const AuthRequest& r) {
  const auto id = cameraOf(r.stream);
  const auto way = r.params.find(r.params.count("token") ? "token" : "password");
  const auto token = settings_.authorize(r.knows && !r.params.count("token") ? Proof(r.knows) : knows(way == r.params.end() ? "" : way->second), id);
  const auto c = control(id);
  if (!token || !token->control || !c || !c->status().value("talk", false)) return {};
  struct Speaker {
    Relay& relay;
    const std::string camera, who;
    std::shared_ptr<Voice> voice = nullptr;
    std::string session = "";
    int64_t notBefore = 0;
    ~Speaker() {
      if (voice) voice->end(session);
    }
    void sound(int codec, const uint8_t* data, size_t size) {
      if (voice && voice->sound(session, codec, 8000, 1, data, size)) return;
      voice.reset();
      if (util::steadyMs() < notBefore) return;
      try {
        session = relay.speak(camera, who);
        voice = relay.voice(camera);
        if (voice) voice->sound(session, codec, 8000, 1, data, size);
      } catch (const std::invalid_argument& e) {
        LOGI("relay", "[{}] {} cannot speak: {}", camera, who, e.what());
        notBefore = util::steadyMs() + 3000;
      }
    }
  };
  const std::shared_ptr<Speaker> s(new Speaker{*this, id, token->name});
  return [s](int codec, const uint8_t* data, size_t size) { s->sound(codec, data, size); };
}

std::shared_ptr<vss::hub::Stream> Relay::output(const std::string& id) const {
  const auto r = find(id);
  return r ? r->out : nullptr;
}

std::shared_ptr<vss::net::TcpSocket> Relay::rtspTunnel(const std::string& remote, const std::string& cipher) const {
  std::lock_guard lock(mu_);
  const auto& server = cipher.empty() ? rtsp_ : rtsps_;
  return server ? server->tunnel(remote, cipher) : nullptr;
}

std::shared_ptr<Packager> Relay::packager(const std::string& id) const {
  const auto r = find(id);
  return r ? r->packager : nullptr;
}

std::shared_ptr<KeyRing> Relay::keys(const std::string& id) const {
  const auto r = find(id);
  return r ? r->keys : nullptr;
}

json Relay::pullInfo(const std::string& id) const {
  const auto r = find(id);
  if (!r) return nullptr;
  const auto info = r->out ? r->out->info() : nullptr;
  const bool live = r->out && r->out->live();
  return {{"camera", id},
          {"name", r->config.name},
          {"live", live},
          {"encrypted", r->config.encrypt},
          {"now", util::nowMs()},
          {"ports", settings_.server().ports},
          {"keys", r->config.encrypt ? r->keys->toJson(true) : json()},
          {"sdp", live && info ? rtpSdp(*info, r->config.name, "127.0.0.1", 5004) : ""},
          {"root", identity_.rootPem()}};
}

std::string Relay::sdp(const std::string& id, const std::string& pushId) const {
  const auto r = find(id);
  const auto info = r && r->out && r->out->live() ? r->out->info() : nullptr;
  if (!info) return {};
  for (const auto& p : r->config.push)
    if (p.id == pushId)
      if (const auto u = util::Url::parse(p.url); u && u->scheme == "rtp")
        return rtpSdp(*info, r->config.name, u->host, u->port, r->config.encrypt ? r->keys->current()->srtpKey() : "");
  return {};
}

// ---------------------------------------------------------------- monitoring

void Relay::event(const std::string& level, const std::string& camera, const std::string& text) {
  const auto l = level == "error" ? vss::log::Level::Error : level == "warn" ? vss::log::Level::Warn : vss::log::Level::Info;
  vss::log::write(l, "relay", (camera.empty() ? "" : "[" + camera + "] ") + text);
  std::lock_guard lock(eventMu_);
  events_.push_back({nextEvent_++, util::nowMs(), level, camera, text});
  if (events_.size() > 500) events_.pop_front();
}

std::vector<Event> Relay::events(uint64_t after) const {
  std::lock_guard lock(eventMu_);
  std::vector<Event> out;
  for (const auto& e : events_)
    if (e.id > after) out.push_back(e);
  return out;
}

void Relay::countHttp(const std::string& camera, const std::string& protocol, const std::string& remote, size_t bytes) {
  const int64_t now = util::nowMs();
  std::lock_guard lock(statMu_);
  auto& v = http_[protocol + " " + camera + " " + remote];
  if (v.camera.empty()) v = {camera, protocol, remote, now, now, 0};
  v.lastMs = now;
  v.bytes += bytes;
}

// Everybody who receives video now, whichever protocol:
// {"id","camera","protocol","remote","cipher","since","bytes", SRT and WebRTC also "rtt_ms","lost","sent_again"}
json Relay::viewers() const {
  json all = json::array(), stats = json::array();
  {
    std::lock_guard lock(mu_);
    for (const auto* s : {rtsp_.get(), rtsps_.get()})
      if (s) stats.push_back({{"kind", "rtsp"}, {"list", s->stats().value("sessions_list", json::array())}});
    for (const auto* s : {rtmp_.get(), rtmps_.get()})
      if (s) stats.push_back({{"kind", "rtmp"}, {"list", s->stats().value("sessions", json::array())}});
    if (srt_) stats.push_back({{"kind", "srt"}, {"list", srt_->stats().value("sessions", json::array())}});
    if (webrtc_) stats.push_back({{"kind", "webrtc"}, {"list", webrtc_->stats()}});
  }
  for (const auto& g : stats) {
    const std::string kind = g["kind"];
    for (const auto& s : g["list"]) {
      if (kind == "rtsp" ? s.value("state", "") != "playing" : s.value("mode", "") != "play") continue;
      const std::string protocol = s.value("protocol", kind);
      json v = {{"id", protocol + "-" + (s["id"].is_string() ? s["id"].get<std::string>() : s["id"].dump())},
                {"camera", cameraOf(s.value("stream", ""))},
                {"protocol", protocol},
                {"remote", s.value("remote", "")},
                {"cipher", s.value("cipher", "")},
                {"since", s.value(kind == "rtsp" ? "created_at" : "since", "")},
                {"bytes", s.value(kind == "rtsp" ? "bytes_sent" : kind == "webrtc" ? "bytes" : "bytes_out", uint64_t{0})}};
      if (kind == "webrtc")
        for (const char* k : {"rtt_ms", "lost", "sent_again"}) v[k] = s[k];
      if (kind == "srt") {
        v["rtt_ms"] = s["srt"].value("rtt_ms", 0.0);
        v["lost"] = s["srt"].value("pkt_send_loss", 0);
        v["sent_again"] = s["srt"].value("pkt_retrans", 0);
      }
      all.push_back(std::move(v));
    }
  }
  for (const auto& link : gb_->links())
    for (const auto& v : link["streams"])
      all.push_back({{"id", "gb28181-" + v["id"].get<std::string>()}, {"camera", v["camera"]}, {"protocol", "gb28181"}, {"remote", v["remote"]}, {"cipher", ""}, {"since", util::isoTime(v["since"])}, {"bytes", v["bytes"]}});
  std::lock_guard lock(statMu_);
  for (const auto& [key, v] : http_) {
    const auto r = settings_.camera(v.camera);
    all.push_back({{"id", key}, {"camera", v.camera}, {"protocol", v.protocol}, {"remote", v.remote},
                   {"cipher", r && r->encrypt ? (v.protocol == "hls" ? "AES-128-CBC" : "CENC AES-128-CTR") : ""},
                   {"since", util::isoTime(v.sinceMs)}, {"bytes", v.bytes}});
  }
  return all;
}

json Relay::status() const {
  std::vector<std::shared_ptr<Runtime>> list;
  {
    std::lock_guard lock(mu_);
    for (const auto& [id, r] : cameras_) list.push_back(r);
  }
  std::map<std::string, int> count;
  for (const auto& v : viewers()) ++count[v["camera"].get<std::string>()];
  json cams = json::array();
  for (const auto& r : list) {
    const auto& c = r->config;
    json j = {{"id", c.id}, {"name", c.name}, {"enabled", c.enabled}, {"input", c.inputType}, {"viewers", count[c.id]},
              {"security", {{"encrypt", c.encrypt}, {"sign", c.sign}, {"verify", c.verify}, {"require_token", c.requireToken}}},
              {"outputs", c.outputs}, {"keys", r->keys->toJson(false)}, {"state", "off"}};
    if (c.enabled) {
      const auto in = hub_.find(r->stream + "~in");
      const json input = in ? in->toJson() : json::object();
      const json secure = r->secure->status();
      const json source = r->upstream ? r->upstream->status() : r->source ? r->source->status() : r->whep ? r->whep->status() : r->device ? r->device->status() : r->ndi ? r->ndi->status() : r->gb ? r->gb->status() : json::object();
      const bool live = input.value("live", false);
      std::string error = source.value("error", "");
      if (live) error = secure.value("error", "");
      j["state"] = live ? (secure.value("blocked", false) ? "blocked" : "live") : input.value("stalled", false) ? "stalled" : c.inputType == "push" ? "waiting" : "offline";
      j["error"] = error;
      j["protocol"] = c.inputType == "relay" ? c.relayProtocol : input.contains("publisher") ? input["publisher"].value("protocol", "") : "";
      j["uptime_s"] = live ? input.value("uptime_s", 0) : 0;
      j["bitrate_kbps"] = input.value("bitrate_kbps", 0);
      j["fps"] = input.value("fps", 0.0);
      // Uncompressed pictures are converted before they get here.
      const bool local = source.contains("tracks");
      j["tracks"] = local ? (live ? source["tracks"] : json::array()) : secure.value("input", json::array());
      j["converted"] = local ? source["converted"] : json(secure.value("converted", false));
      if (local) j["left_out"] = source["dropped"];
      j["audio_converted"] = r->audio->converting();
      j["source_signature"] = live ? secure.value("source_signature", json()) : json();
      j["signing"] = secure.value("signing", json());
      j["dropped"] = secure.value("dropped", 0);
      if (source.contains("srtp")) j["srtp"] = source["srtp"];
      json pushes = json::array();
      for (const auto& p : r->pushes) pushes.push_back(p->status());
      if (r->ndiOutput) pushes.push_back(r->ndiOutput->status());
      j["push"] = pushes;
      j["control"] = r->control->status();
      j["speaker"] = r->voice->status();
    }
    std::lock_guard lock(statMu_);
    j["output_kbps"] = r->history.empty() ? 0 : r->history.back().outKbps;
    cams.push_back(std::move(j));
  }
  const auto s = settings_.server();
  json errors;
  {
    std::lock_guard lock(mu_);
    errors = serverErrors_;
  }
  return {{"name", s.name}, {"version", kVersion}, {"now", util::nowMs()}, {"started", startedMs_}, {"public_host", s.publicHost}, {"discovery", s.discovery},
          {"ports", s.ports}, {"errors", errors}, {"identity", identity_.toJson()}, {"signing_hours", s.signingHours}, {"cameras", cams}, {"gb28181", {{"enabled", s.gb.enabled}, {"platforms", gb_->links()}}}};
}

json Relay::history(const std::string& id) const {
  const auto r = find(id);
  json t = json::array(), in = json::array(), out = json::array(), fps = json::array(), viewers = json::array();
  if (r) {
    std::lock_guard lock(statMu_);
    for (const auto& s : r->history) {
      t.push_back(s.ms);
      in.push_back(std::lround(s.inKbps));
      out.push_back(std::lround(s.outKbps));
      fps.push_back(std::round(s.fps * 10) / 10);
      viewers.push_back(s.viewers);
    }
  }
  return {{"t", t}, {"in_kbps", in}, {"out_kbps", out}, {"fps", fps}, {"viewers", viewers}};
}

void Relay::sample() {
  const int64_t now = util::nowMs();
  const double seconds = std::max(0.5, static_cast<double>(now - lastSampleMs_) / 1000.0);
  lastSampleMs_ = now;
  std::map<std::string, std::pair<int, double>> per;  // viewers, bytes
  std::map<std::string, uint64_t> bytes;
  const auto count = [&](const std::string& camera, const std::string& key, uint64_t total, int viewers) {
    bytes[key] = total;
    const auto before = lastBytes_.find(key);
    per[camera].first += viewers;
    per[camera].second += static_cast<double>(total - std::min(total, before == lastBytes_.end() ? 0 : before->second));
  };
  for (const auto& v : viewers()) count(v["camera"], v["id"], v["bytes"], 1);
  const auto now_status = status();
  for (const auto& c : now_status["cameras"])
    for (const auto& p : c.value("push", json::array())) count(c["id"], "push-" + c["id"].get<std::string>() + p["id"].get<std::string>(), p["bytes"], 0);
  lastBytes_ = std::move(bytes);
  for (const auto& c : now_status["cameras"]) {
    const std::string id = c["id"], state = c["state"];
    const auto r = find(id);
    if (!r || !r->config.enabled) continue;
    const bool online = state == "live" || state == "blocked";
    if (online != r->online) {
      r->online = online;
      const auto why = c.value("error", "");
      event(online ? "info" : "warn", id, online ? "Camera is live" : "Camera signal lost" + (why.empty() ? "" : ": " + why));
    }
    if (const auto& sig = c["source_signature"]; sig.is_object()) {
      const std::string s = sig.value("state", "waiting");
      if (s != r->signatureState && s != "waiting") {
        if (s != "unsigned" || !r->signatureState.empty())
          event(s == "valid" ? "info" : "warn", id, "Signature of the source is " + s + (sig.value("detail", "").empty() ? "" : ": " + sig.value("detail", "")));
        r->signatureState = s;
      }
    }
    std::lock_guard lock(statMu_);
    r->history.push_back({now, c.value("bitrate_kbps", 0.0), per[id].second * 8 / 1000 / seconds, c.value("fps", 0.0), per[id].first});
    if (r->history.size() > kSamples) r->history.pop_front();
  }
  std::lock_guard lock(statMu_);
  std::erase_if(http_, [&](auto& e) { return now - e.second.lastMs > 20000; });
}

void Relay::loop() {
  util::setThreadName("relay");
  int64_t names = util::steadyMs();
  while (!stop_) {
    std::this_thread::sleep_for(std::chrono::milliseconds(250));
    try {
      const int64_t now = util::nowMs();
      std::vector<std::shared_ptr<Runtime>> list;
      {
        std::lock_guard lock(mu_);
        for (const auto& [id, r] : cameras_) list.push_back(r);
      }
      for (const auto& r : list)
        if (r->keys->tick(now)) newKeys(*r, false, "scheduled");
      if (util::steadyMs() - names > 5000) {
        names = util::steadyMs();
        const auto s = settings_.server();
        const auto [signing, server] = identity_.tick(now, s.signingHours, s.certificateDays, hostNames());
        if (signing) event("info", "", "New signing key " + identity_.signingKey()->serial.substr(0, 16) + " (scheduled)");
        if (server) {
          applyCertificate();
          event("info", "", "New server certificate");
        }
      }
      if (now - lastSampleMs_ >= kSampleMs) sample();
    } catch (const std::exception& e) {
      LOGE("relay", "{}", e.what());
    }
  }
}

}  // namespace relay
