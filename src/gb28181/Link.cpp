#include "gb28181/Link.h"

#include <algorithm>

#include "core/Digest.h"

namespace relay::gb {

using vss::xml::Node;

static constexpr int64_t kKeepaliveMs = 60000;
static constexpr size_t kMostStreams = 100;  // leaves ports for the cameras

Link::Link(SipEndpoint& sip, PortPool& ports, std::string bind, GbPlatform config, const Host& host, Event event)
    : sip_(sip), ports_(ports), bind_(std::move(bind)), config_(std::move(config)), host_(host), event_(std::move(event)) {}

void Link::start() {
  thread_ = std::thread([this] { run(); });
  worker_ = std::thread([this] { work(); });
}

void Link::stop() {
  if (stop_.exchange(true)) return;
  {
    std::lock_guard lock(jobMu_);
  }
  jobCv_.notify_all();
  if (worker_.joinable()) worker_.join();
  if (thread_.joinable()) thread_.join();
}

void Link::later(std::function<void()> job) {
  {
    std::lock_guard lock(jobMu_);
    if (jobs_.size() > 500) return;
    jobs_.push_back(std::move(job));
  }
  jobCv_.notify_one();
}

void Link::work() {
  util::setThreadName("gb-link");
  while (true) {
    std::function<void()> job;
    {
      std::unique_lock lock(jobMu_);
      jobCv_.wait(lock, [&] { return stop_ || !jobs_.empty(); });
      if (stop_) return;
      job = std::move(jobs_.front());
      jobs_.pop_front();
    }
    try {
      job();
    } catch (const std::exception& e) {
      LOGW("gb28181", "{}: {}", config_.name, e.what());
    }
  }
}

json Link::status() const {
  std::lock_guard lock(mu_);
  json streams = json::array();
  for (const auto& [id, s] : streams_)
    streams.push_back({{"id", id}, {"camera", s->camera}, {"remote", s->remote}, {"transport", s->tcp ? "tcp" : "udp"}, {"bytes", s->sender->bytes()}, {"since", s->sinceMs}});
  return {{"key", config_.key}, {"name", config_.name}, {"state", state_}, {"error", error_}, {"streams", streams}};
}

// ---------------------------------------------------------------- registration

bool Link::enroll(int expires, std::string* err) {
  SipPeer to;
  SipDialog d;
  {
    std::lock_guard lock(mu_);
    to = peer_;
    if (registration_.callId.empty()) registration_ = SipDialog(uri(config_.deviceId), uri(config_.deviceId), uri(config_.serverId));
    d = registration_;
  }
  std::string login;
  std::optional<SipMessage> a;
  for (int i = 0; i < 2; ++i) {
    auto m = d.request("REGISTER");
    m.set("Contact", sip_.contact(config_.deviceId, to.ip));
    m.set("Expires", std::to_string(expires));
    m.set("X-GB-Ver", "2.0");
    if (!login.empty()) m.set("Authorization", login);
    a = sip_.request(m, to, expires ? 5000 : 1500);
    if (!a || a->status != 401 || i) break;
    login = vss::Digest::answer(a->header("www-authenticate"), "REGISTER", m.uri, config_.user.empty() ? config_.deviceId : config_.user, config_.password);
    if (login.empty()) {
      *err = "The platform wants a login that is not supported";
      return false;
    }
  }
  std::lock_guard lock(mu_);
  registration_.sequence = d.sequence;
  if (!a) *err = "The platform does not answer";
  else if (a->status == 401 || a->status == 403) *err = "The platform refuses the id or the password";
  else if (a->status >= 300) *err = "The platform refuses: " + std::to_string(a->status) + " " + a->reason;
  else if (const int n = std::atoi(a->header("expires").c_str()); n >= 60) expires_ = std::min(n, expires);
  return a && a->status < 300;
}

void Link::run() {
  util::setThreadName("gb-link");
  int failures = 0;
  while (!stop_) {
    std::string err;
    std::vector<std::string> addresses;
    for (const auto& a : vss::net::resolve(config_.host))
      if (a.find(':') == a.npos) addresses.push_back(a);
    bool ok = !addresses.empty();
    if (!ok) err = "The address of the platform is not known";
    if (ok) {
      SipPeer to{addresses.front(), config_.port, false, {}};
      if (config_.tcp && !sip_.connect(to, 5000)) ok = false, err = "The platform cannot be reached";
      {
        std::lock_guard lock(mu_);
        addresses_ = addresses;
        peer_ = to;
        registration_ = {};
      }
      ok = ok && enroll(3600, &err);
    }
    if (ok) {
      failures = 0;
      event_("info", "Registered with the GB/T 28181 platform " + config_.name);
      int missed = 0;
      int64_t registered = util::steadyMs(), reported = registered - kKeepaliveMs - 1;  // some platforms wait for the first report
      {
        std::lock_guard lock(mu_);
        state_ = "registered";
        error_.clear();
      }
      while (!stop_ && ok) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        watch();
        const int64_t now = util::steadyMs();
        if (config_.tcp && peer_.connection.expired()) ok = false, err = "The connection to the platform was lost";
        if (now - reported > kKeepaliveMs) {
          reported = now;
          missed = say("<?xml version=\"1.0\" encoding=\"GB2312\"?>\r\n<Notify>\r\n" + element("CmdType", "Keepalive") + element("SN", std::to_string(nextNumber())) + element("DeviceID", config_.deviceId) + element("Status", "OK") + "</Notify>\r\n") ? 0 : missed + 1;
          if (missed >= 3) ok = false, err = "The platform does not answer any more";
        }
        if (now - registered > (expires_ - std::min(120, expires_ / 3)) * int64_t{1000}) {
          registered = now;
          ok = enroll(3600, &err);
        }
      }
      if (stop_) break;
    }
    std::vector<std::shared_ptr<Stream>> all;
    {
      std::lock_guard lock(mu_);
      if (error_ != err) event_("warn", "GB/T 28181 platform " + config_.name + ": " + err);
      state_ = "connecting";
      error_ = err;
      subscriptions_.clear();
      for (const auto& [id, s] : streams_) all.push_back(s);
      streams_.clear();
    }
    for (const auto& s : all) drop(s, false);
    ++failures;
    // A wrong password does not get better, and some platforms lock out who tries again and again.
    const int seconds = err.find("password") != err.npos ? 300 : std::min(5 * failures, 60);
    for (int i = 0; i < seconds * 10 && !stop_; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  // Goodbye
  std::vector<std::shared_ptr<Stream>> all;
  std::shared_ptr<Speech> speech;
  bool registered;
  {
    std::lock_guard lock(mu_);
    for (const auto& [id, s] : streams_) all.push_back(s);
    streams_.clear();
    speech.swap(speech_);
    registered = state_ == "registered";
  }
  for (const auto& s : all) drop(s, true);
  if (speech) endSpeech(speech, true);
  std::string err;
  if (registered) enroll(0, &err);
}

bool Link::say(const std::string& xml, int timeoutMs) {
  SipPeer to;
  {
    std::lock_guard lock(mu_);
    to = peer_;
  }
  SipDialog d(uri(config_.deviceId), uri(config_.serverId), uri(config_.serverId));
  auto m = d.request("MESSAGE");
  m.set("Content-Type", kXmlType);
  m.body = xml;
  const auto a = sip_.request(m, to, timeoutMs);
  return a && a->status < 300;
}

// ---------------------------------------------------------------- requests of the platform

bool Link::mine(const SipMessage& m, const SipPeer& from) const {
  std::lock_guard lock(mu_);
  if (std::find(addresses_.begin(), addresses_.end(), from.ip) == addresses_.end()) return false;
  const auto call = m.header("call-id");
  if (streams_.count(call) || (speech_ && speech_->dialog.callId == call)) return true;
  if (sipUser(m.header("from")) == config_.serverId) return true;
  // Some platforms call with the id of a user. It is ours if it is about one of our cameras.
  const auto to = sipUser(m.header("to")), target = sipUser("<" + m.uri + ">");
  return m.method != "REGISTER" && std::any_of(config_.channels.begin(), config_.channels.end(), [&](auto& c) { return c.id == to || c.id == target; });
}

std::string Link::cameraOf(const std::string& channel) const {
  for (const auto& c : config_.channels)
    if (c.id == channel) return c.camera;
  return {};
}

// Some platforms have no list of cameras and call the device. That is clear if there is only one.
std::string Link::cameraFor(const std::string& id) const {
  return id == config_.deviceId && config_.channels.size() == 1 ? config_.channels.front().camera : cameraOf(id);
}

std::optional<SipMessage> Link::handle(const SipMessage& m, const SipPeer& from) {
  if (m.method == "INVITE") return invited(m, from);
  if (m.method == "OPTIONS") return m.answer(200);
  const auto call = m.header("call-id");
  if (m.method == "ACK") {
    std::lock_guard lock(mu_);
    if (const auto it = streams_.find(call); it != streams_.end() && !it->second->sending.exchange(true)) {
      it->second->sender->startWorker();
      host_.hub.subscribe("live/" + it->second->camera, it->second->sender);
    }
    return std::nullopt;
  }
  if (m.method == "BYE" || m.method == "CANCEL") {
    std::shared_ptr<Speech> speech;
    {
      std::lock_guard lock(mu_);
      if (speech_ && speech_->dialog.callId == call) speech.swap(speech_);
    }
    const auto s = takeStream(call);
    if (!s && !speech) return m.answer(481);
    later([this, s, speech] {
      if (s) drop(s, false);
      if (speech) endSpeech(speech, false);
    });
    return m.answer(200);
  }
  if (m.method == "MESSAGE") {
    if (const auto x = readXml(m.body)) message(*x);
    return m.answer(200);
  }
  if (m.method == "SUBSCRIBE") {
    const auto x = readXml(m.body);
    const auto what = x ? x->path({"CmdType"}) : "";
    const auto header = m.header("expires");
    const int seconds = header.empty() ? 3600 : std::clamp(std::atoi(header.c_str()), 0, 86400);
    auto a = m.answer(200);
    a.set("Expires", std::to_string(seconds));
    a.set("Contact", sip_.contact(config_.deviceId, from.ip));
    if (what == "Catalog" || what == "Alarm") {
      std::lock_guard lock(mu_);
      if (seconds) {
        auto& s = subscriptions_[what];
        if (s.dialog.callId != call) s.dialog = SipDialog::of(m, a);
        s.peer = from;
        s.untilMs = util::steadyMs() + seconds * int64_t{1000};
      } else {
        subscriptions_.erase(what);
      }
    }
    if (x) {
      a.set("Content-Type", kXmlType);
      a.body = writeXml("Response", what, std::atoi(x->path({"SN"}).c_str()), x->path({"DeviceID"}), element("Result", what == "Catalog" || what == "Alarm" ? "OK" : "ERROR"));
    }
    return a;
  }
  return m.answer(405);
}

SipMessage Link::invited(const SipMessage& m, const SipPeer& from) {
  // The camera is in the first line, in To, or only in the subject.
  auto channel = sipUser("<" + m.uri + ">");
  if (cameraFor(channel).empty()) channel = sipUser(m.header("to"));
  if (cameraFor(channel).empty()) channel = m.header("subject").substr(0, m.header("subject").find(':'));
  const auto camera = cameraFor(channel);
  const auto info = camera.empty() ? std::nullopt : host_.info(camera);
  if (!info) return m.answer(404);
  if (!info->live) return m.answer(480);
  const auto want = Session::parse(m.body, false);
  if (!want || want->name == "Playback" || want->name == "Download") return m.answer(488);  // there are no recordings here
  {
    std::lock_guard lock(mu_);
    if (streams_.size() >= kMostStreams) return m.answer(486);
  }
  const auto way = !want->tcp() ? Way::Udp : want->setup == "active" ? Way::Listen : Way::Connect;
  auto media = std::make_unique<MediaPort>(ports_, bind_);
  if (want->address.empty() || !want->port || !media->open(way)) return m.answer(503);
  media->remote({want->address}, want->port);
  const auto own = sip_.address(from.ip), ssrc = want->ssrc.empty() ? std::string("0100000001") : want->ssrc;
  auto a = m.answer(200);
  a.set("Contact", sip_.contact(config_.deviceId, from.ip));
  a.set("Content-Type", kSdpType);
  a.body = "v=0\r\no=" + channel + " 0 0 IN IP4 " + own + "\r\ns=Play\r\nc=IN IP4 " + own + "\r\nt=0 0\r\nm=video " + std::to_string(media->port()) + (way == Way::Udp ? " RTP/AVP " : " TCP/RTP/AVP ") + std::to_string(want->payload) +
           "\r\na=sendonly\r\na=rtpmap:" + std::to_string(want->payload) + " PS/90000\r\n" + (way == Way::Udp ? "" : std::string("a=setup:") + (way == Way::Listen ? "passive" : "active") + "\r\na=connection:new\r\n") + "y=" + ssrc + "\r\n";
  auto s = std::make_shared<Stream>(host_.hub);
  s->camera = camera;
  s->channel = channel;
  s->remote = want->address;
  s->tcp = way != Way::Udp;
  s->dialog = SipDialog::of(m, a);
  s->peer = from;
  s->sinceMs = util::nowMs();
  s->acceptedMs = util::steadyMs();
  s->sender = std::make_shared<PackSender>(std::move(media), static_cast<uint32_t>(std::strtoul(ssrc.c_str(), nullptr, 10)), want->payload);
  LOGI("gb28181", "{}: {} goes to {}:{} over {}", config_.name, camera, want->address, want->port, s->tcp ? "TCP" : "UDP");
  std::lock_guard lock(mu_);
  streams_[s->dialog.callId] = std::move(s);
  return a;
}

std::shared_ptr<Link::Stream> Link::takeStream(const std::string& callId) {
  std::lock_guard lock(mu_);
  const auto it = streams_.find(callId);
  if (it == streams_.end()) return nullptr;
  auto s = it->second;
  streams_.erase(it);
  return s;
}

void Link::drop(const std::shared_ptr<Stream>& s, bool bye) {
  s->end();
  if (bye) sip_.request(s->dialog.request("BYE"), s->peer, 2000);
}

void Link::message(const Node& x) {
  const auto command = x.path({"CmdType"}), id = x.path({"DeviceID"});
  const int number = std::atoi(x.path({"SN"}).c_str());
  if (x.name == "Query") {
    if (command == "Catalog") later([this, number] { sendCatalog(number); });
    else if (command == "PresetQuery") later([this, number, id] { sendPresets(number, id); });
    else if (command == "DeviceInfo")
      later([this, number, id] {
        const auto camera = cameraOf(id);
        const auto info = camera.empty() ? std::nullopt : host_.info(camera);
        say(writeXml("Response", "DeviceInfo", number, id, element("DeviceName", info ? info->name : "Camera Relayer") + element("Result", "OK") + element("Manufacturer", "Camera Relayer") + element("Model", "Relay") + element("Firmware", kVersion) +
                                                                element("Channel", std::to_string(config_.channels.size()))));
      });
    else if (command == "DeviceStatus")
      later([this, number, id] {
        const auto camera = cameraOf(id);
        const auto info = camera.empty() ? std::nullopt : host_.info(camera);
        const bool on = camera.empty() || (info && info->live);
        say(writeXml("Response", "DeviceStatus", number, id, element("Result", "OK") + element("Online", on ? "ONLINE" : "OFFLINE") + element("Status", on ? "OK" : "ERROR") + element("DeviceTime", localTime(util::nowMs())) + element("Encode", on ? "ON" : "OFF") + element("Record", "OFF")));
      });
    else if (command == "RecordInfo")
      later([this, number, id] { say(writeXml("Response", "RecordInfo", number, id, element("Name", id) + element("SumNum", "0") + "<RecordList Num=\"0\">\r\n</RecordList>\r\n")); });
    else if (command == "ConfigDownload")
      later([this, number, id] {
        say(writeXml("Response", "ConfigDownload", number, id, element("Result", "OK") + "<BasicParam>\r\n" + element("Name", "Camera Relayer") + element("Expiration", "3600") + element("HeartBeatInterval", "60") + element("HeartBeatCount", "3") + "</BasicParam>\r\n"));
      });
  } else if (x.name == "Control" && command == "DeviceControl") {
    if (const auto code = x.path({"PTZCmd"}); !code.empty()) later([this, id, code] { move(id, code); });
  } else if (x.name == "Notify" && command == "Broadcast") {
    const auto source = x.path({"SourceID"}), target = x.path({"TargetID"});
    const auto camera = cameraFor(target);
    const auto control = camera.empty() || !config_.control || !host_.info(camera) ? nullptr : host_.control(camera);
    const bool can = control && control->status().value("talk", false);
    later([this, number, source, target, can] {
      say(writeXml("Response", "Broadcast", number, target, element("Result", can ? "OK" : "ERROR")));
      if (can) speech(source, target);
    });
  }
}

// ---------------------------------------------------------------- answers

std::string Link::item(const GbPlatform::Channel& c, bool withStatus) const {
  const auto info = host_.info(c.camera);
  std::string out = "<Item>\r\n" + element("DeviceID", c.id);
  if (!withStatus) return out + element("Event", info && info->live ? "ON" : "OFF") + "</Item>\r\n";
  const auto control = info && config_.control ? host_.control(c.camera) : nullptr;
  const bool moves = control && !control->status()["ptz"].is_null();
  return out + element("Name", info ? info->name : c.camera) + element("Manufacturer", "Camera Relayer") + element("Model", "Relay") + element("Owner", "Owner") + element("CivilCode", config_.deviceId.substr(0, 6)) + element("Address", "Address") + element("Parental", "0") +
         element("ParentID", config_.deviceId) + element("SafetyWay", "0") + element("RegisterWay", "1") + element("Secrecy", "0") + element("Status", info && info->live ? "ON" : "OFF") + "<Info>\r\n" + element("PTZType", moves ? "1" : "3") + "</Info>\r\n</Item>\r\n";
}

void Link::sendCatalog(int number) {
  const auto total = std::to_string(config_.channels.size());
  if (config_.channels.empty()) say(writeXml("Response", "Catalog", number, config_.deviceId, element("SumNum", "0") + "<DeviceList Num=\"0\">\r\n</DeviceList>\r\n"));
  // One camera in each message: larger ones do not get through every network over UDP.
  for (const auto& c : config_.channels)
    if (stop_ || !say(writeXml("Response", "Catalog", number, config_.deviceId, element("SumNum", total) + "<DeviceList Num=\"1\">\r\n" + item(c, true) + "</DeviceList>\r\n"))) return;
}

// Positions have numbers from 1 to 255 there. Most cameras use such numbers as well.
std::vector<std::pair<int, json>> Link::numbered(const json& presets) {
  std::vector<std::pair<int, json>> out;
  if (!presets.is_array()) return out;
  std::set<int> used;
  const auto own = [](const json& p) {
    const auto t = p.value("token", "");
    const int n = !t.empty() && t.size() < 4 && t.find_first_not_of("0123456789") == t.npos ? std::atoi(t.c_str()) : 0;
    return n <= 255 ? n : 0;
  };
  for (const auto& p : presets)
    if (const int n = own(p)) used.insert(n), out.emplace_back(n, p);
  for (const auto& p : presets)
    if (!own(p))
      for (int n = 1; n <= 255; ++n)
        if (used.insert(n).second) {
          out.emplace_back(n, p);
          break;
        }
  return out;
}

void Link::sendPresets(int number, const std::string& channel) {
  const auto camera = cameraFor(channel);
  const auto control = camera.empty() || !config_.control || !host_.info(camera) ? nullptr : host_.control(camera);
  const auto ptz = control ? control->status()["ptz"] : json();
  std::string items;
  const auto list = numbered(ptz.is_object() ? ptz["presets"] : json());
  for (const auto& [n, p] : list) items += "<Item>\r\n" + element("PresetID", std::to_string(n)) + element("PresetName", p.value("name", "")) + "</Item>\r\n";
  const auto count = std::to_string(list.size());
  say(writeXml("Response", "PresetQuery", number, channel, element("Result", "OK") + element("SumNum", count) + "<PresetList Num=\"" + count + "\">\r\n" + items + "</PresetList>\r\n"));
}

void Link::move(const std::string& channel, const std::string& code) {
  const auto camera = cameraFor(channel);
  const auto o = readPtz(code);
  if (camera.empty() || !o || !config_.control || !host_.info(camera)) return;
  const auto control = host_.control(camera);
  if (!control) return;
  using Kind = PtzOrder::Kind;
  if (o->kind == Kind::Other) return;
  if (o->kind == Kind::Move) {
    if (o->x == 0 && o->y == 0 && o->zoom == 0) return control->command({{"action", "stop"}});
    // The platform sends one message to begin and one to end. If that gets lost it ends after a while.
    return control->command({{"action", "move"}, {"x", o->x}, {"y", o->y}, {"zoom", o->zoom}, {"seconds", 30}});
  }
  std::string token;
  for (const auto& [n, p] : numbered(control->status()["ptz"].is_object() ? control->status()["ptz"]["presets"] : json()))
    if (n == o->preset) token = p.value("token", "");
  if (o->kind == Kind::Save) {
    json c = {{"action", "save"}, {"name", "Position " + std::to_string(o->preset)}};
    if (!token.empty()) c["preset"] = token;
    return control->command(c);
  }
  if (!token.empty()) control->command({{"action", o->kind == Kind::Goto ? "goto" : "delete"}, {"preset", token}});
}

// ---------------------------------------------------------------- what the cameras do

void Link::watch() {
  std::vector<std::shared_ptr<Stream>> over;
  std::shared_ptr<Speech> quiet;
  {
    std::lock_guard lock(mu_);
    const int64_t now = util::steadyMs();
    for (auto it = streams_.begin(); it != streams_.end();) {
      const auto& s = it->second;
      // Not confirmed, the platform is gone, or the camera was encrypted or removed meanwhile.
      if ((!s->sending && now - s->acceptedMs > 10000) || s->sender->failed() || !host_.info(s->camera)) {
        over.push_back(s);
        it = streams_.erase(it);
      } else {
        ++it;
      }
    }
    std::erase_if(subscriptions_, [&](auto& s) { return now > s.second.untilMs; });
    if (speech_ && now - std::max(speech_->media->heardMs(), int64_t{0}) > 6000 && speech_->media->heardMs()) quiet.swap(speech_);
  }
  if (!over.empty())
    later([this, over] {
      for (const auto& s : over) drop(s, true);
    });
  if (quiet) later([this, quiet] { endSpeech(quiet, true); });

  const auto notify = [this](const std::string& what, const std::string& xml) {
    SipMessage m;
    SipPeer to;
    {
      std::lock_guard lock(mu_);
      const auto s = subscriptions_.find(what);
      if (s == subscriptions_.end()) return false;
      m = s->second.dialog.request("NOTIFY");
      to = s->second.peer;
    }
    m.set("Event", what == "Catalog" ? "Catalog" : "presence");
    m.set("Subscription-State", "active");
    m.set("Contact", sip_.contact(config_.deviceId, to.ip));
    m.set("Content-Type", kXmlType);
    m.body = xml;
    sip_.request(m, to, 3000);
    return true;
  };
  for (const auto& c : config_.channels) {
    const auto info = host_.info(c.camera);
    const bool live = info && info->live;
    if (const auto before = live_.find(c.camera); before == live_.end() || before->second != live) {
      const bool first = before == live_.end();
      live_[c.camera] = live;
      if (!first)
        later([this, notify, c] { notify("Catalog", writeXml("Notify", "Catalog", nextNumber(), config_.deviceId, element("SumNum", "1") + "<DeviceList Num=\"1\">\r\n" + item(c, false) + "</DeviceList>\r\n")); });
    }
    const auto control = info && config_.events ? host_.control(c.camera) : nullptr;
    if (!control) continue;
    const auto known = seen_.find(c.camera);
    const auto last = control->status().value("last_event", uint64_t{0});
    if (known == seen_.end() || last < known->second) {  // only what happens from now on
      seen_[c.camera] = last;
      continue;
    }
    if (last == known->second) continue;
    for (const auto& e : control->events(known->second, 0)) {
      if (e.state && !e.active) continue;  // GB/T 28181 only knows beginnings
      const auto [method, type] = alarmOf(e);
      const auto inner = element("AlarmPriority", "4") + element("AlarmMethod", std::to_string(method)) + element("AlarmTime", localTime(e.ms)) + element("AlarmDescription", e.text) + "<Info>\r\n" + (type ? element("AlarmType", std::to_string(type)) : "") + "</Info>\r\n";
      later([this, notify, xml = writeXml("Notify", "Alarm", nextNumber(), c.id, inner)] {
        if (!notify("Alarm", xml)) say(xml);
      });
    }
    known->second = last;
  }
}

// ---------------------------------------------------------------- speaking

void Link::speech(const std::string& source, const std::string& channel) {
  const auto camera = cameraFor(channel);
  SipPeer to;
  {
    std::lock_guard lock(mu_);
    if (speech_) return;
    to = peer_;
  }
  const auto own = sip_.address(to.ip);
  auto s = std::make_shared<Speech>();
  s->camera = camera;
  s->peer = to;
  s->media = std::make_shared<MediaPort>(ports_, bind_);
  if (!s->media->open(Way::Udp)) return;
  const auto user = isGbId(source) ? source : config_.serverId;
  s->dialog = SipDialog(uri(channel), uri(user), "sip:" + user + "@" + to.ip + ":" + std::to_string(to.port));
  const std::string ssrc = "0100000009";
  auto m = s->dialog.request("INVITE");
  m.set("Contact", sip_.contact(channel, to.ip));
  m.set("Subject", user + ":" + ssrc + "," + channel + ":0");
  m.set("Content-Type", kSdpType);
  m.body = "v=0\r\no=" + channel + " 0 0 IN IP4 " + own + "\r\ns=Play\r\nc=IN IP4 " + own + "\r\nt=0 0\r\nm=audio " + std::to_string(s->media->port()) + " RTP/AVP 8\r\na=recvonly\r\na=rtpmap:8 PCMA/8000\r\ny=" + ssrc + "\r\nf=v/////a/1/8/1\r\n";
  const auto a = sip_.request(m, to, 8000);
  if (!a || a->status >= 300) throw std::invalid_argument("the platform does not send its sound");
  s->dialog.learn(*a);
  sip_.acknowledge(s->dialog, to);
  const auto remote = Session::parse(a->body, true);
  try {
    if (!remote || remote->codec != "PCMA") throw std::invalid_argument("the platform sends its sound in a format that is not supported");
    s->session = host_.speak(camera, config_.name);
    s->voice = host_.voice(camera);
  } catch (const std::invalid_argument&) {
    sip_.request(s->dialog.request("BYE"), to, 2000);
    throw;
  }
  s->media->remote({remote->address, to.ip}, remote->port);
  s->media->receive([voice = s->voice, session = s->session](const uint8_t* d, size_t n, bool) {
    if (voice && (d[1] & 0x7F) == 8 && n > 12) voice->sound(session, AV_CODEC_ID_PCM_ALAW, 8000, 1, d + 12, n - 12);
  });
  std::lock_guard lock(mu_);
  speech_ = std::move(s);
}

void Link::endSpeech(std::shared_ptr<Speech> s, bool bye) {
  if (s->voice) s->voice->end(s->session);
  s->media->close();
  if (bye) sip_.request(s->dialog.request("BYE"), s->peer, 2000);
}

}  // namespace relay::gb
