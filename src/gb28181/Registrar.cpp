#include "gb28181/Registrar.h"

#include <algorithm>

#include "core/Digest.h"
#include "relay/Settings.h"
#include "security/Vault.h"

namespace relay::gb {

using onvif::bad;
using vss::xml::Node;

static constexpr int64_t kNonceMs = 300000;
static constexpr int64_t kQuietMs = 200000;  // devices report every 60 s: after three times they are gone
static constexpr int64_t kForgetMs = 30 * int64_t{86400000};
static constexpr size_t kMostDevices = 3000, kMostChannels = 5000;

Registrar::Registrar(SipEndpoint& sip, std::string id, std::string password, fs::path file, Event event)
    : sip_(sip), id_(std::move(id)), password_(std::move(password)), file_(std::move(file)), event_(std::move(event)) {
  load();
}

void Registrar::start() {
  for (int i = 0; i < 4; ++i) threads_.emplace_back([this] { work(); });
  threads_.emplace_back([this] {
    util::setThreadName("gb-watch");
    while (!stop_) {
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
      tick();
    }
  });
  std::lock_guard lock(mu_);
  for (const auto& [id, d] : devices_)
    if (d.online) later([this, id = id] { askAll(id); });
}

void Registrar::stop() {
  if (stop_.exchange(true)) return;
  news_.notify_all();
  {
    std::lock_guard lock(jobMu_);
  }
  jobCv_.notify_all();
  for (auto& t : threads_) t.join();
}

void Registrar::later(std::function<void()> job) {
  {
    std::lock_guard lock(jobMu_);
    if (jobs_.size() > 5000) return;
    jobs_.push_back(std::move(job));
  }
  jobCv_.notify_one();
}

void Registrar::work() {
  util::setThreadName("gb-ask");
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
      LOGD("gb28181", "{}", e.what());
    }
  }
}

void Registrar::tick() {
  const int64_t now = util::nowMs();
  std::vector<std::string> gone;
  {
    std::lock_guard lock(mu_);
    bool changed = false;
    for (auto& [id, d] : devices_) {
      if (d.online && (now - d.heardMs > kQuietMs || now > d.untilMs + 30000 || (d.peer.tcp && d.peer.connection.expired()))) {
        d.online = false;
        changed = true;
        gone.push_back((d.name.empty() ? id : d.name + " (" + id + ")"));
      }
      // The rest of a list may have been lost. Simple cameras do not even answer: they have only themselves.
      if (const auto c = collections_.find(id); c != collections_.end() && now - c->second.atMs > (c->second.silent() ? 8000 : 4000)) {
        if (!c->second.silent() || (d.channels.empty() && isCamera(id))) finish(c->second, d);
        collections_.erase(c);
      }
    }
    // What has not been heard of for a month is not listed any more.
    changed |= std::erase_if(devices_, [&](auto& d) { return !d.second.online && now - d.second.heardMs > kForgetMs; }) > 0;
    if (changed) save();
    std::erase_if(calls_, [](auto& c) { return c.second.expired(); });
    std::erase_if(failures_, [&](auto& f) { return now - f.second.second > 60000; });
  }
  for (const auto& g : gone) event_("warn", "GB/T 28181 device " + g + " is not reachable any more");
}

// ---------------------------------------------------------------- memory

void Registrar::load() {
  const auto text = util::readFile(file_);
  const auto j = text ? json::parse(*text, nullptr, false) : json();
  if (!j.is_array()) return;
  for (const auto& x : j) try {
      Device d;
      d.id = x.value("id", "");
      if (!isGbId(d.id)) continue;
      d.name = x.value("name", "");
      d.manufacturer = x.value("manufacturer", "");
      d.model = x.value("model", "");
      d.peer = {x.value("ip", ""), x.value("port", 0), false, {}};
      d.sinceMs = x.value("since", int64_t{0});
      d.untilMs = x.value("until", int64_t{0});
      d.heardMs = x.value("heard", int64_t{0});
      // Over UDP it does not notice that the relay was away.
      d.online = x.value("online", false) && util::nowMs() < d.untilMs && util::nowMs() - d.heardMs < kQuietMs;
      for (const auto& c : x.value("cameras", json::array()))
        d.channels.push_back({c.value("id", ""), c.value("name", ""), c.value("manufacturer", ""), c.value("model", ""), c.value("online", true), c.value("ptz", 0)});
      devices_[d.id] = std::move(d);
    } catch (const json::exception&) {
      continue;
    }
}

void Registrar::save() {
  json out = json::array();
  for (const auto& [id, d] : devices_) {
    json cams = json::array();
    for (const auto& c : d.channels) cams.push_back({{"id", c.id}, {"name", c.name}, {"manufacturer", c.manufacturer}, {"model", c.model}, {"online", c.online}, {"ptz", c.ptzType}});
    out.push_back({{"id", id}, {"name", d.name}, {"manufacturer", d.manufacturer}, {"model", d.model}, {"ip", d.peer.ip}, {"port", d.peer.port}, {"since", d.sinceMs}, {"until", d.untilMs},
                   {"heard", d.heardMs}, {"online", d.online && !d.peer.tcp}, {"cameras", cams}});
  }
  if (!writePrivateFile(file_, out.dump(1, ' ', false, json::error_handler_t::replace))) LOGW("gb28181", "cannot write {}", file_.string());
}

json Registrar::list() const {
  json out = json::array();
  std::lock_guard lock(mu_);
  for (const auto& [id, d] : devices_) {
    json cams = json::array();
    for (const auto& c : d.channels) cams.push_back({{"id", c.id}, {"name", c.name}, {"model", c.model}, {"online", c.online && d.online}, {"movable", c.movable()}});
    out.push_back({{"id", id}, {"name", d.name}, {"manufacturer", d.manufacturer}, {"model", d.model}, {"address", d.peer.ip + ":" + std::to_string(d.peer.port)},
                   {"transport", d.peer.tcp ? "tcp" : "udp"}, {"online", d.online}, {"since", d.sinceMs}, {"cameras", cams}});
  }
  return out;
}

std::optional<Device> Registrar::device(const std::string& id) const {
  std::lock_guard lock(mu_);
  const auto it = devices_.find(id);
  return it == devices_.end() ? std::nullopt : std::optional(it->second);
}

std::string Registrar::newSsrc() {
  std::lock_guard lock(mu_);
  ssrc_ = ssrc_ % 9999 + 1;
  return "0" + id_.substr(3, 5) + std::format("{:04}", ssrc_);
}

// ---------------------------------------------------------------- requests of the devices

std::string Registrar::nonce(int64_t ms, const std::string& ip) const {
  const auto time = std::format("{:x}", ms);
  return time + "-" + crypto::hex(crypto::hmacSha256(secret_, time + "|" + ip)).substr(0, 32);
}

SipMessage Registrar::registered(const SipMessage& m, const SipPeer& from) {
  const auto id = sipUser(m.header("from"));
  if (!isGbId(id)) return m.answer(403);
  const int64_t now = util::nowMs();
  {
    std::lock_guard lock(mu_);
    if (const auto f = failures_.find(from.ip); f != failures_.end() && f->second.first >= 20) return m.answer(403);
  }
  const auto login = vss::Digest::parse(m.header("authorization"));
  const bool ours = login && nonce(std::strtoll(login->nonce.c_str(), nullptr, 16), from.ip) == login->nonce;
  const bool fresh = ours && now - std::strtoll(login->nonce.c_str(), nullptr, 16) < kNonceMs;
  if (!fresh || !login->matches("REGISTER", password_)) {
    if (fresh) {
      LOGW("gb28181", "{} from {}: wrong password", id, from.ip);
      std::lock_guard lock(mu_);
      auto& f = failures_[from.ip];
      ++f.first;
      f.second = now;
    }
    auto a = m.answer(401);
    a.set("WWW-Authenticate", "Digest realm=\"" + domain() + "\", nonce=\"" + nonce(now, from.ip) + "\", algorithm=MD5");
    return a;
  }

  auto expires = m.header("expires");
  if (expires.empty()) expires = sipParameter(m.header("contact"), "expires");
  int seconds = expires.empty() ? 3600 : std::atoi(expires.c_str());
  auto a = m.answer(200);
  a.set("Date", localTime(now) + std::format(".{:03}", now % 1000));  // cameras set their clock by it
  a.set("Contact", m.header("contact"));
  if (seconds) seconds = std::clamp(seconds, 60, 86400);
  a.set("Expires", std::to_string(seconds));

  std::string event;
  bool ask = false;
  {
    std::lock_guard lock(mu_);
    const auto it = devices_.find(id);
    if (!seconds) {
      if (it != devices_.end() && it->second.online) {
        it->second.online = false;
        event = "GB/T 28181 device " + id + " has signed off";
        save();
      }
    } else {
      if (it == devices_.end() && devices_.size() >= kMostDevices) return m.answer(503);
      auto& d = devices_[id];
      ask = !d.online || d.peer.ip != from.ip || d.channels.empty();
      if (ask) {
        d.sinceMs = now;
        event = "GB/T 28181 device " + id + " has registered from " + from.ip;
      }
      d.id = id;
      d.peer = from;
      d.online = true;
      d.heardMs = now;
      d.untilMs = now + seconds * int64_t{1000};
      save();
    }
  }
  news_.notify_all();
  if (!event.empty()) event_("info", event);
  if (ask) later([this, id] { askAll(id); });
  return a;
}

std::optional<SipMessage> Registrar::handle(const SipMessage& m, const SipPeer& from) {
  if (m.method == "REGISTER") return registered(m, from);
  if (m.method == "OPTIONS") return m.answer(200);
  const auto id = sipUser(m.header("from"));
  std::string device;
  {
    std::lock_guard lock(mu_);
    if (m.method == "BYE" || m.method == "CANCEL" || m.method == "ACK") {
      const auto c = calls_.find(m.header("call-id"));
      const auto call = c == calls_.end() ? nullptr : c->second.lock();
      if (!call || call->peer.ip != from.ip) return m.answer(481);
      if (m.method != "ACK") call->ended = true;
      return m.answer(200);
    }
    // Only what has registered, from where it has. A recorder also speaks for its cameras.
    for (auto& [name, d] : devices_)
      if (d.online && d.peer.ip == from.ip && (name == id || std::any_of(d.channels.begin(), d.channels.end(), [&](auto& c) { return c.id == id; }))) {
        device = name;
        d.heardMs = util::nowMs();
        // A router may have given it another port.
        if (name == id && d.peer.tcp == from.tcp) d.peer = from;
      }
  }
  if (device.empty()) return m.answer(m.method == "MESSAGE" || m.method == "NOTIFY" ? 403 : 404);  // then it registers again
  if (m.method == "MESSAGE" || m.method == "NOTIFY") {
    if (const auto x = readXml(m.body)) message(*x, device);
    return m.answer(200);
  }
  if (m.method == "INVITE") {  // wants the sound that was announced to it
    std::lock_guard lock(mu_);
    const auto s = speakers_.find(device);
    if (s == speakers_.end()) return m.answer(488);
    s->second.set_value({m, from});
    speakers_.erase(s);
    return std::nullopt;
  }
  return m.answer(405);
}

void Registrar::message(const Node& x, const std::string& device) {
  const auto command = x.path({"CmdType"});
  if (command == "Catalog") return catalog(x, device);
  if (command == "Alarm" && x.name == "Notify") return alarm(x, device);
  if (command == "DeviceInfo" && x.name == "Response") {
    std::lock_guard lock(mu_);
    auto& d = devices_[device];
    if (x.path({"DeviceID"}) != device && !x.path({"DeviceID"}).empty()) return;
    d.name = util::plainText(x.path({"DeviceName"}));
    d.manufacturer = util::plainText(x.path({"Manufacturer"}));
    d.model = util::plainText(x.path({"Model"}));
    save();
  } else if (command == "PresetQuery") {
    const int number = std::atoi(x.path({"SN"}).c_str());
    std::lock_guard lock(mu_);
    const auto it = presets_.find(number);
    if (it == presets_.end()) return;
    for (const Node* i : x.findAll("Item")) {
      const int n = std::atoi(i->path({"PresetID"}).c_str());
      if (n >= 1 && n <= 255 && it->second.size() < 255) it->second.emplace_back(n, util::plainText(i->path({"PresetName"}), 64));
    }
    const auto total = x.path({"SumNum"});
    presetTotals_[number] = total.empty() ? it->second.size() : static_cast<size_t>(std::max(0, std::atoi(total.c_str())));
    news_.notify_all();
  } else if (command == "MediaStatus") {
    std::lock_guard lock(mu_);  // the end of a recording; for a live picture something went wrong
    for (auto& [id, c] : calls_)
      if (const auto call = c.lock(); call && call->device == device && call->dialog.remote.find(x.path({"DeviceID"})) != std::string::npos) call->ended = true;
  }
}

void Registrar::catalog(const Node& x, const std::string& device) {
  std::lock_guard lock(mu_);
  if (x.name == "Notify") {  // something has changed: ask again
    later([this, device] { askAll(device); });
    return;
  }
  auto& c = collections_[device];
  const int number = std::atoi(x.path({"SN"}).c_str());
  if (c.number != number) c = {number, 0, {}, 0};
  c.total = static_cast<size_t>(std::max(0, std::atoi(x.path({"SumNum"}).c_str())));
  c.atMs = util::nowMs();
  for (const Node* i : x.findAll("Item")) {
    Channel ch;
    ch.id = i->path({"DeviceID"});
    ch.name = util::plainText(i->path({"Name"}));
    ch.manufacturer = util::plainText(i->path({"Manufacturer"}), 60);
    ch.model = util::plainText(i->path({"Model"}), 60);
    const auto status = util::toLower(i->path({"Status"}));
    ch.online = status != "off" && status != "offline" && status != "vlost" && status != "defect";
    if (const Node* t = i->find("PTZType")) ch.ptzType = std::atoi(t->text.c_str());
    if (c.channels.size() < kMostChannels) c.channels.push_back(std::move(ch));
  }
  if (c.channels.size() < c.total) return;
  finish(c, devices_[device]);
  collections_.erase(device);
}

void Registrar::finish(Collection& c, Device& d) {
  std::vector<Channel> cameras;
  std::set<std::string> seen;
  for (auto& ch : c.channels)
    if (isGbId(ch.id) && isCamera(ch.id) && (ch.id != d.id || c.channels.size() == 1) && seen.insert(ch.id).second) cameras.push_back(std::move(ch));
  if (cameras.empty()) cameras.push_back({d.id, d.name, d.manufacturer, d.model});  // a camera that does not say that it is one
  d.channels = std::move(cameras);
  save();
  news_.notify_all();
}

void Registrar::alarm(const Node& x, const std::string& device) {
  const auto about = x.path({"DeviceID"});
  auto e = eventOf(x);
  std::vector<Alarm> to;
  {
    std::lock_guard lock(mu_);
    // Devices repeat an alarm as long as its cause lasts.
    if (lastAlarm_.size() > 5000) lastAlarm_.clear();
    auto& last = lastAlarm_[device + about + e.topic];
    if (e.ms - std::exchange(last, e.ms) < 5000) return;
    const auto& known = devices_[device].channels;
    const bool one = std::any_of(known.begin(), known.end(), [&](auto& c) { return c.id == about; });
    for (const auto& [id, l] : listeners_)
      if (l.device == device && (!one || l.channel == about)) to.push_back(l.fn);
  }
  later([this, device, about, number = std::atoi(x.path({"SN"}).c_str())] { tell(device, writeXml("Response", "Alarm", number, about, element("Result", "OK"))); });
  if (!to.empty())
    later([to, e] {
      for (const auto& fn : to) fn(e);
    });
}

int Registrar::listen(const std::string& device, const std::string& channel, Alarm fn) {
  std::lock_guard lock(mu_);
  listeners_[nextListener_] = {device, channel, std::move(fn)};
  return nextListener_++;
}

void Registrar::unlisten(int id) {
  std::lock_guard lock(mu_);
  listeners_.erase(id);
}

// ---------------------------------------------------------------- our requests

SipMessage Registrar::newRequest(const std::string& method, const std::string& device, const std::string& body) {
  SipDialog d("sip:" + id_ + "@" + domain(), "sip:" + device + "@" + domain(), "sip:" + device + "@" + domain());
  auto m = d.request(method);
  m.set("Content-Type", kXmlType);
  m.body = body;
  return m;
}

void Registrar::tell(const std::string& device, const std::string& xml) {
  const auto d = this->device(device);
  if (!d || !d->online) bad("The camera is not registered with the relay");
  const auto a = sip_.request(newRequest("MESSAGE", device, xml), d->peer, 5000);
  if (!a) bad("The camera does not answer");
  if (a->status >= 300) bad("The camera refuses: " + std::to_string(a->status) + " " + a->reason);
}

void Registrar::control(const std::string& device, const std::string& channel, const std::string& inner) {
  tell(device, writeXml("Control", "DeviceControl", nextNumber(), channel, inner + "<Info>\r\n<ControlPriority>5</ControlPriority>\r\n</Info>\r\n"));
}

void Registrar::askAll(const std::string& device) {
  if (const auto d = this->device(device); !d || !d->online) return;
  // Not every device knows every question.
  const auto ask = [&](const std::string& what, int number) {
    try {
      tell(device, writeXml("Query", what, number, device));
      return true;
    } catch (const std::invalid_argument& e) {
      LOGD("gb28181", "{}, {}: {}", device, what, e.what());
      return false;
    }
  };
  ask("DeviceInfo", nextNumber());
  const int number = nextNumber();
  {
    std::lock_guard lock(mu_);
    collections_[device] = {number, 0, {}, util::nowMs()};
  }
  if (!ask("Catalog", number)) {
    std::lock_guard lock(mu_);
    if (const auto c = collections_.find(device); c != collections_.end() && c->second.number == number && c->second.silent()) c->second.atMs = 0;
  }
  // Alarms: some devices only send them to whoever has subscribed.
  const auto d = this->device(device);
  if (!d) return;
  auto m = newRequest("SUBSCRIBE", device, writeXml("Query", "Alarm", nextNumber(), device, element("StartAlarmPriority", "0") + element("EndAlarmPriority", "0") + element("AlarmMethod", "0")));
  m.set("Event", "presence");
  m.set("Expires", "86400");
  m.set("Contact", sip_.contact(id_, d->peer.ip));
  sip_.request(m, d->peer, 3000);
}

void Registrar::refresh() {
  std::vector<std::string> ids;
  {
    std::lock_guard lock(mu_);
    for (const auto& [id, d] : devices_)
      if (d.online) ids.push_back(id);
  }
  for (const auto& id : ids) later([this, id] { askAll(id); });
  std::unique_lock lock(mu_);
  news_.wait_for(lock, std::chrono::milliseconds(ids.empty() ? 0 : 1500));
}

std::vector<std::pair<int, std::string>> Registrar::presets(const std::string& device, const std::string& channel) {
  const int number = nextNumber();
  {
    std::lock_guard lock(mu_);
    presets_[number];
  }
  const auto forget = [&] {
    const auto out = std::move(presets_[number]);
    presets_.erase(number);
    presetTotals_.erase(number);
    return out;
  };
  try {
    tell(device, writeXml("Query", "PresetQuery", number, channel));
  } catch (const std::invalid_argument&) {
    std::lock_guard lock(mu_);
    forget();
    throw;
  }
  std::unique_lock lock(mu_);
  news_.wait_for(lock, std::chrono::milliseconds(3000), [&] { return stop_ || (presetTotals_.count(number) && presets_[number].size() >= presetTotals_[number]); });
  return forget();
}

std::shared_ptr<Call> Registrar::invite(const std::string& device, const std::string& channel, const std::string& sdp, const std::string& ssrc, SipMessage* answer, const std::atomic<bool>* cancel) {
  const auto d = this->device(device);
  if (!d || !d->online) bad("The camera is not registered with the relay");
  auto call = std::make_shared<Call>();
  call->peer = d->peer;
  call->device = device;
  call->dialog = SipDialog("sip:" + id_ + "@" + domain(), "sip:" + channel + "@" + domain(), "sip:" + channel + "@" + d->peer.ip + ":" + std::to_string(d->peer.port));
  auto m = call->dialog.request("INVITE");
  m.set("Contact", sip_.contact(id_, d->peer.ip));
  m.set("Subject", channel + ":" + ssrc + "," + id_ + ":0");
  m.set("Content-Type", kSdpType);
  m.body = sdp;
  {
    std::lock_guard lock(mu_);
    calls_[call->dialog.callId] = call;
  }
  const auto a = sip_.request(m, d->peer, 12000, cancel);
  if (!a) bad("The camera does not answer");
  if (a->status >= 300) bad(a->status == 486 ? "The camera is busy" : a->status == 404 || a->status == 480 ? "The recorder cannot reach this camera" : "The camera refuses: " + std::to_string(a->status) + " " + a->reason);
  call->dialog.learn(*a);
  sip_.acknowledge(call->dialog, call->peer);
  *answer = *a;
  return call;
}

void Registrar::hangUp(Call& call) {
  if (!call.ended.exchange(true)) sip_.request(call.dialog.request("BYE"), call.peer, 2000);
}

std::pair<SipMessage, SipPeer> Registrar::broadcast(const std::string& device, const std::string& channel) {
  std::future<std::pair<SipMessage, SipPeer>> invited;
  {
    std::lock_guard lock(mu_);
    if (speakers_.count(device)) bad("Somebody is about to speak through this device already");
    invited = speakers_[device].get_future();
  }
  std::string err;
  try {
    // This one names the camera in another way than all others.
    tell(device, "<?xml version=\"1.0\" encoding=\"GB2312\"?>\r\n<Notify>\r\n" + element("CmdType", "Broadcast") + element("SN", std::to_string(nextNumber())) + element("SourceID", id_) + element("TargetID", channel) + "</Notify>\r\n");
    if (invited.wait_for(std::chrono::seconds(6)) == std::future_status::ready) return invited.get();
    err = "The camera does not fetch the sound: it may have no loudspeaker";
  } catch (const std::invalid_argument& e) {
    err = e.what();
  }
  bool answered;
  {
    std::lock_guard lock(mu_);
    answered = !speakers_.erase(device);  // in the last moment
  }
  if (answered) return invited.get();
  bad(err);
}

std::shared_ptr<Call> Registrar::accept(const SipMessage& invite, const SipPeer& from, const std::string& sdp, const std::string& device) {
  auto a = invite.answer(200);
  a.set("Contact", sip_.contact(id_, from.ip));
  a.set("Content-Type", kSdpType);
  a.body = sdp;
  auto call = std::make_shared<Call>();
  call->peer = from;
  call->device = device;
  call->dialog = SipDialog::of(invite, a);
  {
    std::lock_guard lock(mu_);
    calls_[call->dialog.callId] = call;
  }
  sip_.respond(invite, std::move(a), from);
  return call;
}

}  // namespace relay::gb
