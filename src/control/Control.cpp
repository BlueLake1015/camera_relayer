#include "control/Control.h"

#include <algorithm>
#include <cmath>
#include <set>

#include "control/Backchannel.h"

namespace relay {

using onvif::bad;
using vss::xml::Node;

static constexpr size_t kKeptEvents = 500;
static constexpr double kMoveSeconds = 2.5;  // a movement ends if it is not renewed

json CameraEvent::toJson() const {
  json j = {{"id", id}, {"ms", ms}, {"kind", kind}, {"text", text}, {"topic", topic}};
  if (state) j["active"] = active;
  if (!source.empty()) j["source"] = source;
  return j;
}

// ---------------------------------------------------------------- CameraControl

json CameraControl::status() const {
  std::lock_guard lock(mu_);
  json j = status_, active = json::array();
  for (const auto& [key, e] : active_) active.push_back({{"kind", e.kind}, {"text", e.text}, {"since", e.ms}});
  j["active"] = active;
  j["last_event"] = events_.empty() ? 0 : events_.back().id;
  return j;
}

std::vector<CameraEvent> CameraControl::events(uint64_t after, int waitMs) const {
  std::unique_lock lock(mu_);
  // After a restart the numbers begin again: then everything is new.
  const auto last = [&] { return events_.empty() ? 0 : events_.back().id; };
  if (after > last()) after = 0;
  if (waitMs > 0) news_.wait_for(lock, std::chrono::milliseconds(waitMs), [&] { return stop_ || last() > after; });
  std::vector<CameraEvent> out;
  for (const auto& e : events_)
    if (e.id > after) out.push_back(e);
  return out;
}

void CameraControl::report(CameraEvent e) {
  {
    std::lock_guard lock(mu_);
    e.id = events_.empty() ? 1 : events_.back().id + 1;
    events_.push_back(std::move(e));
    if (events_.size() > kKeptEvents) events_.pop_front();
  }
  news_.notify_all();
}

void CameraControl::clearActive() {
  std::lock_guard lock(mu_);
  active_.clear();
}

void CameraControl::set(const char* key, json value) {
  std::lock_guard lock(mu_);
  status_[key] = std::move(value);
}

void CameraControl::wake() {
  { std::lock_guard lock(mu_); }
  news_.notify_all();
}

// ---------------------------------------------------------------- what cameras report

namespace {

struct Kind {
  const char *in, *kind, *text;
};
// Parts of ONVIF topics. Manufacturers add their own, so this looks for words.
constexpr Kind kKinds[] = {
    {"globalscenechange", "tamper", "Tampering"}, {"tamper", "tamper", "Tampering"},   {"imagetoo", "tamper", "Picture disturbed"},
    {"digitalinput", "input", "Digital input"},   {"relay", "relay", "Relay output"},  {"linecross", "line", "Line crossed"},
    {"linedetector", "line", "Line crossed"},     {"fielddetector", "area", "Object in the area"}, {"objectsinside", "area", "Object in the area"},
    {"licenseplate", "plate", "Licence plate"},   {"face", "face", "Face"},            {"human", "person", "Person"},
    {"people", "person", "Person"},               {"person", "person", "Person"},      {"vehicle", "vehicle", "Vehicle"},
    {"audio", "sound", "Sound"},                  {"sound", "sound", "Sound"},         {"motion", "motion", "Motion"},
    {"signalloss", "video", "No video signal"},   {"videoloss", "video", "No video signal"}, {"storage", "storage", "Storage problem"},
    {"doorbell", "doorbell", "Doorbell"},         {"visitor", "doorbell", "Doorbell"}, {"failure", "failure", "Failure"},
};
// Reported all the time, and of no use here.
constexpr const char* kNoise[] = {"processorusage", "operatingtime", "configuration", "recordingjob", "ptzcontroller", "clocksynchron", "lastreboot", "lastreset", "lastclock", "userlogin", "mediacontrol"};

Kind kindOf(const std::string& topic) {
  const auto t = util::toLower(topic);
  for (const auto& k : kKinds)
    if (t.find(k.in) != t.npos) return k;
  return {"", "other", ""};
}

// "true", "false" and what cameras use for it
std::optional<bool> truth(const std::string& name, const std::string& value) {
  const auto v = util::toLower(value);
  if (v == "true" || v == "active") return true;
  if (v == "false" || v == "inactive") return false;
  static const std::set<std::string> names = {"ismotion", "state", "logicalstate", "istamper", "isinside", "issounddetected", "detected", "motion"};
  if (names.count(util::toLower(name)) && (v == "1" || v == "0")) return v == "1";
  return std::nullopt;
}

std::string xmlns(const std::string& raw) {
  std::string out;
  std::set<std::string> seen = {"s", "wsa", "tt", "w", "u"};
  for (size_t at = 0; (at = raw.find("xmlns:", at)) != raw.npos;) {
    const auto eq = raw.find('=', at);
    if (eq == raw.npos || eq + 1 >= raw.size()) break;
    const auto end = raw.find(raw[eq + 1], eq + 2);
    if (end == raw.npos) break;
    if (seen.insert(raw.substr(at + 6, eq - at - 6)).second) out += " " + raw.substr(at, end + 1 - at);
    at = end;
  }
  return out;
}

// Content of the element ReferenceParameters as it was sent: the camera wants it back unchanged.
std::string referenceParameters(const std::string& raw) {
  const auto name = raw.find("ReferenceParameters");
  const auto begin = name == raw.npos ? raw.npos : raw.find('>', name);
  if (begin == raw.npos || raw[begin - 1] == '/') return {};
  const auto end = raw.find("ReferenceParameters", begin);
  const auto tag = end == raw.npos ? raw.npos : raw.rfind("</", end);
  return tag == raw.npos || tag < begin ? "" : raw.substr(begin + 1, tag - begin - 1);
}

}  // namespace

// ---------------------------------------------------------------- LocalControl

LocalControl::LocalControl(ControlConfig config)
    : config_(std::move(config)), watcher_(config_.user, config_.password, config_.verifyTls), commander_(config_.user, config_.password, config_.verifyTls) {}

void LocalControl::start() {
  watching_ = std::thread([this] { run(); });
  if (!config_.device.empty()) working_ = std::thread([this] { work(); });
}

void LocalControl::stop() {
  {
    std::lock_guard lock(orderMu_);
    stop_ = true;
  }
  orderCv_.notify_all();
  wake();
  if (working_.joinable()) working_.join();  // stops a movement first
  watcher_.cancel();
  if (watching_.joinable()) watching_.join();
}

bool LocalControl::pause(int ms) {
  for (int t = 0; t < ms && !stop_; t += 100) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  return !stop_;
}

void LocalControl::run() {
  util::setThreadName("control");
  while (!stop_) {
    int seconds = 20;
    const int64_t begun = util::steadyMs();
    std::string error;
    try {
      checkVoice();
      if (config_.device.empty()) {
        if (voiceKnown_) {
          set("state", "ready");
          return;
        }
      } else {
        connect();
        set("state", "ready");
        set("error", "");
        if (config_.events && !eventsAt_.empty()) {
          listen();
        } else {
          while (pause(1000)) {
          }
        }
      }
    } catch (const onvif::Refused& e) {
      // Cameras lock out an address after some wrong passwords, and with it the picture.
      error = e.what();
      seconds = 1800;
    } catch (const std::exception& e) {
      error = e.what();
      if (util::steadyMs() - begun > 15000) seconds = 2;  // it has worked: only the subscription is lost
    }
    clearActive();
    if (stop_) return;
    set("events", false);
    if (!error.empty()) {
      LOGW("control", "{}: {}", util::Url::parse(config_.device.empty() ? config_.stream : config_.device)->host, error);
      set("state", "error");
      set("error", error);
    }
    pause(seconds * 1000);
  }
}

void LocalControl::checkVoice() {
  if (voiceKnown_ || !config_.talk || config_.stream.empty()) {
    voiceKnown_ = true;
    return;
  }
  Backchannel b(config_.stream, config_.verifyTls);
  std::string err;
  const auto answer = b.look(&err);
  if (answer == Backchannel::Answer::Unreachable) return;  // later
  voiceKnown_ = true;
  set("talk", answer == Backchannel::Answer::Yes);
}

void LocalControl::connect() {
  auto& soap = watcher_;
  const auto& device = config_.device;
  soap.readClock(device);
  commander_.clockOffsetMs = soap.clockOffsetMs.load();
  std::string media1, media2, ptz, events;
  try {
    const Node services = soap.call(device, onvif::kDevice, "GetServices", "<IncludeCapability>false</IncludeCapability>");
    for (const Node* s : services.findAll("Service")) {
      const auto ns = s->path({"Namespace"}), at = onvif::sameHost(s->path({"XAddr"}), device);
      if (ns == onvif::kMedia1) media1 = at;
      if (ns == onvif::kMedia2) media2 = at;
      if (ns == onvif::kPtz) ptz = at;
      if (ns == onvif::kEvents) events = at;
    }
  } catch (const onvif::Refused&) {
    throw;
  } catch (const onvif::Unreachable&) {
    throw;
  } catch (const std::invalid_argument&) {  // older cameras
    const Node caps = soap.call(device, onvif::kDevice, "GetCapabilities", "<Category>All</Category>");
    const auto address = [&](const char* name) {
      const Node* n = caps.find(name);
      return n ? onvif::sameHost(n->path({"XAddr"}), device) : std::string();
    };
    media1 = address("Media"), ptz = address("PTZ"), events = address("Events");
  }

  std::string profile, node;
  if (!ptz.empty()) {
    // The profile of the stream if it can be moved, otherwise the first one that can.
    const auto look = [&](const std::string& service, const char* ns, const char* content, const char* element) {
      if (service.empty() || !profile.empty()) return;
      try {
        const Node answer = soap.call(service, ns, "GetProfiles", content);
        for (const Node* p : answer.findAll("Profiles"))
          if (const Node* c = p->find(element); c && (profile.empty() || p->attr("token") == config_.profile)) {
            profile = p->attr("token");
            node = c->path({"NodeToken"});
          }
      } catch (const onvif::Unreachable&) {
        throw;
      } catch (const std::invalid_argument&) {
      }
    };
    look(media1, onvif::kMedia1, "", "PTZConfiguration");
    look(media2, onvif::kMedia2, "<Type>PTZ</Type>", "PTZ");
  }
  json can = nullptr;
  bool panTilt = true, zoom = true;
  if (!profile.empty()) {
    bool home = true;
    int most = 100;
    try {
      const Node answer = soap.call(ptz, onvif::kPtz, "GetNode", "<NodeToken>" + vss::xml::escape(node) + "</NodeToken>");
      if (const Node* spaces = answer.find("SupportedPTZSpaces")) {
        panTilt = spaces->child("ContinuousPanTiltVelocitySpace");
        zoom = spaces->child("ContinuousZoomVelocitySpace");
      }
      home = util::toLower(answer.path({"HomeSupported"})) != "false";
      if (const auto n = answer.path({"MaximumNumberOfPresets"}); !n.empty()) most = std::atoi(n.c_str());
    } catch (const onvif::Unreachable&) {
      throw;
    } catch (const std::invalid_argument&) {
    }
    if (panTilt || zoom) can = {{"pan_tilt", panTilt}, {"zoom", zoom}, {"home", home}, {"save", most > 0}, {"presets", json::array()}};
  }
  {
    std::lock_guard lock(mu_);
    ptz_ = can.is_null() ? "" : ptz;
    eventsAt_ = events;
    profile_ = profile;
    panTilt_ = panTilt;
    zoom_ = zoom;
    status_["ptz"] = can;
  }
  if (!can.is_null()) loadPresets(soap);
}

void LocalControl::loadPresets(onvif::Soap& soap) {
  json list = json::array();
  try {
    const Node answer = soap.call(ptz_, onvif::kPtz, "GetPresets", "<ProfileToken>" + vss::xml::escape(profile_) + "</ProfileToken>");
    for (const Node* p : answer.findAll("Preset"))
      if (list.size() < 300 && !p->attr("token").empty()) {
        const auto name = p->path({"Name"});
        list.push_back({{"token", p->attr("token")}, {"name", name.empty() ? p->attr("token") : name}});
      }
  } catch (const onvif::Unreachable&) {
    throw;
  } catch (const std::invalid_argument&) {
  }
  std::lock_guard lock(mu_);
  if (status_["ptz"].is_object()) status_["ptz"]["presets"] = list;
}

// ---- events: the camera keeps them for us, and we fetch them

void LocalControl::listen() {
  static const std::string wsn = "http://docs.oasis-open.org/wsn/b-2", manager = "http://docs.oasis-open.org/wsn/bw-2/SubscriptionManager/", service = std::string(onvif::kEvents) + "/";
  std::string raw;
  onvif::Soap::Extra extra{service + "EventPortType/CreatePullPointSubscriptionRequest", "", ""};
  const Node made = watcher_.call(eventsAt_, std::string("<CreatePullPointSubscription xmlns=\"") + onvif::kEvents + "\"><InitialTerminationTime>PT60S</InitialTerminationTime></CreatePullPointSubscription>", true, &extra, &raw);
  std::string at = made.path({"SubscriptionReference", "Address"});
  if (at.empty()) at = eventsAt_;
  at = onvif::sameHost(at, config_.device);
  extra.elements = referenceParameters(raw);
  if (!extra.elements.empty()) extra.namespaces = xmlns(raw);
  set("events", true);
  const auto call = [&](const std::string& action, const std::string& body) {
    extra.action = action;
    return watcher_.call(at, body, true, &extra);
  };
  int64_t renewed = util::steadyMs();
  while (!stop_) {
    const int64_t asked = util::steadyMs();
    const Node answer = call(service + "PullPointSubscription/PullMessagesRequest", std::string("<PullMessages xmlns=\"") + onvif::kEvents + "\"><Timeout>PT5S</Timeout><MessageLimit>100</MessageLimit></PullMessages>");
    const auto messages = answer.findAll("NotificationMessage");
    for (const Node* m : messages) received(*m);
    if (util::steadyMs() - renewed > 20000) {
      renewed = util::steadyMs();
      try {
        call(manager + "RenewRequest", "<n:Renew xmlns:n=\"" + wsn + "\"><n:TerminationTime>PT60S</n:TerminationTime></n:Renew>");
      } catch (const onvif::Unreachable&) {
        throw;
      } catch (const std::invalid_argument&) {  // some cameras extend it with every PullMessages
      }
    }
    // A camera that answers at once instead of waiting must not be asked all the time.
    if (messages.empty() && util::steadyMs() - asked < 500) pause(1000);
  }
}

void LocalControl::received(const Node& m) {
  const std::string topic = m.path({"Topic"});
  const auto low = util::toLower(topic);
  if (topic.empty() || std::any_of(std::begin(kNoise), std::end(kNoise), [&](auto* n) { return low.find(n) != low.npos; })) return;
  const Node* outer = m.child("Message");
  const Node* message = outer ? outer->find("Message") : nullptr;
  if (!message) return;
  std::string where, key = topic;
  if (const Node* source = message->child("Source"))
    for (const Node* i : source->findAll("SimpleItem")) {
      const auto name = util::toLower(i->attr("Name")), value = i->attr("Value");
      key += "|" + value;
      if (name == "rule" || name.find("input") != name.npos || name.find("relay") != name.npos) where = value;
    }
  std::optional<bool> on;
  if (const Node* data = message->child("Data"))
    for (const Node* i : data->findAll("SimpleItem"))
      if (!on) on = truth(i->attr("Name"), i->attr("Value"));

  const Kind kind = kindOf(topic);
  CameraEvent e;
  e.ms = util::nowMs();
  e.kind = kind.kind;
  e.topic = topic;
  e.text = kind.text;
  if (e.text.empty()) e.text = topic.substr(topic.find_last_of("/:") + 1);
  e.source = where.substr(0, 60);
  if (!where.empty()) e.text += " (" + e.source + ")";
  const auto operation = message->attr("PropertyOperation");
  if (on || operation == "Deleted") {
    e.state = true;
    e.active = operation != "Deleted" && on.value_or(false);
    std::lock_guard lock(mu_);
    // Cameras repeat states: only changes are events.
    if (e.active ? !active_.emplace(key, e).second : !active_.erase(key)) return;
  }
  report(std::move(e));
}

// ---- commands

void LocalControl::command(const json& c) {
  auto order = std::make_shared<Order>();
  order->command = c;
  auto done = order->done.get_future();
  {
    std::lock_guard lock(orderMu_);
    if (stop_ || config_.device.empty()) bad("This camera cannot be moved");
    // A newer movement replaces those that the camera has not even received yet.
    const auto action = c.value("action", "");
    if (action == "move" || action == "stop")
      std::erase_if(orders_, [](auto& o) {
        if (o->command.value("action", "") != "move") return false;
        o->done.set_value("");
        return true;
      });
    if (orders_.size() >= 20) bad("The camera does not keep up");
    orders_.push_back(order);
  }
  orderCv_.notify_all();
  if (done.wait_for(std::chrono::seconds(15)) != std::future_status::ready) bad("The camera does not answer");
  if (const auto err = done.get(); !err.empty()) bad(err);
}

void LocalControl::work() {
  util::setThreadName("ptz");
  std::unique_lock lock(orderMu_);
  while (true) {
    if (orders_.empty() && !stop_) {
      if (movingUntil_) orderCv_.wait_for(lock, std::chrono::milliseconds(std::max<int64_t>(1, movingUntil_ - util::steadyMs())));
      else orderCv_.wait(lock);
    }
    std::shared_ptr<Order> order;
    if (!orders_.empty()) {
      order = orders_.front();
      orders_.pop_front();
    }
    const bool late = movingUntil_ && (stop_ || util::steadyMs() >= movingUntil_);
    lock.unlock();
    std::string err;
    try {
      if (order && !stop_) execute(order->command);
      else if (late) halt();
    } catch (const std::exception& e) {
      err = e.what();
      // Try to stop again if that was not possible, but not for ever.
      if (!order && late) movingUntil_ = !stop_ && ++stopTries_ < 5 ? util::steadyMs() + 1000 : 0;
    }
    if (order) order->done.set_value(stop_ && err.empty() ? "The relay stops" : err);
    lock.lock();
    if (stop_ && orders_.empty() && !movingUntil_) return;
  }
}

void LocalControl::halt() {
  const auto body = "<ProfileToken>" + vss::xml::escape(profile_) + "</ProfileToken><PanTilt>true</PanTilt><Zoom>true</Zoom>";
  movingUntil_ = movingUntil_ ? util::steadyMs() + 1000 : 0;  // once more if this fails
  commander_.call(ptz_, onvif::kPtz, "Stop", body);
  movingUntil_ = 0;
  stopTries_ = 0;
}

void LocalControl::execute(const json& c) {
  std::string at, profile;
  bool panTilt, zoom;
  {
    std::lock_guard lock(mu_);
    at = ptz_, profile = "<ProfileToken>" + vss::xml::escape(profile_) + "</ProfileToken>", panTilt = panTilt_, zoom = zoom_;
  }
  if (at.empty()) bad("This camera cannot be moved");
  const auto text = [&](const char* k) { return c.contains(k) && c[k].is_string() ? c[k].get<std::string>() : std::string(); };
  const auto speed = [&](const char* k) {
    const double v = c.contains(k) && c[k].is_number() ? c[k].get<double>() : 0;
    return std::isfinite(v) ? std::clamp(v, -1.0, 1.0) : 0;
  };
  const auto action = text("action"), preset = text("preset");
  const auto call = [&](const char* name, const std::string& more) { return commander_.call(at, onvif::kPtz, name, profile + more); };
  if (action == "move") {
    const double x = speed("x"), y = speed("y"), z = speed("zoom");
    if ((!panTilt || (x == 0 && y == 0)) && (!zoom || z == 0)) return halt();
    std::string velocity;
    if (panTilt) velocity += std::format("<tt:PanTilt x=\"{:.3f}\" y=\"{:.3f}\"/>", x, y);
    if (zoom) velocity += std::format("<tt:Zoom x=\"{:.3f}\"/>", z);
    const double seconds = c.contains("seconds") && c["seconds"].is_number() ? std::clamp(c["seconds"].get<double>(), 0.1, 60.0) : kMoveSeconds;
    const auto end = [&] { return util::steadyMs() + static_cast<int64_t>(seconds * 1000); };
    movingUntil_ = end();  // also if the answer gets lost
    call("ContinuousMove", std::format("<Velocity>{}</Velocity><Timeout>PT{}S</Timeout>", velocity, static_cast<int>(seconds) + 1));
    movingUntil_ = end();
  } else if (action == "stop") {
    movingUntil_ = 1;
    halt();
  } else if (action == "home") {
    call("GotoHomePosition", "");
  } else if (action == "goto" || action == "delete") {
    if (preset.empty()) bad("Choose a position");
    call(action == "goto" ? "GotoPreset" : "RemovePreset", "<PresetToken>" + vss::xml::escape(preset) + "</PresetToken>");
    if (action == "delete") loadPresets(commander_);
  } else if (action == "save") {
    const auto name = util::trim(text("name"));
    if (name.empty() || name.size() > 64) bad("Enter a name for the position");
    call("SetPreset", "<PresetName>" + vss::xml::escape(name) + "</PresetName>" + (preset.empty() ? "" : "<PresetToken>" + vss::xml::escape(preset) + "</PresetToken>"));
    loadPresets(commander_);
  } else {
    bad("Unknown command");
  }
}

std::unique_ptr<VoiceOutput> LocalControl::voice(std::string* err) {
  if (config_.stream.empty() || !config_.talk) {
    *err = "it is not possible to speak through this camera";
    return nullptr;
  }
  auto b = std::make_unique<Backchannel>(config_.stream, config_.verifyTls);
  if (b->look(err) != Backchannel::Answer::Yes || !b->open(err)) return nullptr;
  return b;
}

}  // namespace relay
