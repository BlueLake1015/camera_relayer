#include "onvif/Events.h"

#include <algorithm>

#include "relay/Relay.h"

namespace relay::onvif {

static constexpr size_t kKept = 1000;  // messages for a client that does not fetch them
static constexpr const char* kSignal = "signal";  // the relay itself misses the picture

void Events::start() {
  stop_ = false;
  thread_ = std::thread([this] { run(); });
}

void Events::stop() {
  {
    std::lock_guard lock(mu_);
    stop_ = true;
  }
  news_.notify_all();
  if (thread_.joinable()) thread_.join();
}

void Events::run() {
  util::setThreadName("onvif-events");
  std::unique_lock lock(mu_);
  while (!stop_) {
    look();
    news_.wait_for(lock, std::chrono::milliseconds(200), [&] { return stop_; });
  }
}

// ---------------------------------------------------------------- from the cameras

void Events::look() {
  const int64_t now = util::steadyMs();
  std::erase_if(subscriptions_, [&](auto& s) { return s.second.endMs < now; });
  tokens_.clear();
  for (auto& t : relay_.settings().tokens()) tokens_[t.id] = t;
  std::set<std::string> present;
  for (const auto& c : relay_.settings().cameras()) {
    const auto control = relay_.control(c.id);
    if (!c.enabled || !control) continue;
    present.insert(c.id);
    auto& w = cameras_[c.id];
    const auto forget = [&] {
      const auto before = w.active;
      for (const auto& [key, causes] : before)
        for (const auto& cause : causes)
          if (cause != kSignal) state(c.id, w, *key.first, key.second, cause, false, util::nowMs());
    };
    if (w.control != control) {  // new, or started again with another configuration
      forget();
      w.control = control;
      w.last = 0;
    }
    for (const auto& e : control->events(w.last, 0)) {
      w.last = e.id;
      report(c.id, w, e);
    }
    const auto s = control->status();
    if (w.events && !s.value("events", false)) forget();  // nobody would say what has ended meanwhile
    w.events = s.value("events", false);
    const auto stream = relay_.output(c.id);
    for (const auto& t : topics())
      if (std::string_view(t.kind) == "video") state(c.id, w, t, "", kSignal, !stream || !stream->live(), util::nowMs());
  }
  std::erase_if(cameras_, [&](auto& c) { return !present.count(c.first); });
}

void Events::report(const std::string& camera, Watched& w, const CameraEvent& e) {
  for (const auto& t : topics()) {
    if (e.kind != t.kind) continue;
    const auto where = t.each ? e.source : "";
    if (!t.state) {
      if (!e.state || e.active) deliver(notice(t, camera, where, true, "", e.ms));
      continue;
    }
    state(camera, w, t, where, e.topic + "|" + e.source, e.active, e.ms);
    if (!e.state) state(camera, w, t, where, e.topic + "|" + e.source, false, e.ms);  // the camera only says that it has happened
  }
}

// A camera may report the same thing in several ways or for several areas: the state lasts as long as
// one of them does.
void Events::state(const std::string& camera, Watched& w, const Topic& t, const std::string& where, const std::string& cause, bool on, int64_t ms) {
  auto& causes = w.active[{&t, where}];
  const bool before = !causes.empty();
  if (on) causes.insert(cause);
  else causes.erase(cause);
  if (before != !causes.empty()) deliver(notice(t, camera, where, !before, "Changed", ms));
}

bool Events::wants(const Subscription& s, const Notice& n) const {
  const auto t = tokens_.find(s.token);
  if (t == tokens_.end() || !t->second.allows(n.camera, util::nowMs()) || (!s.only.empty() && s.only != n.camera)) return false;
  for (const auto& f : s.filter.topics)
    if (!topicMatches(f, n.topic)) return false;
  Items items = n.source;
  items.insert(items.end(), n.data.begin(), n.data.end());
  for (const auto& f : s.filter.contents)
    if (!contentMatches(f, items).value_or(false)) return false;
  return true;
}

void Events::deliver(const Notice& n) {
  bool any = false;
  for (auto& [id, s] : subscriptions_)
    if (wants(s, n)) {
      s.waiting.push_back(n);
      if (s.waiting.size() > kKept) s.waiting.pop_front();
      any = true;
    }
  if (any) news_.notify_all();
}

// ---------------------------------------------------------------- for the clients

void Events::states(Subscription& s) {
  for (const auto& [camera, w] : cameras_)
    for (const auto& t : topics()) {
      if (!t.state) continue;
      const auto add = [&](const std::string& where, bool on) {
        auto n = notice(t, camera, where, on, "Initialized", util::nowMs());
        if (wants(s, n)) s.waiting.push_back(std::move(n));
      };
      bool said = false;
      for (const auto& [key, causes] : w.active)
        if (key.first == &t) add(key.second, !causes.empty()), said = true;
      // What a camera has not reported yet is only named if every camera has it.
      if (!said && w.events && std::string_view(t.kind) == "motion") add("", false);
    }
}

std::string Events::subscribe(const AccessToken& token, const std::string& only, Filter filter, int64_t lifeMs, Until* until) {
  for (const auto& f : filter.contents)
    if (!contentMatches(f, {})) throw Fault{true, "InvalidArgVal", "InvalidFilter", "This message filter is not supported"};
  const auto id = crypto::hex(crypto::randomBytes(12));
  std::lock_guard lock(mu_);
  if (stop_ || subscriptions_.size() >= static_cast<size_t>(kMost)) throw Fault{false, "Action", "MaxPullPoints", "There are too many subscriptions"};
  auto& s = subscriptions_[id];
  s = {token.id, only, std::move(filter), lifeMs, util::steadyMs() + lifeMs, {}};
  tokens_[token.id] = token;
  states(s);
  *until = {util::nowMs(), util::nowMs() + lifeMs};
  return id;
}

Events::Subscription& Events::find(const std::string& id, const AccessToken& token) {
  const auto it = subscriptions_.find(id);
  if (it == subscriptions_.end() || it->second.token != token.id || it->second.endMs < util::steadyMs())
    throw Fault{true, "InvalidArgVal", "UnknownSubscription", "This subscription does not exist or has expired"};
  return it->second;
}

std::vector<Notice> Events::pull(const std::string& id, const AccessToken& token, int waitMs, size_t limit, Until* until) {
  std::unique_lock lock(mu_);
  auto* s = &find(id, token);
  // Who fetches messages is still interested.
  s->endMs = std::max(s->endMs, util::steadyMs() + waitMs + s->lifeMs);
  if (s->waiting.empty())
    news_.wait_for(lock, std::chrono::milliseconds(waitMs), [&] {
      const auto it = subscriptions_.find(id);
      return stop_ || it == subscriptions_.end() || !it->second.waiting.empty();
    });
  s = &find(id, token);  // it may have ended meanwhile
  std::vector<Notice> out;
  while (!s->waiting.empty() && out.size() < limit) {
    out.push_back(std::move(s->waiting.front()));
    s->waiting.pop_front();
  }
  s->endMs = util::steadyMs() + s->lifeMs;
  *until = {util::nowMs(), util::nowMs() + s->lifeMs};
  return out;
}

Events::Until Events::renew(const std::string& id, const AccessToken& token, int64_t lifeMs) {
  std::lock_guard lock(mu_);
  auto& s = find(id, token);
  s.lifeMs = lifeMs;
  s.endMs = util::steadyMs() + lifeMs;
  return {util::nowMs(), util::nowMs() + lifeMs};
}

void Events::unsubscribe(const std::string& id, const AccessToken& token) {
  {
    std::lock_guard lock(mu_);
    find(id, token);
    subscriptions_.erase(id);
  }
  news_.notify_all();
}

void Events::repeat(const std::string& id, const AccessToken& token) {
  {
    std::lock_guard lock(mu_);
    states(find(id, token));
  }
  news_.notify_all();
}

}  // namespace relay::onvif
