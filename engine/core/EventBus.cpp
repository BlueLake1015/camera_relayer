#include "core/EventBus.h"

#include "core/Log.h"
#include "core/Util.h"

namespace vss {

json Event::toJson() const {
  return {{"seq", seq}, {"ts", util::isoTime(tsMs)}, {"type", type}, {"data", data}};
}

EventBus& EventBus::instance() {
  static EventBus bus;
  return bus;
}

int EventBus::subscribe(Handler h) {
  std::lock_guard<std::mutex> lk(mu_);
  handlers_[nextId_] = std::move(h);
  return nextId_++;
}

void EventBus::unsubscribe(int id) {
  std::lock_guard<std::mutex> lk(mu_);
  handlers_.erase(id);
}

void EventBus::publish(std::string type, json data) {
  Event ev;
  std::vector<Handler> hs;
  {
    std::lock_guard<std::mutex> lk(mu_);
    ev.seq = ++seq_;
    ev.tsMs = util::nowMs();
    ev.type = std::move(type);
    ev.data = std::move(data);
    ring_.push_back(ev);
    if (ring_.size() > 1000) ring_.pop_front();
    for (auto& [id, h] : handlers_) hs.push_back(h);
  }
  LOGD("event", "{} {}", ev.type, ev.data.dump());
  for (auto& h : hs) {
    try {
      h(ev);
    } catch (const std::exception& e) {
      LOGW("event", "handler threw: {}", e.what());
    }
  }
}

std::vector<Event> EventBus::recent(size_t max, uint64_t afterSeq) const {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<Event> out;
  for (auto it = ring_.rbegin(); it != ring_.rend() && out.size() < max; ++it)
    if (it->seq > afterSeq) out.push_back(*it);
  return {out.rbegin(), out.rend()};
}

}  // namespace vss
