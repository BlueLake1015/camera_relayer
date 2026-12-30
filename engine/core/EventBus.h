#pragma once
// In-process pub/sub for system events. Consumers: webhook dispatcher, admin UI
// (server-sent events), audit log. Event types use dotted names, e.g.
//   stream.published, stream.unpublished, channel.started, channel.error,
//   asset.created, asset.ready, asset.failed, provider.sync, output.error
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "core/Json.h"

namespace vss {

struct Event {
  uint64_t seq = 0;
  int64_t tsMs = 0;
  std::string type;
  json data;
  json toJson() const;
};

class EventBus {
 public:
  using Handler = std::function<void(const Event&)>;
  static EventBus& instance();

  int subscribe(Handler h);
  void unsubscribe(int id);
  void publish(std::string type, json data);
  std::vector<Event> recent(size_t max = 200, uint64_t afterSeq = 0) const;

 private:
  mutable std::mutex mu_;
  std::map<int, Handler> handlers_;
  std::deque<Event> ring_;
  int nextId_ = 1;
  uint64_t seq_ = 0;
};

}  // namespace vss
