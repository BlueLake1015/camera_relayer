#pragma once
// Subscriptions of ONVIF clients (pull points). What the cameras report is kept for each client
// until it fetches it.
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <thread>

#include "onvif/Topics.h"

namespace relay {
class Relay;
}

namespace relay::onvif {

class Events {
 public:
  explicit Events(Relay& relay) : relay_(relay) {}
  ~Events() { stop(); }
  void start();
  void stop();

  static constexpr int kMost = 64;  // subscriptions

  struct Filter {
    std::vector<std::string> topics, contents;  // all of them must match
  };
  struct Until {
    int64_t now, end;
  };
  // `only`: a camera, or "" for all that the token allows. The result is the id. Throws Fault.
  std::string subscribe(const AccessToken& token, const std::string& only, Filter filter, int64_t lifeMs, Until* until);
  // Waits up to `waitMs` if there is nothing. Throws Fault if there is no such subscription.
  std::vector<Notice> pull(const std::string& id, const AccessToken& token, int waitMs, size_t limit, Until* until);
  Until renew(const std::string& id, const AccessToken& token, int64_t lifeMs);
  void unsubscribe(const std::string& id, const AccessToken& token);
  void repeat(const std::string& id, const AccessToken& token);  // all states, as at the beginning

 private:
  struct Subscription {
    std::string token, only;
    Filter filter;
    int64_t lifeMs, endMs;  // steady clock
    std::deque<Notice> waiting;
  };
  struct Watched {
    std::shared_ptr<CameraControl> control;
    uint64_t last = 0;
    std::map<std::pair<const Topic*, std::string>, std::set<std::string>> active;  // state -> its causes
    bool events = false;
  };
  void run();
  void look();  // what is new
  void report(const std::string& camera, Watched& w, const CameraEvent& e);
  void state(const std::string& camera, Watched& w, const Topic& t, const std::string& where, const std::string& cause, bool on, int64_t ms);
  void deliver(const Notice& n);
  bool wants(const Subscription& s, const Notice& n) const;
  void states(Subscription& s);
  Subscription& find(const std::string& id, const AccessToken& token);

  Relay& relay_;
  std::mutex mu_;
  std::condition_variable news_;
  std::map<std::string, Subscription> subscriptions_;
  std::map<std::string, Watched> cameras_;
  std::map<std::string, AccessToken> tokens_;
  bool stop_ = false;
  std::thread thread_;
};

}  // namespace relay::onvif
