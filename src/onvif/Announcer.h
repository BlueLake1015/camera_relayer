#pragma once
// WS-Discovery: answers when a program searches the local network for ONVIF cameras, and says when
// the relay comes and goes. Only programs in the local network are answered.
#include <atomic>
#include <set>
#include <thread>
#include <vector>

#include "Common.h"

namespace relay {
class Relay;
}
namespace vss::net {
class UdpSocket;
}
namespace vss::xml {
struct Node;
}

namespace relay::onvif {

class Announcer {
 public:
  explicit Announcer(Relay& relay) : relay_(relay) {}
  ~Announcer() { stop(); }
  void start();
  void stop();
  static std::vector<std::string> scopes(const std::string& name);  // what a device says about itself
  // Whether a search with these types and scopes means a device with `own` scopes.
  static bool matches(const std::string& types, const std::string& wanted, const std::vector<std::string>& own);

 private:
  void run();
  std::string addresses(const std::string& host) const;
  std::string message(const char* kind, const std::string& relatesTo, const std::string& host);
  void answer(const std::string& data, const std::string& ip, int port);

  Relay& relay_;
  std::atomic<bool> stop_{false};
  uint64_t sent_ = 0;
  std::thread thread_;
};

}  // namespace relay::onvif
