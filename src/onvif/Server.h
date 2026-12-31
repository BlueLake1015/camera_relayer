#pragma once
// The relay as an ONVIF device, for video management systems and recorders. They find it, ask it for
// cameras, streams and events, and move the cameras. There are two kinds of addresses:
//   /onvif/device_service               one device with all cameras that the access token allows
//   /onvif/camera/<id>/device_service   one device for each camera, for programs that expect that
#include <condition_variable>
#include <map>
#include <mutex>

#include "onvif/Access.h"
#include "onvif/Announcer.h"
#include "onvif/Events.h"

namespace relay::onvif {

class Server {
 public:
  explicit Server(Relay& relay) : relay_(relay), access_(relay), events_(relay), announcer_(relay) {}
  ~Server() { stop(); }
  void start();
  void stop();
  Answer call(const Request& r);                                  // any of the services
  Answer picture(const Request& r, const std::string& camera);    // JPEG

 private:
  Relay& relay_;
  Access access_;
  Events events_;
  Announcer announcer_;
  std::mutex mu_;
  std::condition_variable free_;
  std::map<std::string, std::pair<int64_t, std::string>> pictures_;  // camera -> when, JPEG
  int busy_ = 0;
};

}  // namespace relay::onvif
