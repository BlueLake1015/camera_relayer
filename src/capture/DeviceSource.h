#pragma once
// A camera or capture card of this computer as a source of the hub. Waits for it when it is not
// connected.
#include "capture/Devices.h"
#include "capture/LivePublisher.h"

namespace relay::capture {

struct DeviceConfig {
  std::string id;
  Wish wish;
  std::string sound;  // microphone, "" for none
};

class DeviceSource {
 public:
  DeviceSource(vss::hub::StreamHub& hub, const std::string& stream, const std::string& camera, DeviceConfig config);
  ~DeviceSource() { stop(); }
  void start();
  void stop();
  json status() const;

 private:
  void run();
  void session();  // until an error, as std::runtime_error, or stop()

  const DeviceConfig config_;
  const std::string camera_;
  LivePublisher publisher_;
  std::atomic<bool> stop_{false};
  std::thread thread_;
  mutable std::mutex mu_;
  bool running_ = false;
  std::string error_, soundError_;
};

}  // namespace relay::capture
