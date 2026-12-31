#pragma once
// A camera of GB/T 28181 as a source of the hub: calls it as soon as it is registered. Control moves
// it, hears its alarms and speaks through it.
#include "control/PlainControl.h"
#include "gb28181/Service.h"
#include "ingest/Source.h"

namespace relay::gb {

struct Address {
  std::string device, channel;
  Way way = Way::Udp;  // of the video, seen from here
  int stream = 0;
};

class Source {
 public:
  Source(std::shared_ptr<Service> service, vss::hub::StreamHub& hub, const std::string& stream, const std::string& camera, Address address);
  ~Source() { stop(); }
  void start();
  void stop();
  json status() const;

 private:
  void run();
  void session(Core& core);  // until the end of the call. Throws std::invalid_argument
  const std::shared_ptr<Service> service_;
  vss::hub::StreamHub& hub_;
  const std::string stream_, camera_;
  const Address address_;
  std::atomic<bool> stop_{false};
  std::thread thread_;
  mutable std::mutex mu_;
  std::string error_ = "Waits for the camera to register";
  bool running_ = false;
  uint64_t lost_ = 0;
};

class Control : public PlainControl {
 public:
  Control(std::shared_ptr<Service> service, Address address, bool events, bool talk);
  ~Control() override { stop(); }
  void start() override;
  void stop() override;
  std::unique_ptr<VoiceOutput> voice(std::string* err) override;

 private:
  void drive(double x, double y, double zoom) override;
  void position(const std::string& action, const std::string& preset, const std::string& name) override;
  void look();
  void loadPresets(Core& core);
  std::shared_ptr<Core> core() const;
  const std::shared_ptr<Service> service_;
  const Address address_;
  const bool events_, talk_;
  std::map<int, std::string> names_;
  std::thread look_;
};

}  // namespace relay::gb
