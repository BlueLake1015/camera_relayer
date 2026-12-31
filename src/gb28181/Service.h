#pragma once
// GB/T 28181 in both directions on one port: cameras that register here (Registrar), and platforms
// with which this relay registers (Link).
#include "gb28181/Link.h"
#include "gb28181/Registrar.h"
#include "relay/Settings.h"

namespace relay::gb {

// What runs with one configuration. Calls hold it until they are over.
class Core {
 public:
  Core(const GbSettings& settings, const std::string& bind, int port, std::function<std::string(const std::string&)> address, fs::path data, const Host& host, Registrar::Event event);
  ~Core() { stop(); }
  bool start();
  void stop();
  bool stopped() const { return stopped_; }
  // Connections that stay the same are not interrupted.
  void platforms(const std::vector<GbPlatform>& list);
  json links() const;

  const std::string bind;
  PortPool ports;
  SipEndpoint sip;
  Registrar registrar;

 private:
  std::vector<std::shared_ptr<Link>> all() const;
  const Host host_;
  const Registrar::Event event_;
  mutable std::mutex mu_;
  std::vector<std::shared_ptr<Link>> links_;
  std::atomic<bool> stopped_{false};
};

class Service {
 public:
  Service(fs::path data, Host host, Registrar::Event event) : data_(std::move(data)), host_(std::move(host)), event_(std::move(event)) {}
  ~Service() { stop(); }
  // False if the port is not available. Does nothing if it is switched off. Keeps what runs as far as
  // the settings are the same.
  bool start(const GbSettings& settings, const std::string& bind, int port, std::function<std::string(const std::string&)> address);
  void stop();
  void hurry();  // before the cameras are stopped: does not wait for those that are gone
  std::shared_ptr<Core> core() const;  // null: switched off
  json find();                          // {"enabled","devices":[...]}
  json links() const;                   // state of the platforms

 private:
  const fs::path data_;
  const Host host_;
  const Registrar::Event event_;
  mutable std::mutex mu_;
  std::shared_ptr<Core> core_;
  GbSettings now_;  // of core_, without the platforms
  std::string where_;
};

}  // namespace relay::gb
