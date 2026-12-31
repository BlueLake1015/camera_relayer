#pragma once
// The side of a platform: cameras and recorders register here, say what cameras they have, report
// alarms, and are called for their video.
#include <set>

#include "gb28181/Media.h"
#include "gb28181/Sip.h"
#include "gb28181/Text.h"

namespace relay::gb {

struct Channel {
  std::string id, name, manufacturer, model;
  bool online = true;
  int ptzType = 0;  // of the standard, 0: not said
  bool movable() const { return ptzType == 0 || ptzType == 1 || ptzType == 4 || ptzType == 5; }
};

struct Device {
  std::string id, name, manufacturer, model;
  SipPeer peer;
  int64_t sinceMs = 0, untilMs = 0, heardMs = 0;  // of the clock
  bool online = false;
  std::vector<Channel> channels;
};

// A call that we have made, or taken.
struct Call {
  SipDialog dialog;
  SipPeer peer;
  std::string device;
  std::atomic<bool> ended{false};  // by the other side
};

class Registrar {
 public:
  using Event = std::function<void(const std::string& level, const std::string& text)>;
  Registrar(SipEndpoint& sip, std::string id, std::string password, fs::path file, Event event);
  ~Registrar() { stop(); }
  void start();
  void stop();
  std::optional<SipMessage> handle(const SipMessage& m, const SipPeer& from);  // for SipEndpoint

  // [{"id","name","manufacturer","model","address","transport","online","since","cameras":[{"id","name","model","online","movable"}]}]
  json list() const;
  void refresh();  // asks all devices for their cameras and waits a little
  std::optional<Device> device(const std::string& id) const;
  const std::string& id() const { return id_; }
  std::string domain() const { return id_.substr(0, 10); }
  std::string newSsrc();

  // These wait for the device and throw std::invalid_argument with a text for the user.
  void tell(const std::string& device, const std::string& xml);
  void control(const std::string& device, const std::string& channel, const std::string& inner);  // DeviceControl
  std::vector<std::pair<int, std::string>> presets(const std::string& device, const std::string& channel);
  std::shared_ptr<Call> invite(const std::string& device, const std::string& channel, const std::string& sdp, const std::string& ssrc, SipMessage* answer, const std::atomic<bool>* cancel);
  void hangUp(Call& call);
  // Asks the camera to fetch our sound, and waits until it calls for it.
  std::pair<SipMessage, SipPeer> broadcast(const std::string& device, const std::string& channel);
  std::shared_ptr<Call> accept(const SipMessage& invite, const SipPeer& from, const std::string& sdp, const std::string& device);

  // Alarms of a camera, on a thread of the registrar. An alarm of the device itself goes to all its cameras.
  using Alarm = std::function<void(const CameraEvent&)>;
  int listen(const std::string& device, const std::string& channel, Alarm fn);
  void unlisten(int id);

 private:
  struct Listener {
    std::string device, channel;
    Alarm fn;
  };
  struct Collection {  // the answer to a question, in several messages
    int number = 0;
    size_t total = 0;
    std::vector<Channel> channels;
    int64_t atMs = 0;  // when it was asked, or the last message has come. 0: there will be none
    bool silent() const { return !total && channels.empty(); }
  };
  SipMessage registered(const SipMessage& m, const SipPeer& from);
  void message(const vss::xml::Node& x, const std::string& device);
  void catalog(const vss::xml::Node& x, const std::string& device);
  void alarm(const vss::xml::Node& x, const std::string& device);
  void finish(Collection& c, Device& d);  // with the lock held
  void askAll(const std::string& device);
  SipMessage newRequest(const std::string& method, const std::string& device, const std::string& body);
  void later(std::function<void()> job);
  void work();
  void tick();
  void load();
  void save();  // with the lock held
  std::string nonce(int64_t ms, const std::string& ip) const;

  SipEndpoint& sip_;
  const std::string id_, password_;
  const fs::path file_;
  const Event event_;
  const std::string secret_ = crypto::randomBytes(32);

  mutable std::mutex mu_;
  std::condition_variable news_;
  std::map<std::string, Device> devices_;
  std::map<std::string, Collection> collections_;          // by device
  std::map<int, std::vector<std::pair<int, std::string>>> presets_;  // by SN
  std::map<int, size_t> presetTotals_;
  std::map<std::string, std::weak_ptr<Call>> calls_;       // by Call-ID
  std::map<std::string, std::promise<std::pair<SipMessage, SipPeer>>> speakers_;  // by device
  std::map<int, Listener> listeners_;
  std::map<std::string, int64_t> lastAlarm_;
  std::map<std::string, std::pair<int, int64_t>> failures_;  // wrong passwords by address
  int nextListener_ = 1;
  int ssrc_ = 0;

  std::mutex jobMu_;
  std::condition_variable jobCv_;
  std::deque<std::function<void()>> jobs_;
  std::atomic<bool> stop_{false};
  std::vector<std::thread> threads_;
};

}  // namespace relay::gb
