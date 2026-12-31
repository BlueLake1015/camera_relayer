#pragma once
// This relay as a device of a GB/T 28181 platform: registers there, lists its cameras, sends their
// video when it is called, moves them, passes on alarms and speech.
#include <deque>

#include "control/Voice.h"
#include "gb28181/Media.h"
#include "gb28181/Sip.h"
#include "gb28181/Text.h"
#include "hub/StreamHub.h"
#include "relay/Settings.h"

namespace relay::gb {

struct CameraInfo {
  std::string name;
  bool live = false;
};

// What a Link needs of the relay.
struct Host {
  vss::hub::StreamHub& hub;
  // Nothing for cameras that are unknown, switched off or encrypted: GB/T 28181 has no encryption.
  std::function<std::optional<CameraInfo>(const std::string& camera)> info;
  std::function<std::shared_ptr<CameraControl>(const std::string& camera)> control;
  std::function<std::shared_ptr<Voice>(const std::string& camera)> voice;
  std::function<std::string(const std::string& camera, const std::string& who)> speak;  // Voice::begin()
};

class Link {
 public:
  using Event = std::function<void(const std::string& level, const std::string& text)>;
  Link(SipEndpoint& sip, PortPool& ports, std::string bind, GbPlatform config, const Host& host, Event event);
  ~Link() { stop(); }
  void start();
  void stop();
  bool mine(const SipMessage& m, const SipPeer& from) const;
  std::optional<SipMessage> handle(const SipMessage& m, const SipPeer& from);  // for SipEndpoint
  // {"key","name","state":"registered|connecting","error","streams":[{"camera","remote","transport","bytes","since"}]}
  json status() const;
  const GbPlatform& config() const { return config_; }

 private:
  struct Stream {
    explicit Stream(vss::hub::StreamHub& h) : hub(h) {}
    ~Stream() { end(); }
    // The sender uses a port of this service, so it must not stay with the hub.
    void end() {
      if (sending.exchange(false)) hub.unsubscribe("live/" + camera, sender.get());
    }
    vss::hub::StreamHub& hub;
    std::string camera, channel, remote;
    bool tcp = false;
    SipDialog dialog;
    SipPeer peer;
    int64_t sinceMs = 0, acceptedMs = 0;
    std::shared_ptr<PackSender> sender;
    std::atomic<bool> sending{false};
  };
  struct Subscription {
    SipDialog dialog;
    SipPeer peer;
    int64_t untilMs = 0;
  };
  struct Speech {  // the platform speaks through a camera
    SipDialog dialog;
    SipPeer peer;
    std::string camera, session;
    std::shared_ptr<Voice> voice;
    std::shared_ptr<MediaPort> media;
  };

  void run();
  bool enroll(int expires, std::string* err);
  bool say(const std::string& xml, int timeoutMs = 5000);  // a MESSAGE
  void watch();   // changes and alarms of the cameras
  void work();
  void later(std::function<void()> job);
  SipMessage invited(const SipMessage& m, const SipPeer& from);
  void message(const vss::xml::Node& x);
  void sendCatalog(int number);
  void sendPresets(int number, const std::string& channel);
  void move(const std::string& channel, const std::string& code);
  void speech(const std::string& source, const std::string& channel);
  void endSpeech(std::shared_ptr<Speech> s, bool bye);
  std::shared_ptr<Stream> takeStream(const std::string& callId);
  void drop(const std::shared_ptr<Stream>& s, bool bye);
  std::string cameraOf(const std::string& channel) const;
  std::string cameraFor(const std::string& id) const;  // also for platforms that only know the device itself
  std::string item(const GbPlatform::Channel& c, bool withStatus) const;
  static std::vector<std::pair<int, json>> numbered(const json& presets);
  std::string uri(const std::string& user) const { return "sip:" + user + "@" + config_.domain; }

  SipEndpoint& sip_;
  PortPool& ports_;
  const std::string bind_;
  const GbPlatform config_;
  const Host host_;
  const Event event_;

  mutable std::mutex mu_;
  std::vector<std::string> addresses_;  // of the platform
  SipPeer peer_;
  std::string state_ = "connecting", error_;
  SipDialog registration_;
  int expires_ = 3600;
  std::map<std::string, std::shared_ptr<Stream>> streams_;  // by Call-ID
  std::map<std::string, Subscription> subscriptions_;       // Catalog, Alarm
  std::shared_ptr<Speech> speech_;
  std::map<std::string, uint64_t> seen_;                    // last event of each camera
  std::map<std::string, bool> live_;

  std::mutex jobMu_;
  std::condition_variable jobCv_;
  std::deque<std::function<void()>> jobs_;
  std::atomic<bool> stop_{false};
  std::thread thread_, worker_;
};

}  // namespace relay::gb
