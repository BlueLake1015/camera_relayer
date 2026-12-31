#pragma once
// What can be done with a camera besides receiving it: move it, hear what it reports, speak through
// it. LocalControl talks to the camera, RemoteControl to another relay that has the camera.
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <thread>

#include "control/Soap.h"
#include "media/MediaTypes.h"

namespace relay {

struct CameraEvent {
  uint64_t id = 0;
  int64_t ms = 0;
  std::string kind;        // motion, tamper, input, ...: for programs
  std::string text;        // for people
  std::string topic;       // of ONVIF
  std::string source;      // which rule or input, if the camera says that
  bool state = false;      // has a beginning and an end; otherwise it only happens
  bool active = true;      // beginning or end
  json toJson() const;
};

// Sound on its way to a camera, already in the format that it wants.
class VoiceOutput {
 public:
  virtual ~VoiceOutput() = default;
  struct Format {
    std::string encoder = "pcm_alaw";
    int rate = 8000, channels = 1;
  };
  virtual Format format() const = 0;
  virtual bool start(const vss::media::StreamInfo& info, std::string* err) = 0;  // track 0
  virtual bool write(const vss::media::Packet& packet) = 0;                      // false: the way is closed
};

class CameraControl {
 public:
  virtual ~CameraControl() = default;
  virtual void start() = 0;
  virtual void stop() = 0;
  // {"state":"ready|connecting|error","error","ptz":null|{"pan_tilt","zoom","home","save","presets":[{"token","name"}]},
  //  "talk":bool,"events":bool,"active":[{"kind","text","since"}],"last_event"}
  json status() const;
  // {"action":"move","x","y","zoom"} with speeds from -1 to 1, to be repeated every second: the
  // camera stops when nobody does. With "seconds" it moves for that time, up to 60. "stop", "home", "goto" and "delete" with "preset", "save" with "name" and
  // maybe "preset". Waits for the camera. Throws std::invalid_argument with a text for the user.
  virtual void command(const json& c) = 0;
  virtual std::unique_ptr<VoiceOutput> voice(std::string* err) = 0;  // connects
  // Events after `id`. Waits up to `waitMs` for one.
  std::vector<CameraEvent> events(uint64_t after, int waitMs) const;

 protected:
  void report(CameraEvent e);           // keeps it, and what is active
  void clearActive();
  void set(const char* key, json value);  // in the status
  void wake();                          // everybody who waits for events

  mutable std::mutex mu_;
  mutable std::condition_variable news_;
  std::deque<CameraEvent> events_;
  std::map<std::string, CameraEvent> active_;  // by topic and source
  json status_ = {{"state", "connecting"}, {"error", ""}, {"ptz", nullptr}, {"talk", false}, {"events", false}};
  std::atomic<bool> stop_{false};
};

struct ControlConfig {
  std::string device;            // ONVIF device service, "" if the camera has none
  std::string user, password;
  std::string profile;           // of the stream, "" for the first that can be moved
  bool events = true, talk = true;
  bool verifyTls = true;
  std::string stream;            // RTSP address, for speaking
};

class LocalControl : public CameraControl {
 public:
  explicit LocalControl(ControlConfig config);
  ~LocalControl() override { stop(); }
  void start() override;
  void stop() override;
  void command(const json& c) override;
  std::unique_ptr<VoiceOutput> voice(std::string* err) override;

 private:
  struct Order {
    json command;
    std::promise<std::string> done;  // error text or ""
  };
  void run();        // connection and events
  void work();       // commands, in their order
  void connect();
  void checkVoice();
  void loadPresets(onvif::Soap& soap);
  void listen();     // until an error
  void received(const vss::xml::Node& message);
  void execute(const json& c);
  void halt();
  bool pause(int ms);

  const ControlConfig config_;
  onvif::Soap watcher_, commander_;  // one for each thread
  std::string ptz_, eventsAt_, profile_;  // addresses of the services
  bool panTilt_ = false, zoom_ = false;
  bool voiceKnown_ = false;

  std::mutex orderMu_;
  std::condition_variable orderCv_;
  std::deque<std::shared_ptr<Order>> orders_;
  int64_t movingUntil_ = 0;  // of the working thread, like the next one
  int stopTries_ = 0;
  std::thread watching_, working_;
};

// A camera of another relay, with an access token that allows control.
class RemoteControl : public CameraControl {
 public:
  RemoteControl(std::string url, std::string camera, std::string token, bool verifyTls);
  ~RemoteControl() override { stop(); }
  void start() override;
  void stop() override;
  void command(const json& c) override;
  std::unique_ptr<VoiceOutput> voice(std::string* err) override;

 private:
  void run();
  const std::string base_, token_;
  const bool verifyTls_;
  HttpClient watcher_, commander_;
  std::mutex commandMu_;
  std::thread thread_;
};

}  // namespace relay
