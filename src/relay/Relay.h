#pragma once
// The relay itself: runs the cameras and the protocol servers, decides who may connect, changes
// keys when they are due and keeps the numbers for the monitoring page.
#include <atomic>
#include <deque>
#include <functional>
#include <thread>

#include "control/Voice.h"
#include "hub/StreamHub.h"
#include "ingest/Source.h"
#include "net/Socket.h"
#include "relay/Packager.h"
#include "relay/PushOutput.h"
#include "relay/SecureStage.h"
#include "relay/Settings.h"
#include "relay/Upstream.h"
#include "rtmp/RtmpServer.h"
#include "rtsp/RtspServer.h"
#include "srt/SrtServer.h"
#include "webrtc/Server.h"

namespace relay {

namespace gb {
class Service;
}

struct Event {
  uint64_t id;
  int64_t ms;
  std::string level, camera, text;  // level: info, warn, error
};

class Relay {
 public:
  explicit Relay(fs::path dataDir);  // throws std::runtime_error
  ~Relay();
  void start();
  void stop();

  Settings& settings() { return settings_; }
  Identity& identity() { return identity_; }

  // ---- administration; std::invalid_argument has a text for the user
  void putCamera(const json& config, bool create);
  void removeCamera(const std::string& id);
  void rotateKeys(const std::string& camera, bool revoke);
  void rotateSigning();
  bool importRoot(const std::string& cert, const std::string& key, std::string* err);
  // Applies what can be changed while running. True if a restart is needed for the rest.
  bool putServer(const json& config);
  void changePassword(const std::string& password);
  void event(const std::string& level, const std::string& camera, const std::string& text);
  json findCameras() const;  // ONVIF, takes about two seconds
  // onvif::probe() with {"device","user","password","verify_tls"}, or with "camera", "control" and "input" as
  // in the configuration of a camera, where passwords may be masked.
  json askCamera(const json& j) const;
  // {"devices":[...],"microphones":[{"id","name"}]} of this computer
  json findDevices() const;
  json findNdi(const std::string& hosts) const;  // ndi::find()
  json findGb() const;                           // gb::Service::find()

  // ---- monitoring
  json status() const;
  json history(const std::string& camera) const;
  json viewers() const;
  std::vector<Event> events(uint64_t after) const;

  // ---- receivers
  // Checks token and camera; "" or a reason. `proof`: instead of a token that was sent.
  std::string authorizePlay(const std::string& camera, const std::string& protocol, const std::string& token, const Proof& proof = {}) const;
  // Lets an administrator see the picture without an access token, also when RTSP is switched off
  // for receivers. Valid for a connection within 30 seconds.
  std::string previewToken(const std::string& camera);
  json pullInfo(const std::string& camera) const;  // null if unknown
  std::string sdp(const std::string& camera, const std::string& pushId) const;
  std::shared_ptr<Packager> packager(const std::string& camera) const;
  std::shared_ptr<KeyRing> keys(const std::string& camera) const;
  // What RTSP receivers get, null if the camera is unknown or switched off.
  std::shared_ptr<vss::hub::Stream> output(const std::string& camera) const;
  // An RTSP connection of a receiver that comes in through HTTP, or HTTPS with `cipher`. Null if
  // that is switched off.
  std::shared_ptr<vss::net::TcpSocket> rtspTunnel(const std::string& remote, const std::string& cipher) const;
  // Session descriptions of WebRTC. `token`: access token or publish key. `admin`: signed in, needs no
  // token. `hosts`: addresses that this relay was reached by, they are offered first.
  webrtc::Server::Answer webrtcPlay(const std::string& camera, const std::string& sdp, const std::string& token, bool admin, const std::string& remote, std::vector<std::string> hosts);
  webrtc::Server::Answer webrtcPublish(const std::string& camera, const std::string& sdp, const std::string& key, const std::string& remote, std::vector<std::string> hosts);
  bool webrtcEnd(const std::string& session);

  // ---- moving cameras, their events, speaking through them
  std::shared_ptr<CameraControl> control(const std::string& camera) const;  // null: unknown or switched off
  // Who wants something of a camera: "" if the token does not allow control.
  std::string mayControl(const std::string& camera, const std::string& token) const;
  std::string speak(const std::string& camera, const std::string& who);  // Voice::begin()
  std::shared_ptr<Voice> voice(const std::string& camera) const;
  webrtc::Server::Answer webrtcSpeak(const std::string& camera, const std::string& sdp, const std::string& who, const std::string& remote, std::vector<std::string> hosts);

  // HLS and DASH players make single requests; they count as connected for a while.
  void countHttp(const std::string& camera, const std::string& protocol, const std::string& remote, size_t bytes);

  // Names and addresses this relay is reached by, for the certificate.
  std::vector<std::string> hostNames() const;
  void onServerCert(std::function<void(const ServerCert&)> fn);
  ServerCert serverCert() const;

 private:
  struct Runtime;
  struct Sample {
    int64_t ms;
    double inKbps, outKbps, fps;
    int viewers;
  };
  struct HttpViewer {
    std::string camera, protocol, remote;
    int64_t sinceMs, lastMs;
    uint64_t bytes;
  };

  std::shared_ptr<Runtime> find(const std::string& id) const;
  void startCamera(const Camera& c);
  void stopCamera(const std::string& id);
  void startServers();
  void stopServers();
  void startGb();
  std::shared_ptr<webrtc::Server> webrtcServer() const;
  std::vector<std::string> webrtcHosts(std::vector<std::string> hosts) const;
  void applyCertificate();
  void writeTrust();
  vss::hub::AuthResult authorize(const vss::hub::AuthRequest& r) const;
  vss::srt::SrtKey srtKey(const std::string& stream, bool publish, const std::map<std::string, std::string>& params) const;
  std::shared_ptr<CameraControl> makeControl(const Camera& c) const;
  vss::rtsp::RtspServer::Listener listener(const vss::hub::AuthRequest& r);  // for speaking over RTSP
  void saveKeys(const Runtime& r) const;
  void newKeys(Runtime& r, bool revoke, const char* why);
  void loop();
  void sample();

  const fs::path data_;
  Vault vault_;
  Settings settings_;
  Identity identity_;
  vss::hub::StreamHub hub_;
  std::shared_ptr<vss::net::TlsContext> tls_ = std::make_shared<vss::net::TlsContext>();
  std::function<void(const ServerCert&)> certFn_;

  mutable std::mutex adminMu_;  // one configuration change at a time
  mutable std::mutex mu_;       // cameras_, servers
  std::map<std::string, std::shared_ptr<Runtime>> cameras_;
  std::unique_ptr<vss::rtsp::RtspServer> rtsp_, rtsps_;
  std::unique_ptr<vss::rtmp::RtmpServer> rtmp_, rtmps_;
  std::unique_ptr<vss::srt::SrtServer> srt_;
  std::shared_ptr<webrtc::Server> webrtc_;
  std::shared_ptr<gb::Service> gb_;
  json serverErrors_ = json::object();

  mutable std::mutex eventMu_;
  std::deque<Event> events_;
  uint64_t nextEvent_ = 1;

  mutable std::mutex statMu_;
  std::map<std::string, HttpViewer> http_;
  mutable std::map<std::string, std::pair<std::string, int64_t>> previews_;  // token -> camera, end
  std::map<std::string, uint64_t> lastBytes_;
  int64_t lastSampleMs_ = 0;

  std::atomic<bool> stop_{false};
  std::thread thread_;
  const int64_t startedMs_ = util::nowMs();
};

}  // namespace relay
