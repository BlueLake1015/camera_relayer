#pragma once
// Configuration, kept in <data>/settings.json and edited on the web page. Passwords, keys and
// addresses with credentials are sealed in the file and masked in everything sent to a browser.
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <vector>

#include "security/Vault.h"

namespace relay {

struct PushTarget {
  std::string id, url, passphrase, streamId;
  bool verifyTls = true, enabled = true;
  bool operator==(const PushTarget&) const = default;
};

struct Camera {
  std::string id, name;
  bool enabled = true;

  // Where the video comes from:
  //   pull   rtsp(s), rtmp(s), srt, http(s) with HLS, DASH, FLV, TS or MJPEG, udp, rtp, whep(s)
  //   push   the camera connects to this relay with RTMP, RTSP, SRT or WebRTC (WHIP) and the publish key
  //   rtp    RTP or SRTP to a local port, described by an SDP
  //   relay  another camera relayer
  std::string inputType = "pull";
  std::string url, sdp;
  std::string transport = "tcp";  // of RTSP: tcp, udp, multicast, http (tunnel)
  bool verifyTls = true;
  std::string publishKey, publishPassphrase;
  std::string relayCamera, relayToken, relayProtocol = "srt";
  int rtpPort = 0;

  bool encrypt = true;
  int rotateSeconds = 3600;       // 0: only by hand
  std::string sign = "relay";     // relay, keep, off
  std::string verify = "report";  // report, require, off

  // ONVIF, for moving the camera and for what it reports. Without user and password those of the
  // stream address are used.
  std::string onvifUrl, onvifUser, onvifPassword, onvifProfile;
  bool onvifEvents = true;
  bool talk = true;  // speaking through the camera, if it can do that

  bool requireToken = true;
  std::map<std::string, bool> outputs = {{"rtsp", true}, {"rtmp", true}, {"srt", true}, {"hls", true}, {"dash", true}, {"webrtc", true}};
  double segmentSeconds = 2;
  std::vector<PushTarget> push;

  bool operator==(const Camera&) const = default;

  json toJson(bool withSecrets) const;  // without: masked, for the web page
  // `old`: replaces masked values. Throws std::invalid_argument with a text for the user.
  static Camera fromJson(const json& j, const Camera* old);
  void check() const;
};

struct AccessToken {
  std::string id, name, secret;
  std::vector<std::string> cameras;  // empty: all
  int64_t createdMs = 0, expiresMs = 0;
  bool control = false;  // may move the cameras and speak through them
  bool allows(const std::string& camera, int64_t now) const;
  json toJson() const;
};

// Whether somebody knows a secret. With a digest login they prove it without sending it.
using Proof = std::function<bool(const std::string& secret)>;
Proof knows(std::string secret);  // was sent as it is

struct Server {
  std::string id;                     // 32 hex digits, made once: tells relays apart
  std::string name;                   // of this relay
  std::string publicHost;             // host name or address in links and in the certificate
  std::string httpBind = "127.0.0.1", bind;  // `bind` is for all other ports, empty: all addresses
  std::map<std::string, int> ports = {{"http", 8090}, {"https", 8443}, {"rtsp", 8554}, {"rtsps", 8322}, {"rtmp", 1935}, {"rtmps", 1936}, {"srt", 9000}, {"webrtc", 8189}, {"onvif", 8899}};
  bool discovery = true;              // answers when programs search the network for ONVIF cameras
  int srtLatencyMs = 200;
  int signingHours = 24;              // life of a signing key, 0: only by hand
  int certificateDays = 90;           // life of our server certificate
  std::string certPem, keyPem;        // own server certificate instead of ours
  std::string trustedRoots;           // PEM: signers and servers accepted in addition to the system's
  std::string logLevel = "info";

  json toJson(bool withSecrets) const;
  static Server fromJson(const json& j, const Server* old);
};

class Settings {
 public:
  Settings(const Vault& vault, fs::path file);  // throws std::runtime_error on a damaged file

  Server server() const;
  std::vector<Camera> cameras() const;
  std::optional<Camera> camera(const std::string& id) const;
  std::vector<AccessToken> tokens() const;
  // The access token that allows a camera, or, without `camera`, any that is still valid.
  std::optional<AccessToken> authorize(const Proof& proof, const std::string& camera = {}) const;
  std::optional<AccessToken> authorize(const std::string& secret, const std::string& camera) const { return authorize(knows(secret), camera); }

  void setServer(Server s);
  void putCamera(Camera c);
  void removeCamera(const std::string& id);
  AccessToken addToken(const std::string& name, std::vector<std::string> cameras, int64_t expiresMs, bool control);
  bool removeToken(const std::string& id);
  bool checkPassword(const std::string& password) const;
  bool hasPassword() const;
  void setPassword(const std::string& password);

 private:
  void save();  // with the lock held

  const Vault& vault_;
  const fs::path file_;
  mutable std::mutex mu_;
  Server server_;
  std::vector<Camera> cameras_;
  std::vector<AccessToken> tokens_;
  std::string passwordHash_;
};

inline constexpr const char* kMask = "********";

}  // namespace relay
