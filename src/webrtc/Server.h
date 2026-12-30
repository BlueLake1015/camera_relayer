#pragma once
// WebRTC over HTTP: receivers fetch a camera with WHEP, cameras send with WHIP (RFC 9725). The web
// server passes the session descriptions on; all media goes through one UDP port.
#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <thread>

#include "hub/StreamHub.h"
#include "ingest/Source.h"
#include "net/Socket.h"
#include "webrtc/Peer.h"
#include "webrtc/Tracks.h"

namespace relay::webrtc {

class Server {
 public:
  Server(vss::hub::StreamHub& hub, std::string bind, int port);
  ~Server();
  bool start();
  void stop();

  struct Answer {
    int status;           // of HTTP
    std::string text;     // session description, or what is wrong
    std::string session;  // id
  };
  struct Offer {
    std::string stream;               // of the hub, already authorized
    std::string sdp;
    std::string remote;               // address of the HTTP client, for the monitoring
    std::vector<std::string> hosts;   // our IPv4 addresses, the most likely one first
    uint32_t epoch = 0;               // key epoch of the camera, 0: not encrypted
  };
  Answer play(const Offer& offer);
  Answer publish(const Offer& offer);
  // A connection that only brings sound. `sound` gets every packet and returns false to end it;
  // `ended` is called once, from another thread.
  using Sound = std::function<bool(const Codec&, const uint8_t*, size_t)>;
  Answer listen(const Offer& offer, Sound sound, std::function<void()> ended);
  bool end(const std::string& session);

  void kick(const std::string& stream);
  // Every connection has keys of its own. Those of receivers that were made before this key epoch
  // are too old: the receivers have to connect again.
  void expire(const std::string& stream, uint32_t epoch);
  // [{"id","stream","mode":"play|publish","remote","cipher","since","bytes",...}]
  json stats() const;

 private:
  struct Session;
  class Viewer;
  Answer keep(std::shared_ptr<Session> s, std::string answer);
  std::shared_ptr<Session> begin(const Offer& offer, const Sdp& remote, const std::vector<Media>& media, Peer::Receive receive, std::string* answer);
  std::vector<std::shared_ptr<Session>> sessions() const;
  void receiveLoop();
  void careLoop();

  vss::hub::StreamHub& hub_;
  const std::string bind_;
  const int port_;
  vss::net::UdpSocket socket_;
  std::atomic<bool> stop_{false};
  std::thread receiver_, care_;

  mutable std::mutex mu_;
  std::map<std::string, std::shared_ptr<Session>> sessions_;  // by id
  std::map<std::string, std::weak_ptr<Session>> names_;       // by our ICE user name
};

}  // namespace relay::webrtc
