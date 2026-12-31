#pragma once
// Web page, administration API, HLS and DASH delivery and the key service for receivers.
//
// There are three listeners. The plain one is for the local computer; from other computers it only
// serves cameras that are not encrypted. Sign-in, keys and everything else need HTTPS there. The
// third one only has ONVIF for video management systems, many of which do not know HTTPS.
#include <functional>
#include <map>
#include <mutex>
#include <thread>

#include "onvif/Server.h"
#include "relay/Relay.h"

namespace httplib {
class ContentReader;
class Server;
class SSLServer;
struct Request;
struct Response;
}  // namespace httplib

namespace relay {

class WebServer {
 public:
  // `control` ends the program (false) or starts it again (true) on request of an administrator.
  WebServer(Relay& relay, fs::path webRoot, std::function<void(bool restart)> control);
  ~WebServer();
  bool start(std::string* err);
  void stop();

 private:
  using Req = httplib::Request;
  using Res = httplib::Response;
  void routes(httplib::Server& s, bool tls);
  void media(const Req& req, Res& res, const std::string& protocol, bool tls);
  enum class Direction { Play, Publish, Speak };
  void webrtc(const Req& req, Res& res, Direction direction);
  // Name of whoever may control the camera, otherwise answers with an error and returns "".
  std::string controller(const Req& req, Res& res) const;
  void controlRoutes(httplib::Server& s);
  void onvifRoutes(httplib::Server& s, bool tls);
  bool admin(const Req& req, Res& res) const;
  bool signedIn(const Req& req) const;
  void login(const Req& req, Res& res, bool tls);

  Relay& relay_;
  const fs::path web_;
  const std::function<void(bool)> control_;
  onvif::Server onvif_;
  std::unique_ptr<httplib::Server> plain_, vms_;
  std::unique_ptr<httplib::SSLServer> secure_;
  std::vector<std::thread> threads_;
  std::atomic<int> waiting_{0};
  std::atomic<bool> stop_{false};

  mutable std::mutex mu_;
  mutable std::map<std::string, int64_t> sessions_;  // cookie -> last use
  std::map<std::string, std::pair<int, int64_t>> failures_;  // address -> attempts, last one
  std::map<std::string, std::shared_ptr<vss::net::TcpSocket>> tunnels_;  // address and cookie -> RTSP server
};

}  // namespace relay
