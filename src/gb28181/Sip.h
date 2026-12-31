#pragma once
// SIP (RFC 3261) as far as GB/T 28181 uses it: registrations, messages and calls over UDP and TCP.
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include "Common.h"
#include "net/Socket.h"

namespace relay::gb {

struct SipMessage {
  std::string method, uri;  // of a request
  int status = 0;           // of an answer
  std::string reason;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;

  static std::optional<SipMessage> parse(std::string_view text);  // one complete message
  std::string write() const;                                      // adds Content-Length
  bool isRequest() const { return status == 0; }
  std::string header(std::string_view name) const;  // the first one, "" if there is none. Also finds the short names
  void set(const std::string& name, std::string value);
  // An answer to this request
  SipMessage answer(int code) const;
};

// Of a header like "Name" <sip:34020000001320000001@192.168.1.20:5060>;tag=123
std::string sipUser(const std::string& header);
std::string sipUri(const std::string& header);
std::string sipParameter(const std::string& header, const std::string& name);

// The other side. Cameras behind a router can only be reached over the connection that they made.
struct SipPeer {
  std::string ip;
  int port = 0;
  bool tcp = false;
  std::weak_ptr<vss::net::TcpSocket> connection;
};

// What belongs to one call, one subscription or one registration.
struct SipDialog {
  std::string callId, local, remote;  // addresses with their tags, as in From and To of our requests
  std::string target;                 // address in the first line of requests
  int sequence = 0;
  SipDialog() = default;
  SipDialog(const std::string& localUri, const std::string& remoteUri, std::string target);
  static SipDialog of(const SipMessage& request, const SipMessage& ourAnswer);  // when the other side has begun
  SipMessage request(const std::string& method);
  void learn(const SipMessage& answer);  // the tag of the other side
};

class SipEndpoint {
 public:
  // Called on one thread, in order, and must not wait for the network. Without an answer the
  // request is answered later with respond(), an ACK never.
  using Handler = std::function<std::optional<SipMessage>(const SipMessage& request, const SipPeer& from)>;
  // `address`: the own address that this remote one reaches.
  SipEndpoint(std::string bind, int port, Handler handler, std::function<std::string(const std::string& remote)> address);
  ~SipEndpoint();
  bool start();
  void stop();  // ends all waiting

  // Sends and waits for the final answer. Nothing if none came. An INVITE that was accepted has to
  // be confirmed with acknowledge(). `cancel` ends the waiting.
  std::optional<SipMessage> request(SipMessage m, const SipPeer& to, int timeoutMs = 6000, const std::atomic<bool>* cancel = nullptr);
  void hurry() { hurryMs_ = util::steadyMs(); }  // the relay stops: nobody waits longer than a moment
  void acknowledge(SipDialog& dialog, const SipPeer& to);
  void respond(const SipMessage& request, SipMessage answer, const SipPeer& to);
  // Opens a TCP connection. Its requests go to the handler as well.
  bool connect(SipPeer& to, int timeoutMs);

  std::string address(const std::string& remote) const { return address_(remote); }
  std::string contact(const std::string& user, const std::string& remote) const;  // "<sip:user@address:port>"
  int port() const { return port_; }

 private:
  struct Pending {
    std::promise<std::optional<SipMessage>> answer;
    std::atomic<bool> trying{false};
    bool done = false;
  };
  struct Repeat {  // the acceptance of a call over UDP, until it is confirmed
    std::string text;
    SipPeer to;
    int64_t nextMs = 0, endMs = 0;
    int waitMs = 500;
  };
  void listen();                                                 // UDP and timers
  void serve(const std::shared_ptr<vss::net::TcpSocket>& s);     // one TCP connection
  void received(std::string_view text, const SipPeer& from);
  void answered(const SipMessage& m, const SipPeer& from);
  void handle();
  void tick();
  bool send(const std::string& text, const SipPeer& to);

  const std::string bind_;
  const int port_;
  const Handler handler_;
  const std::function<std::string(const std::string&)> address_;
  vss::net::UdpSocket udp_;
  vss::net::TcpServer tcp_;
  std::atomic<bool> stop_{false};
  std::atomic<int64_t> hurryMs_{0};
  std::thread listener_, worker_;

  std::mutex mu_;
  std::map<std::string, std::shared_ptr<Pending>> pending_;  // by branch
  // A request is repeated until its answer arrives: it gets the same one again.
  std::map<std::string, std::string> answered_;
  std::deque<std::pair<int64_t, std::string>> answeredOrder_;  // when to forget them
  std::map<std::string, Repeat> repeats_;                     // by Call-ID
  std::map<std::string, std::pair<int64_t, std::string>> confirmed_;  // ACKs that were sent, by Call-ID
  std::condition_variable cv_;
  std::deque<std::pair<SipMessage, SipPeer>> queue_;
};

}  // namespace relay::gb
