#pragma once
// DTLS 1.2 handshake that makes the SRTP keys of one connection (RFC 5764). Both sides have a
// certificate made for this connection only. The session descriptions carry its fingerprint, so
// it is as trustworthy as the HTTPS connection that they were exchanged on.
#include <functional>

#include "Common.h"

struct ssl_st;
struct ssl_ctx_st;
struct bio_st;

namespace relay::webrtc {

class Dtls {
 public:
  using Send = std::function<void(const uint8_t*, size_t)>;
  explicit Dtls(Send send);
  ~Dtls();
  Dtls(const Dtls&) = delete;
  Dtls& operator=(const Dtls&) = delete;

  const std::string& fingerprint() const { return fingerprint_; }  // "sha-256 AB:CD:..."
  // `client`: we begin. `peer`: fingerprint that the other side must have.
  void start(bool client, const std::string& peer);
  void receive(const uint8_t* data, size_t size);
  void tick();   // sends lost messages again
  void close();  // tells the other side

  bool started() const { return started_; }
  bool connected() const { return connected_; }
  bool closed() const { return closed_; }  // by the other side, or failed: see error()
  const std::string& error() const { return error_; }
  // Master key and salt, 30 bytes, after the handshake.
  const std::string& sendKey() const { return sendKey_; }
  const std::string& receiveKey() const { return receiveKey_; }
  std::string cipher() const;

 private:
  void advance();
  void flush();
  void fail(const std::string& why);

  const Send send_;
  ssl_ctx_st* ctx_ = nullptr;
  ssl_st* ssl_ = nullptr;
  bio_st *in_ = nullptr, *out_ = nullptr;  // owned by ssl_
  std::string fingerprint_, peer_, error_, sendKey_, receiveKey_;
  bool client_ = false, started_ = false, connected_ = false, closed_ = false;
};

}  // namespace relay::webrtc
