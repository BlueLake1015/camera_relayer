#pragma once
// Minimal portable (Winsock2 / BSD) blocking sockets + a thread-per-connection
// TCP server used by the RTMP and RTSP servers.
#include <atomic>
#include <cstdint>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

struct ssl_st;
struct ssl_ctx_st;

namespace vss::net {

// Server certificate of the TLS listeners (RTSPS, RTMPS). It can be replaced while they run:
// new connections get the new one.
class TlsContext {
 public:
  // PEM texts; the certificate may be followed by its chain. False (and `err`) if they do not match.
  bool load(const std::string& certPem, const std::string& keyPem, std::string* err);
  std::shared_ptr<ssl_ctx_st> current() const;

 private:
  mutable std::mutex mu_;
  std::shared_ptr<ssl_ctx_st> ctx_;
};

#ifdef _WIN32
using sock_t = uintptr_t;
#else
using sock_t = int;
#endif
inline constexpr sock_t kInvalidSocket = static_cast<sock_t>(-1);

void initSockets();  // WSAStartup on Windows; no-op elsewhere
std::string lastSocketError();

// Where a host name or address literal points. Private covers loopback, link-local, private,
// shared, multicast and reserved ranges, and any name with at least one such address.
enum class HostScope { Public, Private, Unresolved };
HostScope hostScope(const std::string& host);
// The same rule for one resolved address (a sockaddr of `size` bytes).
bool publicAddress(const void* address, int size);
std::string addressText(const void* address, int size);  // numeric, without the port
std::vector<std::string> resolve(const std::string& host);  // numeric addresses, empty when unknown
std::vector<std::string> localAddresses();                  // IPv4 addresses of this computer, without loopback
std::string localAddressFor(const std::string& remote);     // the one that `remote` (IPv4) sees, "" if there is no way to it

class TcpSocket {
 public:
  TcpSocket() = default;
  TcpSocket(sock_t fd, std::string peerIp, int peerPort);
  ~TcpSocket();
  TcpSocket(const TcpSocket&) = delete;
  TcpSocket& operator=(const TcpSocket&) = delete;

  bool connect(const std::string& host, int port, int timeoutMs = 5000);
  bool sendAll(const void* data, size_t len);  // thread-safe w.r.t. other senders
  // >0 bytes read, 0 peer closed, -1 error, -2 timeout
  int recvSome(void* buf, size_t len);
  bool recvExact(void* buf, size_t len);  // false on close/error/timeout
  void setRecvTimeout(int ms);
  void setSendTimeout(int ms);
  void setNoDelay(bool on);
  void shutdown();  // unblocks a reader on another thread
  void close();
  // Server side TLS handshake. All later traffic of this socket is encrypted.
  bool startTls(ssl_ctx_st* ctx, int timeoutMs, std::string* err);
  // The same as a client. `caFile`: PEM file with trusted roots, "" does not check the certificate.
  bool connectTls(const std::string& host, const std::string& caFile, int timeoutMs, std::string* err);
  bool secure() const { return secure_; }
  // Two connected sockets in this process. The first one says that it is connected to `peer`, over a
  // connection protected with `cipher`: for connections that come in through something else.
  static std::pair<std::shared_ptr<TcpSocket>, std::shared_ptr<TcpSocket>> pair(const std::string& peer, const std::string& cipher);
  // TLS 1.3: replaces the traffic keys of both directions without interrupting the connection.
  // False for other connections (their keys last until they reconnect).
  bool updateKeys();
  std::string tlsInfo() const;  // "TLSv1.3 TLS_AES_256_GCM_SHA384"
  bool valid() const { return fd_ != kInvalidSocket; }
  sock_t fd() const { return fd_.load(); }
  const std::string& peerIp() const { return peerIp_; }
  int peerPort() const { return peerPort_; }
  std::string peer() const { return peerIp_ + ":" + std::to_string(peerPort_); }
  std::string localIp() const;
  uint64_t bytesSent() const { return sent_; }
  uint64_t bytesReceived() const { return recvd_; }

 private:
  std::atomic<sock_t> fd_{kInvalidSocket};
  std::string peerIp_, outerCipher_;
  int peerPort_ = 0;
  bool handshake(ssl_ctx_st* ctx, bool server, const std::string& host, int timeoutMs, std::string* err);
  bool sendTls(const char* p, size_t len);
  int recvTls(void* buf, size_t len);

  std::mutex sendMu_;
  std::atomic<uint64_t> sent_{0}, recvd_{0};
  // Never reset: once a socket is encrypted nothing may leave it in the clear, not even while
  // another thread closes it.
  std::atomic<bool> secure_{false};
  ssl_st* ssl_ = nullptr;
  mutable std::mutex sslMu_;  // one SSL call at a time; never held while waiting for the network
  std::atomic<bool> updateKeys_{false};
  int recvTimeoutMs_ = 0, sendTimeoutMs_ = 0;
};

class TcpListener {
 public:
  ~TcpListener() { close(); }
  bool listen(const std::string& bindAddr, int port, int backlog = 256);
  std::unique_ptr<TcpSocket> accept(int timeoutMs);  // nullptr on timeout/error
  void close();
  int port() const { return port_; }

 private:
  sock_t fd_ = kInvalidSocket;
  int port_ = 0;
};

class UdpSocket {
 public:
  ~UdpSocket() { close(); }
  // Port 0: any. `shared`: other programs may use the port as well, for multicast.
  bool bind(const std::string& addr, int port, bool shared = false);
  int localPort() const { return port_; }
  bool sendTo(const std::string& ip, int port, const void* data, size_t len);
  // bytes, 0 timeout, -1 error
  int recvFrom(void* buf, size_t len, std::string* ip, int* port, int timeoutMs);
  bool setBroadcast(bool on);  // allow sending to broadcast addresses
  bool setMulticastInterface(const std::string& ip);  // local address from which multicast is sent
  bool joinMulticast(const std::string& group, const std::string& ip);  // receives it in the network of this local address
  void close();
  bool valid() const { return fd_ != kInvalidSocket; }

 private:
  sock_t fd_ = kInvalidSocket;
  int port_ = 0;
};

// Accept loop + one thread per connection. stop() shuts every client down and joins.
class TcpServer {
 public:
  using Handler = std::function<void(const std::shared_ptr<TcpSocket>&)>;
  ~TcpServer() { stop(); }
  // Connections above `maxConnections` are closed at once. With `tls` the handler gets sockets
  // on which the handshake is complete.
  bool start(const std::string& bindAddr, int port, Handler handler, std::string name, size_t maxConnections = 1000,
             std::shared_ptr<TlsContext> tls = nullptr);
  void stop();
  // Serves a connection that was made in another way. False if there are too many.
  bool adopt(std::shared_ptr<TcpSocket> sock);
  int updateKeys();  // see TcpSocket::updateKeys; returns the number of updated connections
  size_t connections() const;
  int port() const { return listener_.port(); }

 private:
  struct Conn {
    std::shared_ptr<TcpSocket> sock;
    std::thread th;
    std::atomic<bool> done{false};
  };
  void acceptLoop();
  bool add(std::shared_ptr<TcpSocket> sock, std::shared_ptr<TlsContext> tls);
  void reap(bool all);

  TcpListener listener_;
  Handler handler_;
  std::string name_;
  std::shared_ptr<TlsContext> tls_;
  size_t max_ = 1000;
  std::atomic<uint64_t> refused_{0};
  std::atomic<bool> running_{false};
  std::thread acceptThread_;
  mutable std::mutex mu_;
  std::list<std::unique_ptr<Conn>> conns_;
};

}  // namespace vss::net
