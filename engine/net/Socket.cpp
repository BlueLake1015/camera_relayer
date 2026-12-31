#include "net/Socket.h"

#include <cstring>
#include <mutex>

#include "core/Log.h"
#include "core/Util.h"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

#include <algorithm>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using socklen_t = int;
#define VSS_CLOSESOCK closesocket
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#define VSS_CLOSESOCK ::close
#endif

namespace vss::net {

void initSockets() {
#ifdef _WIN32
  static std::once_flag once;
  std::call_once(once, [] {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
  });
#endif
}

std::string lastSocketError() {
#ifdef _WIN32
  return "wsa error " + std::to_string(WSAGetLastError());
#else
  return std::strerror(errno);
#endif
}

static bool wouldBlockOrTimeout() {
#ifdef _WIN32
  int e = WSAGetLastError();
  return e == WSAETIMEDOUT || e == WSAEWOULDBLOCK;
#else
  return errno == EAGAIN || errno == EWOULDBLOCK || errno == ETIMEDOUT;
#endif
}

static void addrToString(const sockaddr_storage& ss, std::string* ip, int* port) {
  char buf[INET6_ADDRSTRLEN] = {0};
  if (ss.ss_family == AF_INET) {
    auto* a = reinterpret_cast<const sockaddr_in*>(&ss);
    inet_ntop(AF_INET, &a->sin_addr, buf, sizeof(buf));
    if (port) *port = ntohs(a->sin_port);
  } else if (ss.ss_family == AF_INET6) {
    auto* a = reinterpret_cast<const sockaddr_in6*>(&ss);
    inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof(buf));
    if (port) *port = ntohs(a->sin6_port);
  }
  if (ip) *ip = buf;
}

static int pollOne(sock_t fd, bool forRead, int timeoutMs) {
#ifdef _WIN32
  WSAPOLLFD p{};
  p.fd = fd;
  p.events = forRead ? POLLRDNORM : POLLWRNORM;
  return WSAPoll(&p, 1, timeoutMs);
#else
  pollfd p{};
  p.fd = fd;
  p.events = forRead ? POLLIN : POLLOUT;
  return ::poll(&p, 1, timeoutMs);
#endif
}

static bool publicV4(uint32_t a) {
  const auto in = [a](uint32_t net, int bits) { return (a ^ net) >> (32 - bits) == 0; };
  return !(in(0x00000000, 8) || in(0x0A000000, 8) || in(0x64400000, 10) || in(0x7F000000, 8) || in(0xA9FE0000, 16) ||
           in(0xAC100000, 12) || in(0xC0000000, 24) || in(0xC0000200, 24) || in(0xC0A80000, 16) ||
           in(0xC6120000, 15) || in(0xC6336400, 24) || in(0xCB007100, 24) || in(0xE0000000, 4) || in(0xF0000000, 4));
}

bool publicAddress(const void* address, int size) {
  const auto* sa = static_cast<const sockaddr*>(address);
  if (sa && size >= static_cast<int>(sizeof(sockaddr_in)) && sa->sa_family == AF_INET)
    return publicV4(ntohl(static_cast<const sockaddr_in*>(address)->sin_addr.s_addr));
  if (!sa || size < static_cast<int>(sizeof(sockaddr_in6)) || sa->sa_family != AF_INET6) return false;
  const auto* b = reinterpret_cast<const uint8_t*>(&static_cast<const sockaddr_in6*>(address)->sin6_addr);
  const auto v4 = [b](int at) {
    return uint32_t(b[at]) << 24 | uint32_t(b[at + 1]) << 16 | uint32_t(b[at + 2]) << 8 | b[at + 3];
  };
  // Only global unicast. 6to4 and NAT64 addresses embed an IPv4 destination.
  if (b[0] == 0x20 && b[1] == 0x02) return publicV4(v4(2));
  if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b) return publicV4(v4(12));
  return (b[0] & 0xE0) == 0x20 && !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00);
}

std::string addressText(const void* address, int size) {
  char text[NI_MAXHOST];
  return getnameinfo(static_cast<const sockaddr*>(address), static_cast<socklen_t>(size), text, sizeof text, nullptr, 0,
                     NI_NUMERICHOST) == 0 ? text : "an unknown address";
}

static addrinfo* lookup(const std::string& host) {
  initSockets();
  addrinfo hints{}, *res = nullptr;
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  return host.empty() || getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 ? nullptr : res;
}

HostScope hostScope(const std::string& host) {
  auto* res = lookup(host);
  if (!res) return HostScope::Unresolved;
  bool open = true;
  for (auto* ai = res; ai; ai = ai->ai_next) open = open && publicAddress(ai->ai_addr, static_cast<int>(ai->ai_addrlen));
  freeaddrinfo(res);
  return open ? HostScope::Public : HostScope::Private;
}

std::vector<std::string> resolve(const std::string& host) {
  std::vector<std::string> out;
  auto* res = lookup(host);
  for (auto* ai = res; ai; ai = ai->ai_next) out.push_back(addressText(ai->ai_addr, static_cast<int>(ai->ai_addrlen)));
  if (res) freeaddrinfo(res);
  return out;
}

std::vector<std::string> localAddresses() {
  std::vector<std::string> out;
#ifdef _WIN32
  char name[256];
  initSockets();
  if (gethostname(name, sizeof(name)) == 0)
    for (auto& a : resolve(name))
      if (a.find(':') == std::string::npos && a.rfind("127.", 0) != 0 && a.rfind("169.254.", 0) != 0) out.push_back(a);
#else
  ifaddrs* list = nullptr;
  if (getifaddrs(&list) != 0) return out;
  for (auto* i = list; i; i = i->ifa_next)
    if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && (i->ifa_flags & IFF_UP) && !(i->ifa_flags & IFF_LOOPBACK))
      out.push_back(addressText(i->ifa_addr, sizeof(sockaddr_in)));
  freeifaddrs(list);
#endif
  return out;
}

std::string localAddressFor(const std::string& remote) {
  initSockets();
  sockaddr_in to{}, own{};
  to.sin_family = AF_INET;
  to.sin_port = htons(9);
  if (inet_pton(AF_INET, remote.c_str(), &to.sin_addr) != 1) return {};
  const sock_t fd = static_cast<sock_t>(::socket(AF_INET, SOCK_DGRAM, 0));
  if (fd == kInvalidSocket) return {};
  socklen_t len = sizeof(own);
  // Nothing is sent: this only looks up the route.
  const bool ok = ::connect(fd, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0 && getsockname(fd, reinterpret_cast<sockaddr*>(&own), &len) == 0;
  VSS_CLOSESOCK(fd);
  return ok ? addressText(&own, sizeof(own)) : "";
}

// ---------------------------------------------------------------- TcpSocket

TcpSocket::TcpSocket(sock_t fd, std::string ip, int port)
    : fd_(fd), peerIp_(std::move(ip)), peerPort_(port) {}

TcpSocket::~TcpSocket() { close(); }

std::pair<std::shared_ptr<TcpSocket>, std::shared_ptr<TcpSocket>> TcpSocket::pair(const std::string& peer, const std::string& cipher) {
  TcpListener listener;
  if (!listener.listen("127.0.0.1", 0, 4)) return {};
  auto outside = std::make_shared<TcpSocket>();
  if (!outside->connect("127.0.0.1", listener.port(), 2000)) return {};
  sockaddr_in own{};
  socklen_t len = sizeof(own);
  if (getsockname(outside->fd_, reinterpret_cast<sockaddr*>(&own), &len) != 0) return {};
  for (int i = 0; i < 4; ++i) {
    std::shared_ptr<TcpSocket> inside(listener.accept(2000));
    if (!inside) break;
    if (inside->peerPort_ != ntohs(own.sin_port)) continue;  // another program was faster
    inside->peerIp_ = peer;
    inside->outerCipher_ = cipher;
    inside->setNoDelay(true);
    outside->setNoDelay(true);
    return {std::move(inside), std::move(outside)};
  }
  return {};
}

bool TcpSocket::connect(const std::string& host, int port, int timeoutMs) {
  initSockets();
  close();
  addrinfo hints{}, *res = nullptr;
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0 || !res)
    return false;
  bool ok = false;
  for (auto* ai = res; ai && !ok; ai = ai->ai_next) {
    sock_t fd = static_cast<sock_t>(::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol));
    if (fd == kInvalidSocket) continue;
#ifdef _WIN32
    u_long nb = 1;
    ioctlsocket(fd, FIONBIO, &nb);
#else
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
#endif
    int r = ::connect(fd, ai->ai_addr, static_cast<socklen_t>(ai->ai_addrlen));
    if (r != 0 && pollOne(fd, false, timeoutMs) > 0) {
      int err = 0;
      socklen_t len = sizeof(err);
      getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len);
      r = err == 0 ? 0 : -1;
    }
#ifdef _WIN32
    nb = 0;
    ioctlsocket(fd, FIONBIO, &nb);
#else
    fcntl(fd, F_SETFL, fl);
#endif
    if (r == 0) {
      fd_ = fd;
      sockaddr_storage ss{};
      std::memcpy(&ss, ai->ai_addr, ai->ai_addrlen);
      addrToString(ss, &peerIp_, &peerPort_);
      ok = true;
    } else {
      VSS_CLOSESOCK(fd);
    }
  }
  freeaddrinfo(res);
  return ok;
}

bool TcpSocket::sendAll(const void* data, size_t len) {
  std::lock_guard<std::mutex> lk(sendMu_);
  const char* p = static_cast<const char*>(data);
  if (secure_) return sendTls(p, len);
  while (len > 0 && fd_ != kInvalidSocket) {
#ifdef _WIN32
    int n = ::send(fd_, p, static_cast<int>(std::min<size_t>(len, 1 << 20)), 0);
#else
    ssize_t n = ::send(fd_, p, len, MSG_NOSIGNAL);
#endif
    if (n <= 0) return false;
    p += n;
    len -= static_cast<size_t>(n);
    sent_ += static_cast<uint64_t>(n);
  }
  return len == 0;
}

int TcpSocket::recvSome(void* buf, size_t len) {
  if (fd_ == kInvalidSocket) return -1;
  if (secure_) return recvTls(buf, len);
#ifdef _WIN32
  int n = ::recv(fd_, static_cast<char*>(buf), static_cast<int>(len), 0);
#else
  ssize_t n = ::recv(fd_, buf, len, 0);
#endif
  if (n > 0) {
    recvd_ += static_cast<uint64_t>(n);
    return static_cast<int>(n);
  }
  if (n == 0) return 0;
  return wouldBlockOrTimeout() ? -2 : -1;
}

bool TcpSocket::recvExact(void* buf, size_t len) {
  char* p = static_cast<char*>(buf);
  while (len > 0) {
    int n = recvSome(p, len);
    if (n <= 0) return false;
    p += n;
    len -= static_cast<size_t>(n);
  }
  return true;
}

void TcpSocket::setRecvTimeout(int ms) {
  recvTimeoutMs_ = ms;
#ifdef _WIN32
  DWORD v = static_cast<DWORD>(ms);
  setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&v), sizeof(v));
#else
  timeval tv{ms / 1000, (ms % 1000) * 1000};
  setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
}

void TcpSocket::setSendTimeout(int ms) {
  sendTimeoutMs_ = ms;
#ifdef _WIN32
  DWORD v = static_cast<DWORD>(ms);
  setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&v), sizeof(v));
#else
  timeval tv{ms / 1000, (ms % 1000) * 1000};
  setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

void TcpSocket::setNoDelay(bool on) {
  int v = on ? 1 : 0;
  setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&v), sizeof(v));
}

void TcpSocket::shutdown() {
  if (fd_ == kInvalidSocket) return;
#ifdef _WIN32
  ::shutdown(fd_, SD_BOTH);
#else
  ::shutdown(fd_, SHUT_RDWR);
#endif
}

void TcpSocket::close() {
  {
    std::lock_guard<std::mutex> lk(sslMu_);
    SSL_free(ssl_);
    ssl_ = nullptr;
  }
  if (const sock_t fd = fd_.exchange(kInvalidSocket); fd != kInvalidSocket) VSS_CLOSESOCK(fd);
}

std::string TcpSocket::localIp() const {
  sockaddr_storage ss{};
  socklen_t len = sizeof(ss);
  if (getsockname(fd_, reinterpret_cast<sockaddr*>(&ss), &len) != 0) return {};
  std::string ip;
  addrToString(ss, &ip, nullptr);
  return ip;
}

// ---------------------------------------------------------------- TLS

static std::string sslError() {
  char text[256] = "connection closed";
  if (const auto e = ERR_get_error()) ERR_error_string_n(e, text, sizeof(text));
  ERR_clear_error();
  return text;
}

bool TlsContext::load(const std::string& certPem, const std::string& keyPem, std::string* err) {
  std::shared_ptr<SSL_CTX> ctx(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
  std::unique_ptr<BIO, decltype(&BIO_free)> cb(BIO_new_mem_buf(certPem.data(), static_cast<int>(certPem.size())), BIO_free);
  std::unique_ptr<BIO, decltype(&BIO_free)> kb(BIO_new_mem_buf(keyPem.data(), static_cast<int>(keyPem.size())), BIO_free);
  std::unique_ptr<X509, decltype(&X509_free)> cert(PEM_read_bio_X509(cb.get(), nullptr, nullptr, nullptr), X509_free);
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(PEM_read_bio_PrivateKey(kb.get(), nullptr, nullptr, nullptr),
                                                          EVP_PKEY_free);
  if (!cert || !key || SSL_CTX_use_certificate(ctx.get(), cert.get()) != 1 ||
      SSL_CTX_use_PrivateKey(ctx.get(), key.get()) != 1 || SSL_CTX_check_private_key(ctx.get()) != 1) {
    if (err) *err = !cert ? "no certificate in PEM format" : !key ? "no private key in PEM format" : sslError();
    ERR_clear_error();
    return false;
  }
  while (X509* extra = PEM_read_bio_X509(cb.get(), nullptr, nullptr, nullptr)) SSL_CTX_add_extra_chain_cert(ctx.get(), extra);
  ERR_clear_error();
  SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION);
  SSL_CTX_set_options(ctx.get(), SSL_OP_NO_RENEGOTIATION);
  SSL_CTX_set_mode(ctx.get(), SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  std::lock_guard<std::mutex> lk(mu_);
  ctx_ = std::move(ctx);
  return true;
}

std::shared_ptr<ssl_ctx_st> TlsContext::current() const {
  std::lock_guard<std::mutex> lk(mu_);
  return ctx_;
}

// SSL objects allow one call at a time, but one thread reads a connection while another one
// writes. The socket is therefore non-blocking and all waiting happens outside of the lock.
bool TcpSocket::startTls(ssl_ctx_st* ctx, int timeoutMs, std::string* err) { return handshake(ctx, true, "", timeoutMs, err); }

bool TcpSocket::connectTls(const std::string& host, const std::string& caFile, int timeoutMs, std::string* err) {
  std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
  if (!ctx) return false;
  SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION);
  if (!caFile.empty()) {
    if (SSL_CTX_load_verify_locations(ctx.get(), caFile.c_str(), nullptr) != 1) {
      if (err) *err = "cannot read the trusted certificates";
      return false;
    }
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
  }
  return handshake(ctx.get(), false, host, timeoutMs, err);
}

bool TcpSocket::handshake(ssl_ctx_st* ctx, bool server, const std::string& host, int timeoutMs, std::string* err) {
#ifdef _WIN32
  u_long nb = 1;
  ioctlsocket(fd_, FIONBIO, &nb);
#else
  fcntl(fd_, F_SETFL, fcntl(fd_, F_GETFL, 0) | O_NONBLOCK);
#endif
  secure_ = true;
  ssl_ = SSL_new(ctx);
  SSL_set_fd(ssl_, static_cast<int>(fd_.load()));
  if (!server) {
    in6_addr address;
    const bool literal = inet_pton(AF_INET, host.c_str(), &address) == 1 || inet_pton(AF_INET6, host.c_str(), &address) == 1;
    if (literal) X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl_), host.c_str());
    else SSL_set1_host(ssl_, host.c_str()), SSL_set_tlsext_host_name(ssl_, host.c_str());
  }
  const int64_t deadline = util::steadyMs() + timeoutMs;
  for (;;) {
    ERR_clear_error();
    const int r = server ? SSL_accept(ssl_) : SSL_connect(ssl_);
    if (r == 1) return true;
    const int e = SSL_get_error(ssl_, r);
    const auto left = static_cast<int>(deadline - util::steadyMs());
    if ((e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) || left <= 0 ||
        pollOne(fd_, e == SSL_ERROR_WANT_READ, left) < 0) {
      if (err) *err = left <= 0 ? "timeout" : sslError();
      return false;
    }
  }
}

bool TcpSocket::sendTls(const char* p, size_t len) {
  if (updateKeys_.exchange(false)) {
    std::lock_guard<std::mutex> lk(sslMu_);
    if (ssl_) SSL_key_update(ssl_, SSL_KEY_UPDATE_REQUESTED);
  }
  while (len > 0) {
    int n, e;
    {
      std::lock_guard<std::mutex> lk(sslMu_);
      if (!ssl_) return false;
      ERR_clear_error();
      n = SSL_write(ssl_, p, static_cast<int>(std::min<size_t>(len, 1 << 20)));
      e = n > 0 ? 0 : SSL_get_error(ssl_, n);
    }
    if (n > 0) {
      p += n;
      len -= static_cast<size_t>(n);
      sent_ += static_cast<uint64_t>(n);
    } else if ((e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) ||
               pollOne(fd_, e == SSL_ERROR_WANT_READ, sendTimeoutMs_ > 0 ? sendTimeoutMs_ : -1) <= 0) {
      return false;
    }
  }
  return true;
}

int TcpSocket::recvTls(void* buf, size_t len) {
  const int64_t deadline = util::steadyMs() + recvTimeoutMs_;
  for (;;) {
    int n, e;
    {
      std::lock_guard<std::mutex> lk(sslMu_);
      if (!ssl_) return -1;
      ERR_clear_error();
      n = SSL_read(ssl_, buf, static_cast<int>(len));
      e = n > 0 ? 0 : SSL_get_error(ssl_, n);
    }
    if (n > 0) {
      recvd_ += static_cast<uint64_t>(n);
      return n;
    }
    if (e == SSL_ERROR_ZERO_RETURN) return 0;
    if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return -1;
    int left = -1;
    if (recvTimeoutMs_ > 0 && (left = static_cast<int>(deadline - util::steadyMs())) <= 0) return -2;
    const int r = pollOne(fd_, e == SSL_ERROR_WANT_READ, left);
    if (r == 0) return -2;
    if (r < 0) return -1;
  }
}

bool TcpSocket::updateKeys() {
  std::lock_guard<std::mutex> lk(sslMu_);
  if (!ssl_ || SSL_version(ssl_) != TLS1_3_VERSION) return false;
  updateKeys_ = true;  // sent ahead of the next data: not possible in the middle of a write
  return true;
}

std::string TcpSocket::tlsInfo() const {
  std::lock_guard<std::mutex> lk(sslMu_);
  return ssl_ ? std::string(SSL_get_version(ssl_)) + " " + SSL_get_cipher_name(ssl_) : outerCipher_;
}

// ---------------------------------------------------------------- TcpListener

bool TcpListener::listen(const std::string& bindAddr, int port, int backlog) {
  initSockets();
  addrinfo hints{}, *res = nullptr;
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;
  const char* host = bindAddr.empty() ? nullptr : bindAddr.c_str();
  if (getaddrinfo(host, std::to_string(port).c_str(), &hints, &res) != 0 || !res) return false;
  sock_t fd = static_cast<sock_t>(::socket(res->ai_family, res->ai_socktype, res->ai_protocol));
  if (fd == kInvalidSocket) {
    freeaddrinfo(res);
    return false;
  }
  int one = 1;
#ifndef _WIN32
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#else
  setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&one), sizeof(one));
#endif
  if (::bind(fd, res->ai_addr, static_cast<socklen_t>(res->ai_addrlen)) != 0 ||
      ::listen(fd, backlog) != 0) {
    LOGE("net", "listen {}:{} failed: {}", bindAddr, port, lastSocketError());
    VSS_CLOSESOCK(fd);
    freeaddrinfo(res);
    return false;
  }
  freeaddrinfo(res);
  fd_ = fd;
  sockaddr_storage ss{};
  socklen_t len = sizeof(ss);
  getsockname(fd_, reinterpret_cast<sockaddr*>(&ss), &len);
  addrToString(ss, nullptr, &port_);
  return true;
}

std::unique_ptr<TcpSocket> TcpListener::accept(int timeoutMs) {
  if (fd_ == kInvalidSocket) return nullptr;
  if (pollOne(fd_, true, timeoutMs) <= 0) return nullptr;
  sockaddr_storage ss{};
  socklen_t len = sizeof(ss);
  sock_t c = static_cast<sock_t>(::accept(fd_, reinterpret_cast<sockaddr*>(&ss), &len));
  if (c == kInvalidSocket) return nullptr;
  std::string ip;
  int port = 0;
  addrToString(ss, &ip, &port);
  if (ip.rfind("::ffff:", 0) == 0) ip = ip.substr(7);
  return std::make_unique<TcpSocket>(c, ip, port);
}

void TcpListener::close() {
  if (fd_ != kInvalidSocket) {
    VSS_CLOSESOCK(fd_);
    fd_ = kInvalidSocket;
  }
}

// ---------------------------------------------------------------- UdpSocket

bool UdpSocket::bind(const std::string& addr, int port, bool shared) {
  initSockets();
  close();
  sock_t fd = static_cast<sock_t>(::socket(AF_INET, SOCK_DGRAM, 0));
  if (fd == kInvalidSocket) return false;
  if (shared) {
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
  }
  sockaddr_in sa{};
  sa.sin_family = AF_INET;
  sa.sin_port = htons(static_cast<uint16_t>(port));
  inet_pton(AF_INET, addr.empty() ? "0.0.0.0" : addr.c_str(), &sa.sin_addr);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0) {
    VSS_CLOSESOCK(fd);
    return false;
  }
  int buf = 2 * 1024 * 1024;
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buf), sizeof(buf));
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buf), sizeof(buf));
  fd_ = fd;
  socklen_t len = sizeof(sa);
  getsockname(fd_, reinterpret_cast<sockaddr*>(&sa), &len);
  port_ = ntohs(sa.sin_port);
  return true;
}

bool UdpSocket::setBroadcast(bool on) {
  if (fd_ == kInvalidSocket) return false;
  int v = on ? 1 : 0;
  return setsockopt(fd_, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&v), sizeof(v)) == 0;
}

bool UdpSocket::setMulticastInterface(const std::string& ip) {
  in_addr a{};
  if (fd_ == kInvalidSocket || inet_pton(AF_INET, ip.c_str(), &a) != 1) return false;
  return setsockopt(fd_, IPPROTO_IP, IP_MULTICAST_IF, reinterpret_cast<const char*>(&a), sizeof(a)) == 0;
}

bool UdpSocket::joinMulticast(const std::string& group, const std::string& ip) {
  ip_mreq m{};
  if (fd_ == kInvalidSocket || inet_pton(AF_INET, group.c_str(), &m.imr_multiaddr) != 1 || inet_pton(AF_INET, ip.c_str(), &m.imr_interface) != 1) return false;
  return setsockopt(fd_, IPPROTO_IP, IP_ADD_MEMBERSHIP, reinterpret_cast<const char*>(&m), sizeof(m)) == 0;
}

bool UdpSocket::sendTo(const std::string& ip, int port, const void* data, size_t len) {
  if (fd_ == kInvalidSocket) return false;
  sockaddr_in sa{};
  sa.sin_family = AF_INET;
  sa.sin_port = htons(static_cast<uint16_t>(port));
  if (inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1) return false;
  auto n = ::sendto(fd_, static_cast<const char*>(data), static_cast<int>(len), 0,
                    reinterpret_cast<sockaddr*>(&sa), sizeof(sa));
  return n == static_cast<decltype(n)>(len);
}

int UdpSocket::recvFrom(void* buf, size_t len, std::string* ip, int* port, int timeoutMs) {
  if (fd_ == kInvalidSocket) return -1;
  int pr = pollOne(fd_, true, timeoutMs);
  if (pr == 0) return 0;
  if (pr < 0) return -1;
  sockaddr_storage ss{};
  socklen_t sl = sizeof(ss);
  auto n = ::recvfrom(fd_, static_cast<char*>(buf), static_cast<int>(len), 0,
                      reinterpret_cast<sockaddr*>(&ss), &sl);
  if (n < 0) return -1;
  if (ip || port) addrToString(ss, ip, port);
  return static_cast<int>(n);
}

void UdpSocket::close() {
  if (fd_ != kInvalidSocket) {
    VSS_CLOSESOCK(fd_);
    fd_ = kInvalidSocket;
  }
}

// ---------------------------------------------------------------- TcpServer

bool TcpServer::start(const std::string& bindAddr, int port, Handler handler, std::string name,
                      size_t maxConnections, std::shared_ptr<TlsContext> tls) {
  if (running_) return true;
  tls_ = std::move(tls);
  max_ = std::max<size_t>(1, maxConnections);
  if (!listener_.listen(bindAddr, port)) return false;
  handler_ = std::move(handler);
  name_ = std::move(name);
  running_ = true;
  acceptThread_ = std::thread([this] { acceptLoop(); });
  LOGI("net", "{} listening on {}:{}", name_, bindAddr.empty() ? "*" : bindAddr, listener_.port());
  return true;
}

void TcpServer::acceptLoop() {
  util::setThreadName((name_ + "-accept").c_str());
  while (running_) {
    auto s = listener_.accept(250);
    reap(false);
    if (!s) continue;
    add(std::move(s), tls_);
  }
}

bool TcpServer::adopt(std::shared_ptr<TcpSocket> sock) { return running_ && add(std::move(sock), nullptr); }

bool TcpServer::add(std::shared_ptr<TcpSocket> sock, std::shared_ptr<TlsContext> tls) {
  if (connections() >= max_) {
    if (refused_++ % 1000 == 0) LOGW("net", "{}: connection limit of {} reached", name_, max_);
    return false;
  }
  sock->setNoDelay(true);
  auto conn = std::make_unique<Conn>();
  Conn* c = conn.get();
  c->sock = std::move(sock);
  std::lock_guard<std::mutex> lk(mu_);
  if (!running_) return false;  // stop() has ended the others already
  c->th = std::thread([this, c, tls] {
    util::setThreadName(name_.c_str());
    try {
      std::string err;
      const auto ctx = tls ? tls->current() : nullptr;
      if (tls && (!ctx || !c->sock->startTls(ctx.get(), 10000, &err)))
        LOGI("net", "{}: TLS handshake with {} failed: {}", name_, c->sock->peerIp(), err);
      else
        handler_(c->sock);
    } catch (const std::exception& e) {
      LOGE("net", "{} handler error: {}", name_, e.what());
    }
    c->sock->close();
    c->done = true;
  });
  conns_.push_back(std::move(conn));
  return true;
}

void TcpServer::reap(bool all) {
  std::list<std::unique_ptr<Conn>> dead;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = conns_.begin(); it != conns_.end();) {
      if (all || (*it)->done) {
        dead.push_back(std::move(*it));
        it = conns_.erase(it);
      } else {
        ++it;
      }
    }
  }
  for (auto& c : dead) {
    if (all) c->sock->shutdown();
    if (c->th.joinable()) c->th.join();
  }
}

void TcpServer::stop() {
  if (!running_.exchange(false)) return;
  if (acceptThread_.joinable()) acceptThread_.join();  // it looks at running_ four times a second
  listener_.close();
  reap(true);
}

int TcpServer::updateKeys() {
  std::vector<std::shared_ptr<TcpSocket>> socks;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& c : conns_)
      if (!c->done) socks.push_back(c->sock);
  }
  return static_cast<int>(std::count_if(socks.begin(), socks.end(), [](auto& s) { return s->updateKeys(); }));
}

size_t TcpServer::connections() const {
  std::lock_guard<std::mutex> lk(mu_);
  size_t n = 0;
  for (auto& c : conns_)
    if (!c->done) ++n;
  return n;
}

}  // namespace vss::net
