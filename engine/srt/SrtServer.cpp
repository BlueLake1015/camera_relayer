#include "srt/SrtServer.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif
#include <srt/srt.h>
#if defined(__has_include)
#if __has_include(<srt/access_control.h>)
#include <srt/access_control.h>
#endif
#endif

#include <atomic>
#include <chrono>
#include <cstring>
#include <list>
#include <map>
#include <mutex>
#include <thread>

#include "core/Log.h"
#include "core/Util.h"
#include "hub/Sink.h"
#include "ingest/Source.h"
#include "media/ByteMuxer.h"
#include "media/ByteQueue.h"
#include "srt/StreamId.h"
#include "srt/TimestampRebaser.h"

#ifndef SRT_REJX_BAD_REQUEST
#define SRT_REJX_BAD_REQUEST 1400
#define SRT_REJX_UNAUTHORIZED 1401
#define SRT_REJX_OVERLOAD 1402
#define SRT_REJX_FORBIDDEN 1403
#define SRT_REJX_CONFLICT 1409
#endif

namespace vss::srt {
namespace {

constexpr int kTsChunk = 1316;  // 7 x 188-byte TS packets per SRT datagram

std::string addrString(const sockaddr* sa) {
  if (!sa) return {};
  char buf[INET6_ADDRSTRLEN] = {0};
  int port = 0;
  if (sa->sa_family == AF_INET) {
    auto* a = reinterpret_cast<const sockaddr_in*>(sa);
    inet_ntop(AF_INET, &a->sin_addr, buf, sizeof(buf));
    port = ntohs(a->sin_port);
  } else if (sa->sa_family == AF_INET6) {
    auto* a = reinterpret_cast<const sockaddr_in6*>(sa);
    inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof(buf));
    port = ntohs(a->sin6_port);
  }
  return std::string(buf) + ":" + std::to_string(port);
}

// Blocking SRT reads report a receive timeout as SRT_ETIMEOUT (or SRT_EASYNCRCV).
bool isTimeout(int err) { return err == SRT_ETIMEOUT || err == SRT_EASYNCRCV; }

std::string ipOf(const std::string& peer) {
  auto c = peer.rfind(':');
  return c == std::string::npos ? peer : peer.substr(0, c);
}

// libsrt log lines -> vss log (syslog numeric levels: 3 error, 4 warning, 5 notice).
void srtLogHandler(void*, int level, const char* /*file*/, int /*line*/, const char* area,
                   const char* message) {
  std::string msg = message ? message : "";
  while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r')) msg.pop_back();
  if (level <= 3)
    LOGE("srt-lib", "{}: {}", area ? area : "", msg);
  else
    LOGW("srt-lib", "{}: {}", area ? area : "", msg);
}

int srtLogLevel(const std::string& name) {
  if (name == "debug") return 7;
  if (name == "info") return 6;
  if (name == "notice") return 5;
  if (name == "warning" || name == "warn") return 4;
  return 3;  // error
}

json sockStats(SRTSOCKET s) {
  SRT_TRACEBSTATS perf;
  std::memset(&perf, 0, sizeof(perf));
  if (srt_bstats(s, &perf, 0) == SRT_ERROR) return json::object();
  return {{"rtt_ms", perf.msRTT},
          {"send_mbps", perf.mbpsSendRate},
          {"recv_mbps", perf.mbpsRecvRate},
          {"bytes_sent", perf.byteSentTotal},
          {"bytes_received", perf.byteRecvTotal},
          {"pkt_send_loss", perf.pktSndLossTotal},
          {"pkt_recv_loss", perf.pktRcvLossTotal},
          {"pkt_retrans", perf.pktRetransTotal},
          {"pkt_recv_drop", perf.pktRcvDropTotal},
          {"pkt_send_drop", perf.pktSndDropTotal}};
}

// Player: hub packets -> MPEG-TS -> 1316-byte SRT datagrams.
class SrtPlaySink : public hub::AsyncSink {
 public:
  SrtPlaySink(SRTSOCKET sock, std::string peer)
      : AsyncSink("srt:" + peer, 4000), sock_(sock), peer_(std::move(peer)) {}
  ~SrtPlaySink() override {
    stopWorker();
    mux_.close(false);
  }
  bool isViewer() const override { return true; }
  json describe() const override {
    return {{"kind", "srt-play"}, {"remote", peer_}, {"bytes_sent", bytes_.load()},
            {"dropped", droppedPackets()}};
  }
  bool everStarted() const { return started_; }
  uint64_t bytesSent() const { return bytes_; }

 protected:
  void handleStart(const media::StreamInfoPtr& info) override {
    if (!info) return;
    rebaser_.restart();
    // Same codecs after a re-publish: keep the TS muxer (continuity counters, PCR)
    // and continue timestamps monotonically.
    if (mux_.isOpen() && info_ && info->compatibleWith(*info_)) {
      info_ = info;
      return;
    }
    mux_.close(false);
    buf_.clear();
    info_ = info;
    media::ByteMuxer::Options o;
    o.format = "mpegts";
    if (int v = info->firstVideo(); v >= 0) o.tracks.push_back(v);
    if (int a = info->firstAudio(); a >= 0) o.tracks.push_back(a);
    o.bufferSize = kTsChunk * 16;
    if (!mux_.open(*info, o, [this](const uint8_t* d, size_t n) {
          buf_.append(reinterpret_cast<const char*>(d), n);
        })) {
      LOGW("srt", "{}: cannot open MPEG-TS muxer: {}", peer_, mux_.error());
      return;
    }
    started_ = true;
  }
  void handlePacket(const media::PacketPtr& in) override {
    if (!mux_.isOpen()) return;
    media::PacketPtr pkt = rebaser_.apply(in);
    if (!mux_.write(*pkt) && !errLogged_) {
      errLogged_ = true;
      LOGW("srt", "{}: {}", peer_, mux_.error());
    }
    flush(false);
  }
  void handleEnd() override { flush(true); }  // keep the muxer: the publisher may return
  void handleIdle() override { flush(true); }

 private:
  void flush(bool partial) {
    size_t off = 0;
    while (!failed_ && buf_.size() - off >= kTsChunk) {
      send(buf_.data() + off, kTsChunk);
      off += kTsChunk;
    }
    if (partial && !failed_ && buf_.size() - off >= 188) {
      size_t n = (buf_.size() - off) / 188 * 188;
      send(buf_.data() + off, n);
      off += n;
    }
    if (failed_) buf_.clear();
    else buf_.erase(0, off);
  }
  void send(const char* d, size_t n) {
    int r = srt_sendmsg2(sock_, d, static_cast<int>(n), nullptr);
    if (r == SRT_ERROR) {
      int e = srt_getlasterror(nullptr);
      if (e == SRT_EASYNCSND) return;  // send buffer full: drop this datagram
      failed_ = true;
      LOGI("srt", "player {} disconnected: {}", peer_, srt_getlasterror_str());
      markStopped();
      return;
    }
    bytes_ += n;
  }

  SRTSOCKET sock_;
  std::string peer_;
  media::ByteMuxer mux_;
  media::StreamInfoPtr info_;
  TimestampRebaser rebaser_;
  std::string buf_;
  std::atomic<uint64_t> bytes_{0};
  std::atomic<bool> started_{false};
  bool failed_ = false;
  bool errLogged_ = false;
};

struct Decision {
  bool publish = false;
  std::string stream;
  std::string user;
  SrtKey key;
  int64_t ts = 0;
};

struct Conn {
  uint64_t id = 0;
  SRTSOCKET sock = SRT_INVALID_SOCK;
  std::string peer;
  Decision d;
  int64_t sinceMs = 0;
  std::thread th;
  std::atomic<bool> done{false};
  std::mutex mu;  // guards sink / queue / source
  std::shared_ptr<SrtPlaySink> sink;
  std::shared_ptr<media::ByteQueue> queue;
  std::atomic<uint64_t> bytesIn{0};
};

}  // namespace

// ============================================================================ Impl

struct SrtServer::Impl {
  Config cfg;
  hub::StreamHub& hub;
  KeyFn keys;
  bool enabled = true;
  std::string bind;
  int port = 9000;
  int latencyMs = 120;
  int maxClients = 200;
  int playWaitS = 10;
  bool started = false;

  SRTSOCKET listener = SRT_INVALID_SOCK;
  int eid = -1;
  std::atomic<bool> running{false};
  std::thread acceptTh;
  std::atomic<uint64_t> seq{0};

  mutable std::mutex mu;
  std::list<std::unique_ptr<Conn>> conns;

  std::mutex decMu;
  std::map<SRTSOCKET, Decision> decisions;

  Impl(Config c, hub::StreamHub& h, KeyFn k) : cfg(std::move(c)), hub(h), keys(std::move(k)) {}

  size_t active() const {
    std::lock_guard<std::mutex> lk(mu);
    size_t n = 0;
    for (auto& c : conns)
      if (!c->done) ++n;
    return n;
  }

  // Decides publish/play + authorization from a streamid; returns 0 or an SRT_REJX code.
  int decide(const std::string& sid, const std::string& peer, Decision* out) {
    auto info = parseStreamId(sid);
    if (!info) {
      LOGW("srt", "{}: rejected, bad streamid '{}'", peer, sid);
      return SRT_REJX_BAD_REQUEST;
    }
    hub::AuthRequest ar;
    ar.action = info->publish ? hub::Action::Publish : hub::Action::Play;
    ar.protocol = "srt";
    ar.stream = info->resource;
    ar.params = info->params;
    ar.remote = ipOf(peer);
    auto res = hub.authorize(ar);
    if (!res.allowed) {
      LOGI("srt", "{}: {} of '{}' denied: {}", peer, info->publish ? "publish" : "play", info->resource,
           res.reason);
      return info->params.empty() ? SRT_REJX_UNAUTHORIZED : SRT_REJX_FORBIDDEN;
    }
    out->publish = info->publish;
    out->stream = res.stream.empty() ? info->resource : res.stream;
    out->user = info->user;
    if (keys) out->key = keys(out->stream, out->publish, info->params);
    out->ts = util::steadyMs();
    if (out->publish) {
      auto s = hub.find(out->stream);
      if (s && s->hasPublisher()) {
        LOGW("srt", "{}: publish rejected, '{}' already has a publisher", peer, out->stream);
        return SRT_REJX_CONFLICT;
      }
    }
    return 0;
  }

  static int listenCb(void* opaque, SRTSOCKET ns, int /*hsversion*/, const sockaddr* peeraddr,
                      const char* streamid) {
    auto* self = static_cast<Impl*>(opaque);
    std::string peer = addrString(peeraddr);
    if (self->active() >= static_cast<size_t>(self->maxClients)) {
      srt_setrejectreason(ns, SRT_REJX_OVERLOAD);
      LOGW("srt", "{}: rejected, max clients ({}) reached", peer, self->maxClients);
      return -1;
    }
    Decision d;
    int code = self->decide(streamid ? streamid : "", peer, &d);
    if (code) {
      srt_setrejectreason(ns, code);
      return -1;
    }
    if (const SrtKey& k = d.key; !k.passphrase.empty()) {
      const bool ok = setFlag(ns, SRTO_PASSPHRASE, k.passphrase.c_str(), static_cast<int>(k.passphrase.size()), "passphrase") &&
                      setFlag(ns, SRTO_PBKEYLEN, &k.keyLength, sizeof(k.keyLength), "pbkeylen");
      if (!ok) return -1;
      if (k.refreshPackets > 0) {
        const int announce = std::max(1, std::min(4096, k.refreshPackets / 4));
        setFlag(ns, SRTO_KMREFRESHRATE, &k.refreshPackets, sizeof(k.refreshPackets), "kmrefreshrate");
        setFlag(ns, SRTO_KMPREANNOUNCE, &announce, sizeof(announce), "kmpreannounce");
      }
    }
    std::lock_guard<std::mutex> lk(self->decMu);
    int64_t now = util::steadyMs();
    for (auto it = self->decisions.begin(); it != self->decisions.end();)
      it = now - it->second.ts > 30000 ? self->decisions.erase(it) : std::next(it);
    self->decisions[ns] = d;
    return 0;
  }

  static bool setFlag(SRTSOCKET s, SRT_SOCKOPT opt, const void* v, int len, const char* name) {
    if (srt_setsockflag(s, opt, v, len) == SRT_ERROR) {
      LOGE("srt", "setsockflag {} failed: {}", name, srt_getlasterror_str());
      return false;
    }
    return true;
  }

  bool open() {
    listener = srt_create_socket();
    if (listener == SRT_INVALID_SOCK) {
      LOGE("srt", "srt_create_socket: {}", srt_getlasterror_str());
      return false;
    }
    SRT_TRANSTYPE tt = SRTT_LIVE;
    setFlag(listener, SRTO_TRANSTYPE, &tt, sizeof(tt), "transtype");
    setFlag(listener, SRTO_LATENCY, &latencyMs, sizeof(latencyMs), "latency");
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(static_cast<uint16_t>(port));
    if (inet_pton(AF_INET, bind.empty() ? "0.0.0.0" : bind.c_str(), &sa.sin_addr) != 1) {
      LOGE("srt", "invalid bind address '{}'", bind);
      return false;
    }
    // The callback has to be there before listening starts: libsrt refuses it afterwards, and
    // connections would be accepted without their key.
    if (srt_bind(listener, reinterpret_cast<sockaddr*>(&sa), static_cast<int>(sizeof(sa))) == SRT_ERROR ||
        srt_listen_callback(listener, &Impl::listenCb, this) == SRT_ERROR || srt_listen(listener, 64) == SRT_ERROR) {
      LOGE("srt", "listen on port {} failed: {}", port, srt_getlasterror_str());
      return false;
    }
    eid = srt_epoll_create();
    int events = SRT_EPOLL_IN | SRT_EPOLL_ERR;
    srt_epoll_add_usock(eid, listener, &events);
    return true;
  }

  void acceptLoop() {
    util::setThreadName("srt-accept");
    while (running) {
      SRT_EPOLL_EVENT ev[4];
      int n = srt_epoll_uwait(eid, ev, 4, 250);
      reap(false);
      if (n <= 0 || !running) continue;
      sockaddr_storage ss{};
      int len = static_cast<int>(sizeof(ss));
      SRTSOCKET s = srt_accept(listener, reinterpret_cast<sockaddr*>(&ss), &len);
      if (s == SRT_INVALID_SOCK) continue;
      auto c = std::make_unique<Conn>();
      c->id = ++seq;
      c->sock = s;
      c->peer = addrString(reinterpret_cast<sockaddr*>(&ss));
      c->sinceMs = util::nowMs();
      bool have = false;
      {
        std::lock_guard<std::mutex> lk(decMu);
        auto it = decisions.find(s);
        if (it != decisions.end()) {
          c->d = it->second;
          decisions.erase(it);
          have = true;
        }
      }
      if (!have) {
        LOGE("srt", "{}: connection without a decision closed", c->peer);
        srt_close(s);
        continue;
      }
      Conn* cp = c.get();
      std::lock_guard<std::mutex> lk(mu);
      cp->th = std::thread([this, cp] {
        util::setThreadName("srt-conn");
        try {
          serve(*cp);
        } catch (const std::exception& e) {
          LOGE("srt", "{}: {}", cp->peer, e.what());
        }
        srt_close(cp->sock);
        cp->done = true;
      });
      conns.push_back(std::move(c));
    }
  }

  void reap(bool all) {
    std::list<std::unique_ptr<Conn>> dead;
    {
      std::lock_guard<std::mutex> lk(mu);
      for (auto it = conns.begin(); it != conns.end();) {
        if (all || (*it)->done) {
          dead.push_back(std::move(*it));
          it = conns.erase(it);
        } else {
          ++it;
        }
      }
    }
    for (auto& c : dead) {
      if (all) {
        srt_close(c->sock);
        std::lock_guard<std::mutex> lk(c->mu);
        if (c->queue) c->queue->close();
      }
      if (c->th.joinable()) c->th.join();
    }
  }

  void serve(Conn& c) {
    int rcvTimeout = 500, sndTimeout = 3000;
    srt_setsockflag(c.sock, SRTO_RCVTIMEO, &rcvTimeout, sizeof(rcvTimeout));
    srt_setsockflag(c.sock, SRTO_SNDTIMEO, &sndTimeout, sizeof(sndTimeout));
    if (c.d.publish)
      servePublisher(c);
    else
      servePlayer(c);
  }

  void servePublisher(Conn& c) {
    auto q = std::make_shared<media::ByteQueue>(8 * 1024 * 1024);
    ingest::SourceConfig sc;
    sc.stream = c.d.stream;
    sc.format = "mpegts";
    sc.protocol = "srt";
    sc.reconnect = false;
    sc.realtime = 0;
    sc.remote = c.peer;
    sc.id = "srt-" + std::to_string(c.id);
    auto src = std::make_unique<ingest::FFmpegSource>(hub, sc, q);
    if (!src->start()) {
      LOGW("srt", "{}: publish of '{}' rejected: {}", c.peer, c.d.stream, src->lastError());
      return;
    }
    {
      std::lock_guard<std::mutex> lk(c.mu);
      c.queue = q;
    }
    LOGI("srt", "{} publishing '{}'", c.peer, c.d.stream);
    std::vector<char> buf(2048);
    while (running) {
      int n = srt_recvmsg(c.sock, buf.data(), static_cast<int>(buf.size()));
      if (n == SRT_ERROR) {
        if (!isTimeout(srt_getlasterror(nullptr))) break;
      } else if (n > 0) {
        c.bytesIn += static_cast<uint64_t>(n);
        if (!q->write(reinterpret_cast<const uint8_t*>(buf.data()), static_cast<size_t>(n))) break;
      }
      auto st = src->state();
      if (st == ingest::FFmpegSource::State::Stopped || st == ingest::FFmpegSource::State::Failed) break;
      if (srt_getsockstate(c.sock) >= SRTS_BROKEN) break;
    }
    q->close();
    src->stop();
    LOGI("srt", "{} stopped publishing '{}' ({} bytes)", c.peer, c.d.stream, c.bytesIn.load());
  }

  void servePlayer(Conn& c) {
    auto sink = std::make_shared<SrtPlaySink>(c.sock, c.peer);
    sink->startWorker();
    {
      std::lock_guard<std::mutex> lk(c.mu);
      c.sink = sink;
    }
    hub.subscribe(c.d.stream, sink);
    LOGI("srt", "{} playing '{}'", c.peer, c.d.stream);
    int64_t start = util::steadyMs();
    // Players never send payload; watch the socket state instead of reading
    // (blocking reads with a timeout make libsrt log a warning every time).
    while (running && sink->alive()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
      if (srt_getsockstate(c.sock) >= SRTS_BROKEN) break;
      if (!sink->everStarted() && util::steadyMs() - start > static_cast<int64_t>(playWaitS) * 1000) {
        LOGI("srt", "{}: stream '{}' not available, closing", c.peer, c.d.stream);
        break;
      }
    }
    hub.unsubscribe(c.d.stream, sink.get());
    sink->stopWorker();
    LOGI("srt", "{} stopped playing '{}' ({} bytes)", c.peer, c.d.stream, sink->bytesSent());
  }
};

// ============================================================================ SrtServer

SrtServer::SrtServer(Config cfg, hub::StreamHub& hub, KeyFn keys)
    : impl_(std::make_unique<Impl>(std::move(cfg), hub, std::move(keys))) {}

SrtServer::~SrtServer() { stop(); }

bool SrtServer::start() {
  auto& d = *impl_;
  d.enabled = d.cfg.get<bool>("/srt/enabled", true);
  if (!d.enabled) {
    LOGI("srt", "SRT server disabled");
    return true;
  }
  if (d.running) return true;
  d.bind = d.cfg.get<std::string>("/srt/bind", "127.0.0.1");
  d.port = d.cfg.get<int>("/srt/port", 9000);
  d.latencyMs = d.cfg.get<int>("/srt/latency_ms", 120);
  d.maxClients = d.cfg.get<int>("/srt/max_clients", 200);
  d.playWaitS = d.cfg.get<int>("/srt/play_wait_s", 10);
  media::initFFmpeg();
  if (srt_startup() < 0) {
    LOGE("srt", "srt_startup failed");
    return false;
  }
  srt_setloghandler(nullptr, &srtLogHandler);
  srt_setloglevel(srtLogLevel(d.cfg.get<std::string>("/srt/lib_log_level", "error")));
#ifdef SRT_LOGF_DISABLE_TIME
  srt_setlogflags(SRT_LOGF_DISABLE_TIME | SRT_LOGF_DISABLE_THREADNAME | SRT_LOGF_DISABLE_SEVERITY |
                  SRT_LOGF_DISABLE_EOL);
#endif
  d.started = true;
  if (!d.open()) {
    if (d.listener != SRT_INVALID_SOCK) srt_close(d.listener);
    d.listener = SRT_INVALID_SOCK;
    srt_cleanup();
    d.started = false;
    return false;
  }
  d.running = true;
  d.acceptTh = std::thread([this] { impl_->acceptLoop(); });
  LOGI("srt", "SRT server on port {} (latency {} ms)", d.port, d.latencyMs);
  return true;
}

void SrtServer::stop() {
  auto& d = *impl_;
  if (!d.running.exchange(false)) return;
  if (d.acceptTh.joinable()) d.acceptTh.join();
  if (d.eid >= 0) srt_epoll_release(d.eid);
  d.eid = -1;
  srt_close(d.listener);
  d.listener = SRT_INVALID_SOCK;
  d.reap(true);
  srt_setloghandler(nullptr, nullptr);
  if (d.started) srt_cleanup();
  d.started = false;
  LOGI("srt", "SRT server stopped");
}

void SrtServer::kick(const std::string& stream) {
  std::lock_guard<std::mutex> lk(impl_->mu);
  for (auto& c : impl_->conns)
    if (!c->done && !c->d.publish && c->d.stream == stream) srt_close(c->sock);
}

json SrtServer::stats() const {
  auto& d = *impl_;
  json list = json::array();
  int pubs = 0, players = 0;
  {
    std::lock_guard<std::mutex> lk(d.mu);
    for (auto& c : d.conns) {
      if (c->done) continue;
      json j = {{"id", c->id},
                {"remote", c->peer},
                {"stream", c->d.stream},
                {"mode", c->d.publish ? "publish" : "play"},
                {"since", util::isoTime(c->sinceMs)}};
      if (!c->d.user.empty()) j["user"] = c->d.user;
      j["cipher"] = c->d.key.passphrase.empty() ? "" : "AES-" + std::to_string(c->d.key.keyLength * 8);
      j["srt"] = sockStats(c->sock);
      if (c->d.publish) {
        ++pubs;
        j["bytes_in"] = c->bytesIn.load();
      } else {
        ++players;
        std::lock_guard<std::mutex> clk(c->mu);
        if (c->sink) j["bytes_out"] = c->sink->bytesSent();
      }
      list.push_back(std::move(j));
    }
  }
  return {{"enabled", d.enabled},
          {"port", d.port},
          {"running", d.running.load()},
          {"latency_ms", d.latencyMs},
          {"publishers", pubs},
          {"players", players},
          {"sessions", list}};
}

}  // namespace vss::srt
