#include "rtsp/RtspServer.h"

#include <atomic>
#include <chrono>
#include <cstring>
#include <map>
#include <optional>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

#include "core/Crypto.h"
#include "core/Digest.h"
#include "core/Log.h"
#include "core/Util.h"
#include "hub/Sink.h"
#include "ingest/Source.h"
#include "media/ByteMuxer.h"
#include "net/Socket.h"
#include "rtsp/RtspProtocol.h"
#include "rtsp/TimestampRebaser.h"

namespace vss::rtsp {
namespace {

constexpr int kRtpMaxPacket = 1400;
constexpr const char* kServerName = "CameraRelayer/1.0";
constexpr const char* kRealm = "camera-relayer";
constexpr const char* kBackchannel = "www.onvif.org/ver20/backchannel";
constexpr const char* kPublic =
    "OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, TEARDOWN, GET_PARAMETER, SET_PARAMETER";
constexpr const char* kPublicPush =
    "OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, TEARDOWN, GET_PARAMETER, SET_PARAMETER, ANNOUNCE, RECORD";

using Headers = std::vector<std::pair<std::string, std::string>>;

media::ByteMuxer::Options rtpOptions(int track, int position, int64_t ssrc = 0, int seq = -1) {
  media::ByteMuxer::Options o;
  o.format = "rtp";
  o.tracks = {track};
  o.maxPacketSize = kRtpMaxPacket;
  o.bufferSize = 4096;
  o.muxOptions = {{"payload_type", 96 + position}};
  if (ssrc) o.muxOptions["ssrc"] = media::ByteMuxer::rtpSsrcOption(static_cast<uint32_t>(ssrc));
  if (seq >= 0) o.muxOptions["seq"] = seq & 0xFFFF;
  return o;
}

// Tracks that can be carried over RTP: first video + first audio whose codec the
// FFmpeg RTP muxer accepts. Position in the result == SDP media index == streamid.
std::vector<int> playableTracks(const media::StreamInfo& info) {
  std::vector<int> cand;
  if (int v = info.firstVideo(); v >= 0) cand.push_back(v);
  if (int a = info.firstAudio(); a >= 0) cand.push_back(a);
  std::vector<int> out;
  for (int idx : cand) {
    media::ByteMuxer m;
    if (m.open(info, rtpOptions(idx, static_cast<int>(out.size())), [](const uint8_t*, size_t) {}))
      out.push_back(idx);
    else
      LOGW("rtsp", "track {} ({}) cannot be sent over RTP: {}", idx,
           info.tracks[static_cast<size_t>(idx)].codecName(), m.error());
  }
  return out;
}

std::string buildSdp(const media::StreamInfo& src, const std::string& title) {
  media::StreamInfo info = src;
  info.metadata["title"] = title;
  auto tracks = playableTracks(info);
  std::vector<std::unique_ptr<media::ByteMuxer>> muxers;
  std::vector<media::ByteMuxer*> ptrs;
  for (size_t k = 0; k < tracks.size(); ++k) {
    auto m = std::make_unique<media::ByteMuxer>();
    if (!m->open(info, rtpOptions(tracks[k], static_cast<int>(k)), [](const uint8_t*, size_t) {}))
      return {};
    ptrs.push_back(m.get());
    muxers.push_back(std::move(m));
  }
  std::string sdp = media::ByteMuxer::sdp(ptrs);
  if (sdp.empty()) return sdp;
  if (sdp.find("\nc=") == std::string::npos) {
    auto t = sdp.find("\r\nt=");
    if (t != std::string::npos) sdp.insert(t + 2, "c=IN IP4 0.0.0.0\r\n");
  }
  return sdp;
}

uint32_t random32() {
  auto b = crypto::randomBytes(4);
  uint32_t v = 0;
  std::memcpy(&v, b.data(), 4);
  return v ? v : 0x5653530Au;
}

std::string hex32(uint32_t v) {
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%08X", v);
  return buf;
}

// Per-track output state; shared between the session (control) and the sink (media).
struct TrackOut {
  int k = 0;
  bool tcp = false;
  int chRtp = 0, chRtcp = 1;
  std::shared_ptr<net::UdpSocket> rtpSock, rtcpSock;
  int serverPort = 0;
  std::string clientIp;
  int clientRtp = 0, clientRtcp = 0;
  uint32_t ssrc = 0;
  std::atomic<uint32_t> nextSeq{0};
};

// Keeps a stream "wanted" between DESCRIBE and PLAY (triggers on-demand channels).
struct ProbeSink : hub::IStreamSink {
  void onStart(const media::StreamInfoPtr&) override {}
  void onPacket(const media::PacketPtr&) override {}
  void onEnd() override {}
  json describe() const override { return {{"kind", "rtsp-describe"}}; }
};

class RtspPlaySink : public hub::AsyncSink {
 public:
  RtspPlaySink(std::string sessionId, std::string remote, std::vector<std::shared_ptr<TrackOut>> tracks,
               std::shared_ptr<net::TcpSocket> tcp)
      : AsyncSink("rtsp:" + sessionId, 3000),
        session_(std::move(sessionId)),
        remote_(std::move(remote)),
        tracks_(std::move(tracks)),
        tcp_(std::move(tcp)) {
    for (auto& t : tracks_) {
      if (t && t->tcp) anyTcp_ = true;
      if (t && !t->tcp) anyUdp_ = true;
    }
  }
  ~RtspPlaySink() override {
    stopWorker();
    closeMuxers();
  }
  bool isViewer() const override { return true; }
  json describe() const override {
    return {{"kind", "rtsp-play"},
            {"remote", remote_},
            {"session", session_},
            {"transport", anyTcp_ ? "tcp" : "udp"},
            {"bytes_sent", bytes_.load()},
            {"dropped", droppedPackets()}};
  }
  uint64_t bytesSent() const { return bytes_; }

 protected:
  void handleStart(const media::StreamInfoPtr& info) override {
    if (!info) return;
    rebaser_.restart();
    // Same codecs after a re-publish: keep the RTP muxers (SSRC, sequence numbers and
    // RTP clock stay continuous); timestamps are re-based to continue monotonically.
    if (!muxers_.empty() && info_ && info->compatibleWith(*info_)) {
      info_ = info;
      return;
    }
    closeMuxers();
    info_ = info;
    auto idx = playableTracks(*info);
    for (size_t k = 0; k < idx.size() && k < tracks_.size(); ++k) {
      auto t = tracks_[k];
      if (!t) continue;
      auto m = std::make_unique<media::ByteMuxer>();
      TrackOut* tp = t.get();
      auto opt = rtpOptions(idx[k], static_cast<int>(k), t->ssrc, static_cast<int>(t->nextSeq.load() & 0xFFFF));
      if (!m->open(*info, opt, [this, tp](const uint8_t* d, size_t n) { emit(*tp, d, n); })) {
        LOGW("rtsp", "session {}: cannot open RTP muxer for track {}: {}", session_, idx[k], m->error());
        continue;
      }
      muxers_.push_back(std::move(m));
    }
  }
  void handlePacket(const media::PacketPtr& in) override {
    if (muxers_.empty()) return;
    media::PacketPtr pkt = rebaser_.apply(in);
    if (anyUdp_) pace(*pkt);
    for (auto& m : muxers_)
      if (m->outputIndex(pkt->track()) >= 0 && !m->write(*pkt)) {
        if (!writeErrLogged_) LOGW("rtsp", "session {}: {}", session_, m->error());
        writeErrLogged_ = true;
      }
  }
  void handleEnd() override {}  // keep muxers: the publisher may come back

 private:
  // UDP has no flow control: the GOP-cache replay on subscribe would arrive as one
  // burst and overflow the client's socket buffer. Release packets at most
  // kCatchUp x real time until the backlog is drained (live packets never wait).
  void pace(const media::Packet& pkt) {
    static constexpr int64_t kCatchUp = 4;
    int64_t dts = pkt.dtsUs();
    if (dts == AV_NOPTS_VALUE) return;
    int64_t now = av_gettime_relative();
    if (paceWall0_ == 0 || dts < paceDts0_) {
      paceWall0_ = now;
      paceDts0_ = dts;
      return;
    }
    int64_t due = paceWall0_ + (dts - paceDts0_) / kCatchUp;
    if (due - now > 500000) {  // timestamp jump: re-anchor instead of stalling
      paceWall0_ = now;
      paceDts0_ = dts;
      return;
    }
    if (due > now) av_usleep(static_cast<unsigned>(due - now));
  }

  void closeMuxers() {
    for (auto& m : muxers_) m->close(false);
    muxers_.clear();
    paceWall0_ = paceDts0_ = 0;
  }
  void emit(TrackOut& t, const uint8_t* d, size_t n) {
    if (n < 2 || failed_) return;
    bool rtcp = d[1] >= 200 && d[1] <= 204;
    if (!rtcp && n >= 4) t.nextSeq = (((static_cast<uint32_t>(d[2]) << 8) | d[3]) + 1) & 0xFFFF;
    if (t.tcp) {
      frame_.resize(4 + n);
      frame_[0] = '$';
      frame_[1] = static_cast<char>(rtcp ? t.chRtcp : t.chRtp);
      frame_[2] = static_cast<char>((n >> 8) & 0xFF);
      frame_[3] = static_cast<char>(n & 0xFF);
      std::memcpy(frame_.data() + 4, d, n);
      if (!tcp_ || !tcp_->sendAll(frame_.data(), frame_.size())) {
        failed_ = true;
        LOGI("rtsp", "session {}: client {} stopped receiving", session_, remote_);
        markStopped();
        if (tcp_) tcp_->shutdown();
        return;
      }
    } else {
      auto& sock = rtcp ? t.rtcpSock : t.rtpSock;
      if (sock) sock->sendTo(t.clientIp, rtcp ? t.clientRtcp : t.clientRtp, d, n);
    }
    bytes_ += n;
  }

  std::string session_, remote_;
  std::vector<std::shared_ptr<TrackOut>> tracks_;
  std::shared_ptr<net::TcpSocket> tcp_;
  std::vector<std::unique_ptr<media::ByteMuxer>> muxers_;
  media::StreamInfoPtr info_;
  TimestampRebaser rebaser_;
  std::string frame_;
  std::atomic<uint64_t> bytes_{0};
  bool anyTcp_ = false;
  bool anyUdp_ = false;
  int64_t paceWall0_ = 0, paceDts0_ = 0;
  bool failed_ = false;
  bool writeErrLogged_ = false;
};

// Sound from the player. In the SDP it comes after the tracks that are sent.
struct TrackIn {
  int channel = -1;  // in the RTSP connection, or
  std::shared_ptr<net::UdpSocket> rtp, rtcp;
  int port = 0;
  std::thread thread;
  std::atomic<bool> stop{false};
  std::shared_ptr<RtspServer::Listener> listener;

  void packet(const uint8_t* d, size_t n) const {
    if (n < 12 || (d[0] >> 6) != 2) return;
    const int type = d[1] & 0x7F;
    size_t head = 12 + 4 * static_cast<size_t>(d[0] & 15);
    if ((d[0] & 0x10) && n >= head + 4) head += 4 + 4 * static_cast<size_t>(d[head + 2] << 8 | d[head + 3]);
    if ((d[0] & 0x20) && d[n - 1] < n) n -= d[n - 1];
    if (n > head && (type == 0 || type == 8)) (*listener)(type ? AV_CODEC_ID_PCM_ALAW : AV_CODEC_ID_PCM_MULAW, d + head, n - head);
  }
  void listen(std::string from) {
    if (!rtp || thread.joinable()) return;
    thread = std::thread([this, from = std::move(from)] {
      util::setThreadName("rtsp-voice");
      std::vector<uint8_t> buf(65536);
      std::string ip;
      while (!stop)
        if (const int n = rtp->recvFrom(buf.data(), buf.size(), &ip, nullptr, 200); n > 0 && ip == from) packet(buf.data(), static_cast<size_t>(n));
    });
  }
  ~TrackIn() {
    stop = true;
    if (thread.joinable()) thread.join();
  }
};

struct Session {
  enum class State { Init, Ready, Playing };
  std::string id, stream, requested, remote, contentBase;
  uint64_t connId = 0;
  std::shared_ptr<net::TcpSocket> conn;
  std::vector<std::shared_ptr<TrackOut>> tracks;  // index = SDP position
  std::shared_ptr<TrackIn> voice;
  std::shared_ptr<RtspPlaySink> sink;
  State state = State::Init;
  std::atomic<int64_t> lastActivity{0};
  int64_t createdMs = 0;
  std::mutex mu;

  void touch() { lastActivity = util::steadyMs(); }
  bool anyTcp() const {
    for (auto& t : tracks)
      if (t && t->tcp) return true;
    return voice && voice->channel >= 0;
  }
  static const char* stateName(State s) {
    return s == State::Playing ? "playing" : s == State::Ready ? "ready" : "init";
  }
};

struct Conn {
  uint64_t id = 0;
  std::shared_ptr<net::TcpSocket> sock;
  std::map<std::string, std::string> authorized;  // requested name -> internal stream
  const std::string nonce = crypto::hex(crypto::randomBytes(16));  // digest logins are only valid here
  std::shared_ptr<RtspServer::Listener> listener;  // if the player may speak, through:
  std::string listenerStream;
  std::shared_ptr<ProbeSink> probe;
  std::string probeStream;
  std::vector<std::string> sessions;
  // RTSP push (ANNOUNCE/RECORD): after an authorized ANNOUNCE the connection is relayed to an
  // FFmpeg RTSP listener on loopback, which depacketizes RTP and publishes into the hub.
  std::unique_ptr<ingest::FFmpegSource> pushSrc;
  std::shared_ptr<net::TcpSocket> upstream;
  std::string pushStream;
  // The listener wants CSeq 1, 2, 3, ... and request URLs matching its own: requests are
  // renumbered and their URLs moved to `pushBase` (no publish key); responses get the
  // encoder's CSeq back.
  std::string pushBase, pushPath;  // "rtsp://127.0.0.1:<port>/<path>", "/<path>" as requested
  int pushSeq = 0;
  std::mutex pushMu;
  std::map<int, std::string> pushSeqMap;  // listener CSeq -> encoder CSeq
};

}  // namespace

// ============================================================================ Impl

struct RtspServer::Impl {
  Config cfg;
  hub::StreamHub& hub;
  std::shared_ptr<net::TlsContext> tls;
  std::string protocol = "rtsp";
  bool enabled = true;
  std::string bind;
  int port = 8554;
  int rtpMin = 20000, rtpMax = 20999;
  int timeoutS = 60;
  int waitLiveMs = 5000;
  bool keepUdpOnDisconnect = false;
  bool pushEnabled = true;
  std::atomic<int> publishers{0};
  std::atomic<uint64_t> totalPublishers{0};

  std::function<Listener(const hub::AuthRequest&)> speak;

  net::TcpServer tcp;
  std::atomic<bool> running{false};
  std::thread reaper;
  std::atomic<uint64_t> connSeq{0};
  std::atomic<uint64_t> totalSessions{0};

  std::mutex mu;
  std::map<std::string, std::shared_ptr<Session>> sessions;

  std::mutex portMu;
  std::set<int> usedPorts;
  int nextPortIdx = 0;

  Impl(Config c, hub::StreamHub& h, std::shared_ptr<net::TlsContext> t)
      : cfg(std::move(c)), hub(h), tls(std::move(t)), protocol(tls ? "rtsps" : "rtsp") {}

  // ------------------------------------------------------------------ ports
  struct PortPair {
    std::shared_ptr<net::UdpSocket> rtp, rtcp;
    int port = 0;
  };

  std::optional<PortPair> allocPorts() {
    std::lock_guard<std::mutex> lk(portMu);
    int base = rtpMin + (rtpMin & 1);
    int span = (rtpMax - base + 1) / 2;
    for (int i = 0; i < span; ++i) {
      int idx = (nextPortIdx + i) % span;
      int p = base + idx * 2;
      if (usedPorts.count(p)) continue;
      PortPair pp;
      pp.rtp = std::make_shared<net::UdpSocket>();
      pp.rtcp = std::make_shared<net::UdpSocket>();
      if (!pp.rtp->bind(bind, p) || !pp.rtcp->bind(bind, p + 1)) continue;
      pp.port = p;
      usedPorts.insert(p);
      nextPortIdx = (idx + 1) % span;
      return pp;
    }
    return std::nullopt;
  }

  void freePorts(int p) {
    std::lock_guard<std::mutex> lk(portMu);
    usedPorts.erase(p);
  }

  // ------------------------------------------------------------------ sessions
  std::shared_ptr<Session> findSession(const std::string& id) {
    std::lock_guard<std::mutex> lk(mu);
    auto it = sessions.find(id);
    return it == sessions.end() ? nullptr : it->second;
  }

  void teardown(const std::shared_ptr<Session>& s, const char* why) {
    {
      std::lock_guard<std::mutex> lk(mu);
      auto it = sessions.find(s->id);
      if (it == sessions.end() || it->second != s) return;
      sessions.erase(it);
    }
    std::shared_ptr<RtspPlaySink> sink;
    std::vector<std::shared_ptr<TrackOut>> tracks;
    std::shared_ptr<TrackIn> voice;
    {
      std::lock_guard<std::mutex> lk(s->mu);
      sink = std::move(s->sink);
      tracks = s->tracks;
      voice = std::move(s->voice);
      s->state = Session::State::Init;
    }
    if (voice && voice->port) freePorts(voice->port);
    voice.reset();
    uint64_t bytes = 0;
    if (sink) {
      hub.unsubscribe(s->stream, sink.get());
      sink->stopWorker();
      bytes = sink->bytesSent();
    }
    for (auto& t : tracks) {
      if (!t || t->tcp) continue;
      if (t->rtpSock) t->rtpSock->close();
      if (t->rtcpSock) t->rtcpSock->close();
      if (t->serverPort) freePorts(t->serverPort);
    }
    LOGI("rtsp", "session {} closed ({}): stream '{}' client {} sent {} bytes", s->id, why, s->stream,
         s->remote, bytes);
  }

  void stopPlayback(const std::shared_ptr<Session>& s) {
    std::shared_ptr<RtspPlaySink> sink;
    {
      std::lock_guard<std::mutex> lk(s->mu);
      sink = std::move(s->sink);
      if (s->state == Session::State::Playing) s->state = Session::State::Ready;
    }
    if (sink) {
      hub.unsubscribe(s->stream, sink.get());
      sink->stopWorker();
    }
  }

  // ------------------------------------------------------------------ helpers
  static std::string sessionHeader(const proto::Request& q) {
    std::string s = q.header("session");
    auto semi = s.find(';');
    return util::trim(semi == std::string::npos ? s : s.substr(0, semi));
  }

  bool reply(Conn& c, const proto::Request& q, int code, const Headers& hdrs = {},
             const std::string& body = {}, const std::string& ctype = {}) {
    std::string s = "RTSP/1.0 " + std::to_string(code) + " " + proto::statusText(code) + "\r\n";
    std::string cseq = q.header("cseq");
    if (!cseq.empty()) s += "CSeq: " + cseq + "\r\n";
    s += std::string("Server: ") + kServerName + "\r\n";
    s += "Date: " + util::httpDate(util::nowMs()) + "\r\n";
    for (auto& [k, v] : hdrs) s += k + ": " + v + "\r\n";
    if (!body.empty()) {
      if (!ctype.empty()) s += "Content-Type: " + ctype + "\r\n";
      s += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    s += "\r\n";
    s += body;
    if (code >= 400) LOGD("rtsp", "{} {} -> {} ({})", q.method, q.url, code, c.sock->peer());
    return c.sock->sendAll(s.data(), s.size());
  }

  // Who asks for what, with the login in whatever form it was given.
  hub::AuthRequest request(Conn& c, const proto::Request& q, const proto::Target& t, hub::Action action) {
    hub::AuthRequest r;
    r.action = action;
    r.protocol = protocol;
    r.stream = t.stream;
    r.params = t.params;
    r.remote = c.sock->peerIp();
    const std::string auth = q.header("authorization");
    if (util::toLower(auth.substr(0, 6)) == "basic ") {
      if (auto dec = crypto::base64Decode(util::trim(auth.substr(6)))) {
        auto colon = dec->find(':');
        r.params["user"] = dec->substr(0, colon);
        if (colon != std::string::npos) r.params["password"] = dec->substr(colon + 1);
      }
    } else if (auto d = Digest::parse(auth); d && d->nonce == c.nonce) {
      r.params["user"] = d->user;
      r.knows = [d = std::move(*d), method = q.method](const std::string& password) { return d.matches(method, password); };
    }
    return r;
  }

  int refusal(const hub::AuthRequest& r, const proto::Request& q, const hub::AuthResult& why) {
    const bool tried = r.knows || r.params.count("password") || r.params.count("token") || r.params.count("key");
    return !tried || (why.wrongLogin && !q.header("authorization").empty()) ? 401 : 403;
  }

  // The better login first: players take the first one that they know.
  static Headers logins(const Conn& c, int code) {
    if (code != 401) return {};
    return {{"WWW-Authenticate", Digest::challenge(kRealm, c.nonce)}, {"WWW-Authenticate", std::string("Basic realm=\"") + kRealm + "\""}};
  }

  // Authorizes `t` for this connection; returns internal stream name or an RTSP error code.
  int authorize(Conn& c, const proto::Request& q, const proto::Target& t, std::string* internal) {
    if (auto it = c.authorized.find(t.stream); it != c.authorized.end()) {
      *internal = it->second;
      return 200;
    }
    const auto ar = request(c, q, t, hub::Action::Play);
    auto res = hub.authorize(ar);
    if (!res.allowed) {
      LOGI("rtsp", "play of '{}' denied for {}: {}", t.stream, ar.remote, res.reason);
      return refusal(ar, q, res);
    }
    *internal = res.stream.empty() ? t.stream : res.stream;
    c.authorized[t.stream] = *internal;
    return 200;
  }

  // True if the request is only valid with sound from the player.
  static bool wantsToSpeak(const proto::Request& q) { return q.header("require").find(kBackchannel) != std::string::npos; }
  bool maySpeak(Conn& c, const proto::Request& q, const proto::Target& t) {
    if (c.listenerStream != t.stream) c.listener.reset();
    c.listenerStream = t.stream;
    if (!c.listener && speak)
      if (auto fn = speak(request(c, q, t, hub::Action::Play))) c.listener = std::make_shared<Listener>(std::move(fn));
    return c.listener != nullptr;
  }
  bool refuseSpeaking(Conn& c, const proto::Request& q) { return reply(c, q, 551, {{"Unsupported", kBackchannel}}); }

  void ensureProbe(Conn& c, const std::string& stream) {
    if (c.probe && c.probeStream == stream) return;
    dropProbe(c);
    c.probe = std::make_shared<ProbeSink>();
    c.probeStream = stream;
    hub.subscribe(stream, c.probe);
  }

  void dropProbe(Conn& c) {
    if (!c.probe) return;
    hub.unsubscribe(c.probeStream, c.probe.get());
    c.probe.reset();
    c.probeStream.clear();
  }

  std::shared_ptr<hub::Stream> waitLive(const std::string& name) {
    int64_t deadline = util::steadyMs() + waitLiveMs;
    while (running) {
      auto s = hub.find(name);
      if (s && s->live() && s->info()) return s;
      if (util::steadyMs() >= deadline) break;
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return nullptr;
  }

  std::string contentBase(Conn& c, const proto::Target& t) {
    std::string hp = t.hostPort.empty() ? c.sock->localIp() + ":" + std::to_string(port) : t.hostPort;
    return protocol + "://" + hp + "/" + t.stream + "/";
  }

  // ------------------------------------------------------------------ methods
  bool onDescribe(Conn& c, const proto::Request& q) {
    auto t = proto::parseTarget(q.url);
    if (!t) return reply(c, q, 404);
    std::string internal;
    int code = authorize(c, q, *t, &internal);
    if (code != 200) return reply(c, q, code, logins(c, code));
    const bool voice = wantsToSpeak(q);
    if (voice && !maySpeak(c, q, *t)) return refuseSpeaking(c, q);
    ensureProbe(c, internal);
    auto st = waitLive(internal);
    if (!st) {
      dropProbe(c);
      return reply(c, q, 404);
    }
    std::string sdp = buildSdp(*st->info(), internal);
    if (sdp.empty()) return reply(c, q, 415);
    if (voice)
      sdp += "m=audio 0 RTP/AVP 0 8\r\na=control:streamid=" + std::to_string(playableTracks(*st->info()).size()) +
             "\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=sendonly\r\n";
    return reply(c, q, 200, {{"Content-Base", contentBase(c, *t)}}, sdp, "application/sdp");
  }

  bool onSetup(Conn& c, const proto::Request& q) {
    auto t = proto::parseTarget(q.url);
    if (!t) return reply(c, q, 404);
    auto tp = proto::parseTransport(q.header("transport"));
    if (!tp || (tls && !tp->tcp)) return reply(c, q, 461);
    std::string sid = sessionHeader(q);
    std::shared_ptr<Session> s;
    if (!sid.empty()) {
      s = findSession(sid);
      if (!s) return reply(c, q, 454);
      if (s->requested != t->stream) return reply(c, q, 459);
    } else {
      std::string internal;
      int code = authorize(c, q, *t, &internal);
      if (code != 200) return reply(c, q, code, logins(c, code));
      ensureProbe(c, internal);
      auto st = waitLive(internal);
      if (!st) return reply(c, q, 404);
      auto tracks = playableTracks(*st->info());
      if (tracks.empty()) return reply(c, q, 415);
      s = std::make_shared<Session>();
      s->id = crypto::hex(crypto::randomBytes(8));
      s->stream = internal;
      s->requested = t->stream;
      s->remote = c.sock->peer();
      s->connId = c.id;
      s->conn = c.sock;
      s->contentBase = contentBase(c, *t);
      s->tracks.resize(tracks.size());
      s->createdMs = util::nowMs();
      s->touch();
      {
        std::lock_guard<std::mutex> lk(mu);
        sessions[s->id] = s;
      }
      c.sessions.push_back(s->id);
      ++totalSessions;
    }
    int k = t->track < 0 ? 0 : t->track;
    auto tr = std::make_shared<TrackOut>();
    tr->k = k;
    tr->ssrc = random32();
    tr->nextSeq = random32() & 0x7FFF;
    std::string transport;
    std::lock_guard<std::mutex> lk(s->mu);
    if (s->state == Session::State::Playing) return reply(c, q, 455);
    if (k == static_cast<int>(s->tracks.size()) && (c.listener || wantsToSpeak(q))) return setupVoice(c, q, *t, *tp, *s);
    if (k >= static_cast<int>(s->tracks.size())) return reply(c, q, 404);
    if (tp->tcp) {
      tr->tcp = true;
      tr->chRtp = tp->ch0 >= 0 ? tp->ch0 : 2 * k;
      tr->chRtcp = tp->ch1 >= 0 ? tp->ch1 : tr->chRtp + 1;
      transport = "RTP/AVP/TCP;unicast;interleaved=" + std::to_string(tr->chRtp) + "-" +
                  std::to_string(tr->chRtcp) + ";ssrc=" + hex32(tr->ssrc);
    } else {
      if (c.sock->peerIp().find(':') != std::string::npos) return reply(c, q, 461);
      auto pp = allocPorts();
      if (!pp) return reply(c, q, 453);
      tr->rtpSock = pp->rtp;
      tr->rtcpSock = pp->rtcp;
      tr->serverPort = pp->port;
      tr->clientIp = c.sock->peerIp();
      tr->clientRtp = tp->clientRtp;
      tr->clientRtcp = tp->clientRtcp > 0 ? tp->clientRtcp : tp->clientRtp + 1;
      transport = "RTP/AVP;unicast;client_port=" + std::to_string(tr->clientRtp) + "-" +
                  std::to_string(tr->clientRtcp) + ";server_port=" + std::to_string(pp->port) + "-" +
                  std::to_string(pp->port + 1) + ";ssrc=" + hex32(tr->ssrc);
    }
    if (auto& old = s->tracks[static_cast<size_t>(k)]; old && !old->tcp) {
      if (old->rtpSock) old->rtpSock->close();
      if (old->rtcpSock) old->rtcpSock->close();
      if (old->serverPort) freePorts(old->serverPort);
    }
    s->tracks[static_cast<size_t>(k)] = tr;
    s->state = Session::State::Ready;
    s->touch();
    LOGD("rtsp", "session {} SETUP track {} {}", s->id, k, transport);
    return reply(c, q, 200,
                 {{"Transport", transport},
                  {"Session", s->id + ";timeout=" + std::to_string(timeoutS)}});
  }

  bool setupVoice(Conn& c, const proto::Request& q, const proto::Target& t, const proto::Transport& tp, Session& s) {
    if (!maySpeak(c, q, t)) return refuseSpeaking(c, q);
    auto in = std::make_shared<TrackIn>();
    in->listener = c.listener;
    std::string transport;
    if (tp.tcp) {
      in->channel = tp.ch0 >= 0 ? tp.ch0 : 2 * static_cast<int>(s.tracks.size());
      transport = "RTP/AVP/TCP;unicast;interleaved=" + std::to_string(in->channel) + "-" + std::to_string(tp.ch1 >= 0 ? tp.ch1 : in->channel + 1);
    } else {
      auto pp = allocPorts();
      if (!pp) return reply(c, q, 453);
      in->rtp = pp->rtp, in->rtcp = pp->rtcp, in->port = pp->port;
      transport = "RTP/AVP;unicast;client_port=" + std::to_string(tp.clientRtp) + "-" + std::to_string(tp.clientRtp + 1) +
                  ";server_port=" + std::to_string(pp->port) + "-" + std::to_string(pp->port + 1);
    }
    if (s.voice && s.voice->port) freePorts(s.voice->port);
    s.voice = std::move(in);
    s.state = Session::State::Ready;
    s.touch();
    return reply(c, q, 200, {{"Transport", transport}, {"Session", s.id + ";timeout=" + std::to_string(timeoutS)}});
  }

  bool onPlay(Conn& c, const proto::Request& q) {
    auto s = findSession(sessionHeader(q));
    if (!s) return reply(c, q, 454);
    std::shared_ptr<RtspPlaySink> newSink;
    std::string rtpInfo;
    {
      std::lock_guard<std::mutex> lk(s->mu);
      bool any = false;
      for (auto& t : s->tracks) any = any || t;
      if (!any && !s->voice) return reply(c, q, 455);
      if (s->voice) s->voice->listen(c.sock->peerIp());
      for (auto& t : s->tracks) {
        if (!t) continue;
        if (!rtpInfo.empty()) rtpInfo += ",";
        rtpInfo += "url=" + s->contentBase + "streamid=" + std::to_string(t->k) +
                   ";seq=" + std::to_string(t->nextSeq.load() & 0xFFFF);
      }
      if (!any) s->state = Session::State::Playing;  // only wants to speak
      if (s->state != Session::State::Playing) {
        newSink = std::make_shared<RtspPlaySink>(s->id, s->remote, s->tracks,
                                                 s->anyTcp() ? s->conn : nullptr);
        s->sink = newSink;
        s->state = Session::State::Playing;
      }
      s->touch();
    }
    bool ok = reply(c, q, 200,
                    {{"Range", "npt=0.000-"},
                     {"Session", s->id + ";timeout=" + std::to_string(timeoutS)},
                     {"RTP-Info", rtpInfo}});
    if (newSink) {
      newSink->startWorker();
      hub.subscribe(s->stream, newSink);
      if (c.probeStream == s->stream) dropProbe(c);
      LOGI("rtsp", "session {} playing '{}' to {} over {}", s->id, s->stream, s->remote,
           s->anyTcp() ? "tcp" : "udp");
    }
    return ok;
  }

  bool onPause(Conn& c, const proto::Request& q) {
    auto s = findSession(sessionHeader(q));
    if (!s) return reply(c, q, 454);
    stopPlayback(s);
    s->touch();
    return reply(c, q, 200, {{"Session", s->id}});
  }

  bool onTeardown(Conn& c, const proto::Request& q) {
    auto s = findSession(sessionHeader(q));
    if (!s) return reply(c, q, 454);
    teardown(s, "teardown");
    c.listener.reset();  // ends speaking
    return reply(c, q, 200, {{"Session", s->id}});
  }

  bool onKeepalive(Conn& c, const proto::Request& q) {
    std::string sid = sessionHeader(q);
    Headers h;
    if (!sid.empty()) {
      auto s = findSession(sid);
      if (!s) return reply(c, q, 454);
      s->touch();
      h.push_back({"Session", s->id});
    }
    return reply(c, q, 200, h);
  }

  bool handle(Conn& c, const proto::Request& q) {
    if (q.version.rfind("RTSP/1.", 0) != 0) return reply(c, q, 505);
    LOGT("rtsp", "{} {} {}", c.sock->peer(), q.method, q.url);
    const std::string& m = q.method;
    if (m == "OPTIONS") {
      if (auto s = findSession(sessionHeader(q))) s->touch();  // some players keep a session alive with it
      return reply(c, q, 200, {{"Public", pushEnabled ? kPublicPush : kPublic}});
    }
    if (m == "DESCRIBE") return onDescribe(c, q);
    if (m == "SETUP") return onSetup(c, q);
    if (m == "PLAY") return onPlay(c, q);
    if (m == "PAUSE") return onPause(c, q);
    if (m == "TEARDOWN") return onTeardown(c, q);
    if (m == "GET_PARAMETER" || m == "SET_PARAMETER") return onKeepalive(c, q);
    if (m == "ANNOUNCE" && pushEnabled) return onAnnounce(c, q);
    if (m == "RECORD" && pushEnabled) return reply(c, q, 455);  // RECORD without ANNOUNCE
    if (m == "ANNOUNCE" || m == "RECORD") return reply(c, q, 405, {{"Allow", kPublic}});
    return reply(c, q, 501);
  }

  // ------------------------------------------------------------------ push (ANNOUNCE/RECORD)
  static std::string rawRequest(const proto::Request& q) {
    std::string s = q.method + " " + q.url + " " + q.version + "\r\n";
    for (auto& [k, v] : q.headers)
      if (k != "content-length") s += k + ": " + v + "\r\n";
    if (!q.body.empty()) s += "content-length: " + std::to_string(q.body.size()) + "\r\n";
    return s + "\r\n" + q.body;
  }

  // Free loopback TCP port for the FFmpeg listener (it binds with SO_REUSEADDR).
  static int freeLoopbackPort() {
    net::TcpListener l;
    if (!l.listen("127.0.0.1", 0, 1)) return 0;
    int p = l.port();
    l.close();
    return p;
  }

  // Encoder URL -> listener URL: same path below the stream, no host, no query (publish key).
  // Also handles "rtsp://h/app/name?key=k/streamid=0" (control appended after the query).
  static std::string pushUrl(const Conn& c, const std::string& url) {
    auto p = url.find("://");
    std::string rest = p == std::string::npos ? url : url.substr(p + 3);
    auto slash = rest.find('/');
    std::string path = slash == std::string::npos ? "/" : rest.substr(slash), extra;
    if (auto q = path.find('?'); q != std::string::npos) {
      std::string query = path.substr(q + 1);
      path.resize(q);
      if (auto s2 = query.find('/'); s2 != std::string::npos) extra = query.substr(s2);
    }
    std::string suffix = path.rfind(c.pushPath, 0) == 0 ? path.substr(c.pushPath.size()) : "";
    return c.pushBase + suffix + extra;
  }

  static std::string pushSdp(const Conn& c, const std::string& sdp) {
    std::string out;
    for (const auto& line : util::split(sdp, '\n', false)) {
      std::string l = line;
      if (!l.empty() && l.back() == '\r') l.pop_back();
      if (l.rfind("a=control:rtsp://", 0) == 0 || l.rfind("a=control:rtsps://", 0) == 0)
        l = "a=control:" + pushUrl(c, l.substr(10));
      out += l + "\r\n";
    }
    return out;
  }

  bool forwardPush(Conn& c, proto::Request q) {
    q.url = pushUrl(c, q.url);
    if (q.method == "ANNOUNCE") q.body = pushSdp(c, q.body);
    q.headers.erase("authorization");
    {
      std::lock_guard<std::mutex> lk(c.pushMu);
      c.pushSeqMap[++c.pushSeq] = q.header("cseq");
      q.headers["cseq"] = std::to_string(c.pushSeq);
    }
    const std::string raw = rawRequest(q);
    return c.upstream->sendAll(raw.data(), raw.size());
  }

  bool onAnnounce(Conn& c, const proto::Request& q) {
    auto t = proto::parseTarget(q.url);
    if (!t || t->stream.empty()) return reply(c, q, 404);
    if (util::toLower(q.header("content-type")).find("application/sdp") == std::string::npos || q.body.empty())
      return reply(c, q, 415);
    const auto ar = request(c, q, *t, hub::Action::Publish);
    auto res = hub.authorize(ar);
    if (!res.allowed) {
      const int code = refusal(ar, q, res);
      if (code != 401) LOGW("rtsp", "[{}] publish '{}' denied: {}", c.sock->peer(), t->stream, res.reason);
      return reply(c, q, code, logins(c, code));
    }
    const std::string stream = res.stream.empty() ? t->stream : res.stream;
    int port = freeLoopbackPort();
    if (!port) return reply(c, q, 500);
    c.pushPath = "/" + t->stream;
    c.pushBase = "rtsp://127.0.0.1:" + std::to_string(port) + c.pushPath;
    ingest::SourceConfig sc;
    sc.stream = stream;
    sc.url = c.pushBase;
    sc.options = {{"rtsp_flags", "listen"}, {"listen_timeout", "10"}};
    sc.reconnect = false;
    sc.realtime = 0;
    sc.protocol = protocol;
    sc.remote = c.sock->peer();
    sc.id = "rtsp-" + std::to_string(c.id);
    sc.ioTimeoutMs = std::max(10, timeoutS) * 1000;
    auto src = std::make_unique<ingest::FFmpegSource>(hub, sc);
    if (!src->start()) {
      LOGW("rtsp", "[{}] publish '{}' rejected: stream busy", c.sock->peer(), stream);
      return reply(c, q, 453);
    }
    auto up = std::make_shared<net::TcpSocket>();
    bool connected = false;
    for (int i = 0; i < 100 && !connected && running; ++i) {  // the listener binds on the source thread
      connected = up->connect("127.0.0.1", port, 1000);
      if (!connected) {
        up = std::make_shared<net::TcpSocket>();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
      }
    }
    c.upstream = up;
    if (!connected || !forwardPush(c, q)) {
      LOGW("rtsp", "[{}] publish '{}': internal RTSP listener unavailable", c.sock->peer(), stream);
      src->stop();
      c.upstream.reset();
      return reply(c, q, 500);
    }
    up->setRecvTimeout(1000);
    up->setNoDelay(true);
    c.pushSrc = std::move(src);
    c.pushStream = stream;
    LOGI("rtsp", "[{}] publishing '{}' (RTSP push)", c.sock->peer(), stream);
    return true;
  }

  // Listener -> encoder: responses get the encoder's CSeq back; interleaved RTCP passes through.
  // Returns false when the encoder connection failed.
  static bool pumpResponses(Conn& c, std::string& buf) {
    for (;;) {
      if (buf.empty()) return true;
      if (buf[0] == '$') {
        if (buf.size() < 4) return true;
        size_t n = 4 + ((static_cast<unsigned char>(buf[2]) << 8) | static_cast<unsigned char>(buf[3]));
        if (buf.size() < n) return true;
        if (!c.sock->sendAll(buf.data(), n)) return false;
        buf.erase(0, n);
        continue;
      }
      auto end = buf.find("\r\n\r\n");
      if (end == std::string::npos) return buf.size() < 65536;
      std::string head = buf.substr(0, end + 2), out;
      size_t clen = 0;
      for (const auto& line : util::split(head, '\n', false)) {
        std::string l = line;
        if (!l.empty() && l.back() == '\r') l.pop_back();
        if (l.empty()) continue;
        auto colon = l.find(':');
        std::string key = colon == std::string::npos ? "" : util::toLower(util::trim(l.substr(0, colon)));
        if (key == "content-length") clen = static_cast<size_t>(std::atol(l.substr(colon + 1).c_str()));
        if (key == "cseq") {
          std::lock_guard<std::mutex> lk(c.pushMu);
          int seq = std::atoi(l.substr(colon + 1).c_str());
          if (auto it = c.pushSeqMap.find(seq); it != c.pushSeqMap.end()) {
            l = "CSeq: " + it->second;
            c.pushSeqMap.erase(it);
          }
        }
        out += l + "\r\n";
      }
      if (buf.size() < end + 4 + clen) return true;
      out += "\r\n" + buf.substr(end + 4, clen);
      if (!c.sock->sendAll(out.data(), out.size())) return false;
      buf.erase(0, end + 4 + clen);
    }
  }

  // Relay between the encoder and the FFmpeg listener. Handled here: SETUP asking for RTP over
  // UDP ("461 Unsupported Transport": the listener would name a loopback source address;
  // encoders then retry with TCP interleaving) and keepalives (OPTIONS, GET/SET_PARAMETER, which
  // the listener refuses while recording).
  void relayPush(Conn& c, std::string buf) {
    ++publishers;
    ++totalPublishers;
    auto client = c.sock;
    auto up = c.upstream;
    if (auto st = c.pushSrc->stream())
      st->setKickHandler([client, up] {  // channel stopped, takeover, admin kick
        client->shutdown();
        up->shutdown();
      });
    std::atomic<bool> done{false};
    std::thread pump([&] {
      util::setThreadName("rtsp-push");
      std::vector<char> b(65536);
      std::string pending;
      while (!done) {
        int n = up->recvSome(b.data(), b.size());
        if (n == -2) continue;
        if (n <= 0) break;
        pending.append(b.data(), static_cast<size_t>(n));
        if (!pumpResponses(c, pending)) break;
      }
      done = true;
      client->shutdown();
    });
    std::vector<char> tmp(65536);
    while (!done && running) {
      auto r = proto::parseOne(buf);
      if (r.status == proto::ParseStatus::NeedMore) {
        int n = client->recvSome(tmp.data(), tmp.size());
        if (n == -2) continue;
        if (n <= 0) break;
        buf.append(tmp.data(), static_cast<size_t>(n));
        continue;
      }
      if (r.status == proto::ParseStatus::Error) break;
      if (r.status != proto::ParseStatus::Request) {  // interleaved RTP/RTCP from the encoder
        if (r.status == proto::ParseStatus::Interleaved && !up->sendAll(buf.data(), r.consumed)) break;
        buf.erase(0, r.consumed);
        continue;
      }
      proto::Request q = std::move(r.request);
      buf.erase(0, r.consumed);
      const std::string& m = q.method;
      bool ok;
      if (m == "OPTIONS") {
        ok = reply(c, q, 200, {{"Public", kPublicPush}});
      } else if (m == "GET_PARAMETER" || m == "SET_PARAMETER") {
        Headers h;
        if (!q.header("session").empty()) h.push_back({"Session", q.header("session")});
        ok = reply(c, q, 200, h);
      } else if (m == "SETUP" && util::toLower(q.header("transport")).find("/tcp") == std::string::npos &&
                 util::toLower(q.header("transport")).find("interleaved") == std::string::npos) {
        ok = reply(c, q, 461);
      } else if (m == "SETUP" || m == "RECORD" || m == "PAUSE" || m == "TEARDOWN") {
        ok = forwardPush(c, std::move(q));
      } else {
        ok = reply(c, q, 455);
      }
      if (!ok) break;
    }
    done = true;
    up->shutdown();
    client->shutdown();
    pump.join();
    c.pushSrc->stop();
    LOGI("rtsp", "[{}] RTSP push of '{}' ended", client->peer(), c.pushStream);
    c.pushSrc.reset();
    c.upstream.reset();
    --publishers;
  }

  // ------------------------------------------------------------------ connection
  bool playing(const Conn& c) {
    for (const auto& id : c.sessions)
      if (auto s = findSession(id)) {
        std::lock_guard<std::mutex> lk(s->mu);
        if (s->state == Session::State::Playing) return true;
      }
    return false;
  }

  void serve(const std::shared_ptr<net::TcpSocket>& sock) {
    sock->setRecvTimeout(1000);
    sock->setSendTimeout(10000);
    Conn c;
    c.id = ++connSeq;
    c.sock = sock;
    LOGD("rtsp", "connection from {}", sock->peer());
    std::string buf;
    std::vector<char> tmp(16384);
    bool open = true;
    int64_t lastRequest = util::steadyMs();
    while (running && open) {
      int n = sock->recvSome(tmp.data(), tmp.size());
      if (n == -2) {
        // Counted from the end of playback, so a client still learns that its session expired.
        if (playing(c)) lastRequest = util::steadyMs();
        else if (util::steadyMs() - lastRequest > static_cast<int64_t>(timeoutS) * 1000) break;
        continue;
      }
      if (n <= 0) break;
      buf.append(tmp.data(), static_cast<size_t>(n));
      for (;;) {
        auto r = proto::parseOne(buf);
        if (r.status == proto::ParseStatus::NeedMore) break;
        if (r.status == proto::ParseStatus::Error) {
          open = false;
          break;
        }
        buf.erase(0, r.consumed);
        if (r.status == proto::ParseStatus::Interleaved) {  // RTCP receiver reports, or sound
          for (auto& id : c.sessions)
            if (auto s = findSession(id)) {
              s->touch();
              std::shared_ptr<TrackIn> voice;
              {
                std::lock_guard<std::mutex> lk(s->mu);
                if (s->state == Session::State::Playing) voice = s->voice;
              }
              if (voice && voice->channel == r.channel) voice->packet(reinterpret_cast<const uint8_t*>(r.payload.data()), r.payload.size());
            }
          continue;
        }
        if (r.status == proto::ParseStatus::Garbage) continue;
        lastRequest = util::steadyMs();
        if (!handle(c, r.request)) {
          open = false;
          break;
        }
        if (c.pushSrc) {  // authorized ANNOUNCE: the rest of the connection is relayed
          relayPush(c, std::move(buf));
          open = false;
          break;
        }
      }
    }
    dropProbe(c);
    for (auto& id : c.sessions) {
      auto s = findSession(id);
      if (!s) continue;
      if (s->anyTcp() || !keepUdpOnDisconnect)
        teardown(s, "connection closed");
    }
    LOGD("rtsp", "connection {} closed", sock->peer());
  }

  void reaperLoop() {
    util::setThreadName("rtsp-reaper");
    std::vector<char> buf(2048);
    while (running) {
      std::this_thread::sleep_for(std::chrono::milliseconds(500));
      std::vector<std::shared_ptr<Session>> list;
      {
        std::lock_guard<std::mutex> lk(mu);
        for (auto& [id, s] : sessions) list.push_back(s);
      }
      int64_t now = util::steadyMs();
      for (auto& s : list) {
        std::vector<std::shared_ptr<TrackOut>> tracks;
        {
          std::lock_guard<std::mutex> lk(s->mu);
          tracks = s->tracks;
        }
        bool udp = false;
        for (auto& t : tracks) {
          if (!t || t->tcp) continue;
          udp = true;
          for (auto* sock : {t->rtcpSock.get(), t->rtpSock.get()}) {
            if (!sock) continue;
            std::string ip;
            int p = 0;
            for (int i = 0; i < 64 && sock->recvFrom(buf.data(), buf.size(), &ip, &p, 0) > 0; ++i)
              if (ip == t->clientIp) s->touch();
          }
        }
        if (udp && !s->anyTcp() && now - s->lastActivity > static_cast<int64_t>(timeoutS) * 1000)
          teardown(s, "timeout");
      }
    }
  }
};

// ============================================================================ RtspServer

RtspServer::RtspServer(Config cfg, hub::StreamHub& hub, std::shared_ptr<net::TlsContext> tls)
    : impl_(std::make_unique<Impl>(std::move(cfg), hub, std::move(tls))) {}

RtspServer::~RtspServer() { stop(); }

bool RtspServer::start() {
  auto& d = *impl_;
  d.enabled = d.cfg.get<bool>("/rtsp/enabled", true);
  if (!d.enabled) {
    LOGI("rtsp", "RTSP server disabled");
    return true;
  }
  if (d.running) return true;
  d.bind = d.cfg.get<std::string>("/rtsp/bind", "127.0.0.1");
  d.port = d.cfg.get<int>("/rtsp/port", 8554);
  d.rtpMin = d.cfg.get<int>("/rtsp/rtp_port_min", 20000);
  d.rtpMax = d.cfg.get<int>("/rtsp/rtp_port_max", 20999);
  d.timeoutS = std::max(5, d.cfg.get<int>("/rtsp/session_timeout_s", 60));
  d.waitLiveMs = d.cfg.get<int>("/rtsp/wait_live_ms", 5000);
  d.keepUdpOnDisconnect = d.cfg.get<bool>("/rtsp/keep_udp_sessions_on_disconnect", false);
  d.pushEnabled = d.cfg.get<bool>("/rtsp/push_enabled", true);
  if (d.rtpMax <= d.rtpMin) d.rtpMax = d.rtpMin + 1000;
  media::initFFmpeg();
  d.running = true;
  if (!d.tcp.start(d.bind, d.port, [this](const std::shared_ptr<net::TcpSocket>& s) { impl_->serve(s); },
                   d.protocol, static_cast<size_t>(std::max(1, d.cfg.get<int>("/rtsp/max_clients", 1000))), d.tls)) {
    d.running = false;
    LOGE("rtsp", "cannot listen on port {}", d.port);
    return false;
  }
  d.port = d.tcp.port();
  d.reaper = std::thread([this] { impl_->reaperLoop(); });
  if (d.tls) LOGI("rtsp", "RTSPS server on port {}", d.port);
  else LOGI("rtsp", "RTSP server on port {} (RTP/UDP ports {}-{})", d.port, d.rtpMin, d.rtpMax);
  return true;
}

void RtspServer::stop() {
  auto& d = *impl_;
  if (!d.running.exchange(false)) return;
  d.tcp.stop();
  if (d.reaper.joinable()) d.reaper.join();
  std::vector<std::shared_ptr<Session>> rest;
  {
    std::lock_guard<std::mutex> lk(d.mu);
    for (auto& [id, s] : d.sessions) rest.push_back(s);
  }
  for (auto& s : rest) d.teardown(s, "server stop");
  LOGI("rtsp", "RTSP server stopped");
}

void RtspServer::onSpeak(std::function<Listener(const hub::AuthRequest&)> fn) { impl_->speak = std::move(fn); }

std::shared_ptr<net::TcpSocket> RtspServer::tunnel(const std::string& peer, const std::string& cipher) {
  if (!impl_->running) return nullptr;
  auto [inner, outer] = net::TcpSocket::pair(peer, cipher);
  return inner && impl_->tcp.adopt(inner) ? outer : nullptr;
}

int RtspServer::updateKeys() { return impl_->running ? impl_->tcp.updateKeys() : 0; }

void RtspServer::kick(const std::string& stream) {
  std::vector<std::shared_ptr<Session>> hit;
  {
    std::lock_guard<std::mutex> lk(impl_->mu);
    for (auto& [id, s] : impl_->sessions)
      if (s->stream == stream) hit.push_back(s);
  }
  for (auto& s : hit) {
    impl_->teardown(s, "disconnected by the relay");
    s->conn->shutdown();
  }
}

json RtspServer::stats() const {
  auto& d = *impl_;
  json list = json::array();
  {
    std::lock_guard<std::mutex> lk(d.mu);
    for (auto& [id, s] : d.sessions) {
      std::lock_guard<std::mutex> slk(s->mu);
      int ntracks = 0;
      for (auto& t : s->tracks)
        if (t) ++ntracks;
      list.push_back({{"id", s->id},
                      {"stream", s->stream},
                      {"remote", s->remote},
                      {"transport", s->anyTcp() ? "tcp" : "udp"},
                      {"protocol", d.protocol},
                      {"cipher", s->conn ? s->conn->tlsInfo() : ""},
                      {"state", Session::stateName(s->state)},
                      {"tracks", ntracks},
                      {"bytes_sent", s->sink ? s->sink->bytesSent() : 0},
                      {"created_at", util::isoTime(s->createdMs)}});
    }
  }
  return {{"enabled", d.enabled},
          {"port", d.port},
          {"running", d.running.load()},
          {"connections", d.tcp.connections()},
          {"sessions", list.size()},
          {"sessions_total", d.totalSessions.load()},
          {"publishers", d.publishers.load()},
          {"publishers_total", d.totalPublishers.load()},
          {"sessions_list", list}};
}

}  // namespace vss::rtsp
