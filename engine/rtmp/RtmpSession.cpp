#include "rtmp/RtmpSession.h"

#include <chrono>
#include <cstring>
#include <random>

#include "core/Log.h"
#include "core/Util.h"
#include "hub/Sink.h"
#include "media/ByteMuxer.h"

namespace vss::rtmp {

static constexpr const char* kTag = "rtmp";

// ============================================================================ PlaySink
// Subscribes to a hub stream, muxes to FLV with FFmpeg and forwards each FLV tag
// as an RTMP message on the play stream.
class PlaySink : public hub::AsyncSink {
 public:
  PlaySink(Session* s, uint32_t streamId, std::string name, std::shared_ptr<net::TcpSocket> sock)
      : AsyncSink("rtmp-play:" + name), session_(s), streamId_(streamId), name_(std::move(name)),
        sock_(std::move(sock)), since_(util::nowMs()) {}
  ~PlaySink() override { stopWorker(); }

  bool isViewer() const override { return true; }
  json describe() const override {
    return {{"kind", "rtmp-play"},
            {"protocol", sock_->secure() ? "rtmps" : "rtmp"},
            {"remote", sock_->peer()},
            {"bytes_out", sock_->bytesSent()},
            {"dropped", droppedPackets()},
            {"since", util::isoTime(since_)}};
  }

 protected:
  void handleStart(const media::StreamInfoPtr& info) override {
    if (mux_.isOpen()) mux_.close(false);
    if (sessions_++ > 0) {
      session_->sendUserControl(uc::StreamBegin, streamId_);
      session_->sendStatus(streamId_, "status", "NetStream.Play.PublishNotify",
                           name_ + " is now published.");
    }
    // continue the timeline across publisher sessions
    offset_ = sentAny_ ? lastOut_ + 1 : 0;
    baseSet_ = false;
    parser_.reset();
    const int v = info->firstVideo(), a = info->firstAudio();
    std::vector<std::vector<int>> attempts;
    if (v >= 0 && a >= 0) attempts.push_back({v, a});
    if (v >= 0) attempts.push_back({v});
    if (a >= 0) attempts.push_back({a});
    for (auto& tracks : attempts) {
      media::ByteMuxer::Options opt;
      opt.format = "flv";
      opt.tracks = tracks;
      headerPhase_ = true;
      parser_.reset();
      bool ok = mux_.open(*info, opt, [this](const uint8_t* d, size_t n) { onBytes(d, n); });
      headerPhase_ = false;
      if (ok) {
        if (tracks.size() < attempts.front().size())
          LOGW(kTag, "play '{}': some tracks are not FLV-compatible, sending a subset", name_);
        return;
      }
      LOGW(kTag, "play '{}': FLV mux failed: {}", name_, mux_.error());
    }
    LOGE(kTag, "play '{}': cannot remux stream to FLV", name_);
  }

  void handlePacket(const media::PacketPtr& p) override {
    if (session_->closing()) {
      markStopped();
      return;
    }
    if (mux_.isOpen() && !mux_.write(*p)) LOGD(kTag, "play '{}': {}", name_, mux_.error());
  }

  void handleEnd() override {
    if (mux_.isOpen()) mux_.close(true);
    session_->sendUserControl(uc::StreamEOF, streamId_);
    session_->sendStatus(streamId_, "status", "NetStream.Play.UnpublishNotify",
                         name_ + " is now unpublished.");
  }

 private:
  void onBytes(const uint8_t* d, size_t n) {
    parser_.feed(d, n, [this](uint8_t type, uint32_t ts, const uint8_t* data, size_t len) {
      uint32_t out = offset_;
      if (!headerPhase_ && (type == msg::Audio || type == msg::Video)) {
        if (!baseSet_) {
          base_ = ts;
          baseSet_ = true;
        }
        out = offset_ + (ts >= base_ ? ts - base_ : 0);
      } else if (!headerPhase_) {
        out = lastOut_;
      }
      if (out > lastOut_ || !sentAny_) lastOut_ = out;
      sentAny_ = true;
      if (!session_->sendMedia(streamId_, type, out, data, len)) markStopped();
    });
  }

  Session* session_;
  uint32_t streamId_;
  std::string name_;
  std::shared_ptr<net::TcpSocket> sock_;
  int64_t since_;
  media::ByteMuxer mux_;
  FlvTagParser parser_;
  int sessions_ = 0;
  bool headerPhase_ = false;
  bool baseSet_ = false, sentAny_ = false;
  uint32_t base_ = 0, offset_ = 0, lastOut_ = 0;
};

// ============================================================================ Session

Session::Session(ServerShared& srv, std::shared_ptr<net::TcpSocket> sock, uint64_t id)
    : srv_(srv), sock_(std::move(sock)), id_(id), sinceMs_(util::nowMs()),
      reader_([this](uint8_t* b, size_t n) { return readExact(b, n); }) {}

Session::~Session() = default;

std::string Session::mode() const {
  std::lock_guard<std::mutex> lk(infoMu_);
  return mode_;
}

std::string Session::streamName() const {
  std::lock_guard<std::mutex> lk(infoMu_);
  return streamName_;
}

json Session::info() const {
  std::lock_guard<std::mutex> lk(infoMu_);
  return {{"id", "rtmp-" + std::to_string(id_)},
          {"remote", sock_->peer()},
          {"app", app_},
          {"stream", streamName_},
          {"mode", mode_},
          {"protocol", srv_.protocol},
          {"cipher", sock_->tlsInfo()},
          {"bytes_in", sock_->bytesReceived()},
          {"bytes_out", sock_->bytesSent()},
          {"since", util::isoTime(sinceMs_)}};
}

void Session::kick() {
  closing_ = true;
  {
    std::lock_guard<std::mutex> lk(qMu_);
    for (auto& w : queues_)
      if (auto q = w.lock()) q->close();
  }
  sock_->shutdown();
}

bool Session::readExact(uint8_t* out, size_t len) {
  while (len > 0) {
    if (rpos_ < rlen_) {
      size_t n = std::min(len, rlen_ - rpos_);
      std::memcpy(out, rbuf_ + rpos_, n);
      rpos_ += n;
      out += n;
      len -= n;
      continue;
    }
    if (closing_) return false;
    if (!publishers_.empty() || !players_.empty()) started_ = true;
    if (!started_ && srv_.timeoutMs > 0 && util::steadyMs() - acceptedMs_ > srv_.timeoutMs) {
      LOGI(kTag, "[{}] nothing published or played after {} ms", sock_->peer(), srv_.timeoutMs);
      return false;
    }
    int n = sock_->recvSome(rbuf_, sizeof(rbuf_));
    int64_t now = util::steadyMs();
    if (n > 0) {
      rpos_ = 0;
      rlen_ = static_cast<size_t>(n);
      bytesIn_ += static_cast<uint64_t>(n);
      lastRecvMs_ = now;
      if (connected_ && peerWindow_ > 0 && bytesIn_ - lastAck_ >= peerWindow_) {
        lastAck_ = bytesIn_;
        sendControl(msg::Ack, static_cast<uint32_t>(bytesIn_ & 0xFFFFFFFF));
      }
      continue;
    }
    if (n == 0 || n == -1) return false;
    // receive timeout tick: players may stay silent forever
    bool player = !players_.empty() && publishers_.empty();
    if (!player && srv_.timeoutMs > 0 && now - lastRecvMs_ > srv_.timeoutMs) {
      LOGI(kTag, "[{}] receive timeout after {} ms", sock_->peer(), srv_.timeoutMs);
      return false;
    }
  }
  return true;
}

bool Session::handshake() {
  uint8_t c0c1[1537];
  if (!readExact(c0c1, sizeof(c0c1))) return false;
  if (c0c1[0] != 3) {
    LOGW(kTag, "[{}] unsupported RTMP version {} (encrypted RTMPE is not supported)",
         sock_->peer(), int(c0c1[0]));
    if (c0c1[0] != 6 && c0c1[0] != 8) return false;
  }
  std::string s;
  s.resize(1 + 1536 + 1536);
  s[0] = 3;
  uint32_t t = static_cast<uint32_t>(util::steadyMs());
  s[1] = char(t >> 24);
  s[2] = char(t >> 16);
  s[3] = char(t >> 8);
  s[4] = char(t);
  std::memset(&s[5], 0, 4);  // zero => simple handshake, clients skip digest validation
  std::mt19937 rng(static_cast<uint32_t>(util::steadyMs() ^ id_));
  for (size_t i = 9; i < 1537; ++i) s[i] = static_cast<char>(rng() & 0xFF);
  std::memcpy(&s[1537], c0c1 + 1, 1536);  // S2 = echo of C1
  if (!sock_->sendAll(s.data(), s.size())) return false;
  uint8_t c2[1536];
  return readExact(c2, sizeof(c2));
}

void Session::run() {
  sock_->setRecvTimeout(1000);
  sock_->setSendTimeout(15000);
  lastRecvMs_ = acceptedMs_ = util::steadyMs();
  LOGD(kTag, "[{}] connection accepted", sock_->peer());
  if (!handshake()) {
    LOGD(kTag, "[{}] handshake failed", sock_->peer());
    cleanup();
    return;
  }
  Message m;
  while (!closing_) {
    if (!reader_.next(m)) {
      if (!reader_.error().empty()) LOGW(kTag, "[{}] protocol error: {}", sock_->peer(), reader_.error());
      break;
    }
    try {
      handleMessage(m);
    } catch (const std::exception& e) {
      LOGW(kTag, "[{}] error handling message type {}: {}", sock_->peer(), int(m.type), e.what());
    }
  }
  cleanup();
  LOGI(kTag, "[{}] disconnected (in {} B, out {} B)", sock_->peer(), sock_->bytesReceived(),
       sock_->bytesSent());
}

void Session::cleanup() {
  closing_ = true;
  std::vector<uint32_t> ids;
  for (auto& [id, p] : publishers_) ids.push_back(id);
  for (auto& [id, p] : players_) ids.push_back(id);
  for (auto id : ids) stopStream(id);
  sock_->shutdown();
}

void Session::handleMessage(Message& m) {
  const auto* p = reinterpret_cast<const uint8_t*>(m.payload.data());
  const size_t n = m.payload.size();
  switch (m.type) {
    case msg::SetChunkSize:
      if (n >= 4) {
        uint32_t cs = rd32(p) & 0x7FFFFFFF;
        if (cs >= 1) reader_.setChunkSize(cs);
      }
      break;
    case msg::Abort:
      if (n >= 4) reader_.abort(rd32(p));
      break;
    case msg::Ack:
      break;
    case msg::WindowAckSize:
      if (n >= 4) peerWindow_ = rd32(p);
      break;
    case msg::SetPeerBandwidth:
      break;
    case msg::UserControl:
      handleUserControl(m);
      break;
    case msg::CommandAmf0:
    case msg::CommandAmf3:
      handleCommand(m);
      break;
    case msg::Audio:
    case msg::Video:
    case msg::DataAmf0:
    case msg::DataAmf3:
    case msg::Aggregate:
      handlePublishData(m);
      break;
    default:
      LOGT(kTag, "[{}] ignoring message type {}", sock_->peer(), int(m.type));
  }
}

void Session::handleUserControl(const Message& m) {
  if (m.payload.size() < 2) return;
  const auto* p = reinterpret_cast<const uint8_t*>(m.payload.data());
  uint16_t ev = static_cast<uint16_t>(rd16(p));
  if (ev == uc::PingRequest && m.payload.size() >= 6) {
    std::string out;
    wr16(out, uc::PingResponse);
    out.append(m.payload, 2, 4);
    sendMessage(csid::Control, msg::UserControl, 0, 0, out);
  }
}

// ---------------------------------------------------------------- commands

void Session::handleCommand(const Message& m) {
  const auto* p = reinterpret_cast<const uint8_t*>(m.payload.data());
  size_t n = m.payload.size();
  if (m.type == msg::CommandAmf3 && n > 0 && p[0] == 0) {
    ++p;
    --n;
  }
  auto args = amf::decodeAll(p, n);
  if (args.empty() || !args[0].isString()) return;
  const std::string& cmd = args[0].str;
  double txn = args.size() > 1 && args[1].isNumber() ? args[1].num : 0;
  auto argStr = [&](size_t i) { return args.size() > i && args[i].isString() ? args[i].str : std::string(); };
  LOGD(kTag, "[{}] command {} txn={} stream={}", sock_->peer(), cmd, txn, m.streamId);

  if (cmd == "connect") {
    onConnect(txn, args.size() > 2 ? args[2] : amf::Value::object());
  } else if (cmd == "createStream") {
    sendCommand(0, {amf::Value::string("_result"), amf::Value::number(txn), amf::Value::null(),
                    amf::Value::number(nextStreamId_++)});
  } else if (cmd == "releaseStream" || cmd == "FCUnpublish" || cmd == "_checkbw") {
    if (txn > 0)
      sendCommand(0, {amf::Value::string("_result"), amf::Value::number(txn), amf::Value::null(),
                      amf::Value::undefined()});
  } else if (cmd == "FCPublish") {
    if (txn > 0)
      sendCommand(0, {amf::Value::string("_result"), amf::Value::number(txn), amf::Value::null(),
                      amf::Value::undefined()});
    sendCommand(0, {amf::Value::string("onFCPublish"), amf::Value::number(0), amf::Value::null(),
                    amf::Value::object({{"code", amf::Value::string("NetStream.Publish.Start")},
                                        {"description", amf::Value::string(argStr(3))}})});
  } else if (cmd == "FCSubscribe") {
    sendCommand(0, {amf::Value::string("onFCSubscribe"), amf::Value::number(0), amf::Value::null(),
                    amf::Value::object({{"code", amf::Value::string("NetStream.Play.Start")},
                                        {"description", amf::Value::string(argStr(3))}})});
  } else if (cmd == "publish") {
    onPublish(m.streamId, txn, argStr(3));
  } else if (cmd == "play") {
    onPlay(m.streamId, txn, argStr(3));
  } else if (cmd == "play2") {
    std::string name = args.size() > 3 && args[3].isObject() ? args[3].getString("streamName") : "";
    onPlay(m.streamId, txn, name);
  } else if (cmd == "deleteStream") {
    uint32_t sid = args.size() > 3 && args[3].isNumber() ? static_cast<uint32_t>(args[3].num) : m.streamId;
    stopStream(sid);
  } else if (cmd == "closeStream") {
    stopStream(m.streamId);
  } else if (cmd == "getStreamLength") {
    sendCommand(0, {amf::Value::string("_result"), amf::Value::number(txn), amf::Value::null(),
                    amf::Value::number(0)});
  } else if (cmd == "pause") {
    bool pause = args.size() > 3 && args[3].type == amf::Type::Boolean && args[3].b;
    sendStatus(m.streamId, "status", pause ? "NetStream.Pause.Notify" : "NetStream.Unpause.Notify",
               pause ? "Paused." : "Unpaused.");
  } else if (cmd == "receiveAudio" || cmd == "receiveVideo" || cmd == "_result" ||
             cmd == "_error" || cmd == "onBWDone") {
    // nothing to do
  } else {
    LOGD(kTag, "[{}] unsupported command '{}'", sock_->peer(), cmd);
    if (txn > 0)
      sendCommand(0, {amf::Value::string("_error"), amf::Value::number(txn), amf::Value::null(),
                      amf::Value::object({{"level", amf::Value::string("error")},
                                          {"code", amf::Value::string("NetConnection.Call.Failed")},
                                          {"description", amf::Value::string("Method not found (" + cmd + ").")}})});
  }
}

void Session::onConnect(double txn, const amf::Value& obj) {
  std::string app = obj.getString("app");
  tcUrl_ = obj.getString("tcUrl");
  objectEncoding_ = obj.getNumber("objectEncoding", 0);
  if (auto q = app.find('?'); q != std::string::npos) {
    for (auto& [k, v] : util::parseQuery(app.substr(q + 1))) connectParams_[k] = v;
    app = app.substr(0, q);
  }
  if (auto u = util::Url::parse(tcUrl_); u && !u->query.empty())
    for (auto& [k, v] : util::parseQuery(u->query)) connectParams_.emplace(k, v);
  while (!app.empty() && app.back() == '/') app.pop_back();
  {
    std::lock_guard<std::mutex> lk(infoMu_);
    app_ = app;
  }
  connected_ = true;
  sendControl(msg::WindowAckSize, srv_.ackWindow);
  {
    std::string bw;
    wr32(bw, srv_.ackWindow);
    bw.push_back(2);  // dynamic
    sendMessage(csid::Control, msg::SetPeerBandwidth, 0, 0, bw);
  }
  sendControl(msg::SetChunkSize, srv_.chunkSize);
  {
    std::lock_guard<std::mutex> lk(outMu_);
    writer_.setChunkSize(srv_.chunkSize);
  }
  sendCommand(0, {amf::Value::string("_result"), amf::Value::number(txn),
                  amf::Value::object({{"fmsVer", amf::Value::string("FMS/3,0,1,123")},
                                      {"capabilities", amf::Value::number(31)},
                                      {"mode", amf::Value::number(1)}}),
                  amf::Value::object({{"level", amf::Value::string("status")},
                                      {"code", amf::Value::string("NetConnection.Connect.Success")},
                                      {"description", amf::Value::string("Connection succeeded.")},
                                      {"objectEncoding", amf::Value::number(objectEncoding_)}})});
  LOGI(kTag, "[{}] connect app='{}' tcUrl='{}'", sock_->peer(), app_, tcUrl_);
}

std::string Session::resolveName(const std::string& raw,
                                 std::map<std::string, std::string>& params) const {
  std::string name = raw;
  params = connectParams_;
  if (auto q = name.find('?'); q != std::string::npos) {
    for (auto& [k, v] : util::parseQuery(name.substr(q + 1))) params[k] = v;
    name = name.substr(0, q);
  }
  for (const char* pfx : {"flv:", "mp4:", "mp3:", "f4v:"})
    if (name.rfind(pfx, 0) == 0) name = name.substr(std::strlen(pfx));
  return util::normalizeStreamName(app_.empty() ? name : app_ + "/" + name);
}

void Session::onPublish(uint32_t streamId, double txn, std::string rawName) {
  if (!connected_) return;
  std::map<std::string, std::string> params;
  std::string name = resolveName(rawName, params);
  hub::AuthRequest req;
  req.action = hub::Action::Publish;
  req.protocol = srv_.protocol;
  req.stream = name;
  req.params = params;
  req.remote = sock_->peerIp();
  auto r = srv_.hub.authorize(req);
  if (!r.allowed) {
    LOGW(kTag, "[{}] publish '{}' denied: {}", sock_->peer(), name, r.reason);
    sendStatus(streamId, "error", "NetStream.Publish.Unauthorized",
               "Publish denied: " + (r.reason.empty() ? std::string("unauthorized") : r.reason));
    closing_ = true;
    return;
  }
  if (!r.stream.empty()) name = r.stream;
  reader_.setLimit(96 * 1024 * 1024);  // one 64 MiB message plus interleaved ones
  if (publishers_.count(streamId) || players_.count(streamId)) stopStream(streamId);

  PublishCtx ctx;
  ctx.name = name;
  ctx.queue = std::make_shared<media::ByteQueue>(16 * 1024 * 1024);
  ingest::SourceConfig sc;
  sc.stream = name;
  sc.format = "flv";
  sc.reconnect = false;
  sc.realtime = 0;
  sc.protocol = srv_.protocol;
  sc.remote = sock_->peer();
  sc.id = "rtmp-" + std::to_string(id_);
  sc.ioTimeoutMs = srv_.timeoutMs > 0 ? srv_.timeoutMs : 30000;
  // FFmpeg's FLV demuxer only finishes probing early when it has seen both an audio
  // and a video stream; single-track publishers would otherwise wait the full window.
  sc.options = {{"analyzeduration", std::to_string(static_cast<int64_t>(srv_.analyzeMs) * 1000)}};
  ctx.src = std::make_unique<ingest::FFmpegSource>(srv_.hub, sc, ctx.queue);
  std::weak_ptr<Session> weak = weak_from_this();
  ctx.src->setOnExit([weak](ingest::FFmpegSource*) {
    if (auto s = weak.lock()) s->kick();
  });
  if (!ctx.src->start()) {
    LOGW(kTag, "[{}] publish '{}' rejected: stream busy", sock_->peer(), name);
    sendStatus(streamId, "error", "NetStream.Publish.BadName", "Stream " + name + " is already publishing.");
    closing_ = true;
    return;
  }
  {
    std::lock_guard<std::mutex> lk(qMu_);
    queues_.push_back(ctx.queue);
  }
  if (auto st = ctx.src->stream())
    st->setKickHandler([weak] {
      if (auto s = weak.lock()) s->kick();
    });
  publishers_[streamId] = std::move(ctx);
  {
    std::lock_guard<std::mutex> lk(infoMu_);
    mode_ = "publish";
    streamName_ = name;
  }
  sendUserControl(uc::StreamBegin, streamId);
  sendStatus(streamId, "status", "NetStream.Publish.Start", name + " is now published.");
  (void)txn;
  LOGI(kTag, "[{}] publishing '{}'", sock_->peer(), name);
}

void Session::onPlay(uint32_t streamId, double txn, std::string rawName) {
  if (!connected_) return;
  std::map<std::string, std::string> params;
  std::string name = resolveName(rawName, params);
  hub::AuthRequest req;
  req.action = hub::Action::Play;
  req.protocol = srv_.protocol;
  req.stream = name;
  req.params = params;
  req.remote = sock_->peerIp();
  auto r = srv_.hub.authorize(req);
  if (!r.allowed) {
    LOGW(kTag, "[{}] play '{}' denied: {}", sock_->peer(), name, r.reason);
    sendStatus(streamId, "error", "NetStream.Play.Failed",
               "Play denied: " + (r.reason.empty() ? std::string("unauthorized") : r.reason));
    closing_ = true;
    return;
  }
  if (!r.stream.empty()) name = r.stream;
  if (publishers_.count(streamId) || players_.count(streamId)) stopStream(streamId);

  sendUserControl(uc::StreamIsRecorded, streamId);
  sendUserControl(uc::StreamBegin, streamId);
  sendStatus(streamId, "status", "NetStream.Play.Reset", "Playing and resetting " + name + ".");
  sendStatus(streamId, "status", "NetStream.Play.Start", "Started playing " + name + ".");
  {
    amf::Writer w;
    w.writeString("|RtmpSampleAccess");
    w.write(amf::Value::boolean(true));
    w.write(amf::Value::boolean(true));
    sendMessage(csid::Data, msg::DataAmf0, 0, streamId, w.data());
  }
  PlayCtx ctx;
  ctx.name = name;
  ctx.sink = std::make_shared<PlaySink>(this, streamId, name, sock_);
  ctx.sink->startWorker();
  players_[streamId] = ctx;
  {
    std::lock_guard<std::mutex> lk(infoMu_);
    mode_ = publishers_.empty() ? "play" : "publish+play";
    streamName_ = name;
  }
  srv_.hub.subscribe(name, ctx.sink);
  (void)txn;
  LOGI(kTag, "[{}] playing '{}'", sock_->peer(), name);
}

void Session::stopStream(uint32_t streamId) {
  if (auto it = publishers_.find(streamId); it != publishers_.end()) {
    auto ctx = std::move(it->second);
    publishers_.erase(it);
    if (ctx.queue) ctx.queue->close();
    if (ctx.src) ctx.src->stop();
    LOGI(kTag, "[{}] unpublished '{}'", sock_->peer(), ctx.name);
    if (!closing_)
      sendStatus(streamId, "status", "NetStream.Unpublish.Success", ctx.name + " is now unpublished.");
  }
  if (auto it = players_.find(streamId); it != players_.end()) {
    auto ctx = std::move(it->second);
    players_.erase(it);
    srv_.hub.unsubscribe(ctx.name, ctx.sink.get());
    ctx.sink->stopWorker();
    LOGI(kTag, "[{}] stopped playing '{}'", sock_->peer(), ctx.name);
  }
  std::lock_guard<std::mutex> lk(infoMu_);
  mode_ = !publishers_.empty() ? "publish" : (!players_.empty() ? "play" : "idle");
}

// ---------------------------------------------------------------- publish data -> FLV

bool Session::writeFlvTag(PublishCtx& ctx, uint8_t type, uint32_t ts, const uint8_t* data, size_t len,
                          bool metadata) {
  std::string out;
  if (!ctx.headerWritten) {
    bool hasA = true, hasV = true;
    if (metadata) {
      auto vals = amf::decodeAll(data, len);
      if (vals.size() >= 2 && vals[1].isObject()) {
        bool a = vals[1].get("audiocodecid") != nullptr, v = vals[1].get("videocodecid") != nullptr;
        if (a || v) {
          hasA = a;
          hasV = v;
        }
      }
    }
    out = flvHeader(hasA, hasV);
    ctx.headerWritten = true;
  }
  appendFlvTag(out, type, ts, data, len);
  if (!ctx.queue->write(reinterpret_cast<const uint8_t*>(out.data()), out.size())) return false;
  return true;
}

void Session::handlePublishData(const Message& m) {
  auto it = publishers_.find(m.streamId);
  if (it == publishers_.end()) {
    if (publishers_.size() != 1) return;
    it = publishers_.begin();
  }
  PublishCtx& ctx = it->second;
  const auto* p = reinterpret_cast<const uint8_t*>(m.payload.data());
  size_t n = m.payload.size();
  if (n == 0) return;
  bool ok = true;
  switch (m.type) {
    case msg::Audio:
    case msg::Video:
      ok = writeFlvTag(ctx, m.type, m.timestamp, p, n, false);
      break;
    case msg::DataAmf3:
    case msg::DataAmf0: {
      if (m.type == msg::DataAmf3 && p[0] == 0) {
        ++p;
        --n;
      }
      amf::Reader r(p, n);
      amf::Value first;
      if (!r.read(first) || !first.isString()) return;
      if (first.str == "@setDataFrame") {
        p += r.position();
        n -= r.position();
        amf::Reader r2(p, n);
        if (!r2.read(first) || !first.isString()) return;
      }
      if (first.str == "onMetaData" && log::level() <= log::Level::Debug) {
        auto vals = amf::decodeAll(p, n);
        if (vals.size() > 1) LOGD(kTag, "[{}] metadata: {}", sock_->peer(), vals[1].toString());
      }
      ok = writeFlvTag(ctx, msg::DataAmf0, m.timestamp, p, n, first.str == "onMetaData");
      break;
    }
    case msg::Aggregate: {
      size_t pos = 0;
      bool haveBase = false;
      uint32_t base = 0;
      while (ok && pos + 11 <= n) {
        uint8_t type = p[pos] & 0x1F;
        uint32_t size = rd24(p + pos + 1);
        uint32_t ts = rd24(p + pos + 4) | (uint32_t(p[pos + 7]) << 24);
        if (pos + 11 + size > n) break;
        if (!haveBase) {
          base = ts;
          haveBase = true;
        }
        if ((type == msg::Audio || type == msg::Video || type == msg::DataAmf0) && size > 0)
          ok = writeFlvTag(ctx, type, m.timestamp + (ts - base), p + pos + 11, size, false);
        pos += 11 + size + 4;
      }
      break;
    }
    default:
      break;
  }
  if (!ok) {
    LOGW(kTag, "[{}] ingest for '{}' stopped; closing", sock_->peer(), ctx.name);
    closing_ = true;
  }
}

// ---------------------------------------------------------------- output

void Session::sendMessage(uint32_t cs, uint8_t type, uint32_t ts, uint32_t streamId,
                          const std::string& payload) {
  std::lock_guard<std::mutex> lk(outMu_);
  obuf_.clear();
  writer_.write(obuf_, cs, type, ts, streamId, reinterpret_cast<const uint8_t*>(payload.data()),
                payload.size());
  if (!sock_->sendAll(obuf_.data(), obuf_.size())) {
    closing_ = true;
    sock_->shutdown();
  }
}

bool Session::sendMedia(uint32_t streamId, uint8_t type, uint32_t ts, const uint8_t* data, size_t len) {
  if (closing_) return false;
  uint32_t cs = type == msg::Audio ? csid::Audio : (type == msg::Video ? csid::Video : csid::Data);
  std::lock_guard<std::mutex> lk(outMu_);
  obuf_.clear();
  writer_.write(obuf_, cs, type, ts, streamId, data, len);
  if (!sock_->sendAll(obuf_.data(), obuf_.size())) {
    closing_ = true;
    sock_->shutdown();
    return false;
  }
  return true;
}

void Session::sendCommand(uint32_t streamId, const std::vector<amf::Value>& values) {
  amf::Writer w;
  for (auto& v : values) w.write(v);
  sendMessage(streamId ? csid::Data : csid::Command, msg::CommandAmf0, 0, streamId, w.data());
}

void Session::sendStatus(uint32_t streamId, const char* level, const std::string& code,
                         const std::string& desc) {
  sendCommand(streamId, {amf::Value::string("onStatus"), amf::Value::number(0), amf::Value::null(),
                         amf::Value::object({{"level", amf::Value::string(level)},
                                             {"code", amf::Value::string(code)},
                                             {"description", amf::Value::string(desc)},
                                             {"clientid", amf::Value::string("vss-" + std::to_string(id_))}})});
}

void Session::sendUserControl(uint16_t event, uint32_t value) {
  std::string out;
  wr16(out, event);
  wr32(out, value);
  sendMessage(csid::Control, msg::UserControl, 0, 0, out);
}

void Session::sendControl(uint8_t type, uint32_t value) {
  std::string out;
  wr32(out, value);
  sendMessage(csid::Control, type, 0, 0, out);
}

}  // namespace vss::rtmp
