#include "webrtc/Server.h"

#include <algorithm>
#include <set>

#include "hub/Sink.h"

namespace relay::webrtc {

using namespace vss::media;

static constexpr size_t kMaxSessions = 1000;

// Sends a stream of the hub to one receiver.
class Server::Viewer : public vss::hub::AsyncSink {
 public:
  Viewer(std::shared_ptr<Peer> peer, StreamInfoPtr info, std::vector<TrackSender::Out> tracks)
      : AsyncSink("webrtc", 2000), peer_(std::move(peer)), info_(std::move(info)), tracks_(std::move(tracks)) {}
  ~Viewer() override { stopWorker(); }
  bool isViewer() const override { return true; }

 protected:
  void handleStart(const StreamInfoPtr& info) override {
    if (!info_->compatibleWith(*info)) return peer_->close("the camera has changed its format");
    if (open_) return sender_.restart();
    std::string err;
    open_ = sender_.open(*info, tracks_, [this](const uint8_t* d, size_t n) { peer_->send(d, n); }, &err);
    if (!open_) peer_->close("cannot send: " + err);
  }
  void handlePacket(const PacketPtr& p) override {
    if (!open_ || (!started_ && info_->hasVideo() && !(p->isVideo() && p->isKey()))) return;
    started_ = true;
    if (p->isVideo()) {
      if (p->pts() < lastPts_) return peer_->close("WebRTC cannot carry B-frames: switch them off in the camera");
      lastPts_ = p->pts();
    }
    sender_.write(p);
  }
  void handleEnd() override { lastPts_ = INT64_MIN; }

 private:
  const std::shared_ptr<Peer> peer_;
  const StreamInfoPtr info_;
  const std::vector<TrackSender::Out> tracks_;
  TrackSender sender_;
  bool open_ = false, started_ = false;
  int64_t lastPts_ = INT64_MIN;
};

struct Server::Session {
  std::string id, stream, remote;
  bool publish = false;
  uint32_t epoch = 0;
  int64_t sinceMs = util::nowMs();
  std::shared_ptr<Peer> peer;
  bool running = false;  // of the thread that takes care
  std::shared_ptr<Viewer> viewer;
  std::shared_ptr<PacketQueue> packets;
  std::unique_ptr<vss::ingest::FFmpegSource> source;
  std::function<void()> ended;  // sound only
  std::function<bool()> over;
};

Server::Server(vss::hub::StreamHub& hub, std::string bind, int port) : hub_(hub), bind_(std::move(bind)), port_(port) {}
Server::~Server() { stop(); }

bool Server::start() {
  if (!socket_.bind(bind_, port_)) return false;
  receiver_ = std::thread([this] { receiveLoop(); });
  care_ = std::thread([this] { careLoop(); });
  return true;
}

void Server::stop() {
  for (const auto& s : sessions()) s->peer->close("the relay stops");
  stop_ = true;
  if (receiver_.joinable()) receiver_.join();
  if (care_.joinable()) care_.join();
  socket_.close();
}

std::vector<std::shared_ptr<Server::Session>> Server::sessions() const {
  std::lock_guard lock(mu_);
  std::vector<std::shared_ptr<Session>> out;
  for (const auto& [id, s] : sessions_) out.push_back(s);
  return out;
}

// ---------------------------------------------------------------- offers

std::shared_ptr<Server::Session> Server::begin(const Offer& offer, const Sdp& remote, const std::vector<Media>& media, Peer::Receive receive, std::string* answer) {
  auto s = std::make_shared<Session>();
  s->id = crypto::randomToken(18);
  s->stream = offer.stream;
  s->remote = offer.remote;
  s->epoch = offer.epoch;
  s->peer = std::make_shared<Peer>([this](const Address& to, const uint8_t* d, size_t n) { socket_.sendTo(to.ip, to.port, d, n); }, std::move(receive));
  Sdp own;
  own.ufrag = s->peer->ufrag();
  own.pwd = s->peer->pwd();
  own.fingerprint = s->peer->fingerprint();
  own.setup = remote.setup == "active" ? "passive" : "active";
  own.lite = !remote.lite;
  own.media = media;
  std::set<std::string> seen;
  for (const auto& h : offer.hosts)
    if (h.find_first_not_of("0123456789.") == h.npos && std::count(h.begin(), h.end(), '.') == 3 && seen.insert(h).second) own.candidates.push_back({h, port_});
  *answer = own.write();
  s->peer->connect(remote, false);
  return s;
}

Server::Answer Server::play(const Offer& offer) {
  std::string err;
  const auto remote = Sdp::parse(offer.sdp, &err);
  if (!remote) return {400, err, ""};
  const auto stream = hub_.find(offer.stream);
  const auto info = stream && stream->live() ? stream->info() : nullptr;
  if (!info) return {409, "the camera is not live", ""};
  std::vector<Media> media;
  std::vector<TrackSender::Out> tracks;
  for (const auto& m : remote->media) {
    Media& own = media.emplace_back(m);
    own.codecs.clear();
    own.used = false;
    const bool video = m.kind == "video";
    const int track = video ? info->firstVideo() : m.kind == "audio" ? info->firstAudio() : -1;
    const bool taken = std::any_of(tracks.begin(), tracks.end(), [&](auto& t) { return t.track == track; });
    const Codec* c = track >= 0 && !taken && m.used && m.direction != "sendonly" && m.direction != "inactive" ? match(m, info->tracks[track]) : nullptr;
    if (!c) {
      own.codecs = m.codecs;  // refused, but the lines must stay
      continue;
    }
    own.used = true;
    own.direction = "sendonly";
    own.codecs = {accepted(*c, video)};
    own.ssrc = randomSsrc();
    tracks.push_back({track, c->payload, own.ssrc});
  }
  if (info->hasVideo() && std::none_of(tracks.begin(), tracks.end(), [&](auto& t) { return t.track == info->firstVideo(); }))
    return {406, std::string("the receiver cannot play the video of this camera (") + (info->tracks[info->firstVideo()].par->codec_id == AV_CODEC_ID_HEVC ? "H.265" : "H.264") + ")", ""};
  if (tracks.empty()) return {406, "the receiver cannot play this camera", ""};
  std::string answer;
  auto s = begin(offer, *remote, media, {}, &answer);
  s->viewer = std::make_shared<Viewer>(s->peer, info, tracks);
  return keep(std::move(s), std::move(answer));
}

// What we take of the formats that somebody wants to send. `used`: the same as they were offered.
static std::vector<Media> take(const Sdp& remote, bool video, std::vector<Media>* used) {
  std::vector<Media> media;
  for (const auto& m : remote.media) {
    Media& own = media.emplace_back(m);
    own.used = false;
    const bool isVideo = m.kind == "video";
    const bool taken = std::any_of(used->begin(), used->end(), [&](auto& u) { return u.kind == m.kind; });
    const Codec* c = ((isVideo && video) || m.kind == "audio") && !taken && m.used && m.direction != "recvonly" && m.direction != "inactive" ? choose(m) : nullptr;
    if (!c) continue;
    own.used = true;
    own.direction = "recvonly";
    own.codecs = {accepted(*c, isVideo)};
    used->push_back(own);
    used->back().codecs = {*c};
  }
  return media;
}

Server::Answer Server::keep(std::shared_ptr<Session> s, std::string answer) {
  Answer a{201, std::move(answer), s->id};
  std::lock_guard lock(mu_);
  if (sessions_.size() >= kMaxSessions) return {503, "too many connections", ""};
  names_[s->peer->ufrag()] = s;
  sessions_[s->id] = std::move(s);
  return a;
}

Server::Answer Server::listen(const Offer& offer, Sound sound, std::function<void()> ended) {
  std::string err, answer;
  const auto remote = Sdp::parse(offer.sdp, &err);
  if (!remote) return {400, err, ""};
  std::vector<Media> used;
  const auto media = take(*remote, false, &used);
  if (used.empty()) return {406, "no sound is offered in a format that the relay knows", ""};
  struct State {
    Codec codec;
    Sound sound;
    int last = -1;
    std::atomic<bool> over{false};
  };
  auto state = std::make_shared<State>();
  state->codec = used.front().codecs.front();
  state->sound = std::move(sound);
  auto s = begin(offer, *remote, media, [state](const uint8_t* d, size_t n) {
    if (n < 13 || (d[1] >= 192 && d[1] <= 223) || (d[1] & 127) != state->codec.payload || state->over) return;
    const int seq = d[2] << 8 | d[3];
    if (state->last >= 0 && static_cast<int16_t>(seq - state->last) <= 0) return;  // too late
    state->last = seq;
    size_t at = 12 + 4 * size_t(d[0] & 15);
    if (d[0] & 0x10 && at + 4 <= n) at += 4 + 4 * size_t(d[at + 2] << 8 | d[at + 3]);
    if (at < n && !state->sound(state->codec, d + at, n - at)) state->over = true;
  }, &answer);
  s->peer->expect(used);
  s->publish = true;
  s->ended = std::move(ended);
  s->over = [state] { return state->over.load(); };
  return keep(std::move(s), std::move(answer));
}

Server::Answer Server::publish(const Offer& offer) {
  std::string err;
  const auto remote = Sdp::parse(offer.sdp, &err);
  if (!remote) return {400, err, ""};
  std::vector<Media> used;
  const auto media = take(*remote, true, &used);
  if (used.empty()) return {406, "the camera offers no format that the relay knows", ""};
  auto packets = std::make_shared<PacketQueue>();
  std::string answer;
  auto s = begin(offer, *remote, media, [packets](const uint8_t* d, size_t n) { packets->push(d, n); }, &answer);
  s->peer->expect(used);
  s->publish = true;
  s->packets = packets;
  vss::ingest::SourceConfig c;
  c.stream = offer.stream;
  c.protocol = "webrtc";
  c.remote = offer.remote;
  c.id = s->id;
  c.takeover = true;
  c.realtime = 0;
  c.reconnectDelayMs = 200;
  c.datagrams = packets;
  c.sdp = plainSdp(used);
  c.options = {{"analyzeduration", 1500000}, {"max_delay", 300000}};
  s->source = std::make_unique<vss::ingest::FFmpegSource>(hub_, c);
  return keep(std::move(s), std::move(answer));
}

bool Server::end(const std::string& session) {
  std::lock_guard lock(mu_);
  const auto it = sessions_.find(session);
  if (it == sessions_.end()) return false;
  it->second->peer->close("");
  return true;
}

void Server::kick(const std::string& stream) {
  for (const auto& s : sessions())
    if (s->stream == stream) s->peer->close("disconnected by the relay");
}

void Server::expire(const std::string& stream, uint32_t epoch) {
  for (const auto& s : sessions())
    if (s->stream == stream && !s->publish && s->epoch && s->epoch < epoch) s->peer->close("the keys of the connection are too old");
}

json Server::stats() const {
  json list = json::array();
  for (const auto& s : sessions()) {
    if (s->peer->state() != Peer::State::Connected) continue;
    json j = s->peer->status();
    j["id"] = s->id.substr(0, 8);
    j["stream"] = s->stream;
    j["mode"] = s->publish ? "publish" : "play";
    j["since"] = util::isoTime(s->sinceMs);
    list.push_back(std::move(j));
  }
  return list;
}

// ---------------------------------------------------------------- threads

void Server::receiveLoop() {
  util::setThreadName("webrtc");
  std::map<Address, std::weak_ptr<Session>> from;
  std::vector<uint8_t> buf(65536);
  int64_t ticked = 0;
  while (!stop_) {
    Address a;
    const int n = socket_.recvFrom(buf.data(), buf.size(), &a.ip, &a.port, 10);
    if (n > 0) {
      const auto size = static_cast<size_t>(n);
      std::shared_ptr<Session> s;
      if (Stun::is(buf.data(), size)) {  // tells whom it is for: "<our name>:<their name>"
        if (const auto m = Stun::parse(buf.data(), size)) {
          if (const auto user = m->attributes.find(Stun::Username); user != m->attributes.end()) {
            std::lock_guard lock(mu_);
            if (const auto it = names_.find(user->second.substr(0, user->second.find(':'))); it != names_.end()) s = it->second.lock();
          }
          if (s && Stun::authentic(buf.data(), size, s->peer->pwd())) from[a] = s;
        }
      }
      if (!s)
        if (const auto it = from.find(a); it != from.end()) s = it->second.lock();
      if (s) s->peer->receive(a, buf.data(), size);
    }
    if (const int64_t now = util::steadyMs(); now - ticked >= 20) {
      ticked = now;
      for (const auto& s : sessions()) s->peer->tick();
      std::erase_if(from, [](auto& f) { return f.second.expired(); });
    }
  }
}

// Starts and ends the sessions: this may wait for other threads, which must not delay packets.
void Server::careLoop() {
  util::setThreadName("webrtc-care");
  while (true) {
    const bool last = stop_;
    for (const auto& s : sessions()) {
      const auto state = s->peer->state();
      if (state == Peer::State::Connected && !s->running && !last) {
        s->running = true;
        LOGI("webrtc", "[{}] {} {} connected", s->stream, s->publish ? "camera" : "receiver", s->remote);
        if (s->viewer) {
          s->viewer->startWorker();
          hub_.subscribe(s->stream, s->viewer);
        } else if (s->source) {
          s->source->setOnExit([peer = s->peer](auto*) { peer->close("replaced or stopped"); });
          s->source->start();
        }
      }
      if (s->over && s->over()) s->peer->close("the camera does not listen any more");
      if (state != Peer::State::Closed && !last) continue;
      const auto why = s->peer->error();
      LOGI("webrtc", "[{}] {} {} ended{}", s->stream, s->publish ? "camera" : "receiver", s->remote, why.empty() ? "" : ": " + why);
      if (s->viewer) {
        hub_.unsubscribe(s->stream, s->viewer.get());
        s->viewer->stopWorker();
      }
      if (s->source && s->running) s->source->stop();
      if (s->ended) s->ended();
      std::lock_guard lock(mu_);
      names_.erase(s->peer->ufrag());
      sessions_.erase(s->id);
    }
    if (last) return;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
}

}  // namespace relay::webrtc
