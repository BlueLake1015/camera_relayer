#include "webrtc/Client.h"

#include <algorithm>

namespace relay::webrtc {

using namespace vss::media;

// ---------------------------------------------------------------- Client

Client::Client(std::string url, bool verifyTls) : http_(verifyTls) {
  // whep:// and whip:// are HTTP, with an "s" at the end HTTPS
  const auto at = url.find("://");
  const bool tls = at != url.npos && at > 0 && url[at - 1] == 's';
  url_ = (tls ? "https" : "http") + (at == url.npos ? "://" + url : url.substr(at));
  if (const auto u = util::Url::parse(url_); u && u->user.empty()) token_ = u->password;
}

Client::~Client() {
  const bool alive = peer_ && peer_->state() == Peer::State::Connected;
  if (peer_) peer_->close("");
  if (alive && !session_.empty()) http_.send("DELETE", session_, "", "", login());
  stop_ = true;
  if (thread_.joinable()) thread_.join();
}

HttpClient::Headers Client::login() const { return token_.empty() ? HttpClient::Headers{} : HttpClient::Headers{{"Authorization", "Bearer " + token_}}; }

std::string Client::connect(const std::vector<Media>& offer, Peer::Receive receive, const std::function<bool()>& stop, std::vector<Media>* media) {
  if (!socket_.bind("", 0)) return "cannot open a UDP socket";
  peer_ = std::make_unique<Peer>([this](const Address& to, const uint8_t* d, size_t n) { socket_.sendTo(to.ip, to.port, d, n); }, std::move(receive));
  Sdp own;
  own.ufrag = peer_->ufrag();
  own.pwd = peer_->pwd();
  own.fingerprint = peer_->fingerprint();
  own.setup = "actpass";
  own.media = offer;
  auto hosts = vss::net::localAddresses();
  const auto u = util::Url::parse(url_);
  if (hosts.empty() || (u && (u->host == "127.0.0.1" || u->host == "localhost"))) hosts.insert(hosts.begin(), "127.0.0.1");
  for (const auto& h : hosts) own.candidates.push_back({h, socket_.localPort()});
  const auto r = http_.send("POST", url_, own.write(), "application/sdp", login());
  if (r.status == 401 || r.status == 403) return "the server refuses the access";
  if (r.status != 200 && r.status != 201) {
    const auto j = json::parse(r.body, nullptr, false);
    return "the server answers: " + (j.is_object() && j.contains("error") && j["error"].is_string() ? j["error"].get<std::string>() : r.error);
  }
  if (!r.location.empty()) session_ = resolveUrl(url_, r.location);
  std::string err;
  const auto answer = Sdp::parse(r.body, &err);
  if (!answer) return err;
  std::vector<Media> used;
  for (const auto& m : answer->media)
    if (m.used && !m.codecs.empty() && m.direction != "inactive") used.push_back(m);
  if (used.empty()) return "the server has no format in common with this relay";
  peer_->expect(used);
  peer_->connect(*answer, true);
  thread_ = std::thread([this] { loop(); });
  while (peer_->state() == Peer::State::Waiting && !stop()) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  if (peer_->state() != Peer::State::Connected) return peer_->error().empty() ? "stopped" : peer_->error();
  if (media) *media = used;
  return "";
}

void Client::loop() {
  util::setThreadName("webrtc");
  std::vector<uint8_t> buf(65536);
  int64_t ticked = 0;
  while (!stop_) {
    Address a;
    if (const int n = socket_.recvFrom(buf.data(), buf.size(), &a.ip, &a.port, 10); n > 0) peer_->receive(a, buf.data(), static_cast<size_t>(n));
    if (const int64_t now = util::steadyMs(); now - ticked >= 20) {
      ticked = now;
      peer_->tick();
    }
    if (peer_->state() == Peer::State::Closed) break;
  }
  if (ended_) ended_();
}

// ---------------------------------------------------------------- WHEP

WhepSource::WhepSource(vss::hub::StreamHub& hub, const std::string& stream, const std::string& url, bool verifyTls) : url_(url), verifyTls_(verifyTls) {
  vss::ingest::SourceConfig c;
  c.stream = stream;
  c.protocol = "webrtc";
  c.remote = util::Url::parse(url)->host;
  c.takeover = true;
  c.realtime = 0;
  c.reconnectDelayMs = 2000;
  c.datagrams = packets_;
  c.options = {{"analyzeduration", 1500000}, {"max_delay", 300000}};
  c.prepare = [this](vss::ingest::SourceConfig& s) { return prepare(s); };
  source_ = std::make_unique<vss::ingest::FFmpegSource>(hub, c);
}

std::string WhepSource::prepare(vss::ingest::SourceConfig& c) {
  client_.reset();
  packets_->clear();
  client_ = std::make_unique<Client>(url_, verifyTls_);
  client_->onEnd([this] { packets_->close(); });
  std::vector<Media> offer(2), answer;
  for (size_t i = 0; i < 2; ++i) {
    offer[i].kind = i ? "audio" : "video";
    offer[i].mid = std::to_string(i);
    offer[i].direction = "recvonly";
    offer[i].codecs = receivable(i == 0);
  }
  const auto err = client_->connect(offer, [this](const uint8_t* d, size_t n) { packets_->push(d, n); }, [this] { return stop_.load(); }, &answer);
  c.sdp = plainSdp(answer);
  return err;
}

void WhepSource::stop() {
  stop_ = true;
  source_->stop();
  client_.reset();
}

// ---------------------------------------------------------------- WHIP

bool WhipSender::open(const StreamInfo& info, const std::function<bool()>& stop, std::string* err) {
  close();
  std::vector<Media> offer, answer;
  std::vector<TrackSender::Out> tracks;
  for (const int t : {info.firstVideo(), info.firstAudio()}) {
    if (t < 0) continue;
    const auto c = describe(info.tracks[t], 96 + static_cast<int>(offer.size()));
    if (!c) continue;
    Media m;
    m.kind = info.tracks[t].isVideo() ? "video" : "audio";
    m.mid = std::to_string(offer.size());
    m.direction = "sendonly";
    m.codecs = {*c};
    m.ssrc = randomSsrc();
    tracks.push_back({t, c->payload, m.ssrc});
    offer.push_back(std::move(m));
  }
  if (offer.empty()) {
    *err = "WebRTC cannot carry this camera";
    return false;
  }
  client_ = std::make_unique<Client>(url_, verifyTls_);
  *err = client_->connect(offer, {}, stop, &answer);
  if (err->empty()) {
    std::erase_if(tracks, [&](auto& t) { return std::none_of(answer.begin(), answer.end(), [&](auto& m) { return m.codecs.front().payload == t.payload; }); });
    if (sender_.open(info, tracks, [this](const uint8_t* d, size_t n) { client_->peer().send(d, n); }, err)) return true;
  }
  close();
  return false;
}

bool WhipSender::write(const PacketPtr& p, std::string* err) {
  if (client_->peer().state() != Peer::State::Connected) {
    *err = client_->peer().error();
    if (err->empty()) *err = "the server has ended the connection";
    return false;
  }
  if (p->isVideo()) {
    if (p->pts() < lastPts_) {
      *err = "WebRTC cannot carry B-frames: switch them off in the camera";
      return false;
    }
    lastPts_ = p->pts();
  }
  sender_.write(p);
  return true;
}

void WhipSender::close() {
  before_ = bytes();
  sender_.close();
  client_.reset();
  lastPts_ = INT64_MIN;
}

}  // namespace relay::webrtc
