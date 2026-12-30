#include "relay/Upstream.h"

#include <algorithm>
#include <cstring>
#include <stdexcept>

#include "relay/Dash.h"
#include "relay/Packager.h"

namespace relay {

using namespace vss::media;
using vss::ingest::FFmpegSource;
using vss::ingest::SourceConfig;

static constexpr AVRational kUs{1, 1000000};

Upstream::Upstream(vss::hub::StreamHub& hub, std::string stream, UpstreamConfig config)
    : hub_(hub), stream_(std::move(stream)), config_(std::move(config)), media_(config_.verifyTls, config_.direct), service_(config_.verifyTls) {}

Upstream::~Upstream() { stop(); }

void Upstream::start() {
  if (config_.protocol == "hls" || config_.protocol == "dash") {
    out_ = hub_.acquire(stream_, {config_.protocol, "", config_.camera, json::object()}, true);
    thread_ = std::thread([this] { segmentLoop(); });
    return;
  }
  SourceConfig c;
  c.stream = stream_;
  c.protocol = config_.protocol;
  c.remote = config_.url;
  c.takeover = true;
  c.realtime = 0;
  c.reconnectDelayMs = 1000;
  c.prepare = [this](SourceConfig& s) { return prepare(s); };
  if (config_.protocol == "rtp") {
    packets_ = std::make_shared<PacketQueue>();
    c.datagrams = packets_;
    listener_ = std::make_unique<SrtpListener>("", config_.rtpPort, packets_);
    if (!listener_->start()) {
      setState("error", "UDP ports " + std::to_string(config_.rtpPort) + " to " + std::to_string(config_.rtpPort + 3) + " are not available");
      return;
    }
    thread_ = std::thread([this] { keyLoop(); });
  }
  source_ = std::make_unique<FFmpegSource>(hub_, c);
  source_->start();
}

void Upstream::stop() {
  stop_ = true;
  if (source_) source_->stop();
  if (thread_.joinable()) thread_.join();
  listener_.reset();
  if (out_) hub_.release(out_);
  out_.reset();
}

bool Upstream::pause(int ms) {
  for (int t = 0; t < ms && !stop_; t += 50) std::this_thread::sleep_for(std::chrono::milliseconds(std::min(50, ms - t)));
  return !stop_;
}

void Upstream::setState(const std::string& state, const std::string& error) {
  std::lock_guard lock(mu_);
  if (!error.empty() && error != error_) LOGW("upstream", "[{}] {}", stream_, error);
  state_ = state;
  error_ = error;
}

json Upstream::status() const {
  json j;
  if (source_) j = source_->status();
  std::lock_guard lock(mu_);
  if (!source_) j = {{"state", state_}};
  if (!error_.empty()) j["error"] = error_;
  if (epoch_) j["key_epoch"] = epoch_;
  if (listener_) j["srtp"] = listener_->status();
  return j;
}

std::string Upstream::fetch(json* out) {
  std::lock_guard one(serviceMu_);
  const auto r = service_.get(resolveUrl(config_.url + "/", "api/pull/" + config_.camera), {{"Authorization", "Bearer " + config_.token}});
  if (r.status == 401 || r.status == 403) return "the other relay refuses the access token";
  if (r.status == 404) return "the other relay has no camera '" + config_.camera + "'";
  if (!r.ok()) return "the other relay does not answer: " + r.error;
  *out = json::parse(r.body, nullptr, false);
  if (!out->is_object() || !out->contains("ports")) return "the address is not a camera relayer";
  std::lock_guard lock(mu_);
  if ((*out)["keys"].is_object()) epoch_ = (*out)["keys"]["current"].value("id", 0u);
  return "";
}

// Connection data for FFmpeg, looked up again before every connection.
std::string Upstream::prepare(SourceConfig& c) {
  const auto err = connection(c);
  c.options["analyzeduration"] = 1500000;  // our streams start with everything that is needed
  return err;
}

std::string Upstream::connection(SourceConfig& c) {
  json info;
  if (auto err = fetch(&info); !err.empty()) return err;
  if (!info.value("live", false)) return "the camera is not live at the other relay";
  const auto host = util::Url::parse(config_.url)->host;
  const bool secure = info.value("encrypted", false);
  const auto port = [&](const std::string& name) { return std::to_string(info["ports"].value(name, 0)); };
  const std::string path = "/live/" + config_.camera + "?token=" + config_.token;
  if (config_.protocol == "rtp") {
    c.sdp = info.value("sdp", "");
    useKeys(info);
    return c.sdp.empty() ? "the other relay cannot describe the stream" : "";
  }
  if (config_.protocol == "srt") {
    c.url = "srt://" + host + ":" + port("srt");
    std::string id = "#!::r=live/" + config_.camera + ",m=request,token=" + config_.token;
    c.options = {{"mode", "caller"}, {"latency", 200000}, {"timeout", 5000000}};
    c.format = "mpegts";
    if (secure) {
      c.options["passphrase"] = info["keys"]["current"].value("srt_passphrase", "");
      id += ",k=" + std::to_string(info["keys"]["current"].value("id", 0u));
    }
    c.options["streamid"] = id;
    return "";
  }
  const std::string scheme = config_.protocol + (secure ? "s" : "");
  c.url = scheme + "://" + host + ":" + port(scheme) + path;
  c.options = json::object();
  if (secure && !config_.verifyTls) c.options["tls_verify"] = 0;
  return "";
}

void Upstream::useKeys(const json& info) {
  std::vector<std::string> masters;
  if (info["keys"].is_object())
    for (const char* which : {"current", "next", "previous"})
      if (info["keys"].contains(which))
        if (auto k = crypto::base64Decode(info["keys"][which].value("srtp_key", ""))) masters.push_back(*k);
  listener_->setKeys(masters, !info.value("encrypted", false));
}

void Upstream::keyLoop() {
  uint64_t refused = 0;
  while (!stop_) {
    json info;
    const auto err = fetch(&info);
    if (err.empty()) useKeys(info);
    // Usually the next key is known long before it is used. Refused packets mean that the key
    // was changed ahead of time.
    for (int i = 0; i < 40 && !stop_ && listener_->refused() == refused; ++i) pause(250);
    refused = listener_->refused();
    pause(1000);
  }
}

// ---------------------------------------------------------------- HLS and DASH

void Upstream::segmentLoop() {
  util::setThreadName("upstream");
  while (!stop_) {
    try {
      setState("connecting");
      if (config_.protocol == "hls") hls();
      else dash();
    } catch (const std::exception& e) {
      if (!stop_) setState("retrying", e.what());
    }
    if (info_) out_->end();
    info_.reset();
    anchorUs_ = 0;
    lastTs_ = AV_NOPTS_VALUE;
    wrap_ = 0;
    pause(2000);
  }
}

std::string Upstream::bytes(const std::string& url) {
  auto r = media_.get(url);
  if (!r.ok()) throw std::runtime_error("cannot load " + url.substr(url.rfind('/') + 1, url.find('?') == url.npos ? url.npos : url.find('?') - url.rfind('/') - 1) + ": " + r.error);
  return std::move(r.body);
}

static std::string attribute(const std::string& line, const std::string& name) {
  auto at = line.find(name + "=");
  if (at == std::string::npos) return {};
  at += name.size() + 1;
  if (at < line.size() && line[at] == '"') return line.substr(at + 1, line.find('"', at + 1) - at - 1);
  return line.substr(at, line.find(',', at) - at);
}

void Upstream::hls() {
  json info;
  if (auto err = fetch(&info); !err.empty()) throw std::runtime_error(err);
  const std::string url = resolveUrl(config_.url + "/", "hls/" + config_.camera + "/index.m3u8") + "?token=" + config_.token;
  std::map<std::string, std::string> keys;
  std::string mapUrl, init;
  uint64_t next = 0;
  int64_t progress = util::steadyMs();
  while (!stop_) {
    struct Entry {
      uint64_t number;
      std::string url, key, iv, map;
    };
    std::vector<Entry> list;
    const uint64_t before = next;
    uint64_t number = 0;
    std::string key, iv, map;
    for (std::string line : util::split(bytes(url), '\n')) {
      line = util::trim(line);
      if (line.rfind("#EXT-X-MEDIA-SEQUENCE:", 0) == 0) number = std::stoull(line.substr(22));
      else if (line.rfind("#EXT-X-KEY:", 0) == 0) key = attribute(line, "METHOD") == "AES-128" ? resolveUrl(url, attribute(line, "URI")) : "", iv = attribute(line, "IV");
      else if (line.rfind("#EXT-X-MAP:", 0) == 0) map = resolveUrl(url, attribute(line, "URI"));
      else if (!line.empty() && line[0] != '#') list.push_back({number++, resolveUrl(url, line), key, iv, map});
    }
    if (!list.empty() && (!next || list.back().number + 1 < next || list.front().number > next))
      next = list.size() > 2 ? list[list.size() - 2].number : list.front().number;
    for (const auto& e : list) {
      if (stop_ || e.number < next) continue;
      Part part{bytes(e.url)};
      if (!e.key.empty()) {
        if (!keys.count(e.key)) {
          if (keys.size() > 100) keys.clear();
          keys[e.key] = bytes(e.key);
          std::lock_guard lock(mu_);
          ++epoch_;
        }
        auto plain = aesCbcDecrypt(keys[e.key], e.iv.size() > 2 ? crypto::unhex(e.iv.substr(2)) : hlsIv(e.number), part.data);
        if (!plain) throw std::runtime_error("cannot decrypt a segment");
        part.data = std::move(*plain);
      }
      if (e.map != mapUrl) {
        init = e.map.empty() ? "" : bytes(e.map);
        mapUrl = e.map;
      }
      part.data = init + part.data;
      const auto info = std::make_shared<StreamInfo>();
      auto packets = demux(part, e.map.empty() ? "mpegts" : "mov", true, true, *info);
      announce(info);
      play(std::move(packets));
      next = e.number + 1;
      progress = util::steadyMs();
    }
    if (util::steadyMs() - progress > 20000) throw std::runtime_error("no new segments for 20 s");
    if (next == before) pause(200);  // nothing new yet
  }
}

void Upstream::dash() {
  json info;
  std::string url = config_.url;
  if (!config_.direct) {
    if (auto err = fetch(&info); !err.empty()) throw std::runtime_error(err);
    url = resolveUrl(config_.url + "/", "dash/" + config_.camera + "/manifest.mpd") + "?token=" + config_.token;
  }
  std::map<std::string, std::string> keys, inits;
  const auto keyFor = [&](const std::string& kid) {
    if (config_.direct) throw std::runtime_error("the stream is encrypted, and its server does not give the key to this relay");
    for (int attempt = 0; !keys.count(kid); ++attempt) {
      if (attempt == 3) throw std::runtime_error("no key for a segment");
      if (attempt && !pause(500)) break;
      if (auto err = fetch(&info); !err.empty()) throw std::runtime_error(err);
      if (info["keys"].is_object())
        for (const auto& k : info["keys"])
          if (k.is_object()) keys[k.value("kid", "")] = k.value("cenc_key", "");
    }
    return keys[kid];
  };

  struct Kind {  // audio, video
    bool present = false, known = false;
    int64_t nextUs = INT64_MIN;  // end of the last segment
    int64_t shiftUs = 0;         // of the last segment
  } kinds[2];
  auto tracks = std::make_shared<StreamInfo>();
  std::vector<PacketPtr> waiting;  // until the other track has got as far
  int64_t progress = util::steadyMs();
  while (!stop_) {
    const auto reply = media_.get(url);
    if (!reply.ok()) throw std::runtime_error("cannot load the DASH manifest: " + reply.error);
    std::string err;
    const auto mpd = parseDash(reply.body, reply.url, httpDate(reply.date).value_or(util::nowMs()), &err);
    if (!mpd) throw std::runtime_error(err);

    struct Next {
      const DashTrack* track;
      const DashSegment* segment;
    };
    std::vector<Next> list;
    int64_t newest[2] = {INT64_MIN, INT64_MIN}, oldest = INT64_MAX;
    for (auto& k : kinds) k.present = false;
    for (const auto& t : mpd->tracks) {
      kinds[t.video].present |= !t.segments.empty();
      for (const auto& s : t.segments) {
        list.push_back({&t, &s});
        newest[t.video] = std::max(newest[t.video], s.startUs);
        oldest = std::min(oldest, s.startUs);
      }
    }
    const int lead = kinds[1].present;  // the track that everything follows
    const auto late = [&](const Next& n) { return n.segment->startUs + n.segment->durationUs / 2 < kinds[n.track->video].nextUs; };
    // Start one segment behind the live picture. Do the same if we have fallen behind the
    // oldest segment, or the server began again with its time line.
    bool begin = kinds[lead].nextUs == INT64_MIN;
    if (!begin && !list.empty()) begin = kinds[lead].nextUs < oldest - 1000000 || kinds[lead].nextUs > newest[lead] + 30000000;
    if (begin && !list.empty()) {
      int64_t from = INT64_MIN;
      if (mpd->live)
        for (const auto& n : list)
          if (n.track->video == (lead == 1) && n.segment->startUs < newest[lead]) from = std::max(from, n.segment->startUs);
      for (auto& k : kinds) k.nextUs = from;
      waiting.clear();
    }
    std::erase_if(list, late);
    std::stable_sort(list.begin(), list.end(), [](auto& a, auto& b) { return a.segment->startUs < b.segment->startUs; });

    bool any = false;
    for (const auto& n : list) {
      if (stop_) return;
      const DashTrack& t = *n.track;
      auto& kind = kinds[t.video];
      if (late(n)) continue;
      const std::string key = t.encrypted ? keyFor(t.kid) : "";
      if (!t.init.empty() && !inits.count(t.init)) {
        if (inits.size() > 20) inits.clear();
        inits[t.init] = bytes(t.init);
      }
      const auto file = media_.get(n.segment->url);
      if (!file.ok()) {
        // At the live edge the clocks may differ a little. Older ones do not come any more.
        if (file.status != 404 && file.status != 0 && file.status < 500) throw std::runtime_error("cannot load a segment: " + file.error);
        if (n.segment->startUs + 2 * n.segment->durationUs > newest[t.video]) break;
        kind.nextUs = n.segment->startUs + n.segment->durationUs;
        continue;
      }
      Part part{(t.init.empty() ? "" : inits[t.init]) + file.body};
      if (!key.empty()) part.options["decryption_key"] = key;
      auto packets = demux(part, t.format, t.video, !t.video || !kinds[0].present, *tracks);
      // Time stamps are on the time line of the presentation if server and manifest agree. The
      // start of a period is rounded there: do not make a gap out of it.
      int64_t shift = t.shiftUs;
      if (kind.known && std::llabs(shift - kind.shiftUs) < 2000) shift = kind.shiftUs;
      if (!packets.empty())
        if (const int64_t off = packets.front()->dtsUs() + shift - n.segment->startUs; std::llabs(off) > 1000000) shift -= off;
      kind.known = true;
      kind.shiftUs = shift;
      kind.nextUs = n.segment->startUs + n.segment->durationUs;
      for (const auto& p : packets) {
        auto q = Packet::make(p->av(), p->track(), p->timeBase(), p->type());
        const int64_t s = av_rescale_q(shift, kUs, q->timeBase());
        q->mutableAv()->pts += s;
        q->mutableAv()->dts += s;
        waiting.push_back(std::move(q));
      }
      any = true;
      progress = util::steadyMs();
      // Everything before the point that all tracks have reached can go.
      if ((kinds[0].present && !kinds[0].known) || (kinds[1].present && !kinds[1].known)) {
        if (waiting.size() < 5000) continue;
      }
      announce(std::make_shared<StreamInfo>(*tracks));
      int64_t until = INT64_MAX;
      for (const auto& k : kinds)
        if (k.present && k.known) until = std::min(until, k.nextUs);
      std::vector<PacketPtr> ready;
      std::erase_if(waiting, [&](const PacketPtr& p) {
        if (p->dtsUs() >= until && waiting.size() < 5000) return false;
        ready.push_back(p);
        return true;
      });
      play(std::move(ready));
    }
    if (!mpd->live && !any) throw std::runtime_error("end of the recording");
    if (util::steadyMs() - progress > 20000) throw std::runtime_error("no new segments for 20 s");
    if (!any) pause(200);  // nothing new yet
  }
}

namespace {
struct Memory {
  const std::string* data;
  int64_t at = 0;
  static int read(void* o, uint8_t* buf, int size) {
    auto* m = static_cast<Memory*>(o);
    const auto n = std::min<int64_t>(size, static_cast<int64_t>(m->data->size()) - m->at);
    if (n <= 0) return AVERROR_EOF;
    std::memcpy(buf, m->data->data() + m->at, static_cast<size_t>(n));
    m->at += n;
    return static_cast<int>(n);
  }
  static int64_t seek(void* o, int64_t offset, int whence) {
    auto* m = static_cast<Memory*>(o);
    const auto size = static_cast<int64_t>(m->data->size());
    if (whence == AVSEEK_SIZE) return size;
    const int64_t to = whence == SEEK_CUR ? m->at + offset : whence == SEEK_END ? size + offset : offset;
    return to < 0 || to > size ? AVERROR(EINVAL) : m->at = to;
  }
};
}  // namespace

// Segments start with a keyframe and carry the clock of the server, so each one can be read on
// its own.
std::vector<PacketPtr> Upstream::demux(const Part& part, const std::string& format, bool video, bool audio, StreamInfo& info) {
  std::vector<PacketPtr> packets;
  Memory mem{&part.data};
  AVFormatContext* ic = avformat_alloc_context();
  AVIOContext* io = avio_alloc_context(static_cast<uint8_t*>(av_malloc(65536)), 65536, 0, &mem, &Memory::read, nullptr, &Memory::seek);
  ic->pb = io;
  ic->flags |= AVFMT_FLAG_CUSTOM_IO;
  Dict options(part.options);
  int rc = avformat_open_input(&ic, "", av_find_input_format(format.c_str()), options.ptr());
  if (rc >= 0) rc = avformat_find_stream_info(ic, nullptr);
  if (rc >= 0) {
    std::vector<int> map(ic->nb_streams, -1);
    for (auto type : {AVMEDIA_TYPE_VIDEO, AVMEDIA_TYPE_AUDIO}) {
      if (!(type == AVMEDIA_TYPE_VIDEO ? video : audio)) continue;
      const int i = av_find_best_stream(ic, type, -1, -1, nullptr, 0);
      if (i < 0) continue;
      auto have = std::find_if(info.tracks.begin(), info.tracks.end(), [&](auto& t) { return t.type == type; });
      map[i] = static_cast<int>(have - info.tracks.begin());
      auto track = Track::fromAVStream(ic->streams[i], map[i]);
      if (have == info.tracks.end()) info.tracks.push_back(std::move(track));
      else *have = std::move(track);
    }
    const bool ts = format == "mpegts";
    bool first = true;
    AVPacket* pkt = av_packet_alloc();
    while (av_read_frame(ic, pkt) >= 0) {
      const int t = static_cast<size_t>(pkt->stream_index) < map.size() ? map[pkt->stream_index] : -1;
      if (t >= 0 && pkt->dts != AV_NOPTS_VALUE && pkt->pts != AV_NOPTS_VALUE) {
        if (ts) {  // 33 bit clock: starts again after 26 hours
          if (first && lastTs_ != AV_NOPTS_VALUE && pkt->dts + wrap_ < lastTs_ - (1LL << 32)) wrap_ += 1LL << 33;
          first = false;
          pkt->dts += wrap_;
          pkt->pts += wrap_;
          lastTs_ = std::max(lastTs_, pkt->dts);
        }
        packets.push_back(Packet::make(pkt, t, info.tracks[t].timeBase, info.tracks[t].type));
      }
      av_packet_unref(pkt);
    }
    av_packet_free(&pkt);
  }
  avformat_close_input(&ic);
  av_freep(&io->buffer);
  avio_context_free(&io);
  if (packets.empty()) throw std::runtime_error(rc < 0 ? "cannot read a segment: " + averr(rc) : "empty segment");
  return packets;
}

void Upstream::announce(const std::shared_ptr<StreamInfo>& info) {
  if (!info_ || !info_->compatibleWith(*info)) {
    info_ = info;
    out_->start(info);
  }
  setState("running");
}

void Upstream::play(std::vector<PacketPtr> packets) {
  std::stable_sort(packets.begin(), packets.end(), [](auto& a, auto& b) { return a->dtsUs() < b->dtsUs(); });
  for (const auto& p : packets) {
    int64_t wait = anchorUs_ + p->dtsUs() - av_gettime_relative();
    if (!anchorUs_ || wait > 10000000 || wait < -10000000) {
      anchorUs_ = av_gettime_relative() + 500000 - p->dtsUs();  // half a second for uneven arrival
      wait = 0;
    } else if (config_.direct && wait < -100000) {
      anchorUs_ -= wait;  // segments of this server arrive less evenly: stay further behind
    }
    if (wait > 1000) pause(static_cast<int>(wait / 1000));
    if (stop_) return;
    out_->push(p);
  }
}

}  // namespace relay
