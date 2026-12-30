#include "relay/Upstream.h"

#include <algorithm>
#include <cstring>
#include <stdexcept>

#include "core/Xml.h"
#include "relay/Packager.h"

namespace relay {

using namespace vss::media;
using vss::ingest::FFmpegSource;
using vss::ingest::SourceConfig;

static constexpr AVRational kUs{1, 1000000};

Upstream::Upstream(vss::hub::StreamHub& hub, std::string stream, UpstreamConfig config)
    : hub_(hub), stream_(std::move(stream)), config_(std::move(config)), media_(config_.verifyTls), service_(config_.verifyTls) {}

Upstream::~Upstream() { stop(); }

void Upstream::start() {
  if (config_.protocol == "hls" || config_.protocol == "dash") {
    out_ = hub_.acquire(stream_, {config_.protocol, config_.url, config_.camera, json::object()}, true);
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
      play({part}, e.map.empty() ? "mpegts" : "mov");
      next = e.number + 1;
      progress = util::steadyMs();
    }
    if (util::steadyMs() - progress > 20000) throw std::runtime_error("no new segments for 20 s");
    if (next == before) pause(200);  // nothing new yet
  }
}

void Upstream::dash() {
  json info;
  if (auto err = fetch(&info); !err.empty()) throw std::runtime_error(err);
  const std::string url = resolveUrl(config_.url + "/", "dash/" + config_.camera + "/manifest.mpd") + "?token=" + config_.token;
  std::map<std::string, std::string> keys, inits;
  uint64_t next = 0;
  int64_t progress = util::steadyMs();
  const auto keyFor = [&](const std::string& kid) {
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
  while (!stop_) {
    const auto mpd = vss::xml::parse(bytes(url));
    if (!mpd) throw std::runtime_error("damaged DASH manifest");
    struct Entry {
      uint64_t number;
      std::string init, url, kid;
      bool video;
    };
    std::map<uint64_t, std::vector<Entry>> list;
    const uint64_t before = next;
    for (const auto* set : mpd->findAll("AdaptationSet")) {
      const auto* tmpl = set->find("SegmentTemplate");
      const auto* rep = set->find("Representation");
      if (!tmpl || !rep) continue;
      std::string kid;
      for (const auto* cp : set->findAll("ContentProtection"))
        if (auto k = cp->attr("default_KID"); !k.empty()) kid = util::replaceAll(k, "-", "");
      const auto fill = [&](std::string t, const std::string& n) {
        return resolveUrl(url, util::replaceAll(util::replaceAll(std::move(t), "$RepresentationID$", rep->attr("id")), "$Number$", n));
      };
      uint64_t n = std::strtoull(tmpl->attr("startNumber").c_str(), nullptr, 10);
      for (size_t i = tmpl->findAll("S").size(); i--; ++n)
        list[n].push_back({n, fill(tmpl->attr("initialization"), ""), fill(tmpl->attr("media"), std::to_string(n)), kid, set->attr("contentType") == "video"});
    }
    if (!list.empty() && (!next || list.rbegin()->first + 1 < next || list.begin()->first > next))
      next = std::max(list.begin()->first, list.rbegin()->first - std::min<uint64_t>(1, list.rbegin()->first));
    for (auto& [n, entries] : list) {
      if (stop_ || n < next) continue;
      std::sort(entries.begin(), entries.end(), [](auto& a, auto& b) { return a.video > b.video; });
      std::vector<Part> parts;
      for (const auto& e : entries) {
        if (!inits.count(e.init)) {
          if (inits.size() > 20) inits.clear();
          inits[e.init] = bytes(e.init);
        }
        Part p{inits[e.init] + bytes(e.url)};
        if (!e.kid.empty()) p.options["decryption_key"] = keyFor(e.kid);
        parts.push_back(std::move(p));
      }
      play(parts, "mov");
      next = n + 1;
      progress = util::steadyMs();
    }
    if (util::steadyMs() - progress > 20000) throw std::runtime_error("no new segments for 20 s");
    if (next == before) pause(200);  // nothing new yet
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

// Segments start with a keyframe and carry the clock of the other relay, so each one can be read
// on its own. Tracks of all parts are merged and passed on at the speed of that clock.
void Upstream::play(const std::vector<Part>& parts, const char* format) {
  auto info = std::make_shared<StreamInfo>();
  std::vector<PacketPtr> packets;
  std::string error;
  for (const auto& part : parts) {
    Memory mem{&part.data};
    AVFormatContext* ic = avformat_alloc_context();
    AVIOContext* io = avio_alloc_context(static_cast<uint8_t*>(av_malloc(65536)), 65536, 0, &mem, &Memory::read, nullptr, &Memory::seek);
    ic->pb = io;
    ic->flags |= AVFMT_FLAG_CUSTOM_IO;
    Dict options(part.options);
    int rc = avformat_open_input(&ic, "", av_find_input_format(format), options.ptr());
    if (rc >= 0) rc = avformat_find_stream_info(ic, nullptr);
    if (rc >= 0) {
      std::vector<int> map(ic->nb_streams, -1);
      for (auto type : {AVMEDIA_TYPE_VIDEO, AVMEDIA_TYPE_AUDIO})
        if (const int i = av_find_best_stream(ic, type, -1, -1, nullptr, 0); i >= 0) {
          map[i] = static_cast<int>(info->tracks.size());
          info->tracks.push_back(Track::fromAVStream(ic->streams[i], map[i]));
        }
      const bool ts = std::strcmp(format, "mpegts") == 0;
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
          packets.push_back(Packet::make(pkt, t, info->tracks[t].timeBase, info->tracks[t].type));
        }
        av_packet_unref(pkt);
      }
      av_packet_free(&pkt);
    } else {
      error = "cannot read a segment: " + averr(rc);
    }
    avformat_close_input(&ic);
    av_freep(&io->buffer);
    avio_context_free(&io);
  }
  if (packets.empty()) throw std::runtime_error(error.empty() ? "empty segment" : error);
  if (!info_ || !info_->compatibleWith(*info)) {
    info_ = info;
    out_->start(info);
  }
  setState("running");
  std::stable_sort(packets.begin(), packets.end(), [](auto& a, auto& b) { return a->dtsUs() < b->dtsUs(); });
  for (const auto& p : packets) {
    int64_t wait = anchorUs_ + p->dtsUs() - av_gettime_relative();
    if (!anchorUs_ || wait > 10000000 || wait < -10000000) {
      anchorUs_ = av_gettime_relative() + 500000 - p->dtsUs();  // half a second for uneven arrival
      wait = 0;
    }
    if (wait > 1000) pause(static_cast<int>(wait / 1000));
    if (stop_) return;
    out_->push(p);
  }
}

}  // namespace relay
