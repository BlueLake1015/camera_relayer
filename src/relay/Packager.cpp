#include "relay/Packager.h"

#include <openssl/evp.h>

#include <algorithm>
#include <cmath>

extern "C" {
#include <libavutil/bprint.h>
#include <libavutil/opt.h>
}

#include "core/Xml.h"

namespace relay {

using namespace vss::media;

static constexpr AVRational kUs{1, 1000000};

static std::string aesCbc(bool encrypt, std::string_view key, std::string_view iv, std::string_view in, bool* ok) {
  std::string out(in.size() + 16, '\0');
  EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
  int a = 0, b = 0;
  const auto u8 = [](std::string_view s) { return reinterpret_cast<const uint8_t*>(s.data()); };
  auto* dst = reinterpret_cast<uint8_t*>(out.data());
  *ok = EVP_CipherInit_ex(c, EVP_aes_128_cbc(), nullptr, u8(key), u8(iv), encrypt) == 1 &&
        EVP_CipherUpdate(c, dst, &a, u8(in), static_cast<int>(in.size())) == 1 && EVP_CipherFinal_ex(c, dst + a, &b) == 1;
  EVP_CIPHER_CTX_free(c);
  out.resize(*ok ? static_cast<size_t>(a + b) : 0);
  return out;
}

std::string aesCbcEncrypt(std::string_view key, std::string_view iv, std::string_view plain) {
  bool ok;
  return aesCbc(true, key, iv, plain, &ok);
}

std::optional<std::string> aesCbcDecrypt(std::string_view key, std::string_view iv, std::string_view data) {
  bool ok;
  auto out = aesCbc(false, key, iv, data, &ok);
  return ok ? std::optional(out) : std::nullopt;
}

std::string hlsIv(uint64_t n) {
  std::string iv(16, '\0');
  for (int i = 0; i < 8; ++i) iv[15 - i] = static_cast<char>(n >> (8 * i));
  return iv;
}

static std::string uuidText(const std::string& hex) {
  return hex.substr(0, 8) + "-" + hex.substr(8, 4) + "-" + hex.substr(12, 4) + "-" + hex.substr(16, 4) + "-" + hex.substr(20);
}

// Fragmented MP4 whose clock is that of the stream. FFmpeg would start every file at zero, but a
// new key or a reconnect continues the time line of the manifest with a new file.
static json fragments() {
  return {{"movflags", "empty_moov+default_base_moof+frag_custom+frag_discont+skip_trailer"}, {"use_editlist", "0"}, {"avoid_negative_ts", "disabled"}};
}

// 'pssh' box of the W3C common system: version 1 with one key id and no data.
static std::string commonPssh(const std::string& hexKid) {
  return crypto::base64(crypto::unhex("00000034" "70737368" "01000000" "1077efecc0b24d02ace33c1e52e2fb4b" "00000001") +
                        crypto::unhex(hexKid) + std::string(4, '\0'));
}

Packager::Packager(std::string name, PackagerOptions options, std::shared_ptr<KeyRing> keys)
    : AsyncSink("package:" + name, 4000), name_(std::move(name)), options_(options), keys_(std::move(keys)) {}

Packager::~Packager() { stopWorker(); }

// ---------------------------------------------------------------- writing

bool Packager::openHls() {
  const int v = info_->firstVideo();
  const bool fragmented = v >= 0 && info_->tracks[v].par->codec_id == AV_CODEC_ID_HEVC;
  ByteMuxer::Options o;
  o.format = fragmented ? "mp4" : "mpegts";
  if (fragmented) o.muxOptions = fragments();
  hls_.buffer.clear();
  if (!hls_.mux.open(*info_, o, [this](const uint8_t* d, size_t n) { hls_.buffer.append(reinterpret_cast<const char*>(d), n); })) {
    LOGE("package", "[{}] HLS: {}", name_, hls_.mux.error());
    return false;
  }
  std::lock_guard lock(mu_);
  fragmented_ = fragmented;
  if (fragmented) {
    hlsInit_ = std::make_shared<const std::string>(std::move(hls_.buffer));
    ++hlsInitId_;
    hls_.buffer.clear();
  }
  return true;
}

bool Packager::openDash(const KeyEpochPtr& epoch, bool contiguous) {
  dash_.clear();
  Period p;
  p.id = ++periodId_;
  p.firstUs = segmentUs_;
  p.kid = epoch ? crypto::hex(epoch->kid()) : "";
  for (const auto& t : info_->tracks) {
    ByteMuxer::Options o;
    o.format = "mp4";
    o.tracks = {t.index};
    o.muxOptions = fragments();
    if (epoch) {
      o.muxOptions["encryption_scheme"] = "cenc-aes-ctr";
      o.muxOptions["encryption_key"] = crypto::hex(epoch->cencKey());
      o.muxOptions["encryption_kid"] = p.kid;
    }
    auto out = std::make_unique<Output>();
    Output* raw = out.get();
    if (!out->mux.open(*info_, o, [raw](const uint8_t* d, size_t n) { raw->buffer.append(reinterpret_cast<const char*>(d), n); })) {
      LOGE("package", "[{}] DASH: {}", name_, out->mux.error());
      return false;
    }
    const AVStream* st = out->mux.context()->streams[0];
    DashTrack d;
    d.video = t.isVideo();
    d.id = d.video ? "video" : "audio";
    d.source = t.index;
    d.timeScale = st->time_base.den / st->time_base.num;
    d.offset = av_rescale_q(segmentUs_, kUs, st->time_base);
    AVBPrint codecs;
    av_bprint_init(&codecs, 0, AV_BPRINT_SIZE_AUTOMATIC);
    if (av_mime_codec_str(st->codecpar, t.frameRate, &codecs) >= 0) d.codecs = codecs.str;
    av_bprint_finalize(&codecs, nullptr);
    d.attributes = d.video ? " width=\"" + std::to_string(t.par->width) + "\" height=\"" + std::to_string(t.par->height) + "\""
                           : " audioSamplingRate=\"" + std::to_string(t.par->sample_rate) + "\"";
    d.init = std::make_shared<const std::string>(std::move(raw->buffer));
    raw->buffer.clear();
    p.tracks.push_back(std::move(d));
    dash_.push_back(std::move(out));
  }
  std::lock_guard lock(mu_);
  if (!availabilityMs_) availabilityMs_ = segmentWallMs_;
  if (contiguous && !periods_.empty()) {
    p.start = periods_.back().start + static_cast<double>(p.firstUs - periods_.back().firstUs) / 1e6;
  } else {
    periods_.clear();  // a new timeline
    p.start = static_cast<double>(segmentWallMs_ - availabilityMs_) / 1000.0;
  }
  periods_.push_back(std::move(p));
  return true;
}

void Packager::handleStart(const StreamInfoPtr& info) {
  info_ = info;
  held_.reset();
  segmentUs_ = lastUs_ = AV_NOPTS_VALUE;
  discontinuity_ = !segments_.empty();
  restart_ = true;
  std::lock_guard lock(mu_);
  live_ = true;
}

void Packager::beginSegment(const Packet& first) {
  segmentUs_ = av_rescale_q(first.pts(), first.timeBase(), kUs);
  segmentWallMs_ = util::nowMs();
  trackStart_.assign(info_->tracks.size(), AV_NOPTS_VALUE);
  const auto epoch = keys_ ? keys_->current() : nullptr;
  const bool newKey = epoch && (!epoch_ || epoch_->id != epoch->id);
  if (restart_) {
    if (options_.hls && !openHls()) info_.reset();
  } else if (options_.hls && !fragmented_) {
    av_opt_set(hls_.mux.context()->priv_data, "mpegts_flags", "resend_headers", 0);  // every segment is a complete file
  }
  if (info_ && options_.dash && (restart_ || newKey) && !openDash(epoch, !restart_)) info_.reset();
  epoch_ = epoch;
  restart_ = false;
}

void Packager::handlePacket(const PacketPtr& in) {
  if (!info_ || in->pts() == AV_NOPTS_VALUE) return;
  // With B-frames the first decode times are negative, which MP4 cannot express. The start of
  // the time line is arbitrary, so it is moved by a second.
  AVPacket* moved = in->clone();
  const int64_t second = av_rescale_q(1000000, kUs, in->timeBase());
  moved->pts += second;
  if (moved->dts != AV_NOPTS_VALUE) moved->dts += second;
  const auto pkt = Packet::make(moved, in->track(), in->timeBase(), in->type());
  av_packet_free(&moved);
  if (pkt->isVideo() && held_) release(pkt->dts() - held_->dts());
  const int64_t us = av_rescale_q(pkt->pts(), pkt->timeBase(), kUs);
  const bool canCut = info_->hasVideo() ? pkt->isVideo() && pkt->isKey() : true;
  if (segmentUs_ == AV_NOPTS_VALUE) {
    if (!canCut) return;
    beginSegment(*pkt);
  } else if (canCut && us - segmentUs_ >= static_cast<int64_t>((options_.segmentSeconds - 0.05) * 1e6)) {
    endSegment(us);
    beginSegment(*pkt);
  } else if (us - segmentUs_ > 60 * 1000000LL) {  // no keyframe for a minute: do not collect forever
    LOGW("package", "[{}] no keyframe for 60 s", name_);
    segmentUs_ = AV_NOPTS_VALUE;
    restart_ = true;
    held_.reset();
    return;
  }
  if (!info_) return;
  lastUs_ = us;
  if (auto& start = trackStart_[pkt->track()]; start == AV_NOPTS_VALUE) start = us;
  if (pkt->isVideo()) held_ = pkt;
  else write(*pkt);
}

void Packager::write(const Packet& p) {
  if (options_.hls) hls_.mux.write(p);
  if (options_.dash)
    for (auto& d : dash_) d->mux.write(p);  // each takes only its track
}

void Packager::release(int64_t duration) {
  if (duration > 0) held_->mutableAv()->duration = duration;
  if (info_) write(*held_);
  held_.reset();
}

void Packager::endSegment(int64_t endUs) {
  const double seconds = std::max(0.001, static_cast<double>(endUs - segmentUs_) / 1e6);
  const uint64_t number = ++number_;
  if (options_.hls) hls_.mux.flush();
  for (auto& d : dash_) d->mux.flush();

  std::lock_guard lock(mu_);
  const size_t keep = static_cast<size_t>(options_.window) + 4;  // a little longer than in the playlist
  if (options_.hls) {
    std::string data = std::move(hls_.buffer);
    hls_.buffer.clear();
    if (epoch_) data = aesCbcEncrypt(epoch_->hlsKey(), hlsIv(number), data);
    segments_.push_back({number, seconds, segmentWallMs_, epoch_ ? crypto::hex(epoch_->kid()) : "", discontinuity_,
                         std::make_shared<const std::string>(std::move(data))});
    discontinuity_ = false;
    while (segments_.size() > keep) {
      const size_t shownFrom = segments_.size() - static_cast<size_t>(options_.window);
      if (shownFrom && segments_.front().discontinuity) ++droppedDiscontinuities_;
      segments_.pop_front();
    }
  }
  if (options_.dash && !periods_.empty()) {
    Period& p = periods_.back();
    for (size_t i = 0; i < p.tracks.size() && i < dash_.size(); ++i) {
      DashTrack& t = p.tracks[i];
      std::string data = std::move(dash_[i]->buffer);
      dash_[i]->buffer.clear();
      if (data.empty() || trackStart_[t.source] == AV_NOPTS_VALUE) continue;
      t.peakBitrate = std::max(t.peakBitrate, static_cast<size_t>(static_cast<double>(data.size()) * 8 / seconds));
      const AVRational scale{1, t.timeScale};
      const int64_t time = av_rescale_q(trackStart_[t.source], kUs, scale);
      // The end of a segment is the start of the next one, which is not known yet for audio.
      if (!t.segments.empty()) t.segments.back().duration = time - t.segments.back().time;
      t.segments.push_back({number, time, av_rescale_q(endUs, kUs, scale) - time, std::make_shared<const std::string>(std::move(data))});
    }
    size_t total = 0;
    for (auto it = periods_.rbegin(); it != periods_.rend(); ++it) {
      const size_t have = it->tracks.empty() ? 0 : it->tracks.front().segments.size();
      for (auto& t : it->tracks)
        while (total + t.segments.size() > keep && !t.segments.empty()) t.segments.pop_front();
      total += std::min(have, keep > total ? keep - total : 0);
    }
    while (periods_.size() > 1 && periods_.front().tracks.front().segments.empty()) periods_.pop_front();
  }
}

void Packager::handleEnd() {
  if (held_) release(0);
  if (info_ && segmentUs_ != AV_NOPTS_VALUE && lastUs_ != AV_NOPTS_VALUE && lastUs_ > segmentUs_) endSegment(lastUs_ + 40000);
  segmentUs_ = AV_NOPTS_VALUE;
  restart_ = true;
  std::lock_guard lock(mu_);
  live_ = false;
}

// ---------------------------------------------------------------- playlists

static std::string withQuery(const std::string& url, const std::string& query) { return query.empty() ? url : url + "?" + query; }

std::string Packager::hlsPlaylist(const std::string& query) const {
  const size_t first = segments_.size() > static_cast<size_t>(options_.window) ? segments_.size() - options_.window : 0;
  double longest = options_.segmentSeconds;
  for (size_t i = first; i < segments_.size(); ++i) longest = std::max(longest, segments_[i].seconds);
  uint64_t discontinuities = droppedDiscontinuities_;
  for (size_t i = 0; i < first; ++i) discontinuities += segments_[i].discontinuity;
  std::string s = "#EXTM3U\n#EXT-X-VERSION:" + std::string(fragmented_ ? "7" : "3") +
                  "\n#EXT-X-TARGETDURATION:" + std::to_string(static_cast<int>(std::ceil(longest))) +
                  "\n#EXT-X-MEDIA-SEQUENCE:" + std::to_string(segments_[first].number) +
                  "\n#EXT-X-DISCONTINUITY-SEQUENCE:" + std::to_string(discontinuities) + "\n#EXT-X-INDEPENDENT-SEGMENTS\n";
  // In front of the first key: the init segment has no media and is not encrypted.
  if (fragmented_) s += "#EXT-X-MAP:URI=\"" + withQuery("init-" + std::to_string(hlsInitId_) + ".mp4", query) + "\"\n";
  std::string kid;
  for (size_t i = first; i < segments_.size(); ++i) {
    const auto& g = segments_[i];
    if (g.discontinuity) s += "#EXT-X-DISCONTINUITY\n";
    // Without an IV attribute the sequence number of the segment is the IV.
    if (g.kid != kid) s += "#EXT-X-KEY:METHOD=AES-128,URI=\"" + withQuery("key-" + g.kid + ".bin", query) + "\"\n";
    kid = g.kid;
    s += "#EXT-X-PROGRAM-DATE-TIME:" + util::isoTime(g.wallMs) + "\n" + std::format("#EXTINF:{:.3f},\n", g.seconds) +
         withQuery("seg-" + std::to_string(g.number) + (fragmented_ ? ".m4s" : ".ts"), query) + "\n";
  }
  return s;
}

std::string Packager::dashManifest(const std::string& rawQuery, const std::string& base) const {
  const std::string query = vss::xml::escape(rawQuery);
  const auto window = static_cast<size_t>(options_.window);
  const double seg = options_.segmentSeconds;
  std::string s = std::format(
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\" xmlns:cenc=\"urn:mpeg:cenc:2013\" "
      "xmlns:dashif=\"https://dashif.org/CPS\" profiles=\"urn:mpeg:dash:profile:isoff-live:2011\" type=\"dynamic\" "
      "availabilityStartTime=\"{}\" publishTime=\"{}\" minimumUpdatePeriod=\"PT{:.1f}S\" minBufferTime=\"PT{:.1f}S\" "
      "timeShiftBufferDepth=\"PT{:.1f}S\" suggestedPresentationDelay=\"PT{:.1f}S\">\n",
      util::isoTime(availabilityMs_), util::isoTime(util::nowMs()), seg, seg, seg * options_.window, seg * 3);
  size_t total = 0;
  for (const auto& p : periods_) total += p.tracks.front().segments.size();
  size_t skip = total > window ? total - window : 0;
  for (const auto& p : periods_) {
    const size_t have = p.tracks.front().segments.size();
    if (!have || (skip >= have && &p != &periods_.back())) {
      skip -= std::min(skip, have);
      continue;
    }
    s += std::format(" <Period id=\"{}\" start=\"PT{:.3f}S\">\n", p.id, p.start);
    for (const auto& t : p.tracks) {
      if (t.segments.empty()) continue;
      const size_t from = std::min(skip, t.segments.size() - 1);
      s += std::format("  <AdaptationSet contentType=\"{}\" mimeType=\"{}/mp4\" segmentAlignment=\"true\" startWithSAP=\"1\">\n", t.id, t.id);
      if (!p.kid.empty())
        s += "   <ContentProtection schemeIdUri=\"urn:mpeg:dash:mp4protection:2011\" value=\"cenc\" cenc:default_KID=\"" + uuidText(p.kid) +
             "\"/>\n   <ContentProtection schemeIdUri=\"urn:uuid:1077efec-c0b2-4d02-ace3-3c1e52e2fb4b\"><cenc:pssh>" + commonPssh(p.kid) +
             "</cenc:pssh></ContentProtection>\n   <ContentProtection schemeIdUri=\"urn:uuid:e2719d58-a985-b3c9-781a-b030af78d30e\" "
             "value=\"ClearKey1.0\"><dashif:Laurl licenseType=\"EME-1.0\">" + withQuery(vss::xml::escape(base) + "license", query) + "</dashif:Laurl></ContentProtection>\n";
      const std::string prefix = "$RepresentationID$-" + std::to_string(p.id);
      s += std::format("   <SegmentTemplate timescale=\"{}\" presentationTimeOffset=\"{}\" startNumber=\"{}\" initialization=\"{}\" media=\"{}\">\n    <SegmentTimeline>\n",
                       t.timeScale, t.offset, t.segments[from].number, withQuery(prefix + "-init.mp4", query), withQuery(prefix + "-$Number$.m4s", query));
      for (size_t i = from; i < t.segments.size(); ++i)
        s += std::format("     <S t=\"{}\" d=\"{}\"/>\n", t.segments[i].time, t.segments[i].duration);
      s += std::format("    </SegmentTimeline>\n   </SegmentTemplate>\n   <Representation id=\"{}\" codecs=\"{}\" bandwidth=\"{}\"{}/>\n  </AdaptationSet>\n",
                       t.id, t.codecs, std::max<size_t>(t.peakBitrate, 1000), t.attributes);
    }
    s += " </Period>\n";
    skip -= std::min(skip, have);
  }
  return s + " <UTCTiming schemeIdUri=\"urn:mpeg:dash:utc:http-iso:2014\" value=\"/api/time\"/>\n</MPD>\n";
}

static std::optional<uint64_t> numberIn(const std::string& file, const std::string& prefix, const std::string& suffix) {
  if (file.size() <= prefix.size() + suffix.size() || file.rfind(prefix, 0) != 0 || !file.ends_with(suffix)) return std::nullopt;
  const auto digits = file.substr(prefix.size(), file.size() - prefix.size() - suffix.size());
  if (digits.size() > 18 || digits.find_first_not_of("0123456789") != digits.npos) return std::nullopt;
  return std::stoull(digits);
}

std::optional<Packager::File> Packager::hls(const std::string& file, const std::string& query) const {
  std::lock_guard lock(mu_);
  if (segments_.empty()) return std::nullopt;
  if (file == "index.m3u8")
    return File{std::make_shared<const std::string>(hlsPlaylist(query)), "application/vnd.apple.mpegurl", true};
  if (file == "init-" + std::to_string(hlsInitId_) + ".mp4" && hlsInit_) return File{hlsInit_, "video/mp4"};
  const auto n = numberIn(file, "seg-", fragmented_ ? ".m4s" : ".ts");
  for (const auto& s : segments_)
    if (n && s.number == *n) return File{s.data, fragmented_ ? "video/iso.segment" : "video/mp2t"};
  return std::nullopt;
}

bool Packager::upcoming(const std::string& protocol, const std::string& file) const {
  std::lock_guard lock(mu_);
  if (!live_) return false;
  if (protocol == "hls") return options_.hls && file == "index.m3u8" && segments_.empty();
  if (!options_.dash) return false;
  if (periods_.empty() || periods_.back().tracks.front().segments.empty()) return file == "manifest.mpd";
  const auto& p = periods_.back();
  for (const auto& t : p.tracks)
    if (const auto n = numberIn(file, t.id + "-" + std::to_string(p.id) + "-", ".m4s")) return !t.segments.empty() && *n == t.segments.back().number + 1;
  return false;
}

std::optional<Packager::File> Packager::dash(const std::string& file, const std::string& query, const std::string& base) const {
  std::lock_guard lock(mu_);
  if (periods_.empty() || periods_.front().tracks.front().segments.empty()) return std::nullopt;
  if (file == "manifest.mpd") return File{std::make_shared<const std::string>(dashManifest(query, base)), "application/dash+xml", true};
  for (const auto& p : periods_)
    for (const auto& t : p.tracks) {
      const std::string prefix = t.id + "-" + std::to_string(p.id) + "-", type = t.id + "/mp4";
      if (file == prefix + "init.mp4") return File{t.init, type};
      if (const auto n = numberIn(file, prefix, ".m4s"))
        for (const auto& s : t.segments)
          if (s.number == *n) return File{s.data, type};
    }
  return std::nullopt;
}

}  // namespace relay
