#include "relay/SecureStage.h"

#include <algorithm>
#include <cstring>

namespace relay {

using namespace vss::media;

// ---------------------------------------------------------------- helpers

static PacketPtr makePacket(const std::string& data, const AVPacket& like, int track, AVRational tb, bool key) {
  AVPacket* p = av_packet_alloc();
  if (av_new_packet(p, static_cast<int>(data.size())) < 0) {
    av_packet_free(&p);
    return nullptr;
  }
  std::memcpy(p->data, data.data(), data.size());
  p->pts = like.pts;
  p->dts = like.dts;
  p->duration = like.duration;
  p->flags = key ? AV_PKT_FLAG_KEY : 0;
  auto out = Packet::make(p, track, tb, AVMEDIA_TYPE_VIDEO);
  av_packet_free(&p);
  return out;
}

static void setExtradata(AVCodecParameters& par, const std::string& data) {
  av_freep(&par.extradata);
  par.extradata = static_cast<uint8_t*>(av_mallocz(data.size() + AV_INPUT_BUFFER_PADDING_SIZE));
  std::memcpy(par.extradata, data.data(), data.size());
  par.extradata_size = static_cast<int>(data.size());
}

// AAC from MPEG-TS has an ADTS header on every frame instead of one configuration for the stream.
static size_t adtsHeader(const AVPacket& p) {
  if (p.size < 9 || p.data[0] != 0xFF || (p.data[1] & 0xF6) != 0xF0) return 0;
  return p.data[1] & 1 ? 7 : 9;
}
static std::string audioConfig(const uint8_t* adts) {
  const int profile = (adts[2] >> 6) + 1, rate = adts[2] >> 2 & 0x0F, channels = (adts[2] & 1) << 2 | adts[3] >> 6;
  return {static_cast<char>(profile << 3 | rate >> 1), static_cast<char>((rate & 1) << 7 | channels << 3)};
}

// ---------------------------------------------------------------- SecureStage

SecureStage::SecureStage(std::shared_ptr<vss::hub::Stream> out, SecurityPolicy policy, Signer::KeyFn key,
                         std::string relayName, std::string camera)
    : AsyncSink("secure:" + camera, 2000),
      out_(std::move(out)),
      policy_(std::move(policy)),
      key_(std::move(key)),
      relay_(std::move(relayName)),
      camera_(std::move(camera)) {}

SecureStage::~SecureStage() { stopWorker(); }

json SecureStage::status() const {
  std::lock_guard lock(mu_);
  json j = status_;
  j["blocked"] = blocked_;
  j["dropped"] = droppedPackets();
  return j;
}

void SecureStage::end() {
  if (started_) out_->end();
  started_ = false;
  early_.clear();
}

void SecureStage::handleStart(const StreamInfoPtr& in) {
  end();
  encoder_.reset();
  splitter_.reset();
  signer_.reset();
  verifier_.reset();
  sets_.clear();
  waitKey_ = true;
  resumeKey_ = false;
  needAudioConfig_ = false;
  json status = {{"input", in->toJson()["tracks"]}, {"converted", false}, {"error", ""}};

  info_ = std::make_shared<StreamInfo>(*in);
  videoTrack_ = in->firstVideo();
  audioTrack_ = in->firstAudio();
  for (auto& t : info_->tracks) t.par = copyCodecPar(t.par.get());
  if (audioTrack_ >= 0) {
    const auto& p = *info_->tracks[audioTrack_].par;
    needAudioConfig_ = p.codec_id == AV_CODEC_ID_AAC && !p.extradata_size;
  }
  if (videoTrack_ >= 0) {
    Track& t = info_->tracks[videoTrack_];
    codec_ = t.par->codec_id;
    if (nal::supported(codec_)) {
      splitter_.emplace(*t.par);
      sets_ = splitter_->parameterSets();
      if (policy_.verify != SecurityPolicy::Verify::Off) verifier_ = std::make_unique<Verifier>(codec_, policy_.trustedRoots);
    } else {
      std::string err;
      encoder_ = std::make_unique<VideoEncoder>();
      if (!encoder_->open(t, &err)) {
        LOGE("relay", "[{}] cannot convert {}: {}", camera_, t.codecName(), err);
        status["error"] = "cannot convert " + t.codecName() + " video: " + err;
        encoder_.reset();
        videoTrack_ = -2;  // nothing to relay
      }
      status["converted"] = true;
      codec_ = AV_CODEC_ID_H264;
    }
    if (policy_.sign == SecurityPolicy::Sign::Relay) signer_ = std::make_unique<Signer>(codec_, key_, relay_, camera_);
  }
  std::lock_guard lock(mu_);
  status_ = std::move(status);
  // A source that must be signed is not passed on before the first good signature.
  blocked_ = policy_.verify == SecurityPolicy::Verify::Require;
}

// The output is announced once all codec parameters are known.
bool SecureStage::announce() {
  if (started_) return true;
  if (needAudioConfig_ && early_.size() < 200) return false;
  if (videoTrack_ >= 0) {
    if (sets_.empty()) return false;
    std::string all;
    for (const auto& s : sets_) nal::append(all, s);
    Track& t = info_->tracks[videoTrack_];
    if (encoder_) {
      t.par = copyCodecPar(encoder_->codecPar().get());
      t.frameRate = {0, 1};
    }
    setExtradata(*t.par, all);
  }
  out_->start(info_);
  started_ = true;
  for (const auto& p : early_) out_->push(p);
  early_.clear();
  return true;
}

void SecureStage::emit(const PacketPtr& p) {
  if (!p) return;
  if (announce()) out_->push(p);
  else if (early_.size() < 2000) early_.push_back(p);
}

void SecureStage::handlePacket(const PacketPtr& pkt) {
  if (pkt->track() == videoTrack_) {
    if (encoder_)
      encoder_->push(pkt->av(), [&](const AVPacket& p, AVRational tb) {
        if (!splitter_) {
          splitter_.emplace(*encoder_->codecPar());
          sets_ = splitter_->parameterSets();
        }
        video(p, tb);
      });
    else
      video(*pkt->av(), pkt->timeBase());
    return;
  }
  if (pkt->track() != audioTrack_ || videoTrack_ == -2) return;
  if (videoTrack_ >= 0 && (waitKey_ || resumeKey_ || blocked_)) return;
  if (videoTrack_ < 0 && blocked_) return;  // audio cannot be signed
  const size_t header = info_->tracks[audioTrack_].par->codec_id == AV_CODEC_ID_AAC ? adtsHeader(*pkt->av()) : 0;
  if (needAudioConfig_ && header) {
    setExtradata(*info_->tracks[audioTrack_].par, audioConfig(pkt->av()->data));
    needAudioConfig_ = false;
  }
  if (!header) return emit(pkt);
  AVPacket* p = pkt->clone();
  p->data += header;
  p->size -= static_cast<int>(header);
  emit(Packet::make(p, pkt->track(), pkt->timeBase(), AVMEDIA_TYPE_AUDIO));
  av_packet_free(&p);
}

void SecureStage::video(const AVPacket& pkt, AVRational tb) {
  const bool key = pkt.flags & AV_PKT_FLAG_KEY;
  if (waitKey_ && !key) return;
  waitKey_ = false;
  const auto units = splitter_->split(pkt.data, static_cast<size_t>(pkt.size));

  const bool checked = verifier_ && verifier_->check(units, key);
  if (verifier_ && (checked || key)) {
    const auto state = verifier_->state();
    const bool block = policy_.verify == SecurityPolicy::Verify::Require && state != Verifier::State::Valid;
    std::lock_guard lock(mu_);
    const auto before = status_.contains("source_signature") ? status_["source_signature"].value("state", "") : "";
    status_["source_signature"] = verifier_->toJson();
    if (before != Verifier::stateName(state) && state != Verifier::State::Waiting) {
      if (state == Verifier::State::Valid || state == Verifier::State::Unsigned)
        LOGI("relay", "[{}] signature of the source: {}", camera_, Verifier::stateName(state));
      else
        LOGW("relay", "[{}] signature of the source: {}", camera_, Verifier::stateName(state));
    }
    if (block != blocked_) {
      blocked_ = block;
      if (!block) resumeKey_ = true;
      LOGW("relay", "[{}] relaying {}", camera_, block ? "stopped: the source has no valid signature" : "resumed");
    }
  }
  if (blocked_ || (resumeKey_ && !key)) return;
  resumeKey_ = false;

  // Parameter sets first, and in every keyframe, so that everybody can start there.
  std::vector<nal::Unit> list;
  std::vector<std::string> sets;
  for (const nal::Unit& u : units)
    if (nal::kind(codec_, u) == nal::Kind::ParameterSet) sets.emplace_back(u);
  if (!sets.empty()) {
    if (sets_.empty() || sets.size() >= sets_.size()) sets_ = std::move(sets);
    else if (!key)
      for (auto& s : sets) sets_.push_back(std::move(s));
  }
  // The final signature of a former key stays in front, see Signer::write.
  const bool keep = policy_.sign != SecurityPolicy::Sign::Relay;
  size_t at = 0;
  for (; keep && at < units.size() && nal::isSignature(codec_, units[at]); ++at) list.push_back(units[at]);
  if (key) list.insert(list.end(), sets_.begin(), sets_.end());
  for (; at < units.size(); ++at) {
    if (nal::kind(codec_, units[at]) == nal::Kind::ParameterSet) continue;
    if (!keep && nal::isSignature(codec_, units[at])) continue;  // replaced by ours
    list.push_back(units[at]);
  }
  std::string data;
  if (signer_) {
    const auto count = signer_->signatures();
    signer_->write(list, key, util::nowMs(), data);
    if (count != signer_->signatures() || !signer_->error().empty()) {
      std::lock_guard lock(mu_);
      status_["signing"] = {{"serial", signer_->serial()}, {"signatures", signer_->signatures()}, {"error", signer_->error()},
                            {"at", util::nowMs()}};
    }
  } else {
    for (const auto& u : list) nal::append(data, u);
  }
  if (!data.empty()) emit(makePacket(data, pkt, videoTrack_, tb, key));
}

void SecureStage::handleEnd() {
  if (encoder_ && !blocked_) encoder_->push(nullptr, [&](const AVPacket& p, AVRational tb) { if (splitter_) video(p, tb); });
  end();
}

// ---------------------------------------------------------------- AudioStage

AudioStage::AudioStage(std::shared_ptr<vss::hub::Stream> out, bool webrtc) : AsyncSink("audio:" + out->name(), 2000), out_(std::move(out)), webrtc_(webrtc) {}
AudioStage::~AudioStage() { stopWorker(); }

bool AudioStage::fits(const AVCodecParameters& p) const {
  if (!webrtc_) return p.codec_id == AV_CODEC_ID_AAC;
  return p.codec_id == AV_CODEC_ID_OPUS || ((p.codec_id == AV_CODEC_ID_PCM_ALAW || p.codec_id == AV_CODEC_ID_PCM_MULAW) && p.sample_rate == 8000 && p.ch_layout.nb_channels == 1);
}

void AudioStage::handleStart(const StreamInfoPtr& info) {
  encoder_.reset();
  lastPts_ = INT64_MIN;
  reordered_ = false;
  track_ = info->firstAudio();
  auto out = std::make_shared<StreamInfo>(*info);
  if (track_ >= 0 && !fits(*info->tracks[track_].par)) {
    vss::transcode::AudioSettings s;
    const auto& par = *info->tracks[track_].par;
    s.bitrate = par.sample_rate <= 16000 ? 48000 : 128000;
    s.sampleRate = par.sample_rate <= 16000 ? 16000 : 48000;
    if (webrtc_) {
      s.encoder = "opus";
      s.channels = std::clamp(par.ch_layout.nb_channels, 1, 2);
      s.bitrate = s.channels == 1 ? 64000 : 112000;
      s.sampleRate = 48000;
    }
    std::string err;
    encoder_ = std::make_unique<vss::transcode::AudioTranscoder>();
    if (encoder_->open(info->tracks[track_], s, &err)) {
      out->tracks[track_].par = encoder_->codecPar();
      out->tracks[track_].timeBase = encoder_->timeBase();
    } else {
      LOGW("relay", "{}: audio is left out of {}: {}", out_->name(), webrtc_ ? "WebRTC" : "RTMP, SRT, HLS and DASH", err);
      encoder_.reset();
      out->tracks.erase(out->tracks.begin() + track_);
      for (size_t i = 0; i < out->tracks.size(); ++i) out->tracks[i].index = static_cast<int>(i);
      track_ = -2;
    }
  }
  converting_ = encoder_ != nullptr;
  if (!out->tracks.empty()) out_->start(out);
}

void AudioStage::handlePacket(const PacketPtr& p) {
  if (p->isVideo()) {
    if (p->pts() < lastPts_) reordered_ = true;
    lastPts_ = p->pts();
  }
  if (track_ == -2) {  // audio left out
    if (p->isVideo()) out_->push(Packet::make(p->av(), out_->info()->firstVideo(), p->timeBase(), p->type()));
    return;
  }
  if (encoder_ && p->track() == track_)
    encoder_->push(p->av(), [&](AVPacket* a, AVRational tb) { out_->push(Packet::make(a, track_, tb, AVMEDIA_TYPE_AUDIO)); });
  else
    out_->push(p);
}

void AudioStage::handleEnd() {
  encoder_.reset();
  out_->end();
}

}  // namespace relay
