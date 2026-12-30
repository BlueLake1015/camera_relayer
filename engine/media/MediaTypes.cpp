#include "media/MediaTypes.h"

#include <algorithm>

namespace vss::media {

void DecodeClock::repair(AVPacket& pkt, const AVCodecParameters& codec) {
  if (delay_ < 0) {
    delay_ = 0;
    if (codec.codec_type == AVMEDIA_TYPE_VIDEO && pkt.dts == AV_NOPTS_VALUE &&
        pkt.pts != AV_NOPTS_VALUE && pkt.duration > 0 && codec.video_delay > 0 && codec.video_delay <= 16) {
      delay_ = codec.video_delay;
      // Prime the decode clock before the first picture. Thereafter consume
      // the earliest outstanding timestamp without changing any frame's PTS.
      int64_t ts = pkt.pts;
      for (int i = 0; i < delay_; ++i) {
        ts = av_sat_sub64(ts, pkt.duration);
        pending_.push_back(ts);
      }
    }
  }
  if (!delay_ || pkt.pts == AV_NOPTS_VALUE) return;
  pending_.push_back(pkt.pts);
  auto earliest = std::min_element(pending_.begin(), pending_.end());
  pkt.dts = *earliest;
  pending_.erase(earliest);
}

CodecParPtr copyCodecPar(const AVCodecParameters* src) {
  AVCodecParameters* p = avcodec_parameters_alloc();
  if (src) avcodec_parameters_copy(p, src);
  return CodecParPtr(p, [](AVCodecParameters* x) { avcodec_parameters_free(&x); });
}

Track Track::fromAVStream(const AVStream* st, int index) {
  Track t;
  t.index = index;
  t.type = st->codecpar->codec_type;
  t.par = copyCodecPar(st->codecpar);
  t.timeBase = st->time_base;
  t.frameRate = st->avg_frame_rate.num ? st->avg_frame_rate : st->r_frame_rate;
  if (auto* e = av_dict_get(st->metadata, "language", nullptr, 0)) t.language = e->value;
  if (t.language == "und") t.language.clear();
  if (auto* e = av_dict_get(st->metadata, "title", nullptr, 0)) t.title = e->value;
  t.isDefault = (st->disposition & AV_DISPOSITION_DEFAULT) != 0;
  return t;
}

std::string Track::codecName() const {
  return par ? avcodec_get_name(par->codec_id) : "none";
}

json Track::toJson() const {
  json j = {{"index", index},
            {"type", av_get_media_type_string(type) ? av_get_media_type_string(type) : "unknown"},
            {"codec", codecName()},
            {"time_base", std::to_string(timeBase.num) + "/" + std::to_string(timeBase.den)}};
  if (par) {
    if (par->bit_rate > 0) j["bitrate"] = par->bit_rate;
    if (const char* prof = avcodec_profile_name(par->codec_id, par->profile)) j["profile"] = prof;
    if (type == AVMEDIA_TYPE_VIDEO) {
      j["width"] = par->width;
      j["height"] = par->height;
      if (frameRate.num && frameRate.den) j["fps"] = av_q2d(frameRate);
    } else if (type == AVMEDIA_TYPE_AUDIO) {
      j["sample_rate"] = par->sample_rate;
      j["channels"] = par->ch_layout.nb_channels;
    }
  }
  if (!language.empty()) j["language"] = language;
  if (!title.empty()) j["title"] = title;
  if (isDefault) j["default"] = true;
  return j;
}

int StreamInfo::firstVideo() const {
  for (auto& t : tracks)
    if (t.isVideo()) return t.index;
  return -1;
}

int StreamInfo::firstAudio() const {
  for (auto& t : tracks)
    if (t.isAudio()) return t.index;
  return -1;
}

json StreamInfo::toJson() const {
  json arr = json::array();
  for (auto& t : tracks) arr.push_back(t.toJson());
  return {{"tracks", arr}, {"metadata", metadata}, {"audio_only", !hasVideo() && firstAudio() >= 0}};
}

bool StreamInfo::compatibleWith(const StreamInfo& o) const {
  if (tracks.size() != o.tracks.size()) return false;
  for (size_t i = 0; i < tracks.size(); ++i) {
    const auto* a = tracks[i].par.get();
    const auto* b = o.tracks[i].par.get();
    if (!a || !b || a->codec_id != b->codec_id || a->codec_type != b->codec_type) return false;
    if (a->width != b->width || a->height != b->height || a->sample_rate != b->sample_rate)
      return false;
    if (a->extradata_size != b->extradata_size ||
        (a->extradata_size && memcmp(a->extradata, b->extradata, a->extradata_size) != 0))
      return false;
  }
  return true;
}

std::shared_ptr<Packet> Packet::make(const AVPacket* src, int track, AVRational tb,
                                     AVMediaType type) {
  std::shared_ptr<Packet> p(new Packet());
  p->pkt_ = av_packet_alloc();
  if (src) av_packet_ref(p->pkt_, src);
  p->pkt_->stream_index = track;
  p->pkt_->time_base = tb;
  p->track_ = track;
  p->tb_ = tb;
  p->type_ = type;
  return p;
}

Packet::~Packet() { av_packet_free(&pkt_); }

int64_t Packet::dtsUs() const {
  int64_t ts = pkt_->dts != AV_NOPTS_VALUE ? pkt_->dts : pkt_->pts;
  if (ts == AV_NOPTS_VALUE) return AV_NOPTS_VALUE;
  return av_rescale_q(ts, tb_, AVRational{1, 1000000});
}

AVPacket* Packet::clone() const {
  AVPacket* p = av_packet_alloc();
  av_packet_ref(p, pkt_);
  return p;
}

AVPacket* Packet::cloneRescaled(AVRational dst, int streamIndex) const {
  AVPacket* p = clone();
  av_packet_rescale_ts(p, tb_, dst);
  p->time_base = dst;
  p->stream_index = streamIndex;
  return p;
}

}  // namespace vss::media
