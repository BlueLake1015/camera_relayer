#pragma once
// Core media model shared by every module:
//   Track       – one elementary stream (codec parameters + time base)
//   StreamInfo  – the set of tracks a publisher produces
//   Packet      – immutable, ref-counted compressed packet fanned out to subscribers
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "core/Json.h"
#include "media/Ffmpeg.h"

namespace vss::media {

using CodecParPtr = std::shared_ptr<AVCodecParameters>;
CodecParPtr copyCodecPar(const AVCodecParameters* src);

struct Track {
  int index = 0;  // position within StreamInfo::tracks (== Packet::track())
  AVMediaType type = AVMEDIA_TYPE_UNKNOWN;
  CodecParPtr par;
  AVRational timeBase{1, 1000};
  AVRational frameRate{0, 1};
  std::string language;
  std::string title;        // stream title metadata ("Director's commentary")
  bool isDefault = false;   // AV_DISPOSITION_DEFAULT

  static Track fromAVStream(const AVStream* st, int index);
  bool isVideo() const { return type == AVMEDIA_TYPE_VIDEO; }
  bool isAudio() const { return type == AVMEDIA_TYPE_AUDIO; }
  std::string codecName() const;
  json toJson() const;
};

// Per input track, reset on each open. Some transport streams with B-frames
// start without DTS and then report decode times later than presentation.
class DecodeClock {
 public:
  void repair(AVPacket& packet, const AVCodecParameters& codec);

 private:
  int delay_ = -1;
  std::vector<int64_t> pending_;
};

struct StreamInfo {
  std::vector<Track> tracks;
  json metadata = json::object();  // title, encoder, ...

  int firstVideo() const;
  int firstAudio() const;
  bool hasVideo() const { return firstVideo() >= 0; }
  json toJson() const;
  // True when another StreamInfo carries identical codecs (lets sinks keep muxers open
  // across publisher reconnects).
  bool compatibleWith(const StreamInfo& o) const;
};
using StreamInfoPtr = std::shared_ptr<const StreamInfo>;

class Packet {
 public:
  // References (does not copy) the payload of `src`.
  static std::shared_ptr<Packet> make(const AVPacket* src, int track, AVRational tb,
                                      AVMediaType type);
  ~Packet();
  Packet(const Packet&) = delete;
  Packet& operator=(const Packet&) = delete;

  const AVPacket* av() const { return pkt_; }
  AVPacket* mutableAv() { return pkt_; }  // only valid before the packet is shared
  int track() const { return track_; }
  AVRational timeBase() const { return tb_; }
  AVMediaType type() const { return type_; }
  bool isVideo() const { return type_ == AVMEDIA_TYPE_VIDEO; }
  bool isAudio() const { return type_ == AVMEDIA_TYPE_AUDIO; }
  bool isKey() const { return (pkt_->flags & AV_PKT_FLAG_KEY) != 0; }
  int64_t pts() const { return pkt_->pts; }
  int64_t dts() const { return pkt_->dts; }
  int64_t dtsUs() const;  // DTS (or PTS) in microseconds
  int size() const { return pkt_->size; }

  // New AVPacket that references the same buffer; caller owns it (av_packet_free).
  AVPacket* clone() const;
  // Same, with timestamps rescaled into `dst` time base.
  AVPacket* cloneRescaled(AVRational dst, int streamIndex) const;

 private:
  Packet() = default;
  AVPacket* pkt_ = nullptr;
  int track_ = 0;
  AVRational tb_{1, 1000};
  AVMediaType type_ = AVMEDIA_TYPE_UNKNOWN;
};
using PacketPtr = std::shared_ptr<const Packet>;

}  // namespace vss::media
