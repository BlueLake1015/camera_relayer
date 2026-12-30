#pragma once
// Keeps timestamps fed to a long-lived muxer monotonic when the publisher of a
// stream restarts (a new publisher starts again from ~0). Call restart() on every
// onStart after the first; apply() returns the (possibly shifted) packet.
#include <algorithm>
#include <cstdint>

#include "media/MediaTypes.h"

namespace vss::rtsp {

class TimestampRebaser {
 public:
  void restart() {
    if (lastEndUs_ != INT64_MIN) pending_ = true;
  }
  media::PacketPtr apply(const media::PacketPtr& pkt) {
    static constexpr AVRational kUs{1, 1000000};
    int64_t d = pkt->dtsUs();
    if (pending_ && d != AV_NOPTS_VALUE) {
      shiftUs_ = lastEndUs_ + 20000 - d;
      pending_ = false;
    }
    media::PacketPtr out = pkt;
    if (shiftUs_ != 0) {
      auto q = media::Packet::make(pkt->av(), pkt->track(), pkt->timeBase(), pkt->type());
      int64_t s = av_rescale_q(shiftUs_, kUs, pkt->timeBase());
      AVPacket* a = q->mutableAv();
      if (a->pts != AV_NOPTS_VALUE) a->pts += s;
      if (a->dts != AV_NOPTS_VALUE) a->dts += s;
      out = q;
    }
    int64_t od = out->dtsUs();
    if (od != AV_NOPTS_VALUE) {
      int64_t dur = out->av()->duration > 0 ? av_rescale_q(out->av()->duration, out->timeBase(), kUs) : 0;
      lastEndUs_ = std::max(lastEndUs_, od + dur);
    }
    return out;
  }

 private:
  int64_t lastEndUs_ = INT64_MIN;
  int64_t shiftUs_ = 0;
  bool pending_ = false;
};

}  // namespace vss::rtsp
