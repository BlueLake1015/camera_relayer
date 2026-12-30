#include "webrtc/Tracks.h"

#include <algorithm>
#include <cstring>

namespace relay::webrtc {

using namespace vss::media;

uint32_t randomSsrc() {
  uint32_t v;
  std::memcpy(&v, crypto::randomBytes(4).data(), 4);
  return v ? v : 1;
}

bool TrackSender::open(const StreamInfo& info, const std::vector<Out>& tracks, Send send, std::string* err) {
  close();
  for (const auto& t : tracks) {
    ByteMuxer::Options o;
    o.format = "rtp";
    o.tracks = {t.track};
    o.maxPacketSize = 1190;  // leaves room for encryption within the 1200 bytes that pass everywhere
    o.bufferSize = 4096;
    o.muxOptions = {{"payload_type", t.payload}, {"ssrc", ByteMuxer::rtpSsrcOption(t.ssrc)}};
    auto m = std::make_unique<ByteMuxer>();
    if (!m->open(info, o, send)) {
      *err = info.tracks[t.track].codecName() + ": " + m->error();
      return false;
    }
    muxers_.push_back(std::move(m));
    tracks_.push_back(t.track);
  }
  return true;
}

void TrackSender::close() {
  for (auto& m : muxers_) m->close(false);
  muxers_.clear();
  tracks_.clear();
  originUs_ = INT64_MIN;
}

void TrackSender::write(const PacketPtr& packet) {
  const auto it = std::find(tracks_.begin(), tracks_.end(), packet->track());
  if (it == tracks_.end()) return;
  // The time in the packets starts near zero, because the RTCP reports of FFmpeg assume that.
  // The other track may begin a little earlier.
  if (originUs_ == INT64_MIN) originUs_ = packet->dtsUs() - 1000000;
  auto p = Packet::make(packet->av(), packet->track(), packet->timeBase(), packet->type());
  const int64_t shift = av_rescale_q(originUs_, AVRational{1, 1000000}, p->timeBase());
  p->mutableAv()->pts -= shift;
  p->mutableAv()->dts -= shift;
  muxers_[static_cast<size_t>(it - tracks_.begin())]->write(*rebase_.apply(p));
}

}  // namespace relay::webrtc
