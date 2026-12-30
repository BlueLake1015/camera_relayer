#pragma once
// Packs the tracks of a stream into RTP packets for a WebRTC connection.
#include <functional>

#include "media/ByteMuxer.h"
#include "rtsp/TimestampRebaser.h"
#include "webrtc/Sdp.h"

namespace relay::webrtc {

class TrackSender {
 public:
  struct Out {
    int track, payload;
    uint32_t ssrc;
  };
  using Send = std::function<void(const uint8_t*, size_t)>;
  bool open(const vss::media::StreamInfo& info, const std::vector<Out>& tracks, Send send, std::string* err);
  void restart() { rebase_.restart(); }  // the stream begins again with its time
  void write(const vss::media::PacketPtr& packet);
  void close();

 private:
  std::vector<std::unique_ptr<vss::media::ByteMuxer>> muxers_;
  std::vector<int> tracks_;
  vss::rtsp::TimestampRebaser rebase_;
  int64_t originUs_ = INT64_MIN;
};

uint32_t randomSsrc();

}  // namespace relay::webrtc
