#pragma once
// Converts camera video that most protocols cannot carry (MJPEG, MPEG-4 Part 2, ...) to H.264.
#include <functional>

#include "Common.h"
#include "media/MediaTypes.h"

namespace relay {

class VideoEncoder {
 public:
  using Emit = std::function<void(const AVPacket& pkt, AVRational timeBase)>;
  VideoEncoder();
  ~VideoEncoder();
  // The encoder starts with the first picture, because its size and format are only certain then.
  bool open(const vss::media::Track& in, std::string* err);
  void push(const AVPacket* pkt, const Emit& emit);  // nullptr: end of the stream
  // Parameters of the output, null before the first packet was emitted.
  vss::media::CodecParPtr codecPar() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace relay
