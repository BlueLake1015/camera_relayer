#pragma once
// Muxes hub packets into an in-memory byte stream using any FFmpeg muxer
// ("flv", "mpegts", "rtp", "mp4"+frag flags, ...). Used by the protocol servers:
//   RTMP play  -> "flv"     (FLV tags are re-chunked into RTMP messages)
//   SRT play   -> "mpegts"  (sent as 1316-byte datagrams)
//   RTSP play  -> "rtp"     (one muxer per track, maxPacketSize => one callback per RTP/RTCP packet)
//   HTTP-FLV / HTTP-TS progressive playback
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "core/Json.h"
#include "media/MediaTypes.h"

namespace vss::media {

class ByteMuxer {
 public:
  using WriteFn = std::function<void(const uint8_t* data, size_t len)>;

  struct Options {
    std::string format;                // FFmpeg short name
    json muxOptions = json::object();  // passed to avformat_write_header
    std::vector<int> tracks;           // subset of track indexes; empty => all audio/video
    int maxPacketSize = 0;             // > 0 => packetized (RTP) output
    int bufferSize = 64 * 1024;
  };

  ByteMuxer() = default;
  ~ByteMuxer();
  ByteMuxer(const ByteMuxer&) = delete;
  ByteMuxer& operator=(const ByteMuxer&) = delete;

  bool open(const StreamInfo& info, const Options& opt, WriteFn fn);
  bool write(const Packet& pkt);  // packets of non-muxed tracks are ignored (returns true)
  bool flush();  // ends the current fragment (mp4) or writes out buffered audio (mpegts)
  void close(bool writeTrailer = true);
  bool isOpen() const { return ctx_ != nullptr; }
  AVFormatContext* context() const { return ctx_; }
  int outputIndex(int track) const;
  const std::string& error() const { return error_; }

  // SDP (RFC 4566) describing several single-stream "rtp" muxers; each media
  // section gets "a=control:streamid=<position in vector>".
  static std::string sdp(const std::vector<ByteMuxer*>& muxers);

  // Value for the "rtp" muxer's "ssrc" option. FFmpeg <= 8 declares it as a signed int, FFmpeg 9+
  // as unsigned 32-bit; an out-of-range value makes write_header fail, so the SSRC is passed in
  // the form the linked libavformat accepts.
  static int64_t rtpSsrcOption(uint32_t ssrc);

 private:
  static int writeCb(void* opaque, const uint8_t* buf, int size);
  AVFormatContext* ctx_ = nullptr;
  AVIOContext* avio_ = nullptr;
  WriteFn fn_;
  std::vector<int> map_;           // track index -> output stream index (-1 = skip)
  std::vector<int64_t> lastDts_;   // per output stream, for monotonic fix-up
  std::string error_;
  bool headerWritten_ = false;
};

}  // namespace vss::media
