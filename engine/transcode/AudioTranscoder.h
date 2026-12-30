#pragma once
// One audio track -> AAC (or another FFmpeg audio encoder): decode, resample, re-frame to the
// encoder's frame size, encode. Used by the ABR pipeline, by the VoD packager (audio-only files,
// extra audio languages) and by the live codec converter (G.711 / PCM cameras).
#include <functional>
#include <memory>
#include <string>

#include "media/MediaTypes.h"

struct AVCodecContext;
struct AVPacket;

namespace vss::transcode {

struct AudioSettings {
  std::string encoder = "aac";
  int64_t bitrate = 128000;
  int sampleRate = 48000;  // 0 = keep the input rate when the encoder accepts it
  int channels = 0;        // 0 = keep the input layout (max 6)
  int frameSamples = 0;    // per packet, for encoders without a frame size of their own (G.711)
};

// Codecs HLS/DASH players decode everywhere (AAC) or widely (MP3, AC-3, E-AC-3).
bool isWebAudio(int codecId);

class AudioTranscoder {
 public:
  // Encoded packets, timestamps in timeBase().
  using Emit = std::function<void(AVPacket* pkt, AVRational tb)>;

  AudioTranscoder();
  ~AudioTranscoder();
  AudioTranscoder(const AudioTranscoder&) = delete;
  AudioTranscoder& operator=(const AudioTranscoder&) = delete;

  bool open(const media::Track& in, const AudioSettings& s, std::string* err);
  // Encoder parameters for the output track (valid after open()).
  media::CodecParPtr codecPar() const;
  AVRational timeBase() const;
  std::string encoderName() const;

  // `pkt` carries timestamps in the input track's time base; nullptr is not allowed (use flush()).
  void push(const AVPacket* pkt, const Emit& emit);
  void flush(const Emit& emit);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace vss::transcode
