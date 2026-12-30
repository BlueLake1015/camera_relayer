#pragma once
// Internal helpers shared by the transcode module (not part of the public API).
extern "C" {
#include <libavutil/audio_fifo.h>
#include <libavutil/imgutils.h>
#include <libavutil/pixdesc.h>
#include <libswresample/swresample.h>
#include <libswscale/swscale.h>
}

#include <memory>
#include <string>
#include <vector>

#include "media/Ffmpeg.h"

namespace vss::transcode::detail {

struct CodecCtxDeleter {
  void operator()(AVCodecContext* c) const { avcodec_free_context(&c); }
};
using CodecCtxPtr = std::unique_ptr<AVCodecContext, CodecCtxDeleter>;

struct FrameDeleter {
  void operator()(AVFrame* f) const { av_frame_free(&f); }
};
using FramePtr = std::unique_ptr<AVFrame, FrameDeleter>;

struct AvPacketDeleter {
  void operator()(AVPacket* p) const { av_packet_free(&p); }
};
using AvPacketPtr = std::unique_ptr<AVPacket, AvPacketDeleter>;

struct SwsDeleter {
  void operator()(SwsContext* s) const { sws_freeContext(s); }
};
struct SwrDeleter {
  void operator()(SwrContext* s) const { swr_free(&s); }
};
struct FifoDeleter {
  void operator()(AVAudioFifo* f) const { av_audio_fifo_free(f); }
};

inline constexpr AVRational kUs{1, 1000000};

inline int64_t floorDiv(int64_t a, int64_t b) {
  int64_t q = a / b;
  if ((a % b != 0) && ((a < 0) != (b < 0))) --q;
  return q;
}

inline std::vector<AVPixelFormat> supportedPixFmts(const AVCodec* c) {
  std::vector<AVPixelFormat> out;
  const void* cfg = nullptr;
  int n = 0;
  if (avcodec_get_supported_config(nullptr, c, AV_CODEC_CONFIG_PIX_FORMAT, 0, &cfg, &n) >= 0 && cfg)
    for (int i = 0; i < n; ++i) out.push_back(static_cast<const AVPixelFormat*>(cfg)[i]);
  return out;
}

inline std::vector<AVSampleFormat> supportedSampleFmts(const AVCodec* c) {
  std::vector<AVSampleFormat> out;
  const void* cfg = nullptr;
  int n = 0;
  if (avcodec_get_supported_config(nullptr, c, AV_CODEC_CONFIG_SAMPLE_FORMAT, 0, &cfg, &n) >= 0 && cfg)
    for (int i = 0; i < n; ++i) out.push_back(static_cast<const AVSampleFormat*>(cfg)[i]);
  return out;
}

// Picks `preferred` if the codec supports it (or declares no list), else the first supported.
inline AVPixelFormat pickPixFmt(const AVCodec* c, AVPixelFormat preferred) {
  auto fmts = supportedPixFmts(c);
  if (fmts.empty()) return preferred;
  for (auto f : fmts)
    if (f == preferred) return f;
  return fmts.front();
}

inline AVSampleFormat pickSampleFmt(const AVCodec* c, AVSampleFormat preferred) {
  auto fmts = supportedSampleFmts(c);
  if (fmts.empty()) return preferred;
  for (auto f : fmts)
    if (f == preferred) return f;
  return fmts.front();
}

inline bool hasOption(void* obj, const char* name) {
  return obj && av_opt_find(obj, name, nullptr, 0, 0) != nullptr;
}

// Sets a private codec option only if the codec declares it. Returns true on success.
inline bool setOptionIfSupported(void* obj, const char* name, const std::string& value) {
  if (value.empty() || !hasOption(obj, name)) return false;
  return av_opt_set(obj, name, value.c_str(), 0) >= 0;
}

// `threads` 0 selects automatically. Use 1 to decode isolated keyframes without frame delay.
inline CodecCtxPtr openDecoder(const AVCodecParameters* par, AVRational tb, std::string& err, int threads = 0) {
  const AVCodec* codec = avcodec_find_decoder(par->codec_id);
  if (!codec) {
    err = std::string("no decoder for ") + avcodec_get_name(par->codec_id);
    return nullptr;
  }
  CodecCtxPtr ctx(avcodec_alloc_context3(codec));
  if (!ctx) {
    err = "avcodec_alloc_context3 failed";
    return nullptr;
  }
  int ret = avcodec_parameters_to_context(ctx.get(), par);
  if (ret < 0) {
    err = "parameters_to_context: " + media::averr(ret);
    return nullptr;
  }
  ctx->pkt_timebase = tb;
  ctx->thread_count = threads;
  ctx->thread_type = FF_THREAD_FRAME | FF_THREAD_SLICE;
  ret = avcodec_open2(ctx.get(), codec, nullptr);
  if (ret < 0) {
    err = std::string("open decoder ") + codec->name + ": " + media::averr(ret);
    return nullptr;
  }
  return ctx;
}

}  // namespace vss::transcode::detail
