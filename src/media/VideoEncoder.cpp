#include "media/VideoEncoder.h"

#include <algorithm>

extern "C" {
#include <libavfilter/avfilter.h>
#include <libavfilter/buffersink.h>
#include <libavfilter/buffersrc.h>
}

#include "transcode/CodecUtil.h"

namespace relay {

using namespace vss::media;
using namespace vss::transcode::detail;

namespace {

struct GraphDeleter {
  void operator()(AVFilterGraph* g) const { avfilter_graph_free(&g); }
};

// Analog cameras send the odd and the even lines one after the other, which shows as combs at
// everything that moves. This makes whole pictures of them.
class Deinterlacer {
 public:
  // The picture to use instead of `f`, null if there is none yet.
  AVFrame* push(AVFrame* f, AVRational tb) {
    if (!graph_ && !open(*f, tb)) return f;
    av_frame_unref(out_.get());
    if (av_buffersrc_add_frame_flags(source_, f, AV_BUFFERSRC_FLAG_KEEP_REF) < 0) return f;
    return av_buffersink_get_frame(sink_, out_.get()) >= 0 ? out_.get() : nullptr;
  }

 private:
  bool open(const AVFrame& f, AVRational tb) {
    if (failed_) return false;
    failed_ = true;
    std::unique_ptr<AVFilterGraph, GraphDeleter> g(avfilter_graph_alloc());
    const auto args = std::format("video_size={}x{}:pix_fmt={}:time_base={}/{}:pixel_aspect=1/1", f.width, f.height, f.format, tb.num, tb.den);
    AVFilterContext* filter = nullptr;
    if (avfilter_graph_create_filter(&source_, avfilter_get_by_name("buffer"), "in", args.c_str(), nullptr, g.get()) < 0 ||
        avfilter_graph_create_filter(&filter, avfilter_get_by_name("bwdif"), "bwdif", "mode=send_frame:deint=interlaced", nullptr, g.get()) < 0 ||
        avfilter_graph_create_filter(&sink_, avfilter_get_by_name("buffersink"), "out", nullptr, nullptr, g.get()) < 0 ||
        avfilter_link(source_, 0, filter, 0) < 0 || avfilter_link(filter, 0, sink_, 0) < 0 || avfilter_graph_config(g.get(), nullptr) < 0) {
      LOGW("video", "the half pictures of this camera cannot be put together");
      return false;
    }
    graph_ = std::move(g);
    return true;
  }
  std::unique_ptr<AVFilterGraph, GraphDeleter> graph_;
  AVFilterContext *source_ = nullptr, *sink_ = nullptr;
  FramePtr out_{av_frame_alloc()};
  bool failed_ = false;
};

}  // namespace

struct VideoEncoder::Impl {
  Track in;
  CodecCtxPtr dec, enc;
  FramePtr frame{av_frame_alloc()}, scaled;
  AvPacketPtr out{av_packet_alloc()};
  std::unique_ptr<SwsContext, SwsDeleter> sws;
  CodecParPtr par;
  int64_t lastPts = AV_NOPTS_VALUE;
  int width = 0, height = 0, format = -1;
  bool failed = false;
  std::unique_ptr<Deinterlacer> halves;

  bool start(const AVFrame& f) {
    const AVCodec* codec = avcodec_find_encoder_by_name("libx264");
    if (!codec) codec = avcodec_find_encoder(AV_CODEC_ID_H264);
    if (!codec) {
      LOGE("video", "FFmpeg was built without an H.264 encoder");
      return false;
    }
    const double fps = in.frameRate.num ? std::clamp(av_q2d(in.frameRate), 1.0, 60.0) : 25.0;
    enc.reset(avcodec_alloc_context3(codec));
    enc->width = f.width & ~1;
    enc->height = f.height & ~1;
    enc->pix_fmt = pickPixFmt(codec, AV_PIX_FMT_YUV420P);
    enc->time_base = in.timeBase;
    enc->framerate = av_d2q(fps, 1000);
    enc->gop_size = static_cast<int>(fps * 2);
    enc->max_b_frames = 0;
    enc->color_range = AVCOL_RANGE_MPEG;
    enc->bit_rate = static_cast<int64_t>(enc->width) * enc->height * fps * 0.1;
    enc->rc_max_rate = enc->bit_rate * 3 / 2;
    enc->rc_buffer_size = static_cast<int>(enc->bit_rate * 2);
    enc->flags |= AV_CODEC_FLAG_GLOBAL_HEADER;
    setOptionIfSupported(enc->priv_data, "preset", "veryfast");
    setOptionIfSupported(enc->priv_data, "tune", "zerolatency");
    if (const int rc = avcodec_open2(enc.get(), codec, nullptr); rc < 0) {
      LOGE("video", "cannot start the H.264 encoder: {}", averr(rc));
      return false;
    }
    par = copyCodecPar(nullptr);
    avcodec_parameters_from_context(par.get(), enc.get());
    scaled.reset(av_frame_alloc());
    scaled->format = enc->pix_fmt;
    scaled->width = enc->width;
    scaled->height = enc->height;
    return av_frame_get_buffer(scaled.get(), 0) >= 0;
  }

  void encode(AVFrame* f, const Emit& emit) {
    if (avcodec_send_frame(enc.get(), f) < 0) return;
    while (avcodec_receive_packet(enc.get(), out.get()) >= 0) {
      emit(*out, enc->time_base);
      av_packet_unref(out.get());
    }
  }

  void picture(AVFrame* frame, const Emit& emit) {
    if (!halves && frame->flags & AV_FRAME_FLAG_INTERLACED) halves = std::make_unique<Deinterlacer>();
    if (halves && !(frame = halves->push(frame, in.timeBase))) return;
    if (!enc && !start(*frame)) {
      failed = true;
      return;
    }
    if (frame->width != width || frame->height != height || frame->format != format) {
      width = frame->width;
      height = frame->height;
      format = frame->format;
      sws.reset(sws_getContext(width, height, static_cast<AVPixelFormat>(format), enc->width, enc->height, enc->pix_fmt,
                               SWS_BILINEAR, nullptr, nullptr, nullptr));
      if (sws) {
        // JPEG uses the full range of values, video does not.
        const int* c = sws_getCoefficients(SWS_CS_DEFAULT);
        const bool full = frame->color_range == AVCOL_RANGE_JPEG;
        sws_setColorspaceDetails(sws.get(), c, full, c, 0, 0, 1 << 16, 1 << 16);
      }
    }
    if (!sws || av_frame_make_writable(scaled.get()) < 0) return;
    sws_scale(sws.get(), frame->data, frame->linesize, 0, height, scaled->data, scaled->linesize);
    int64_t pts = frame->best_effort_timestamp != AV_NOPTS_VALUE ? frame->best_effort_timestamp : frame->pts;
    if (pts == AV_NOPTS_VALUE) pts = lastPts == AV_NOPTS_VALUE ? 0 : lastPts + 1;
    if (lastPts != AV_NOPTS_VALUE && pts <= lastPts) return;
    scaled->pts = lastPts = pts;
    encode(scaled.get(), emit);
  }
};

VideoEncoder::VideoEncoder() : impl_(std::make_unique<Impl>()) {}
VideoEncoder::~VideoEncoder() = default;

bool VideoEncoder::open(const Track& in, std::string* err) {
  impl_->in = in;
  std::string why;
  impl_->dec = openDecoder(in.par.get(), in.timeBase, why, 1);
  if (!impl_->dec && err) *err = why;
  return impl_->dec != nullptr;
}

void VideoEncoder::push(const AVPacket* pkt, const Emit& emit) {
  auto& d = *impl_;
  if (d.failed || avcodec_send_packet(d.dec.get(), pkt) < 0) return;
  while (!d.failed && avcodec_receive_frame(d.dec.get(), d.frame.get()) >= 0) {
    d.picture(d.frame.get(), emit);
    av_frame_unref(d.frame.get());
  }
  if (!pkt && d.enc) d.encode(nullptr, emit);
}

CodecParPtr VideoEncoder::codecPar() const { return impl_->par; }

}  // namespace relay
