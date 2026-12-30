#include "media/VideoEncoder.h"

#include <algorithm>

#include "transcode/CodecUtil.h"

namespace relay {

using namespace vss::media;
using namespace vss::transcode::detail;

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

  void picture(const Emit& emit) {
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
    int64_t pts = frame->best_effort_timestamp;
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
    d.picture(emit);
    av_frame_unref(d.frame.get());
  }
  if (!pkt && d.enc) d.encode(nullptr, emit);
}

CodecParPtr VideoEncoder::codecPar() const { return impl_->par; }

}  // namespace relay
