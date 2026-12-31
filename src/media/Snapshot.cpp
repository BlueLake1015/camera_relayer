#include "media/Snapshot.h"

#include <condition_variable>

#include "transcode/CodecUtil.h"

namespace relay {

using namespace vss::media;
using namespace vss::transcode::detail;

namespace {
// Takes one keyframe and leaves.
class Catch : public vss::hub::IStreamSink {
 public:
  void onStart(const StreamInfoPtr& info) override {
    std::lock_guard lock(mu_);
    if (!packet_) info_ = info;
  }
  void onPacket(const PacketPtr& p) override {
    std::lock_guard lock(mu_);
    if (packet_ || !info_ || p->track() != info_->firstVideo() || !p->isKey()) return;
    packet_ = p;
    news_.notify_all();
  }
  void onEnd() override {}
  bool alive() const override {
    std::lock_guard lock(mu_);
    return !packet_;
  }
  std::pair<StreamInfoPtr, PacketPtr> wait(int ms) {
    std::unique_lock lock(mu_);
    news_.wait_for(lock, std::chrono::milliseconds(ms), [&] { return packet_ != nullptr; });
    return {info_, packet_};
  }

 private:
  mutable std::mutex mu_;
  std::condition_variable news_;
  StreamInfoPtr info_;
  PacketPtr packet_;
};
}  // namespace

std::string snapshot(vss::hub::Stream& stream, int waitMs, std::string* err) {
  const auto sink = std::make_shared<Catch>();
  stream.addSink(sink);
  const auto [info, packet] = sink->wait(waitMs);
  stream.removeSink(sink.get());
  if (!packet) return *err = "the camera sends no picture", "";

  const auto& track = info->tracks[static_cast<size_t>(packet->track())];
  const auto dec = openDecoder(track.par.get(), track.timeBase, *err, 1);
  FramePtr frame(av_frame_alloc()), full(av_frame_alloc());
  AvPacketPtr in(packet->clone()), out(av_packet_alloc());
  if (!dec) return "";
  if (avcodec_send_packet(dec.get(), in.get()) < 0 || avcodec_send_packet(dec.get(), nullptr) < 0 || avcodec_receive_frame(dec.get(), frame.get()) < 0) return *err = "the picture cannot be decoded", "";

  const AVCodec* codec = avcodec_find_encoder(AV_CODEC_ID_MJPEG);
  CodecCtxPtr enc(codec ? avcodec_alloc_context3(codec) : nullptr);
  if (!enc) return *err = "FFmpeg was built without JPEG", "";
  enc->width = full->width = frame->width;
  enc->height = full->height = frame->height;
  enc->pix_fmt = pickPixFmt(codec, AV_PIX_FMT_YUVJ420P);
  full->format = enc->pix_fmt;
  enc->color_range = full->color_range = AVCOL_RANGE_JPEG;
  enc->time_base = {1, 25};
  enc->sample_aspect_ratio = frame->sample_aspect_ratio;
  enc->flags |= AV_CODEC_FLAG_QSCALE;
  enc->global_quality = FF_QP2LAMBDA * 4;
  full->quality = enc->global_quality;
  std::unique_ptr<SwsContext, SwsDeleter> sws(sws_getContext(frame->width, frame->height, static_cast<AVPixelFormat>(frame->format), full->width, full->height, enc->pix_fmt, SWS_BILINEAR, nullptr, nullptr, nullptr));
  if (!sws || av_frame_get_buffer(full.get(), 0) < 0 || avcodec_open2(enc.get(), codec, nullptr) < 0) return *err = "the picture cannot be converted", "";
  const int* c = sws_getCoefficients(frame->colorspace == AVCOL_SPC_BT709 || (frame->colorspace == AVCOL_SPC_UNSPECIFIED && frame->height >= 720) ? SWS_CS_ITU709 : SWS_CS_DEFAULT);
  sws_setColorspaceDetails(sws.get(), c, frame->color_range == AVCOL_RANGE_JPEG, sws_getCoefficients(SWS_CS_DEFAULT), 1, 0, 1 << 16, 1 << 16);
  sws_scale(sws.get(), frame->data, frame->linesize, 0, frame->height, full->data, full->linesize);
  full->pts = 0;
  if (avcodec_send_frame(enc.get(), full.get()) < 0 || avcodec_send_frame(enc.get(), nullptr) < 0 || avcodec_receive_packet(enc.get(), out.get()) < 0) return *err = "the picture cannot be written as JPEG", "";
  return std::string(reinterpret_cast<const char*>(out->data), static_cast<size_t>(out->size));
}

}  // namespace relay
