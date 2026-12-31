#include "ndi/Output.h"

#include "transcode/CodecUtil.h"

namespace relay::ndi {

using namespace vss::media;
using namespace vss::transcode::detail;

struct Output::Decoders {
  CodecCtxPtr video, audio;
  FramePtr frame{av_frame_alloc()};
  std::unique_ptr<SwsContext, SwsDeleter> sws;
  std::unique_ptr<SwrContext, SwrDeleter> swr;
  std::vector<uint8_t> picture;
  std::vector<float> samples;
  int width = 0, height = 0, format = -1;
};

Output::Output(std::string camera, std::string name) : AsyncSink("ndi:" + camera, 600), camera_(std::move(camera)), name_(std::move(name)) {}

Output::~Output() {
  stopWorker();
  if (sender_) lib_->send_destroy(sender_);
}

json Output::status() const {
  std::lock_guard lock(mu_);
  json j = {{"id", "ndi"}, {"target", "NDI " + (shown_.empty() ? name_ : shown_)}, {"state", !error_.empty() ? "retrying" : receivers_ ? "running" : "waiting"},
            {"receivers", receivers_}, {"bytes", bytes_}, {"reconnects", 0}, {"dropped", droppedPackets()}, {"since", since_}};
  if (!error_.empty()) j["error"] = error_;
  return j;
}

bool Output::connect() {
  if (sender_) return true;
  if (util::steadyMs() < retryAt_) return false;
  retryAt_ = util::steadyMs() + 10000;
  std::string err;
  lib_ = library(&err);
  if (lib_) {
    // The pace is that of the camera, not of NDI.
    for (const auto& name : {name_, name_ + " " + camera_}) {
      const NDIlib_send_create_t c(name.c_str(), nullptr, false, false);
      if ((sender_ = lib_->send_create(&c))) break;
    }
    if (!sender_) err = "NDI cannot send";
  }
  std::lock_guard lock(mu_);
  if (err != error_ && !err.empty()) LOGW("ndi", "[{}] {}", camera_, err);
  error_ = err;
  if (sender_)
    if (const auto* s = lib_->send_get_source_name(sender_); s && s->p_ndi_name) shown_ = s->p_ndi_name;
  return sender_ != nullptr;
}

void Output::handleStart(const StreamInfoPtr& info) {
  info_ = info;
  decoders_.reset();
  waitKey_ = true;
}

void Output::handleEnd() {
  info_.reset();
  decoders_.reset();
}

// Decoding costs time: only while somebody looks.
void Output::handleTick() {
  if (util::steadyMs() < checkAt_) return;
  checkAt_ = util::steadyMs() + 200;
  if (!connect()) return;
  const int n = lib_->send_get_no_connections(sender_, 0);
  std::lock_guard lock(mu_);
  if (n && !receivers_) since_ = util::nowMs();
  if (!n && receivers_) decoders_.reset(), waitKey_ = true;
  receivers_ = n;
}

void Output::handlePacket(const PacketPtr& pkt) {
  handleTick();
  if (!info_ || !receivers_) return;
  const int v = info_->firstVideo(), a = info_->firstAudio();
  if (waitKey_ && v >= 0 && !(pkt->isVideo() && pkt->isKey())) return;
  waitKey_ = false;
  if (!decoders_) {
    decoders_ = std::make_unique<Decoders>();
    std::string err;
    if (v >= 0) {
      const auto& par = *info_->tracks[v].par;
      // One thread has no delay, but is too slow for more than 1920x1080.
      decoders_->video = openDecoder(&par, info_->tracks[v].timeBase, err, par.width * par.height > 1920 * 1088 ? 0 : 1);
      if (!decoders_->video) LOGW("ndi", "[{}] {}", camera_, err);
    }
    if (a >= 0) {
      decoders_->audio = openDecoder(info_->tracks[a].par.get(), info_->tracks[a].timeBase, err, 1);
      if (!decoders_->audio) LOGW("ndi", "[{}] {}", camera_, err);
    }
  }
  auto& d = *decoders_;
  auto* ctx = pkt->track() == v ? d.video.get() : pkt->track() == a ? d.audio.get() : nullptr;
  if (!ctx || avcodec_send_packet(ctx, pkt->av()) < 0) return;
  while (avcodec_receive_frame(ctx, d.frame.get()) >= 0) {
    if (pkt->track() == v) picture(*d.frame);
    else sound(*d.frame);
    av_frame_unref(d.frame.get());
  }
  std::lock_guard lock(mu_);
  bytes_ += static_cast<uint64_t>(pkt->size());
}

void Output::picture(const AVFrame& f) {
  auto& d = *decoders_;
  const int width = f.width & ~1;
  if (f.width != d.width || f.height != d.height || f.format != d.format) {
    d.width = f.width, d.height = f.height, d.format = f.format;
    d.sws.reset(sws_getContext(f.width, f.height, static_cast<AVPixelFormat>(f.format), width, f.height, AV_PIX_FMT_UYVY422, SWS_BILINEAR, nullptr, nullptr, nullptr));
    d.picture.resize(static_cast<size_t>(width) * 2 * static_cast<size_t>(f.height) + 64);
  }
  if (!d.sws) return;
  uint8_t* data[4] = {d.picture.data()};
  const int stride[4] = {width * 2};
  sws_scale(d.sws.get(), f.data, f.linesize, 0, f.height, data, stride);
  auto rate = info_->tracks[info_->firstVideo()].frameRate;
  if (rate.num <= 0 || rate.den <= 0) rate = decoders_->video->framerate;
  if (rate.num <= 0 || rate.den <= 0) rate = {25, 1};
  const NDIlib_video_frame_v2_t out(width, f.height, NDIlib_FourCC_video_type_UYVY, rate.num, rate.den, 0.0f, NDIlib_frame_format_type_progressive,
                                    NDIlib_send_timecode_synthesize, d.picture.data(), width * 2);
  lib_->send_send_video_v2(sender_, &out);
}

void Output::sound(const AVFrame& f) {
  auto& d = *decoders_;
  const int channels = f.ch_layout.nb_channels;
  if (!d.swr) {
    SwrContext* s = nullptr;
    if (swr_alloc_set_opts2(&s, &f.ch_layout, AV_SAMPLE_FMT_FLTP, f.sample_rate, &f.ch_layout, static_cast<AVSampleFormat>(f.format), f.sample_rate, 0, nullptr) < 0 || swr_init(s) < 0) {
      swr_free(&s);
      return;
    }
    d.swr.reset(s);
  }
  const auto count = static_cast<size_t>(f.nb_samples);
  d.samples.resize(count * static_cast<size_t>(channels));
  std::vector<uint8_t*> planes;
  for (int c = 0; c < channels; ++c) planes.push_back(reinterpret_cast<uint8_t*>(d.samples.data() + count * static_cast<size_t>(c)));
  const int n = swr_convert(d.swr.get(), planes.data(), f.nb_samples, const_cast<const uint8_t**>(f.extended_data), f.nb_samples);
  if (n <= 0) return;
  const NDIlib_audio_frame_v2_t out(f.sample_rate, channels, n, NDIlib_send_timecode_synthesize, d.samples.data(), static_cast<int>(count * sizeof(float)));
  lib_->send_send_audio_v2(sender_, &out);
}

}  // namespace relay::ndi
