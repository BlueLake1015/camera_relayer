#include "capture/DeviceSource.h"

#include <cerrno>
#include <cstring>
#include <stdexcept>

extern "C" {
#include <libavdevice/avdevice.h>
}

#include "capture/Sound.h"

namespace relay::capture {

using namespace vss::media;

static constexpr int64_t kSilenceMs = 6000;  // without a picture: then the device is opened again

DeviceSource::DeviceSource(vss::hub::StreamHub& hub, const std::string& stream, const std::string& camera, DeviceConfig config)
    : config_(std::move(config)), camera_(camera), publisher_(hub, stream, {"device", "", camera, json::object()}) {
  static const bool once = (avdevice_register_all(), true);
  (void)once;
}

void DeviceSource::start() {
  thread_ = std::thread([this] { run(); });
}

void DeviceSource::stop() {
  stop_ = true;
  if (thread_.joinable()) thread_.join();
}

json DeviceSource::status() const {
  json j = publisher_.status();
  std::lock_guard lock(mu_);
  j["state"] = running_ ? "running" : "retrying";
  j["error"] = error_.empty() ? soundError_ : error_;
  return j;
}

void DeviceSource::run() {
  util::setThreadName("device");
  while (!stop_) {
    std::string error;
    try {
      session();
    } catch (const std::exception& e) {
      error = e.what();
    }
    publisher_.close();
    if (stop_) return;
    {
      std::lock_guard lock(mu_);
      if (error != error_) LOGW("capture", "[{}] {}", camera_, error);
      running_ = false;
      error_ = error;
    }
    for (int i = 0; i < 20 && !stop_; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
}

void DeviceSource::session() {
  const auto o = prepare(config_.id, config_.wish);
  const auto* input = av_find_input_format(o.format.c_str());
  if (!input) throw std::runtime_error("This FFmpeg cannot read devices (" + o.format + ")");
  struct Closer {
    void operator()(AVFormatContext* c) const { avformat_close_input(&c); }
  };
  auto* ctx = avformat_alloc_context();
  ctx->flags |= AVFMT_FLAG_NONBLOCK;
  ctx->video_codec_id = static_cast<AVCodecID>(o.codec);
  Dict options(o.options);
  if (const int rc = avformat_open_input(&ctx, o.url.c_str(), input, options.ptr()); rc < 0)
    throw std::runtime_error(rc == AVERROR(EBUSY) ? "Another program is using the device" : "The device cannot be opened: " + averr(rc));
  const std::unique_ptr<AVFormatContext, Closer> in(ctx);

  std::optional<Track> video, audio;
  for (unsigned i = 0; i < in->nb_streams; ++i) {
    auto t = Track::fromAVStream(in->streams[i], static_cast<int>(i));
    if (t.isVideo() && !video) video = t;
    if (t.isAudio() && !audio) audio = t;
  }
  if (!video) throw std::runtime_error("This device has no pictures");
  video->par->field_order = static_cast<AVFieldOrder>(fieldOrder(config_.id));
  const int videoIndex = video->index, audioIndex = audio ? audio->index : -1;

  // What it hears before the publisher is open is dropped.
  SoundInput sound;
  std::string soundError;
  if (!audio && !config_.sound.empty()) {
    int64_t frames = 0;
    soundError = sound.open(config_.sound, [this, frames](const int16_t* samples, size_t count) mutable {
      const auto bytes = static_cast<int>(count * SoundInput::kChannels * sizeof(int16_t));
      AVPacket* p = av_packet_alloc();
      if (av_new_packet(p, bytes) < 0) return av_packet_free(&p);
      std::memcpy(p->data, samples, static_cast<size_t>(bytes));
      const int64_t length = static_cast<int64_t>(count) * 1000000 / SoundInput::kRate;
      publisher_.audio(p, frames * 1000000 / SoundInput::kRate, av_gettime_relative() - length, static_cast<int64_t>(count));
      frames += static_cast<int64_t>(count);
    });
    if (soundError.empty()) {
      audio.emplace();
      audio->type = AVMEDIA_TYPE_AUDIO;
      audio->par = copyCodecPar(nullptr);
      audio->par->codec_type = AVMEDIA_TYPE_AUDIO;
      audio->par->codec_id = AV_CODEC_ID_PCM_S16LE;
      audio->par->format = AV_SAMPLE_FMT_S16;
      audio->par->sample_rate = SoundInput::kRate;
      av_channel_layout_default(&audio->par->ch_layout, SoundInput::kChannels);
    } else {
      LOGW("capture", "[{}] {}", camera_, soundError);
    }
  }
  if (const auto err = publisher_.open(&*video, audio ? &*audio : nullptr); !err.empty()) throw std::runtime_error(err);
  {
    std::lock_guard lock(mu_);
    running_ = true;
    error_.clear();
    soundError_ = soundError;
  }
  LOGI("capture", "[{}] {} {}x{}{}", camera_, video->codecName(), video->par->width, video->par->height, audio ? " with sound" : "");

  const bool simulated = o.format == "lavfi";
  const int64_t begun = av_gettime_relative();
  int64_t last = util::steadyMs();
  AVPacket* packet = av_packet_alloc();
  const std::unique_ptr<AVPacket, void (*)(AVPacket*)> guard(packet, [](AVPacket* p) { av_packet_free(&p); });
  while (!stop_) {
    const int rc = av_read_frame(in.get(), packet);
    if (rc == AVERROR(EAGAIN)) {
      if (util::steadyMs() - last > kSilenceMs) throw std::runtime_error("The device sends no pictures");
      std::this_thread::sleep_for(std::chrono::milliseconds(3));
      continue;
    }
    if (rc < 0) throw std::runtime_error(rc == AVERROR(ENODEV) || rc == AVERROR(EIO) ? "The device was disconnected" : "The device has failed: " + averr(rc));
    const bool isVideo = packet->stream_index == videoIndex;
    if (packet->size > 0 && (isVideo || packet->stream_index == audioIndex)) {
      const int64_t time = av_rescale_q(packet->pts != AV_NOPTS_VALUE ? packet->pts : packet->dts, in->streams[packet->stream_index]->time_base, AV_TIME_BASE_Q);
      while (simulated && !stop_ && av_gettime_relative() - begun < time) std::this_thread::sleep_for(std::chrono::milliseconds(2));
      // A copy: the buffers of the driver are gone when the device is closed.
      AVPacket* own = simulated ? av_packet_clone(packet) : av_packet_alloc();
      if (!simulated) {
        if (av_new_packet(own, packet->size) < 0) throw std::runtime_error("There is not enough memory for the pictures");
        std::memcpy(own->data, packet->data, static_cast<size_t>(packet->size));
        own->flags = packet->flags;
      }
      if (isVideo) publisher_.video(own, time, av_gettime_relative());
      else publisher_.audio(own, time, av_gettime_relative(), av_rescale_q(packet->duration, in->streams[packet->stream_index]->time_base, {1, audio->par->sample_rate}));
      last = isVideo ? util::steadyMs() : last;
    }
    av_packet_unref(packet);
  }
}

}  // namespace relay::capture
