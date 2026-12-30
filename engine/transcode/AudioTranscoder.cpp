#include "transcode/AudioTranscoder.h"

#include <algorithm>
#include <cstdlib>

#include "core/Log.h"
#include "transcode/CodecUtil.h"

namespace vss::transcode {

using namespace vss::media;
using namespace vss::transcode::detail;

bool isWebAudio(int codecId) {
  return codecId == AV_CODEC_ID_AAC || codecId == AV_CODEC_ID_MP3 || codecId == AV_CODEC_ID_AC3 ||
         codecId == AV_CODEC_ID_EAC3;
}

struct AudioTranscoder::Impl {
  AVRational inTb{1, 48000};
  CodecCtxPtr dec, enc;
  FramePtr decFrame;
  AvPacketPtr pkt{av_packet_alloc()};
  std::unique_ptr<SwrContext, SwrDeleter> swr;
  std::unique_ptr<AVAudioFifo, FifoDeleter> fifo;
  int64_t fifoPts = AV_NOPTS_VALUE;
  int frameSize = 1024;
  bool flushed = false;

  void encode(AVFrame* f, const Emit& emit) {
    int ret = avcodec_send_frame(enc.get(), f);
    if (ret < 0 && ret != AVERROR_EOF) {
      LOGW("transcode", "send_frame({}): {}", enc->codec->name, averr(ret));
      return;
    }
    while ((ret = avcodec_receive_packet(enc.get(), pkt.get())) >= 0) {
      emit(pkt.get(), enc->time_base);
      av_packet_unref(pkt.get());
    }
    if (ret != AVERROR(EAGAIN) && ret != AVERROR_EOF)
      LOGW("transcode", "receive_packet({}): {}", enc->codec->name, averr(ret));
  }

  void drainFifo(bool final, const Emit& emit) {
    while (av_audio_fifo_size(fifo.get()) >= frameSize || (final && av_audio_fifo_size(fifo.get()) > 0)) {
      int n = std::min(frameSize, av_audio_fifo_size(fifo.get()));
      FramePtr f(av_frame_alloc());
      f->nb_samples = n;
      f->format = enc->sample_fmt;
      f->sample_rate = enc->sample_rate;
      av_channel_layout_copy(&f->ch_layout, &enc->ch_layout);
      if (av_frame_get_buffer(f.get(), 0) < 0) return;
      av_audio_fifo_read(fifo.get(), reinterpret_cast<void**>(f->data), n);
      f->pts = fifoPts == AV_NOPTS_VALUE ? 0 : fifoPts;
      f->duration = n;
      fifoPts = f->pts + n;
      encode(f.get(), emit);
    }
  }

  void resampleIntoFifo(AVFrame* f) {
    if (!swr) {
      if (!f) return;
      SwrContext* s = nullptr;
      if (swr_alloc_set_opts2(&s, &enc->ch_layout, enc->sample_fmt, enc->sample_rate, &f->ch_layout,
                              static_cast<AVSampleFormat>(f->format), f->sample_rate, 0, nullptr) < 0 ||
          swr_init(s) < 0) {
        swr_free(&s);
        LOGW("transcode", "cannot create audio resampler");
        return;
      }
      swr.reset(s);
    }
    // Output timestamps count samples from an anchor on the input clock. Re-anchor when the
    // FIFO is empty, and when the input drifts from the sample count by more than 150 ms
    // (timestamp jumps, camera clocks running fast/slow over hours of live audio).
    if (int64_t pts = f ? f->best_effort_timestamp : AV_NOPTS_VALUE; pts != AV_NOPTS_VALUE) {
      const int64_t at = av_rescale_q(pts, inTb, AVRational{1, enc->sample_rate});
      const int64_t queued = av_audio_fifo_size(fifo.get());
      const bool drift = fifoPts != AV_NOPTS_VALUE && std::llabs(at - (fifoPts + queued)) > enc->sample_rate * 15 / 100;
      if (fifoPts == AV_NOPTS_VALUE || queued == 0 || drift) {
        if (drift && queued > 0)
          LOGD("transcode", "audio resync by {} ms", (at - fifoPts - queued) * 1000 / enc->sample_rate);
        fifoPts = at - queued;
      }
    }
    int inSamples = f ? f->nb_samples : 0;
    int outCount = swr_get_out_samples(swr.get(), inSamples);
    if (outCount <= 0) return;
    uint8_t** data = nullptr;
    if (av_samples_alloc_array_and_samples(&data, nullptr, enc->ch_layout.nb_channels, outCount, enc->sample_fmt, 0) <
        0)
      return;
    int n = swr_convert(swr.get(), data, outCount, f ? const_cast<const uint8_t**>(f->extended_data) : nullptr,
                        inSamples);
    if (n > 0) av_audio_fifo_write(fifo.get(), reinterpret_cast<void**>(data), n);
    av_freep(&data[0]);
    av_freep(&data);
  }

  void decode(const AVPacket* p, const Emit& emit) {
    int ret = avcodec_send_packet(dec.get(), p);
    if (ret < 0 && ret != AVERROR_EOF && ret != AVERROR(EAGAIN)) {
      LOGD("transcode", "audio send_packet: {}", averr(ret));
      return;
    }
    while ((ret = avcodec_receive_frame(dec.get(), decFrame.get())) >= 0) {
      resampleIntoFifo(decFrame.get());
      av_frame_unref(decFrame.get());
      drainFifo(false, emit);
    }
  }
};

AudioTranscoder::AudioTranscoder() : impl_(std::make_unique<Impl>()) {}
AudioTranscoder::~AudioTranscoder() = default;

bool AudioTranscoder::open(const Track& in, const AudioSettings& s, std::string* err) {
  Impl& d = *impl_;
  d.inTb = in.timeBase;
  std::string e;
  d.dec = openDecoder(in.par.get(), in.timeBase, e);
  if (!d.dec) {
    *err = "audio: " + e;
    return false;
  }
  const AVCodec* codec = avcodec_find_encoder_by_name(s.encoder.c_str());
  if (!codec || codec->type != AVMEDIA_TYPE_AUDIO) {
    *err = "audio encoder not found: " + s.encoder;
    return false;
  }
  d.enc.reset(avcodec_alloc_context3(codec));
  AVCodecContext* c = d.enc.get();
  int rate = s.sampleRate > 0 ? s.sampleRate : in.par->sample_rate;
  // AAC: 8..96 kHz; G.711's 8 kHz is legal but players handle 48 kHz best, so the default resamples
  if (rate <= 0) rate = 48000;
  c->sample_rate = rate;
  int ch = s.channels > 0 ? s.channels : std::clamp(in.par->ch_layout.nb_channels, 1, 6);
  // AAC has a standard channel configuration for 5.1(back). Encoding 5.1(side)
  // instead requires a program config element which late TS joiners miss.
  // swresample maps the surround pair to the corresponding back speakers.
  if (codec->id == AV_CODEC_ID_AAC && ch == 6 &&
      (s.channels > 0 || in.par->ch_layout.order != AV_CHANNEL_ORDER_NATIVE ||
       in.par->ch_layout.u.mask == AV_CH_LAYOUT_5POINT1))
    av_channel_layout_from_mask(&c->ch_layout, AV_CH_LAYOUT_5POINT1_BACK);
  else if (s.channels <= 0 && in.par->ch_layout.nb_channels == ch && in.par->ch_layout.order == AV_CHANNEL_ORDER_NATIVE)
    av_channel_layout_copy(&c->ch_layout, &in.par->ch_layout);
  else
    av_channel_layout_default(&c->ch_layout, ch);
  c->sample_fmt = pickSampleFmt(codec, AV_SAMPLE_FMT_FLTP);
  c->bit_rate = s.bitrate;
  c->time_base = AVRational{1, c->sample_rate};
  c->flags |= AV_CODEC_FLAG_GLOBAL_HEADER;
  if (codec->capabilities & AV_CODEC_CAP_EXPERIMENTAL) c->strict_std_compliance = FF_COMPLIANCE_EXPERIMENTAL;  // Opus of FFmpeg
  if (codec->id == AV_CODEC_ID_OPUS) av_opt_set(c->priv_data, "opus_delay", "20", 0);  // it collects 360 ms otherwise
  int ret = avcodec_open2(c, codec, nullptr);
  if (ret < 0) {
    *err = "open audio encoder " + s.encoder + ": " + averr(ret);
    return false;
  }
  d.frameSize = c->frame_size > 0 ? c->frame_size : s.frameSamples > 0 ? s.frameSamples : 1024;
  d.fifo.reset(av_audio_fifo_alloc(c->sample_fmt, c->ch_layout.nb_channels, d.frameSize * 4));
  d.decFrame.reset(av_frame_alloc());
  return true;
}

CodecParPtr AudioTranscoder::codecPar() const {
  CodecParPtr p = copyCodecPar(nullptr);
  if (impl_->enc) avcodec_parameters_from_context(p.get(), impl_->enc.get());
  return p;
}

AVRational AudioTranscoder::timeBase() const { return impl_->enc ? impl_->enc->time_base : AVRational{1, 48000}; }

std::string AudioTranscoder::encoderName() const { return impl_->enc ? impl_->enc->codec->name : ""; }

void AudioTranscoder::push(const AVPacket* pkt, const Emit& emit) {
  if (!impl_->enc || impl_->flushed || !pkt) return;
  impl_->decode(pkt, emit);
}

void AudioTranscoder::flush(const Emit& emit) {
  Impl& d = *impl_;
  if (!d.enc || d.flushed) return;
  d.flushed = true;
  d.decode(nullptr, emit);
  if (d.swr) d.resampleIntoFifo(nullptr);
  d.drainFifo(true, emit);
  d.encode(nullptr, emit);
}

}  // namespace vss::transcode
