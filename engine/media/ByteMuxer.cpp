#include "media/ByteMuxer.h"

#include "core/Log.h"

namespace vss::media {

ByteMuxer::~ByteMuxer() { close(false); }

int ByteMuxer::writeCb(void* opaque, const uint8_t* buf, int size) {
  auto* self = static_cast<ByteMuxer*>(opaque);
  if (self->fn_ && size > 0) self->fn_(buf, static_cast<size_t>(size));
  return size;
}

bool ByteMuxer::open(const StreamInfo& info, const Options& opt, WriteFn fn) {
  close(false);
  fn_ = std::move(fn);
  error_.clear();
  int ret = avformat_alloc_output_context2(&ctx_, nullptr, opt.format.c_str(), nullptr);
  if (ret < 0 || !ctx_) {
    error_ = "unknown muxer '" + opt.format + "': " + averr(ret);
    ctx_ = nullptr;
    return false;
  }
  map_.assign(info.tracks.size(), -1);
  for (auto& t : info.tracks) {
    bool want = opt.tracks.empty()
                    ? (t.isVideo() || t.isAudio())
                    : std::find(opt.tracks.begin(), opt.tracks.end(), t.index) != opt.tracks.end();
    if (!want) continue;
    AVStream* st = avformat_new_stream(ctx_, nullptr);
    avcodec_parameters_copy(st->codecpar, t.par.get());
    st->codecpar->codec_tag = 0;
    st->time_base = t.timeBase;
    st->id = t.index;
    if (t.frameRate.num) st->avg_frame_rate = t.frameRate;
    map_[t.index] = st->index;
  }
  if (ctx_->nb_streams == 0) {
    error_ = "no tracks to mux";
    close(false);
    return false;
  }
  auto* buffer = static_cast<uint8_t*>(av_malloc(opt.bufferSize));
  avio_ = avio_alloc_context(buffer, opt.bufferSize, 1, this, nullptr, &ByteMuxer::writeCb, nullptr);
  if (opt.maxPacketSize > 0) avio_->max_packet_size = opt.maxPacketSize;
  ctx_->pb = avio_;
  ctx_->flags |= AVFMT_FLAG_CUSTOM_IO | AVFMT_FLAG_FLUSH_PACKETS;
  if (info.metadata.contains("title"))
    av_dict_set(&ctx_->metadata, "title", info.metadata["title"].get<std::string>().c_str(), 0);

  Dict d(opt.muxOptions);
  if (opt.format == "flv") d.setIfMissing("flvflags", "no_duration_filesize");
  if (opt.format == "mp4" || opt.format == "mov")
    d.setIfMissing("movflags", "frag_keyframe+empty_moov+default_base_moof");
  ret = avformat_write_header(ctx_, d.ptr());
  if (ret < 0) {
    error_ = "write_header(" + opt.format + ") failed: " + averr(ret);
    close(false);
    return false;
  }
  headerWritten_ = true;
  lastDts_.assign(ctx_->nb_streams, AV_NOPTS_VALUE);
  avio_flush(avio_);
  return true;
}

int ByteMuxer::outputIndex(int track) const {
  return track >= 0 && track < static_cast<int>(map_.size()) ? map_[track] : -1;
}

bool ByteMuxer::write(const Packet& pkt) {
  if (!ctx_ || !headerWritten_) return false;
  int out = outputIndex(pkt.track());
  if (out < 0) return true;
  AVStream* st = ctx_->streams[out];
  AVPacket* p = pkt.cloneRescaled(st->time_base, out);
  if (p->dts == AV_NOPTS_VALUE) p->dts = p->pts;
  // Keep DTS strictly increasing per stream (publishers can glitch on reconnect).
  int64_t& last = lastDts_[out];
  if (last != AV_NOPTS_VALUE && p->dts != AV_NOPTS_VALUE && p->dts <= last) {
    int64_t shift = last + 1 - p->dts;
    p->dts += shift;
    if (p->pts != AV_NOPTS_VALUE) p->pts += shift;
  }
  if (p->dts != AV_NOPTS_VALUE) last = p->dts;
  if (p->duration < 0) p->duration = 0;
  int ret = av_write_frame(ctx_, p);
  av_packet_free(&p);
  if (ret < 0) {
    error_ = "write_frame failed: " + averr(ret);
    return false;
  }
  return true;
}

bool ByteMuxer::flush() {
  if (!ctx_ || !headerWritten_) return false;
  const int ret = av_write_frame(ctx_, nullptr);
  avio_flush(avio_);
  if (ret < 0) error_ = "flush failed: " + averr(ret);
  return ret >= 0;
}

void ByteMuxer::close(bool writeTrailer) {
  if (ctx_) {
    if (headerWritten_ && writeTrailer) av_write_trailer(ctx_);
    if (avio_) avio_flush(avio_);
    avformat_free_context(ctx_);
    ctx_ = nullptr;
  }
  if (avio_) {
    av_freep(&avio_->buffer);
    avio_context_free(&avio_);
  }
  headerWritten_ = false;
}

int64_t ByteMuxer::rtpSsrcOption(uint32_t ssrc) {
  static const bool unsignedOpt = [] {
    const AVOutputFormat* rtp = av_guess_format("rtp", nullptr, nullptr);
    if (!rtp || !rtp->priv_class) return false;
    const AVOption* o = av_opt_find(const_cast<AVClass**>(&rtp->priv_class), "ssrc", nullptr, 0,
                                    AV_OPT_SEARCH_FAKE_OBJ);
    return o && o->max > static_cast<double>(INT32_MAX);
  }();
  return unsignedOpt ? static_cast<int64_t>(ssrc) : static_cast<int64_t>(static_cast<int32_t>(ssrc));
}

std::string ByteMuxer::sdp(const std::vector<ByteMuxer*>& muxers) {
  std::vector<AVFormatContext*> ctxs;
  for (auto* m : muxers)
    if (m && m->ctx_) ctxs.push_back(m->ctx_);
  if (ctxs.empty()) return {};
  std::string buf(16384, '\0');
  if (av_sdp_create(ctxs.data(), static_cast<int>(ctxs.size()), buf.data(),
                    static_cast<int>(buf.size())) < 0)
    return {};
  buf.resize(strlen(buf.c_str()));
  return buf;
}

}  // namespace vss::media
