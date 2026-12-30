#include "relay/PushOutput.h"

#include <algorithm>

namespace relay {

using namespace vss::media;

bool PushConfig::secure(const std::string& url, const std::string& passphrase) {
  const auto u = util::Url::parse(url);
  if (!u) return false;
  return u->scheme == "rtmps" || u->scheme == "rtsps" || u->scheme == "rtp" || u->scheme == "whips" || (u->scheme == "srt" && passphrase.size() >= 10);
}

PushOutput::PushOutput(std::string camera, PushConfig config, std::shared_ptr<KeyRing> keys, int rotateSeconds)
    : AsyncSink("push:" + camera, 3000),
      camera_(std::move(camera)),
      config_(std::move(config)),
      rotateS_(rotateSeconds),
      rtp_(util::Url::parse(config_.url)->host, util::Url::parse(config_.url)->port, keys),
      isRtp_(util::Url::parse(config_.url)->scheme == "rtp") {
  if (config_.url.rfind("whip", 0) == 0) whip_ = std::make_unique<webrtc::WhipSender>(config_.url, config_.verifyTls);
}

PushOutput::~PushOutput() {
  quit_ = true;
  stopWorker();
  close(false);
}

int PushOutput::interrupted(void* o) {
  auto* self = static_cast<PushOutput*>(o);
  return self->quit_ || (self->deadline_ && util::steadyMs() > self->deadline_);
}

json PushOutput::status() const {
  std::lock_guard lock(mu_);
  json j = {{"id", config_.id}, {"state", state_}, {"bytes", bytes_}, {"reconnects", reconnects_}, {"dropped", droppedPackets()}, {"since", since_}};
  const auto u = util::Url::parse(config_.url);
  j["target"] = u->scheme + "://" + u->host + (u->port ? ":" + std::to_string(u->port) : "");
  if (!error_.empty()) j["error"] = error_;
  return j;
}

bool PushOutput::open() {
  std::string error;
  const auto u = *util::Url::parse(config_.url);
  if (isRtp_) {
    open_ = rtp_.open(*info_, &error);
  } else if (whip_) {
    open_ = whip_->open(*info_, [this] { return quit_.load(); }, &error);
  } else {
    const std::string format = u.scheme.rfind("rtmp", 0) == 0 ? "flv" : u.scheme.rfind("rtsp", 0) == 0 ? "rtsp" : "mpegts";
    json options = json::object();
    if (!config_.verifyTls) options["tls_verify"] = 0;
    if (format == "flv") options["flvflags"] = "no_duration_filesize";
    if (format == "rtsp") options["rtsp_transport"] = "tcp";
    if (u.scheme == "srt") {
      options["mode"] = "caller";
      options["pkt_size"] = 1316;
      if (!config_.streamId.empty()) options["streamid"] = config_.streamId;
      if (!config_.passphrase.empty()) {
        options["passphrase"] = config_.passphrase;
        options["pbkeylen"] = 32;
        // libsrt counts packets; assume 4 Mbit/s to renew the stream key about once per rotation.
        if (rotateS_ > 0) {
          const int packets = static_cast<int>(std::min<int64_t>(rotateS_ * int64_t{380}, 1 << 24));
          options["kmrefreshrate"] = packets;
          options["kmpreannounce"] = std::clamp(packets / 4, 1, 4096);
        }
      }
    }
    Dict dict(options);
    int rc = avformat_alloc_output_context2(&ctx_, nullptr, format.c_str(), config_.url.c_str());
    if (rc >= 0) {
      ctx_->interrupt_callback = {&PushOutput::interrupted, this};
      map_.assign(info_->tracks.size(), -1);
      for (int t : {info_->firstVideo(), info_->firstAudio()}) {
        if (t < 0) continue;
        AVStream* st = avformat_new_stream(ctx_, nullptr);
        avcodec_parameters_copy(st->codecpar, info_->tracks[t].par.get());
        st->codecpar->codec_tag = 0;
        st->time_base = info_->tracks[t].timeBase;
        st->avg_frame_rate = info_->tracks[t].frameRate;
        map_[t] = st->index;
      }
      lastDts_.assign(ctx_->nb_streams, AV_NOPTS_VALUE);
      deadline_ = util::steadyMs() + 10000;
      if (!(ctx_->oformat->flags & AVFMT_NOFILE)) rc = avio_open2(&ctx_->pb, config_.url.c_str(), AVIO_FLAG_WRITE, &ctx_->interrupt_callback, dict.ptr());
      if (rc >= 0) rc = avformat_write_header(ctx_, dict.ptr());
      deadline_ = 0;
    }
    open_ = rc >= 0;
    if (rc < 0) {
      error = averr(rc);
      if (ctx_) {
        if (!(ctx_->oformat->flags & AVFMT_NOFILE)) avio_closep(&ctx_->pb);
        avformat_free_context(ctx_);
        ctx_ = nullptr;
      }
    }
  }
  if (!open_) {
    fail("cannot connect: " + error);
    return false;
  }
  LOGI("push", "[{}] sending to {}", camera_, u.host);
  retries_ = 0;
  std::lock_guard lock(mu_);
  state_ = "running";
  error_.clear();
  since_ = util::nowMs();
  return true;
}

void PushOutput::close(bool trailer) {
  rtp_.close();
  if (whip_) whip_->close();
  if (ctx_) {
    deadline_ = util::steadyMs() + 2000;
    if (open_ && trailer) av_write_trailer(ctx_);
    if (!(ctx_->oformat->flags & AVFMT_NOFILE)) avio_closep(&ctx_->pb);
    avformat_free_context(ctx_);
    ctx_ = nullptr;
    deadline_ = 0;
  }
  open_ = false;
  waitKey_ = true;
}

void PushOutput::fail(const std::string& error) {
  close(false);
  const int delay = std::min(30, 1 << std::min(++retries_, 5));
  retryAt_ = util::steadyMs() + delay * 1000;
  if (quit_) return;
  std::lock_guard lock(mu_);
  if (error != error_) LOGW("push", "[{}] {}: {}", camera_, config_.id, error);
  error_ = error;
  state_ = "retrying";
  ++reconnects_;
}

void PushOutput::handleStart(const StreamInfoPtr& info) {
  if (open_ && info_ && info_->compatibleWith(*info)) return;
  close(true);
  info_ = info;
  retryAt_ = 0;
}

void PushOutput::handleEnd() {
  close(true);
  info_.reset();
  std::lock_guard lock(mu_);
  state_ = "waiting";
}

void PushOutput::handlePacket(const PacketPtr& pkt) {
  if (!info_) return;
  const bool startsHere = info_->hasVideo() ? pkt->isVideo() && pkt->isKey() : true;
  if (waitKey_ && !startsHere) return;
  if (!open_) {
    if (util::steadyMs() < retryAt_ || !open()) return;
    originUs_ = pkt->dtsUs();
  }
  waitKey_ = false;
  if (isRtp_) {
    if (!rtp_.write(*pkt)) LOGD("push", "[{}] RTP packet not sent", camera_);
    std::lock_guard lock(mu_);
    bytes_ = rtp_.bytes();
    return;
  }
  if (whip_) {
    std::string error;
    if (!whip_->write(pkt, &error)) return fail("connection lost: " + error);
    std::lock_guard lock(mu_);
    bytes_ = whip_->bytes();
    return;
  }
  const int out = map_[pkt->track()];
  if (out < 0) return;
  AVStream* st = ctx_->streams[out];
  AVPacket* p = pkt->cloneRescaled(st->time_base, out);
  const int64_t origin = av_rescale_q(originUs_, AVRational{1, 1000000}, st->time_base);
  p->dts -= origin;
  p->pts -= origin;
  if (p->dts < 0 || (lastDts_[out] != AV_NOPTS_VALUE && p->dts <= lastDts_[out])) {
    const int64_t shift = (lastDts_[out] == AV_NOPTS_VALUE ? 0 : lastDts_[out] + 1) - p->dts;
    p->dts += shift;
    p->pts += shift;
  }
  lastDts_[out] = p->dts;
  const auto size = static_cast<uint64_t>(p->size);
  deadline_ = util::steadyMs() + 10000;
  const int rc = av_write_frame(ctx_, p);
  deadline_ = 0;
  av_packet_free(&p);
  if (rc < 0) return fail("connection lost: " + averr(rc));
  std::lock_guard lock(mu_);
  bytes_ += size;
}

}  // namespace relay
