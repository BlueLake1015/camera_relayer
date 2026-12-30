#include "ingest/Source.h"

#include <algorithm>
#include <chrono>
#include <filesystem>

extern "C" {
#include <libavutil/intreadwrite.h>
}

#include "core/Log.h"
#include "core/Util.h"

namespace vss::ingest {

using namespace vss::media;
static constexpr AVRational kUs{1, 1000000};

FFmpegSource::FFmpegSource(hub::StreamHub& hub, SourceConfig cfg, std::shared_ptr<ByteQueue> input)
    : hub_(hub), cfg_(std::move(cfg)), input_(std::move(input)) {
  if (!input_ && !cfg_.datagrams && !cfg_.prepare) {
    auto u = util::Url::parse(cfg_.url);
    isFile_ = !u || u->scheme == "file";
    std::string q = u ? u->query : "";
    isListen_ = cfg_.options.contains("listen") || q.find("listen=1") != std::string::npos ||
                q.find("mode=listener") != std::string::npos ||
                cfg_.options.value("rtsp_flags", "") == "listen";
  }
  if (cfg_.remote.empty()) cfg_.remote = input_ ? "push" : "pull";
}

FFmpegSource::~FFmpegSource() { stop(); }

const char* FFmpegSource::stateName(State s) {
  switch (s) {
    case State::Idle: return "idle";
    case State::Connecting: return "connecting";
    case State::Running: return "running";
    case State::Retrying: return "retrying";
    case State::Stopped: return "stopped";
    case State::Failed: return "failed";
  }
  return "?";
}

bool FFmpegSource::start() {
  if (th_.joinable()) return true;
  initFFmpeg();
  hub::PublisherInfo who{cfg_.protocol, cfg_.remote, cfg_.id, json::object()};
  stream_ = hub_.acquire(cfg_.stream, who, cfg_.takeover);
  if (!stream_) {
    setError("stream '" + cfg_.stream + "' is already being published");
    state_ = State::Failed;
    return false;
  }
  stream_->setKickHandler([this] { requestStop(); });
  stop_ = false;
  ownerStop_ = false;
  startedMs_ = util::nowMs();
  state_ = State::Connecting;
  th_ = std::thread([this] { run(); });
  return true;
}

void FFmpegSource::requestStop() {
  stop_ = true;
  if (input_) input_->close();
  if (cfg_.datagrams) cfg_.datagrams->wake();
}

void FFmpegSource::stop() {
  ownerStop_ = true;
  requestStop();
  if (th_.joinable()) {
    if (th_.get_id() == std::this_thread::get_id())
      th_.detach();
    else
      th_.join();
  }
}

void FFmpegSource::setError(const std::string& e) {
  std::lock_guard<std::mutex> lk(mu_);
  error_ = e;
}

std::string FFmpegSource::lastError() const {
  std::lock_guard<std::mutex> lk(mu_);
  return error_;
}

json FFmpegSource::status() const {
  std::lock_guard<std::mutex> lk(mu_);
  json j = {{"state", stateName(state_)},
            {"stream", cfg_.stream},
            {"url", input_ ? "push" : "pull"},
            {"retries", retries_.load()},
            {"packets", packets_.load()}};
  if (!error_.empty()) j["error"] = error_;
  if (connectedMs_ && state_ == State::Running) j["uptime_s"] = (util::nowMs() - connectedMs_) / 1000;
  if (!inputInfo_.is_null()) j["input"] = inputInfo_;
  return j;
}

int FFmpegSource::interruptCb(void* opaque) {
  auto* self = static_cast<FFmpegSource*>(opaque);
  if (self->stop_) return 1;
  if (self->isListen_ && self->opening_) return 0;  // waiting for a publisher to connect
  if (self->cfg_.ioTimeoutMs > 0 &&
      util::steadyMs() - self->lastIoMs_ > self->cfg_.ioTimeoutMs + (self->opening_ ? 5000 : 0))
    return 1;
  return 0;
}

static int queueRead(void* opaque, uint8_t* buf, int size) {
  auto* q = static_cast<ByteQueue*>(opaque);
  for (;;) {
    int n = q->read(buf, size, 500);
    if (n > 0) return n;
    if (n < 0) return AVERROR_EOF;
    if (q->closed()) return AVERROR_EOF;
  }
}

struct SdpText {
  const std::string* text;
  size_t at = 0;
};
static int sdpRead(void* opaque, uint8_t* buf, int size) {
  auto* s = static_cast<SdpText*>(opaque);
  const size_t n = std::min<size_t>(static_cast<size_t>(size), s->text->size() - s->at);
  if (!n) return AVERROR_EOF;
  std::copy_n(s->text->data() + s->at, n, reinterpret_cast<char*>(buf));
  s->at += n;
  return static_cast<int>(n);
}

int FFmpegSource::datagramRead(void* opaque, uint8_t* buf, int size) {
  auto* self = static_cast<FFmpegSource*>(opaque);
  for (;;) {
    if (interruptCb(self)) return AVERROR_EXIT;
    if (int n = self->cfg_.datagrams->pop(buf, size, 200); n != 0) return n > 0 ? n : AVERROR_EOF;
  }
}

void FFmpegSource::run() {
  util::setThreadName(("src:" + cfg_.stream).c_str());
  LOGI("ingest", "[{}] source started ({})", cfg_.stream, input_ ? "push" : "pull");
  pacingOriginUs_ = INT64_MIN;
  while (!stop_) {
    bool eof = session();
    if (stop_) break;
    if (eof && cfg_.loop) {
      retries_ = 0;
      continue;
    }
    pacingOriginUs_ = INT64_MIN;
    if (input_ || (!cfg_.reconnect && !cfg_.loop) || (eof && isFile_)) break;
    if (cfg_.maxRetries >= 0 && retries_ >= cfg_.maxRetries) {
      state_ = State::Failed;
      LOGW("ingest", "[{}] giving up after {} retries", cfg_.stream, retries_.load());
      break;
    }
    if (cfg_.idleStopMs > 0) {
      int64_t idle = stream_->idleSinceMs();
      if (idle && util::steadyMs() - idle > cfg_.idleStopMs) break;
    }
    ++retries_;
    state_ = State::Retrying;
    LOGI("ingest", "[{}] reconnecting in {} ms (attempt {})", cfg_.stream, cfg_.reconnectDelayMs,
         retries_.load());
    for (int waited = 0; waited < cfg_.reconnectDelayMs && !stop_; waited += 100)
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  hub_.release(stream_);
  if (state_ != State::Failed) state_ = State::Stopped;
  LOGI("ingest", "[{}] source stopped", cfg_.stream);
  if (onExit_ && !ownerStop_) onExit_(this);
}

bool FFmpegSource::session() {
  state_ = State::Connecting;
  // Packets of an earlier connection. The first one may have some waiting already.
  if (cfg_.datagrams && lastInfo_) cfg_.datagrams->clear();
  if (cfg_.prepare) {
    if (const std::string err = cfg_.prepare(cfg_); !err.empty()) {
      setError(err);
      LOGW("ingest", "[{}] {}", cfg_.stream, err);
      return false;
    }
  }
  AVFormatContext* ic = avformat_alloc_context();
  ic->interrupt_callback = {&FFmpegSource::interruptCb, this};
  AVIOContext* avio = nullptr;
  if (input_) {
    auto* buf = static_cast<uint8_t*>(av_malloc(65536));
    avio = avio_alloc_context(buf, 65536, 0, input_.get(), &queueRead, nullptr, nullptr);
    ic->pb = avio;
    ic->flags |= AVFMT_FLAG_CUSTOM_IO;
  }
  // The SDP demuxer reads its description and then the packets from the same handle.
  SdpText sdp{&cfg_.sdp};
  AVIOContext* sdpIo = nullptr;
  if (cfg_.datagrams) {
    sdpIo = avio_alloc_context(static_cast<uint8_t*>(av_malloc(4096)), 4096, 0, &sdp, &sdpRead, nullptr, nullptr);
    // A handle for both directions, which FFmpeg reads one packet per call. RTCP answers are discarded.
    avio = avio_alloc_context(static_cast<uint8_t*>(av_malloc(65536)), 65536, 1, this, &FFmpegSource::datagramRead,
                              [](void*, const uint8_t*, int n) { return n; }, nullptr);
    ic->pb = sdpIo;
    ic->flags |= AVFMT_FLAG_CUSTOM_IO;
    cfg_.format = "sdp";
    cfg_.options["sdp_flags"] = "custom_io";
  }
  const auto freeIo = [&] {
    for (auto** io : {&avio, &sdpIo})
      if (*io) {
        av_freep(&(*io)->buffer);
        avio_context_free(io);
      }
  };
  const AVInputFormat* fmt = nullptr;
  if (!cfg_.format.empty()) {
    fmt = av_find_input_format(cfg_.format.c_str());
    if (!fmt) LOGW("ingest", "[{}] unknown input format '{}'", cfg_.stream, cfg_.format);
  }
  Dict opts(cfg_.options);
  std::string url = input_ || cfg_.datagrams ? "" : cfg_.url;
  if (!input_ && !cfg_.datagrams) {
    if (url.rfind("rtsp://", 0) == 0 || url.rfind("rtsps://", 0) == 0) {
      opts.setIfMissing("rtsp_transport", "tcp");
      // RTSP listen mode (an encoder pushes ANNOUNCE/RECORD to us). FFmpeg 9 validates URL query
      // options and its default listen_timeout (-1 s) becomes "listen_timeout=-1000" on the TCP
      // layer, which is rejected; wait "forever" instead (largest value that fits after * 1000).
      // Stopping still works through the interrupt callback, and a timeout just retries.
      if (cfg_.options.value("rtsp_flags", "").find("listen") != std::string::npos)
        opts.setIfMissing("listen_timeout", "2147483");
    }
    if (cfg_.format == "sdp" || (url.size() > 4 && url.substr(url.size() - 4) == ".sdp"))
      opts.setIfMissing("protocol_whitelist", "file,http,https,tcp,tls,udp,rtp,crypto,data");
    if (!isFile_ && !isListen_ && url.rfind("http", 0) == 0) {
      opts.setIfMissing("reconnect", "1");
      opts.setIfMissing("reconnect_streamed", "1");
    }
  }
  opts.setIfMissing("analyzeduration", "3000000");
  opts.setIfMissing("probesize", "5000000");
  opts.setIfMissing("fflags", "+genpts");

  if (input_) {
    // Bytes pushed by an encoder are a media container. Playlists, manifests and
    // scripts would make the demuxer open addresses chosen by the sender.
    opts.set("format_whitelist", "flv,live_flv,mpegts,mpeg,mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,ogg,wav,mp3,aac,ac3,eac3,flac,h264,hevc,av1,ivf,obu");
    opts.set("protocol_whitelist", "data");
  }

  lastIoMs_ = util::steadyMs();
  opening_ = true;
  int ret = avformat_open_input(&ic, url.c_str(), fmt, opts.ptr());
  if (ret >= 0) {
    if (cfg_.datagrams) ic->pb = avio;
    lastIoMs_ = util::steadyMs();
    ret = avformat_find_stream_info(ic, nullptr);
  }
  opening_ = false;
  if (ret < 0) {
    if (!stop_) {
      const auto why = averr(ret);
      setError("open failed: " + why);
      LOGW("ingest", "[{}] cannot open {}: {}", cfg_.stream, input_ ? "push input" : "source", why);
    }
    avformat_close_input(&ic);
    freeIo();
    return false;
  }

  // ---- select tracks
  std::vector<int> inToTrack(ic->nb_streams, -1);
  auto info = std::make_shared<StreamInfo>();
  int bestV = av_find_best_stream(ic, AVMEDIA_TYPE_VIDEO, -1, -1, nullptr, 0);
  int bestA = av_find_best_stream(ic, AVMEDIA_TYPE_AUDIO, -1, bestV >= 0 ? bestV : -1, nullptr, 0);
  if (cfg_.programId) {
    // av_find_best_stream may fall back across services. Never substitute another
    // service's audio or video when the requested programme is absent.
    bestV = bestA = -1;
    for (unsigned i = 0; i < ic->nb_programs; ++i) {
      auto* program = ic->programs[i];
      if (program->program_num != cfg_.programId) continue;
      for (unsigned j = 0; j < program->nb_stream_indexes; ++j) {
        const auto n = program->stream_index[j];
        const auto* st = ic->streams[n];
        if (st->codecpar->codec_id == AV_CODEC_ID_NONE || (st->disposition & AV_DISPOSITION_ATTACHED_PIC)) continue;
        if (st->codecpar->codec_type == AVMEDIA_TYPE_VIDEO && bestV < 0) bestV = static_cast<int>(n);
        if (st->codecpar->codec_type == AVMEDIA_TYPE_AUDIO && bestA < 0) bestA = static_cast<int>(n);
      }
      break;
    }
    info->metadata["program_id"] = cfg_.programId;
  }
  for (unsigned i = 0; i < ic->nb_streams; ++i) {
    AVStream* st = ic->streams[i];
    auto t = st->codecpar->codec_type;
    if (t != AVMEDIA_TYPE_AUDIO && (cfg_.audioOnly || t != AVMEDIA_TYPE_VIDEO)) continue;
    if (st->codecpar->codec_id == AV_CODEC_ID_NONE) continue;
    if (st->disposition & AV_DISPOSITION_ATTACHED_PIC) continue;
    if ((cfg_.programId || !cfg_.allTracks) && static_cast<int>(i) != bestV && static_cast<int>(i) != bestA) continue;
    inToTrack[i] = static_cast<int>(info->tracks.size());
    info->tracks.push_back(Track::fromAVStream(st, static_cast<int>(info->tracks.size())));
  }
  // Inspect the existing file index without seeking or delaying live inputs.
  // A sparse video keyframe interval can stall both web packagers at startup.
  if (bestV >= 0 && info->hasVideo()) {
    AVStream* video = ic->streams[bestV];
    const int count = std::min(avformat_index_get_entries_count(video), 4096);
    int64_t first = AV_NOPTS_VALUE;
    for (int i = 0; i < count; ++i) {
      const auto* entry = avformat_index_get_entry(video, i);
      if (!entry || entry->timestamp == AV_NOPTS_VALUE) break;
      if (first == AV_NOPTS_VALUE) {
        if (entry->flags & AVINDEX_KEYFRAME) first = entry->timestamp;
        continue;
      }
      const double gap = av_sat_sub64(entry->timestamp, first) * av_q2d(video->time_base);
      if (gap > 4.0 || (entry->flags & AVINDEX_KEYFRAME)) {
        info->metadata["first_gop_s"] = gap;
        break;
      }
    }
  }
  if (auto* e = av_dict_get(ic->metadata, "title", nullptr, 0)) info->metadata["title"] = e->value;
  if (info->tracks.empty()) {
    setError(cfg_.programId ? "no playable tracks in requested MPEG-TS program" : cfg_.audioOnly ? "input has no audio track" : "input has no audio/video tracks");
    avformat_close_input(&ic);
    freeIo();
    return false;
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    error_.clear();
    inputInfo_ = info->toJson();
    inputInfo_["format"] = ic->iformat ? ic->iformat->name : "";
    if (ic->duration > 0) inputInfo_["duration_s"] = static_cast<double>(ic->duration) / AV_TIME_BASE;
  }
  bool realtime = cfg_.realtime < 0 ? isFile_ : cfg_.realtime == 1;

  // Re-announce only when codecs changed (keeps packagers running across loops).
  bool restart = !lastInfo_ || !stream_->live() || !lastInfo_->compatibleWith(*info);
  if (restart) {
    stream_->start(info);
    lastInfo_ = info;
  }
  state_ = State::Running;
  connectedMs_ = util::nowMs();
  retries_ = 0;
  LOGI("ingest", "[{}] connected: {} ({})", cfg_.stream, ic->iformat ? ic->iformat->name : "?",
       inputInfo_["tracks"].dump());

  // ---- timestamp base for this session
  int64_t baseUs = AV_NOPTS_VALUE;
  if (ic->start_time != AV_NOPTS_VALUE) baseUs = ic->start_time;  // AV_TIME_BASE == us
  int64_t offsetUs = maxEndUs_ == INT64_MIN ? 0 : maxEndUs_ + 1000;
  // Compatible file loops share one output timeline. Resetting the clock on
  // each open accumulates probe time and the overlap between the last audio
  // packet and the next video keyframe's decode timestamp.
  if (restart || !isFile_ || !cfg_.loop) pacingOriginUs_ = INT64_MIN;
  bool firstOutput = true;

  AVPacket* pkt = av_packet_alloc();
  bool eof = false;
  // Start every session on a video keyframe: leading non-key frames (joining a live
  // source mid-GOP, RTSP before RTCP sync) are undecodable for every consumer, and
  // audio before the first keyframe is dropped too so A/V start together.
  bool gotKey = !info->hasVideo();
  std::vector<DecodeClock> clocks(info->tracks.size());
  bool baseChecked = false;
  uint64_t skipped = 0;
  while (!stop_) {
    lastIoMs_ = util::steadyMs();
    ret = av_read_frame(ic, pkt);
    // An interrupted RTP read may return a partially assembled access unit.
    if (stop_) break;
    if (ret >= 0 && (pkt->flags & AV_PKT_FLAG_CORRUPT)) {
      av_packet_unref(pkt);
      continue;
    }
    if (ret < 0) {
      if (ret == AVERROR_EOF || (ic->pb && avio_feof(ic->pb))) {
        eof = true;
        LOGI("ingest", "[{}] end of input", cfg_.stream);
      } else if (!stop_) {
        setError("read error: " + averr(ret));
        LOGW("ingest", "[{}] read error: {}", cfg_.stream, averr(ret));
      }
      break;
    }
    int track = pkt->stream_index < static_cast<int>(inToTrack.size()) ? inToTrack[pkt->stream_index] : -1;
    if (track < 0 || (pkt->dts == AV_NOPTS_VALUE && pkt->pts == AV_NOPTS_VALUE)) {
      av_packet_unref(pkt);
      continue;
    }
    const Track& tr = info->tracks[track];
    if (!baseChecked) {
      baseChecked = true;
      // Live HLS (FFmpeg 9): start_time describes the start of the playlist window while reading
      // begins near the live edge, seconds later. Basing on it would put a gap of that size into
      // the channel timeline at every (re)connect, so base on the first packet read instead.
      const int64_t ts = pkt->dts != AV_NOPTS_VALUE ? pkt->dts : pkt->pts;
      const int64_t firstUs = av_rescale_q(ts, tr.timeBase, kUs);
      if (baseUs != AV_NOPTS_VALUE && firstUs - baseUs > 1000000) {
        LOGD("ingest", "[{}] first packet {} ms after start_time: rebasing on it", cfg_.stream,
             (firstUs - baseUs) / 1000);
        baseUs = firstUs;
      }
    }
    if (!gotKey) {
      if (tr.isVideo() && (pkt->flags & AV_PKT_FLAG_KEY)) {
        gotKey = true;
        if (skipped) LOGD("ingest", "[{}] skipped {} packets before the first keyframe", cfg_.stream, skipped);
      } else {
        ++skipped;
        av_packet_unref(pkt);
        continue;
      }
    }
    if (cfg_.loop && tr.isAudio() && tr.par->codec_id == AV_CODEC_ID_AAC && tr.par->sample_rate > 0) {
      // RTP carries whole AAC access units, not MP4 edit lists. Replaying a
      // fully trimmed priming packet would overlap the preceding loop's tail.
      const int samples = av_get_audio_frame_duration2(tr.par.get(), pkt->size);
      if (samples > 0) {
        size_t size = 0;
        const auto* skip = av_packet_get_side_data(pkt, AV_PKT_DATA_SKIP_SAMPLES, &size);
        if (skip && size >= 4 && AV_RL32(skip) >= static_cast<unsigned>(samples)) {
          av_packet_unref(pkt);
          continue;
        }
        // The last MP4 packet may advertise a shortened duration. Advance
        // the next loop past all samples an RTP receiver will decode.
        const auto full = av_rescale_q(samples, AVRational{1, tr.par->sample_rate}, tr.timeBase);
        pkt->duration = std::max(pkt->duration, full);
      }
    }
    clocks[track].repair(*pkt, *tr.par);
    if (pkt->dts == AV_NOPTS_VALUE) pkt->dts = pkt->pts;
    if (pkt->pts == AV_NOPTS_VALUE) pkt->pts = pkt->dts;
    if (baseUs == AV_NOPTS_VALUE) baseUs = av_rescale_q(pkt->dts, tr.timeBase, kUs);
    int64_t shift = av_rescale_q(offsetUs - baseUs, kUs, tr.timeBase);
    pkt->dts += shift;
    pkt->pts += shift;
    int64_t dtsUs = av_rescale_q(pkt->dts, tr.timeBase, kUs);
    // A reordered stream's final presentation can outlast its decode clock.
    // Include that tail before offsetting the next loop.
    int64_t endUs = av_sat_add64(std::max(dtsUs, av_rescale_q(pkt->pts, tr.timeBase, kUs)),
                                 pkt->duration > 0 ? av_rescale_q(pkt->duration, tr.timeBase, kUs) : 0);
    maxEndUs_ = std::max(maxEndUs_, endUs);

    if (realtime) {
      if (firstOutput) {
        firstOutput = false;
        const int64_t origin = av_sat_sub64(av_gettime_relative(), dtsUs);
        // After a prolonged reopen stall, avoid bursting the entire backlog.
        if (pacingOriginUs_ == INT64_MIN || av_sat_sub64(origin, pacingOriginUs_) > 1000000)
          pacingOriginUs_ = origin;
      }
      const int64_t due = av_sat_add64(pacingOriginUs_, dtsUs);
      while (!stop_) {
        int64_t wait = av_sat_sub64(due, av_gettime_relative());
        if (wait <= 0) break;
        av_usleep(static_cast<unsigned>(std::min<int64_t>(wait, 100000)));
      }
    }
    auto p = Packet::make(pkt, track, tr.timeBase, tr.type);
    av_packet_unref(pkt);
    stream_->push(p);
    ++packets_;

    if (cfg_.idleStopMs > 0 && (packets_ & 63) == 0) {
      int64_t idle = stream_->idleSinceMs();
      if (idle && util::steadyMs() - idle > cfg_.idleStopMs) {
        LOGI("ingest", "[{}] no subscribers for {} ms, stopping on-demand source", cfg_.stream,
             cfg_.idleStopMs);
        stop_ = true;
      }
    }
  }
  av_packet_free(&pkt);
  avformat_close_input(&ic);
  freeIo();
  // A looping file keeps the stream "live"; everything else signals end-of-stream.
  if (!(eof && cfg_.loop && !stop_)) stream_->end();
  return eof;
}

}  // namespace vss::ingest
