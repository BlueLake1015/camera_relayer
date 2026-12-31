#include "capture/LivePublisher.h"

#include <algorithm>
#include <cstdlib>

#include "media/Nal.h"

namespace relay::capture {

using namespace vss::media;

static constexpr AVRational kUs{1, 1000000};
static constexpr size_t kPictures = 5;       // that wait for the encoder, before one is left out
static constexpr size_t kPackets = 600;

// ---------------------------------------------------------------- ArrivalClock

// What arrives was always sent before, so the least difference between the clocks is the right one,
// and everything above it was a delay on the way. It is looked for again every few seconds, because
// no two clocks run at the same speed, and approached in steps nobody sees or hears.
int64_t ArrivalClock::at(int64_t device, int64_t arrived) {
  const int64_t now = arrived - device;
  if (!running_ || std::llabs(now - offset_) > 1000000) {
    running_ = true;
    offset_ = least_ = before_ = now;
    windowUs_ = arrived;
  }
  least_ = std::min(least_, now);
  offset_ = std::min(offset_ + std::clamp<int64_t>(std::min(least_, before_) - offset_, -500, 500), now);
  if (arrived - windowUs_ > 5000000) {
    windowUs_ = arrived;
    before_ = std::exchange(least_, now);
  }
  return device + offset_;
}

// ---------------------------------------------------------------- LivePublisher

LivePublisher::LivePublisher(vss::hub::StreamHub& hub, const std::string& stream, const vss::hub::PublisherInfo& who) : hub_(hub), out_(hub.acquire(stream, who, true)) {}

LivePublisher::~LivePublisher() {
  close();
  if (out_) hub_.release(out_);
}

std::string LivePublisher::open(const Track* video, const Track* audio) {
  close();
  if (!out_) return "the stream is in use";
  info_ = std::make_shared<StreamInfo>();
  videoTrack_ = audioTrack_ = -1;
  json tracks = json::array();
  bool converted = false;
  const auto add = [&](const Track& t) {
    info_->tracks.push_back(t);
    info_->tracks.back().index = static_cast<int>(info_->tracks.size()) - 1;
    info_->tracks.back().timeBase = kUs;
    tracks.push_back(info_->tracks.back().toJson());
    return info_->tracks.back().index;
  };
  if (video) {
    videoTrack_ = add(*video);
    if (!nal::supported(video->par->codec_id)) {
      std::string err;
      videoEncoder_ = std::make_unique<VideoEncoder>();
      if (!videoEncoder_->open(info_->tracks.back(), &err)) return "cannot convert the pictures: " + err;
      converted = true;
    }
  }
  if (audio) {
    vss::transcode::AudioSettings s;
    std::string err;
    audioTrack_ = add(*audio);
    info_->tracks.back().timeBase = inputTb_ = {1, audio->par->sample_rate};
    audioEncoder_ = std::make_unique<vss::transcode::AudioTranscoder>();
    if (!audioEncoder_->open(info_->tracks.back(), s, &err)) return "cannot convert the sound: " + err;
    info_->tracks.back().par = audioEncoder_->codecPar();
    info_->tracks.back().timeBase = audioEncoder_->timeBase();
  }
  if (info_->tracks.empty()) return "the source has neither pictures nor sound";
  std::lock_guard lock(mu_);
  clocks_[0] = clocks_[1] = {};
  beginUs_ = lastUs_ = 0;
  nextSample_ = 0;
  tracks_ = std::move(tracks);
  converted_ = converted;
  open_ = true;
  thread_ = std::thread([this] { run(); });
  return "";
}

void LivePublisher::close() {
  {
    std::lock_guard lock(mu_);
    open_ = false;
  }
  cv_.notify_all();
  if (thread_.joinable()) thread_.join();
  for (auto& i : queue_) av_packet_free(&i.packet);
  queue_.clear();
  pictures_ = 0;
  videoEncoder_.reset();
  audioEncoder_.reset();
  if (started_) out_->end();
  started_ = false;
}

json LivePublisher::status() const {
  std::lock_guard lock(mu_);
  return {{"tracks", tracks_}, {"converted", converted_}, {"dropped", dropped_}};
}

void LivePublisher::push(bool video, AVPacket* p, int64_t device, int64_t arrived, int64_t samples) {
  bool warn = false;
  {
    std::lock_guard lock(mu_);
    if (!open_ || queue_.size() >= kPackets) {
      av_packet_free(&p);
      return;
    }
    if (!beginUs_) beginUs_ = arrived;
    const int64_t time = clocks_[video ? 0 : 1].at(device, arrived) - beginUs_;
    if (video) {
      p->pts = lastUs_ = std::max(time, lastUs_ + 1);
    } else {
      const int64_t at = std::max<int64_t>(0, av_rescale_q(time, kUs, inputTb_));
      if (std::llabs(at - nextSample_) > inputTb_.den / 20) nextSample_ = at;  // 50 ms
      p->pts = nextSample_;
      p->duration = samples;
      nextSample_ += samples;
    }
    p->dts = p->pts;
    if (video && converted_ && pictures_ >= kPictures) {
      const auto oldest = std::find_if(queue_.begin(), queue_.end(), [](auto& i) { return i.video; });
      av_packet_free(&oldest->packet);
      queue_.erase(oldest);
      --pictures_;
      ++dropped_;
      // A few at the start mean nothing.
      if (const int64_t now = util::steadyMs(); now - countedMs_ > 10000) countedMs_ = now, recent_ = 0;
      if (++recent_ == 30 && util::steadyMs() - warnedMs_ > 60000) warn = true, warnedMs_ = util::steadyMs();
    }
    queue_.push_back({video, p});
    pictures_ += video;
  }
  cv_.notify_one();
  if (warn) LOGW("capture", "{}: this computer is too slow to convert all pictures, choose a smaller size or fewer pictures per second", out_->name());
}

void LivePublisher::run() {
  util::setThreadName("encode");
  while (true) {
    Item i;
    {
      std::unique_lock lock(mu_);
      cv_.wait(lock, [&] { return !open_ || !queue_.empty(); });
      if (!open_) return;
      i = queue_.front();
      queue_.pop_front();
      pictures_ -= i.video;
    }
    if (i.video) {
      if (videoEncoder_) videoEncoder_->push(i.packet, [&](const AVPacket& p, AVRational t) { emit(p, t, true); });
      else emit(*i.packet, kUs, true);
    } else {
      audioEncoder_->push(i.packet, [&](AVPacket* p, AVRational t) { emit(*p, t, false); });
    }
    av_packet_free(&i.packet);
  }
}

// The stream begins with a keyframe, sound before it is left out.
void LivePublisher::emit(const AVPacket& p, AVRational tb, bool video) {
  if (!started_) {
    if (videoTrack_ >= 0 && !(video && p.flags & AV_PKT_FLAG_KEY)) return;
    if (videoEncoder_) {
      auto& t = info_->tracks[static_cast<size_t>(videoTrack_)];
      t.par = copyCodecPar(videoEncoder_->codecPar().get());
      t.timeBase = tb;
    }
    out_->start(info_);
    started_ = true;
  }
  out_->push(Packet::make(&p, video ? videoTrack_ : audioTrack_, tb, video ? AVMEDIA_TYPE_VIDEO : AVMEDIA_TYPE_AUDIO));
}

}  // namespace relay::capture
