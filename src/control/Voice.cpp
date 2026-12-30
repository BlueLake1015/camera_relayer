#include "control/Voice.h"

#include <algorithm>

namespace relay {

using namespace vss::media;

static constexpr int64_t kSilenceMs = 5000;   // without packets, then the session ends
static constexpr int64_t kStepUs = 20000;     // one packet to the camera
static constexpr size_t kMostLate = 25;       // packets that may wait, half a second

std::string Voice::begin(const std::string& who) {
  std::unique_lock lock(mu_);
  if (stopped_) onvif::bad("The camera is switched off");
  if (speaking_ && !over_) onvif::bad((who_.empty() ? "Somebody" : who_) + " is speaking already");
  close(lock);
  speaking_ = true;
  over_ = false;
  who_ = who;
  since_ = util::nowMs();
  session_ = crypto::randomToken(18);
  packets_.clear();
  lock.unlock();
  std::string err;
  auto output = open_(&err);
  lock.lock();
  if (!output || stopped_ || over_) {
    speaking_ = false;
    if (err.empty()) err = "stopped";
    err[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(err[0])));
    onvif::bad(err);
  }
  output_ = std::move(output);
  thread_ = std::thread([this] { run(); });
  return session_;
}

// Waits for the thread of the last session.
void Voice::close(std::unique_lock<std::mutex>& lock) {
  over_ = true;
  cv_.notify_all();
  if (!thread_.joinable()) return;
  std::thread old = std::move(thread_);
  lock.unlock();
  old.join();
  lock.lock();
}

bool Voice::sound(const std::string& session, int codec, int rate, int channels, const uint8_t* data, size_t size) {
  {
    std::lock_guard lock(mu_);
    if (!speaking_ || over_ || !crypto::constantTimeEquals(session, session_)) return false;
    if (packets_.size() > 200) packets_.pop_front();
    packets_.push_back({codec, rate, channels, std::string(reinterpret_cast<const char*>(data), size)});
  }
  cv_.notify_all();
  return true;
}

void Voice::end(const std::string& session) {
  std::lock_guard lock(mu_);
  if (!crypto::constantTimeEquals(session, session_)) return;
  over_ = true;
  cv_.notify_all();
}

void Voice::stop() {
  std::unique_lock lock(mu_);
  stopped_ = true;
  close(lock);
}

json Voice::status() const {
  std::lock_guard lock(mu_);
  return speaking_ && !over_ ? json{{"who", who_}, {"since", since_}} : json();
}

void Voice::run() {
  util::setThreadName("voice");
  std::unique_ptr<vss::transcode::AudioTranscoder> encoder;
  int codec = 0;
  int64_t samples = 0;
  std::deque<PacketPtr> ready;  // for the camera
  int64_t nextUs = 0, heard = util::steadyMs();
  bool failed = false;

  std::unique_lock lock(mu_);
  while (!failed) {
    const int64_t now = av_gettime_relative();
    if (packets_.empty() && (ready.empty() || nextUs > now)) {
      if (over_ && ready.empty()) break;
      cv_.wait_for(lock, std::chrono::microseconds(ready.empty() ? 200000 : std::max<int64_t>(500, nextUs - now)), [&] { return !packets_.empty() || (over_ && ready.empty()); });
    }
    auto in = std::move(packets_);
    packets_.clear();
    if (stopped_) break;
    lock.unlock();
    for (const auto& p : in) {
      heard = util::steadyMs();
      if (!encoder || p.codec != codec) {
        codec = p.codec;
        samples = 0;
        Track t;
        t.type = AVMEDIA_TYPE_AUDIO;
        t.par = copyCodecPar(nullptr);
        t.par->codec_type = AVMEDIA_TYPE_AUDIO;
        t.par->codec_id = static_cast<AVCodecID>(p.codec);
        t.par->sample_rate = p.rate;
        av_channel_layout_default(&t.par->ch_layout, p.channels);
        t.timeBase = {1, p.rate};
        const auto f = output_->format();
        vss::transcode::AudioSettings s;
        s.encoder = f.encoder;
        s.sampleRate = f.rate;
        s.channels = f.channels;
        s.bitrate = 64000;
        s.frameSamples = f.rate / 50;
        std::string err;
        encoder = std::make_unique<vss::transcode::AudioTranscoder>();
        StreamInfo info;
        failed = !encoder->open(t, s, &err);
        if (!failed) {
          Track out;
          out.type = AVMEDIA_TYPE_AUDIO;
          out.par = encoder->codecPar();
          out.timeBase = encoder->timeBase();
          info.tracks.push_back(out);
          failed = !output_->start(info, &err);
        }
        if (failed) LOGW("voice", "cannot send the sound: {}", err);
      }
      if (failed) break;
      AVPacket* packet = av_packet_alloc();
      if (av_new_packet(packet, static_cast<int>(p.data.size())) == 0) {
        std::copy(p.data.begin(), p.data.end(), packet->data);
        packet->pts = packet->dts = samples;
        // G.711 has one byte per sample; Opus says itself how much it is.
        samples += codec == AV_CODEC_ID_OPUS ? p.rate / 50 : static_cast<int64_t>(p.data.size()) / p.channels;
        encoder->push(packet, [&](AVPacket* a, AVRational tb) { ready.push_back(Packet::make(a, 0, tb, AVMEDIA_TYPE_AUDIO)); });
      }
      av_packet_free(&packet);
    }
    // Evenly, with a small reserve at the beginning. What comes much too late is left out.
    const int64_t t = av_gettime_relative();
    if (!ready.empty() && nextUs < t - 200000) nextUs = t + 60000;
    while (ready.size() > kMostLate) ready.pop_front();
    while (!failed && !ready.empty() && nextUs <= av_gettime_relative()) {
      const auto& p = ready.front();
      const int64_t length = p->av()->duration > 0 ? av_rescale_q(p->av()->duration, p->timeBase(), {1, 1000000}) : kStepUs;
      failed = !output_->write(*p);
      ready.pop_front();
      nextUs += length;
    }
    if (util::steadyMs() - heard > kSilenceMs) failed = true;
    lock.lock();
  }
  over_ = true;
  auto output = std::move(output_);
  lock.unlock();
  output.reset();  // says goodbye to the camera
}

}  // namespace relay
