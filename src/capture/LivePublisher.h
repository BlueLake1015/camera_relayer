#pragma once
// Between a source with uncompressed pictures (a USB camera, a capture card, NDI) and the hub. The
// pictures become H.264 and the sound AAC right here, because the queues behind the hub count
// packets: a second of uncompressed video would fill them with hundreds of megabytes.
#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>

#include "hub/StreamHub.h"
#include "media/VideoEncoder.h"
#include "transcode/AudioTranscoder.h"

namespace relay::capture {

// Brings the time of a device to the clock of this computer, without the uneven way of the data.
class ArrivalClock {
 public:
  int64_t at(int64_t deviceUs, int64_t arrivedUs);

 private:
  int64_t offset_ = 0, least_ = 0, before_ = 0, windowUs_ = 0;  // least difference in this window and the one before
  bool running_ = false;
};

class LivePublisher {
 public:
  LivePublisher(vss::hub::StreamHub& hub, const std::string& stream, const vss::hub::PublisherInfo& who);
  ~LivePublisher();

  // Begins with these tracks, which may be null. H.264 and H.265 are passed on, everything else is
  // converted. "" or what is wrong.
  std::string open(const vss::media::Track* video, const vss::media::Track* audio);
  // Takes the packet, whose data nobody else may change. Any thread. `deviceUs`: time of the device,
  // `arrivedUs`: av_gettime_relative().
  void video(AVPacket* packet, int64_t deviceUs, int64_t arrivedUs) { push(true, packet, deviceUs, arrivedUs, 0); }
  void audio(AVPacket* packet, int64_t deviceUs, int64_t arrivedUs, int64_t samples) { push(false, packet, deviceUs, arrivedUs, samples); }
  void close();
  // {"tracks","converted","dropped"} of the source
  json status() const;

 private:
  struct Item {
    bool video;
    AVPacket* packet;
  };
  void push(bool video, AVPacket* packet, int64_t deviceUs, int64_t arrivedUs, int64_t samples);
  void run();
  void emit(const AVPacket& p, AVRational tb, bool video);

  vss::hub::StreamHub& hub_;
  std::shared_ptr<vss::hub::Stream> out_;
  std::unique_ptr<VideoEncoder> videoEncoder_;
  std::unique_ptr<vss::transcode::AudioTranscoder> audioEncoder_;
  std::shared_ptr<vss::media::StreamInfo> info_;
  int videoTrack_ = -1, audioTrack_ = -1;
  bool started_ = false;

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::deque<Item> queue_;
  size_t pictures_ = 0;
  ArrivalClock clocks_[2];
  int64_t beginUs_ = 0, lastUs_ = 0;
  AVRational inputTb_{1, 48000};  // of the sound
  int64_t nextSample_ = 0;  // sound has no gaps: it is counted
  bool open_ = false;
  json tracks_ = json::array();
  bool converted_ = false;
  uint64_t dropped_ = 0;
  int64_t warnedMs_ = -60000, countedMs_ = 0;
  int recent_ = 0;
  std::thread thread_;
};

}  // namespace relay::capture
