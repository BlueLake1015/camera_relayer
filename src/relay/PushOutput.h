#pragma once
// Sends a camera to another server: RTMP(S), RTSP(S), SRT, WebRTC (WHIP) or (S)RTP. Reconnects by itself and
// starts at a keyframe.
#include <atomic>
#include <mutex>

#include "hub/Sink.h"
#include "media/Ffmpeg.h"
#include "relay/Rtp.h"
#include "webrtc/Client.h"

namespace relay {

struct PushConfig {
  std::string id, url;
  std::string passphrase;  // srt
  std::string streamId;    // srt
  bool verifyTls = true;
  static bool secure(const std::string& url, const std::string& passphrase);  // rtp counts: it becomes SRTP
};

class PushOutput : public vss::hub::AsyncSink {
 public:
  // `keys`: encrypts RTP. The other protocols use TLS or the passphrase.
  PushOutput(std::string camera, PushConfig config, std::shared_ptr<KeyRing> keys, int rotateSeconds);
  ~PushOutput() override;
  json status() const;

 protected:
  void handleStart(const vss::media::StreamInfoPtr& info) override;
  void handlePacket(const vss::media::PacketPtr& pkt) override;
  void handleEnd() override;

 private:
  bool open();
  void close(bool trailer);
  void fail(const std::string& error);
  static int interrupted(void* self);

  const std::string camera_;
  const PushConfig config_;
  const int rotateS_;
  RtpSender rtp_;
  const bool isRtp_;
  std::unique_ptr<webrtc::WhipSender> whip_;  // null: not WebRTC
  vss::media::StreamInfoPtr info_;
  AVFormatContext* ctx_ = nullptr;
  std::vector<int> map_;
  std::vector<int64_t> lastDts_;
  int64_t originUs_ = 0;
  bool open_ = false, waitKey_ = true;
  int64_t retryAt_ = 0;
  int retries_ = 0;
  std::atomic<int64_t> deadline_{0};
  std::atomic<bool> quit_{false};

  mutable std::mutex mu_;
  std::string state_ = "waiting", error_;
  uint64_t bytes_ = 0, reconnects_ = 0;
  int64_t since_ = 0;
};

}  // namespace relay
