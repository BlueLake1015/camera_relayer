#pragma once
// The step between a camera and everything that leaves the relay:
//
//   "<name>~in" ─► to H.264 if needed ─► one packing ─► check signatures ─► sign ─► "<name>"
//
// and SecondStage: "<name>" ─► audio to AAC if needed ─► "<name>~web" for RTMP, SRT, HLS and
// DASH, which cannot carry the G.711 audio of many cameras.
#include <mutex>
#include <optional>

#include "hub/StreamHub.h"
#include "media/Nal.h"
#include "media/VideoEncoder.h"
#include "security/MediaSigning.h"
#include "transcode/AudioTranscoder.h"

namespace relay {

struct SecurityPolicy {
  enum class Sign { Off, Relay, Keep };  // Relay: with our key. Keep: pass the source's signatures on.
  enum class Verify { Off, Report, Require };
  Sign sign = Sign::Relay;
  Verify verify = Verify::Report;
  std::string trustedRoots;  // PEM, for signatures of the source
};

class SecureStage : public vss::hub::AsyncSink {
 public:
  SecureStage(std::shared_ptr<vss::hub::Stream> out, SecurityPolicy policy, Signer::KeyFn key, std::string relayName, std::string camera);
  ~SecureStage() override;
  json status() const;

 protected:
  void handleStart(const vss::media::StreamInfoPtr& info) override;
  void handlePacket(const vss::media::PacketPtr& pkt) override;
  void handleEnd() override;

 private:
  void video(const AVPacket& pkt, AVRational tb);
  void emit(const vss::media::PacketPtr& p);
  bool announce();
  void end();

  std::shared_ptr<vss::hub::Stream> out_;
  const SecurityPolicy policy_;
  Signer::KeyFn key_;
  std::string relay_, camera_;

  std::shared_ptr<vss::media::StreamInfo> info_;  // output
  int videoTrack_ = -1, audioTrack_ = -1;
  int codec_ = 0;
  std::unique_ptr<VideoEncoder> encoder_;
  std::optional<nal::Splitter> splitter_;
  std::vector<std::string> sets_;                 // current parameter sets
  std::unique_ptr<Signer> signer_;
  std::unique_ptr<Verifier> verifier_;
  bool started_ = false, needAudioConfig_ = false;
  bool waitKey_ = true;     // input: everything starts with a keyframe
  bool resumeKey_ = false;  // output: goes on with a keyframe after it was blocked
  std::vector<vss::media::PacketPtr> early_;      // until the output can be announced

  mutable std::mutex mu_;
  json status_ = json::object();
  bool blocked_ = false;
};

class AudioStage : public vss::hub::AsyncSink {
 public:
  // For WebRTC, G.711 is passed on and everything else becomes Opus. For the others it is AAC.
  explicit AudioStage(std::shared_ptr<vss::hub::Stream> out, bool webrtc = false);
  ~AudioStage() override;
  bool converting() const { return converting_; }
  bool reordered() const { return reordered_; }  // the video has B-frames

 protected:
  void handleStart(const vss::media::StreamInfoPtr& info) override;
  void handlePacket(const vss::media::PacketPtr& pkt) override;
  void handleEnd() override;

 private:
  bool fits(const AVCodecParameters& par) const;
  std::shared_ptr<vss::hub::Stream> out_;
  const bool webrtc_;
  std::unique_ptr<vss::transcode::AudioTranscoder> encoder_;
  int track_ = -1;
  std::atomic<bool> converting_{false}, reordered_{false};
  int64_t lastPts_ = INT64_MIN;
};

}  // namespace relay
