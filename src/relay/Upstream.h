#pragma once
// Input from another camera relayer, or from any DASH server. The key service of that relay ("/api/pull/<camera>") tells
// where the stream is and which keys are current and next, so its rotations are followed here
// without interruption, whichever protocol is used in between.
#include <atomic>
#include <mutex>
#include <thread>

#include "hub/StreamHub.h"
#include "ingest/Source.h"
#include "relay/Http.h"
#include "relay/Rtp.h"

namespace relay {

struct UpstreamConfig {
  std::string url;       // https://other-relay:8443
  std::string camera;    // its id there
  std::string token;     // access token issued there
  std::string protocol;  // rtsp, rtmp, srt, hls, dash or rtp; the secure form if the camera is encrypted there
  bool verifyTls = true;
  int rtpPort = 0;       // rtp: our port, to which the other relay pushes
  bool direct = false;   // dash: `url` is the manifest of any server, and there is no key service
};

class Upstream {
 public:
  Upstream(vss::hub::StreamHub& hub, std::string stream, UpstreamConfig config);
  ~Upstream();
  void start();
  void stop();
  json status() const;

 private:
  struct Part {  // a complete little file
    std::string data;
    json options = json::object();
  };
  std::string fetch(json* out);  // error text or ""
  std::string prepare(vss::ingest::SourceConfig& c);
  std::string connection(vss::ingest::SourceConfig& c);
  void useKeys(const json& info);
  void keyLoop();      // rtp: keeps the listener's keys up to date
  void segmentLoop();  // hls, dash
  void hls();          // these run until an error, reported as std::runtime_error
  void dash();
  std::string bytes(const std::string& url);
  // Packets of a file. Tracks that `info` does not have yet are added to it.
  std::vector<vss::media::PacketPtr> demux(const Part& part, const std::string& format, bool video, bool audio, vss::media::StreamInfo& info);
  void announce(const std::shared_ptr<vss::media::StreamInfo>& info);
  void play(std::vector<vss::media::PacketPtr> packets);  // in order of time, at their speed
  bool pause(int ms);  // false when stopping
  void setState(const std::string& state, const std::string& error = {});

  vss::hub::StreamHub& hub_;
  const std::string stream_;
  const UpstreamConfig config_;
  std::atomic<bool> stop_{false};

  std::unique_ptr<vss::ingest::FFmpegSource> source_;
  std::shared_ptr<vss::media::PacketQueue> packets_;
  std::unique_ptr<SrtpListener> listener_;
  std::thread thread_;

  // Segment protocols
  HttpClient media_, service_;
  std::mutex serviceMu_;
  std::shared_ptr<vss::hub::Stream> out_;
  vss::media::StreamInfoPtr info_;
  int64_t anchorUs_ = 0, lastTs_ = AV_NOPTS_VALUE, wrap_ = 0;

  mutable std::mutex mu_;
  std::string state_ = "connecting", error_;
  uint32_t epoch_ = 0;
};

}  // namespace relay
