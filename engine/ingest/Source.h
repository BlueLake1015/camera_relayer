#pragma once
// FFmpegSource — the universal publisher. Demuxes any FFmpeg-readable input and
// publishes it into the hub:
//   * Pull: file (VoD playout, loop), rtsp://, rtmp://, http(s):// (progressive, HLS, DASH),
//           srt://, udp://, rtp:// (RTP/MPEG-TS), .sdp (RTP elementary streams)
//   * Listen (FFmpeg listen mode): rtmp://0.0.0.0:port/app/key?listen=1, srt://:port?mode=listener,
//           rtsp listen (options {"rtsp_flags":"listen"})
//   * Byte-fed: bytes pushed by a protocol server (RTMP publish -> "flv",
//           SRT publish / HTTP push -> "mpegts") through a ByteQueue.
// Timestamps are re-based so they stay continuous across loops and reconnects.
#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "core/Json.h"
#include "hub/StreamHub.h"
#include "media/ByteQueue.h"

namespace vss::ingest {

struct SourceConfig {
  std::string stream;              // hub stream name to publish to
  std::string url;                 // input URL or file path (unused when byte-fed)
  std::string format;              // force input format ("flv", "mpegts", "sdp", ...)
  json options = json::object();   // demuxer / protocol options
  bool loop = false;               // VoD playout: restart at EOF
  int realtime = -1;               // pace by timestamps: -1 auto (files), 0 no, 1 yes
  bool reconnect = true;           // reopen after error / EOF (live inputs)
  int reconnectDelayMs = 3000;
  int maxRetries = -1;             // -1 = unlimited
  int ioTimeoutMs = 10000;         // no-data watchdog
  int idleStopMs = 0;              // >0: stop when no subscriber for this long (on-demand)
  bool audioOnly = false;          // discard video before publishing to the hub
  int programId = 0;              // zero selects the default service, otherwise require an exact program
  bool allTracks = false;          // false: best video + best audio only
  bool takeover = false;           // kick an existing publisher
  std::string protocol = "pull";   // PublisherInfo.protocol
  std::string id;                  // PublisherInfo.id (channel id, connection id)
  std::string remote;              // PublisherInfo.remote (defaults to url)
  // Runs before every (re)connect and may change `url` and `options`: keys and passphrases that
  // rotate are looked up here. Returns an error text to retry later.
  std::function<std::string(SourceConfig&)> prepare;
  // RTP packets received and decrypted elsewhere (SRTP). `sdp` describes them; url is unused.
  std::shared_ptr<media::PacketQueue> datagrams;
  std::string sdp;
};

class FFmpegSource {
 public:
  enum class State { Idle, Connecting, Running, Retrying, Stopped, Failed };

  FFmpegSource(hub::StreamHub& hub, SourceConfig cfg,
               std::shared_ptr<media::ByteQueue> input = nullptr);
  ~FFmpegSource();
  FFmpegSource(const FFmpegSource&) = delete;
  FFmpegSource& operator=(const FFmpegSource&) = delete;

  // Claims the hub stream and starts the worker. False if the name is busy.
  bool start();
  void stop();  // idempotent, joins
  void requestStop();  // async, safe from any thread (also used by kick)

  // Called once from the worker thread when it ends by itself (EOF, retries exhausted, kicked).
  void setOnExit(std::function<void(FFmpegSource*)> fn) { onExit_ = std::move(fn); }

  State state() const { return state_; }
  static const char* stateName(State s);
  std::string lastError() const;
  json status() const;
  const SourceConfig& config() const { return cfg_; }
  std::shared_ptr<hub::Stream> stream() const { return stream_; }

 private:
  void run();
  bool session();  // one open -> read -> close cycle; true if ended by clean EOF
  static int interruptCb(void* opaque);
  static int datagramRead(void* opaque, uint8_t* buf, int size);
  void setError(const std::string& e);

  hub::StreamHub& hub_;
  SourceConfig cfg_;
  std::shared_ptr<media::ByteQueue> input_;
  std::shared_ptr<hub::Stream> stream_;
  std::thread th_;
  std::atomic<bool> stop_{false};
  std::atomic<bool> ownerStop_{false};
  std::atomic<State> state_{State::Idle};
  std::function<void(FFmpegSource*)> onExit_;
  mutable std::mutex mu_;
  std::string error_;
  json inputInfo_;
  std::atomic<int> retries_{0};
  int64_t startedMs_ = 0;
  std::atomic<int64_t> connectedMs_{0};
  std::atomic<int64_t> lastIoMs_{0};
  std::atomic<bool> opening_{false};
  bool isFile_ = false;
  bool isListen_ = false;
  // timestamp continuity
  int64_t pacingOriginUs_ = INT64_MIN;  // monotonic time at output DTS zero
  int64_t maxEndUs_ = INT64_MIN;
  media::StreamInfoPtr lastInfo_;
  std::atomic<uint64_t> packets_{0};
};

}  // namespace vss::ingest
