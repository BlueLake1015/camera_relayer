#pragma once
// One RTMP connection (runs on its own thread from net::TcpServer).
#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "core/Json.h"
#include "hub/StreamHub.h"
#include "ingest/Source.h"
#include "media/ByteQueue.h"
#include "net/Socket.h"
#include "rtmp/Amf0.h"
#include "rtmp/RtmpProtocol.h"

namespace vss::rtmp {

class PlaySink;

struct ServerShared {
  hub::StreamHub& hub;
  uint32_t chunkSize = 4096;
  uint32_t ackWindow = 5000000;
  int timeoutMs = 30000;
  int analyzeMs = 1000;  // FFmpeg analyzeduration for published streams
  std::string protocol = "rtmp";  // or "rtmps"
};

class Session : public std::enable_shared_from_this<Session> {
 public:
  Session(ServerShared& srv, std::shared_ptr<net::TcpSocket> sock, uint64_t id);
  ~Session();

  void run();      // blocks until the connection ends
  json info() const;
  std::string mode() const;
  std::string streamName() const;
  uint64_t id() const { return id_; }

  // ---- called from PlaySink worker threads
  bool sendMedia(uint32_t streamId, uint8_t type, uint32_t ts, const uint8_t* data, size_t len);
  void sendStatus(uint32_t streamId, const char* level, const std::string& code,
                  const std::string& desc);
  void sendUserControl(uint16_t event, uint32_t value);
  bool closing() const { return closing_; }
  void kick();  // close the connection from any thread

 private:
  struct PublishCtx {
    std::string name;
    std::shared_ptr<media::ByteQueue> queue;
    std::unique_ptr<ingest::FFmpegSource> src;
    bool headerWritten = false;
  };
  struct PlayCtx {
    std::string name;
    std::shared_ptr<PlaySink> sink;
  };

  bool handshake();
  bool readExact(uint8_t* out, size_t len);
  void handleMessage(Message& m);
  void handleCommand(const Message& m);
  void handleUserControl(const Message& m);
  void handlePublishData(const Message& m);
  bool writeFlvTag(PublishCtx& ctx, uint8_t type, uint32_t ts, const uint8_t* data, size_t len,
                   bool metadata);

  void onConnect(double txn, const amf::Value& cmdObj);
  void onPublish(uint32_t streamId, double txn, std::string name);
  void onPlay(uint32_t streamId, double txn, std::string name);
  void stopStream(uint32_t streamId);
  void cleanup();

  // outgoing
  void sendMessage(uint32_t csid, uint8_t type, uint32_t ts, uint32_t streamId, const std::string& payload);
  void sendCommand(uint32_t streamId, const std::vector<amf::Value>& values);
  void sendResult(double txn, const amf::Value& info);
  void sendControl(uint8_t type, uint32_t value);

  std::string resolveName(const std::string& raw, std::map<std::string, std::string>& params) const;

  ServerShared& srv_;
  std::shared_ptr<net::TcpSocket> sock_;
  uint64_t id_;
  int64_t sinceMs_;
  std::atomic<bool> closing_{false};

  // input
  ChunkReader reader_;
  uint8_t rbuf_[64 * 1024];
  size_t rpos_ = 0, rlen_ = 0;
  uint64_t bytesIn_ = 0, lastAck_ = 0;
  uint32_t peerWindow_ = 2500000;
  int64_t lastRecvMs_ = 0, acceptedMs_ = 0;
  bool started_ = false;  // has published or played at least once

  // output
  std::mutex outMu_;
  ChunkWriter writer_;
  std::string obuf_;

  // state
  bool connected_ = false;
  std::string app_, tcUrl_;
  std::map<std::string, std::string> connectParams_;
  double objectEncoding_ = 0;
  uint32_t nextStreamId_ = 1;
  std::map<uint32_t, PublishCtx> publishers_;
  std::map<uint32_t, PlayCtx> players_;
  std::mutex qMu_;  // queues_ may be closed from other threads (kick)
  std::vector<std::weak_ptr<media::ByteQueue>> queues_;
  mutable std::mutex infoMu_;
  std::string mode_ = "idle", streamName_;
};

}  // namespace vss::rtmp
