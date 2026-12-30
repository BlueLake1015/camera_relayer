#pragma once
// Native RTMP server (port 1935):
//   publish  rtmp://host/<app>/<stream>?key=...   (OBS, FFmpeg, hardware encoders)
//   play     rtmp://host/<app>/<stream>?token=... (players / downstream relays)
// Publish data is demuxed by FFmpeg's FLV demuxer (via ingest::FFmpegSource + ByteQueue);
// play data is produced by FFmpeg's FLV muxer (media::ByteMuxer) and re-chunked.
#include <memory>

#include "core/Config.h"
#include "core/Json.h"
#include "hub/StreamHub.h"
#include "net/Socket.h"

namespace vss::rtmp {

class RtmpServer {
 public:
  // With `tls` this is an RTMPS server and authorization requests carry the protocol "rtmps".
  RtmpServer(Config cfg, hub::StreamHub& hub, std::shared_ptr<net::TlsContext> tls = nullptr);
  ~RtmpServer();
  bool start();  // config: /rtmp/{enabled,bind,port,chunk_size,ack_window,timeout_ms}
  void stop();
  int updateKeys();                     // new TLS traffic keys on every connection
  void kick(const std::string& stream);  // disconnects its players
  json stats() const;  // {"enabled","port","connections","publishers","players","sessions":[...]}

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace vss::rtmp
