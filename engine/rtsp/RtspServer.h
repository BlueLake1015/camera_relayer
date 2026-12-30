#pragma once
// Native RTSP server (RFC 2326) for playback:
//   rtsp://host:8554/<app>/<stream>[?token=...]
// Transports: RTP/AVP/TCP interleaved and RTP/AVP UDP unicast. RTP packetization
// and SDP generation use FFmpeg's "rtp" muxer through media::ByteMuxer.
#include <memory>

#include "core/Config.h"
#include "core/Json.h"
#include "hub/StreamHub.h"
#include "net/Socket.h"

namespace vss::rtsp {

class RtspServer {
 public:
  // With `tls` this is an RTSPS server: authorization requests carry the protocol "rtsps" and
  // media is only sent interleaved in the encrypted connection, never over plain UDP.
  RtspServer(Config cfg, hub::StreamHub& hub, std::shared_ptr<net::TlsContext> tls = nullptr);
  ~RtspServer();
  bool start();  // config: /rtsp/{enabled,bind,port,rtp_port_min,rtp_port_max,session_timeout_s}
  void stop();
  int updateKeys();                     // new TLS traffic keys on every connection
  void kick(const std::string& stream);  // disconnects its players
  json stats() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace vss::rtsp
