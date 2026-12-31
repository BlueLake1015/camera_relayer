#pragma once
// Native RTSP server (RFC 2326) for playback:
//   rtsp://host:8554/<app>/<stream>[?token=...]
// Transports: RTP/AVP/TCP interleaved and RTP/AVP UDP unicast. RTP packetization
// and SDP generation use FFmpeg's "rtp" muxer through media::ByteMuxer.
// Logins: digest, basic, or a token in the address.
#include <functional>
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
  // Sound from a player to the camera, the "backchannel" of ONVIF Profile T. Returns where the
  // sound goes, G.711 with 8 kHz as AV_CODEC_ID_PCM_ALAW or _MULAW, or nothing if this player may
  // not speak to this camera. The function is destroyed when the player leaves. Before start().
  using Listener = std::function<void(int codecId, const uint8_t* data, size_t size)>;
  void onSpeak(std::function<Listener(const hub::AuthRequest&)> fn);
  // A connection that comes in through HTTP: this side of it, null if the server is off or full.
  std::shared_ptr<net::TcpSocket> tunnel(const std::string& peer, const std::string& cipher);
  int updateKeys();                     // new TLS traffic keys on every connection
  void kick(const std::string& stream);  // disconnects its players
  json stats() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace vss::rtsp
