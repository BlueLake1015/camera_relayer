#pragma once
// RTP / SRTP over UDP, in both directions.
#include <atomic>
#include <mutex>
#include <thread>

#include "hub/Sink.h"
#include "media/ByteMuxer.h"
#include "media/ByteQueue.h"
#include "net/Socket.h"
#include "security/KeyRing.h"
#include "security/Srtp.h"

namespace relay {

// Description of the RTP streams of `info`: payload types 96 and 97, first video and first audio.
// `address` and `port` are the receiver's (audio uses port + 2). `master` adds SRTP keys.
std::string rtpSdp(const vss::media::StreamInfo& info, const std::string& title, const std::string& address, int port,
                   const std::string& master = {});

// Sends one stream to a UDP address. With keys the packets are SRTP, and a new key epoch takes
// effect with the next packet: sequence numbers and timestamps go on, the SSRC changes.
class RtpSender {
 public:
  RtpSender(std::string host, int port, std::shared_ptr<KeyRing> keys);
  bool open(const vss::media::StreamInfo& info, std::string* err);
  bool write(const vss::media::Packet& pkt);
  void close();
  uint64_t bytes() const { return bytes_; }

 private:
  void send(size_t track, uint32_t ssrc, const uint8_t* data, size_t size);

  const std::string host_;
  const int port_;
  const std::shared_ptr<KeyRing> keys_;
  std::string address_;
  vss::net::UdpSocket socket_;
  std::vector<std::unique_ptr<vss::media::ByteMuxer>> muxers_;
  KeyEpochPtr epoch_;
  std::unique_ptr<SrtpSender> srtp_;
  uint32_t ssrcMask_ = 0;
  uint64_t bytes_ = 0;
};

// Receives SRTP on `port` (video) and `port + 2` (audio), RTCP on the ports in between.
class SrtpListener {
 public:
  SrtpListener(std::string bind, int port, std::shared_ptr<vss::media::PacketQueue> out);
  ~SrtpListener();
  bool start();
  // `plain`: the sender does not encrypt.
  void setKeys(const std::vector<std::string>& masters, bool plain = false);
  uint64_t refused() const;
  json status() const;

 private:
  void run();
  const std::string bind_;
  const int port_;
  const std::shared_ptr<vss::media::PacketQueue> out_;
  vss::net::UdpSocket sockets_[4];
  mutable std::mutex mu_;
  SrtpReceiver srtp_;
  bool plain_ = false;
  std::atomic<bool> stop_{false};
  std::thread thread_;
};

}  // namespace relay
