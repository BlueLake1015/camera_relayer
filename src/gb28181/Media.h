#pragma once
// Video of GB/T 28181: an MPEG program stream in RTP, over UDP or TCP (RFC 4571).
#include <atomic>
#include <mutex>
#include <set>
#include <thread>

#include "hub/Sink.h"
#include "media/ByteQueue.h"
#include "net/Socket.h"
#include "transcode/AudioTranscoder.h"

namespace relay::gb {

enum class Way { Udp, Listen, Connect };  // Listen: the other side opens the TCP connection

// The part of a session description that matters here.
struct Session {
  std::string address, protocol, setup, ssrc, name;  // ssrc: 10 digits. name: Play, Playback, Talk
  bool audio = false;
  int port = 0, payload = 96;
  std::string codec = "PS";  // of the payload
  static std::optional<Session> parse(const std::string& sdp, bool wantAudio);
  bool tcp() const { return protocol.find("TCP") != protocol.npos; }
};

class PortPool {
 public:
  PortPool(int first, int count) : first_(first), count_(count) {}
  int take(const std::function<bool(int)>& open);  // the first one for which this is true, 0 if there is none
  void give(int port);

 private:
  const int first_, count_;
  std::mutex mu_;
  std::set<int> used_;
  int next_ = 0;
};

// One direction of one call. RTP packets go in or out.
class MediaPort {
 public:
  MediaPort(PortPool& ports, std::string bind) : ports_(ports), bind_(std::move(bind)) {}
  ~MediaPort() { close(); }
  bool open(Way way);  // `way`: as seen from here
  int port() const { return port_; }
  // Who may send, and where to connect to. Before start().
  void remote(std::vector<std::string> addresses, int port);

  // Packets in their order, on an own thread. `lost`: some are missing before this one.
  using Receive = std::function<void(const uint8_t* rtp, size_t size, bool lost)>;
  void receive(Receive fn);
  bool connect(const std::atomic<bool>& stop, int timeoutMs);  // for sending, over TCP
  bool send(const uint8_t* rtp, size_t size);
  void close();

  int64_t heardMs() const { return heard_; }
  uint64_t bytes() const { return bytes_; }
  uint64_t lost() const { return lost_; }

 private:
  void run();
  void arrived(const uint8_t* d, size_t n);
  void inOrder(const uint8_t* d, size_t n);
  void release(bool all);
  bool allowed(const std::string& ip) const;
  bool attach(const std::atomic<bool>& stop, int timeoutMs);

  PortPool& ports_;
  const std::string bind_;
  Way way_ = Way::Udp;
  int port_ = 0;
  vss::net::UdpSocket udp_;
  vss::net::TcpListener listener_;
  std::unique_ptr<vss::net::TcpSocket> tcp_;
  std::vector<std::string> addresses_;
  int remotePort_ = 0;
  Receive receive_;
  std::atomic<bool> stop_{false};
  std::atomic<int64_t> heard_{0};
  std::atomic<uint64_t> bytes_{0}, lost_{0};
  std::thread thread_;
  // Packets that came too early
  std::map<uint16_t, std::pair<int64_t, std::string>> waiting_;
  bool running_ = false, gap_ = false;
  uint16_t next_ = 0;
  uint32_t ssrc_ = 0;
};

// Puts program stream packs together. What belongs to a picture with a lost packet is left out,
// because its rest would be taken for something else. Begins with a pack that names the codecs, which
// comes with every keyframe: without it the sound would not be recognised.
class PackCollector {
 public:
  explicit PackCollector(std::shared_ptr<vss::media::ByteQueue> out) : out_(std::move(out)) {}
  void packet(const uint8_t* rtp, size_t size, bool lost);

 private:
  void flush();
  const std::shared_ptr<vss::media::ByteQueue> out_;
  bool begun_ = false;
  int64_t firstMs_ = 0;
  std::string pack_;
  uint32_t time_ = 0;
  bool any_ = false, damaged_ = true;  // begins with the beginning of a pack
};

// Writes a program stream: H.264 or H.265 and G.711.
class PackWriter {
 public:
  void start(int videoCodec, bool audio);
  // The pack for one access unit in Annex B, times in 1/90000 s.
  std::string video(const uint8_t* d, size_t n, int64_t pts, int64_t dts, bool key);
  std::string audio(const uint8_t* d, size_t n, int64_t pts);

 private:
  std::string head(int64_t clock, bool map) const;
  static void pes(std::string& out, uint8_t id, const uint8_t* d, size_t n, int64_t pts, int64_t dts);
  int codec_ = 0;
  bool audio_ = false;
};

// Sends a camera over a MediaPort until the other side is gone.
class PackSender : public vss::hub::AsyncSink {
 public:
  PackSender(std::unique_ptr<MediaPort> port, uint32_t ssrc, int payload);
  ~PackSender() override;
  uint64_t bytes() const { return port_->bytes(); }
  bool failed() const { return failed_; }

 protected:
  void handleStart(const vss::media::StreamInfoPtr& info) override;
  void handlePacket(const vss::media::PacketPtr& pkt) override;
  void handleEnd() override;

 private:
  void send(const std::string& pack, int64_t time);
  const std::unique_ptr<MediaPort> port_;
  const uint32_t ssrc_;
  const int payload_;
  PackWriter writer_;
  std::unique_ptr<vss::transcode::AudioTranscoder> encoder_;
  vss::media::StreamInfoPtr info_;
  int video_ = -1, audio_ = -1;
  int64_t base_ = 0, newest_ = 0;
  bool waitKey_ = true, based_ = false;
  uint16_t sequence_ = 0;
  std::atomic<bool> failed_{false}, stop_{false};
};

// RTP packet with this payload
std::string rtp(int payload, bool marker, uint16_t sequence, uint32_t time, uint32_t ssrc, const char* d, size_t n);

}  // namespace relay::gb
