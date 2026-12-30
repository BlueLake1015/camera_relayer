#pragma once
// The relay as a client: fetches a camera with WHEP, or sends one to another server with WHIP.
//
// Addresses are whep://, wheps://, whip:// or whips://, the ones with "s" for HTTPS. In front of the
// host can be user:password@, or :token@ for servers that want a token.
#include <atomic>
#include <functional>
#include <thread>

#include "ingest/Source.h"
#include "net/Socket.h"
#include "relay/Http.h"
#include "webrtc/Peer.h"
#include "webrtc/Tracks.h"

namespace relay::webrtc {

class Client {
 public:
  Client(std::string url, bool verifyTls);
  ~Client();  // tells the server
  // Waits until media can flow or `stop` is set. "" or what is wrong. `media` gets the answer.
  std::string connect(const std::vector<Media>& offer, Peer::Receive receive, const std::function<bool()>& stop, std::vector<Media>* media);
  void onEnd(std::function<void()> fn) { ended_ = std::move(fn); }  // before connect()
  Peer& peer() { return *peer_; }

 private:
  void loop();
  HttpClient::Headers login() const;
  std::string url_, token_, session_;
  HttpClient http_;
  vss::net::UdpSocket socket_;
  std::unique_ptr<Peer> peer_;
  std::function<void()> ended_;
  std::atomic<bool> stop_{false};
  std::thread thread_;
};

// Publishes a WHEP address to the hub, and connects again if it is lost.
class WhepSource {
 public:
  WhepSource(vss::hub::StreamHub& hub, const std::string& stream, const std::string& url, bool verifyTls);
  ~WhepSource() { stop(); }
  void start() { source_->start(); }
  void stop();
  json status() const { return source_->status(); }

 private:
  std::string prepare(vss::ingest::SourceConfig& c);
  const std::string url_;
  const bool verifyTls_;
  std::shared_ptr<vss::media::PacketQueue> packets_ = std::make_shared<vss::media::PacketQueue>();
  std::unique_ptr<Client> client_;
  std::atomic<bool> stop_{false};
  std::unique_ptr<vss::ingest::FFmpegSource> source_;
};

// Sends a stream to a WHIP address, for PushOutput.
class WhipSender {
 public:
  WhipSender(std::string url, bool verifyTls) : url_(std::move(url)), verifyTls_(verifyTls) {}
  bool open(const vss::media::StreamInfo& info, const std::function<bool()>& stop, std::string* err);
  bool write(const vss::media::PacketPtr& packet, std::string* err);
  void close();
  uint64_t bytes() const { return before_ + (client_ ? client_->peer().status().value("bytes", uint64_t{0}) : 0); }

 private:
  const std::string url_;
  const bool verifyTls_;
  std::unique_ptr<Client> client_;
  TrackSender sender_;
  int64_t lastPts_ = INT64_MIN;
  uint64_t before_ = 0;  // of earlier connections
};

}  // namespace relay::webrtc
