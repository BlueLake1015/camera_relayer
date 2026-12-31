#pragma once
// StreamHub: the in-memory routing core. Publishers (pull ingest, RTMP/SRT/HTTP
// push, transcoder, VoD playout) acquire a named Stream and push packets;
// subscribers (packagers, push outputs, RTMP/RTSP/SRT/HTTP-FLV players) attach
// sinks. Names follow "app/stream" (e.g. "live/cam1").
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "core/Json.h"
#include "hub/Sink.h"

namespace vss::hub {

struct PublisherInfo {
  std::string protocol;  // rtmp, srt, rtsp-pull, http-push, file, transcoder, ...
  std::string remote;    // peer address or source URL
  std::string id;        // channel id / connection id
  json extra = json::object();
};

enum class Action { Publish, Play };

struct AuthRequest {
  Action action = Action::Play;
  std::string protocol;                        // rtmp, rtsp, srt, hls, http-flv, ...
  std::string stream;                          // normalized stream name
  std::map<std::string, std::string> params;   // query / streamid params (key, token, ...)
  std::string remote;                          // client ip
  // With a digest login: whether the client knows this password, which it does not say.
  std::function<bool(const std::string& password)> knows;
};

struct AuthResult {
  bool allowed = true;
  std::string reason;
  std::string stream;  // optional rewritten stream name (empty = unchanged)
  bool wrongLogin = false;  // denied because of it, another one may be accepted
  static AuthResult allow() { return {}; }
  static AuthResult deny(std::string why, bool wrongLogin = false) { return {false, std::move(why), {}, wrongLogin}; }
};

class Stream {
 public:
  Stream(std::string name, size_t gopMaxPackets);
  const std::string& name() const { return name_; }

  // ---- publisher API (single publisher thread)
  void start(StreamInfoPtr info);  // announce tracks (again after reconnect)
  void push(const PacketPtr& pkt);
  void end();                      // publisher paused/ended; sinks stay attached
  void setKickHandler(std::function<void()> fn);

  // ---- subscriber API
  void addSink(const std::shared_ptr<IStreamSink>& sink);
  void removeSink(const IStreamSink* sink);

  // ---- state
  bool live() const;
  bool hasPublisher() const;
  StreamInfoPtr info() const;
  PublisherInfo publisher() const;
  size_t sinkCount() const;
  size_t viewerCount() const;
  int64_t idleSinceMs() const;  // steady-clock ms since last sink left; 0 if sinks attached
  void kick();
  json toJson(bool detailed = false) const;

 private:
  friend class StreamHub;
  class StreamHub* hub_ = nullptr;
  std::string name_;
  size_t gopMax_;
  mutable std::mutex mu_;
  std::vector<std::shared_ptr<IStreamSink>> sinks_;
  StreamInfoPtr info_;
  PublisherInfo publisher_;
  bool hasPublisher_ = false;
  bool live_ = false;
  std::function<void()> kick_;
  std::vector<PacketPtr> gop_;
  bool gopValid_ = false;
  // stats
  int64_t createdMs_ = 0, publishedMs_ = 0, idleSince_ = 0;
  uint64_t bytesIn_ = 0, packetsIn_ = 0;
  uint64_t winBytes_ = 0;
  int64_t winStart_ = 0, lastMediaMs_ = 0;
  double bitrateKbps_ = 0;
  uint64_t videoFrames_ = 0, winFrames_ = 0;
  double fps_ = 0;
};

struct HubEvent {
  enum Type { Published, Unpublished, Started, Ended, SinkAdded, SinkRemoved } type;
  std::string stream;
  PublisherInfo publisher;
};

class StreamHub {
 public:
  explicit StreamHub(size_t gopMaxPackets = 3000);

  // Claim `name` for publishing. Returns nullptr if another publisher owns it
  // (unless takeover=true, which kicks the current one).
  std::shared_ptr<Stream> acquire(const std::string& name, const PublisherInfo& who,
                                  bool takeover = false);
  // Publisher gives the name up (calls end() if still live).
  void release(const std::shared_ptr<Stream>& s);

  // Attach a sink (creates an idle stream if needed and fires the demand handler
  // when nothing is publishing yet).
  std::shared_ptr<Stream> subscribe(const std::string& name, const std::shared_ptr<IStreamSink>& sink);
  void unsubscribe(const std::string& name, const IStreamSink* sink);

  std::shared_ptr<Stream> find(const std::string& name) const;
  std::vector<std::shared_ptr<Stream>> list() const;
  bool kick(const std::string& name);
  void gc();  // drops streams that have neither publisher nor sinks

  // Hooks
  void setAuthorizer(std::function<AuthResult(const AuthRequest&)> fn);
  AuthResult authorize(const AuthRequest& req) const;
  void setDemandHandler(std::function<void(const std::string&)> fn);
  int addListener(std::function<void(const HubEvent&)> fn);
  void notify(const HubEvent& ev);  // used by Stream for Started/Ended

 private:
  size_t gopMax_;
  mutable std::mutex mu_;
  std::map<std::string, std::shared_ptr<Stream>> streams_;
  std::function<AuthResult(const AuthRequest&)> authorizer_;
  std::function<void(const std::string&)> demand_;
  std::map<int, std::function<void(const HubEvent&)>> listeners_;
  int nextListener_ = 1;
};

}  // namespace vss::hub
