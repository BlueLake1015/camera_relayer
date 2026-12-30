#pragma once
// Native SRT server (libsrt, live mode, MPEG-TS payload), multi-client:
//   publish: srt://host:9000?streamid=#!::r=live/cam1,m=publish,key=...   (or "publish:live/cam1")
//   play:    srt://host:9000?streamid=#!::r=live/cam1,m=request            (or "live/cam1")
#include <functional>
#include <map>
#include <memory>
#include <string>

#include "core/Config.h"
#include "core/Json.h"
#include "hub/StreamHub.h"

namespace vss::srt {

// Encryption of one connection. An empty passphrase means no encryption.
struct SrtKey {
  std::string passphrase;       // 10..79 characters
  int keyLength = 16;           // 16, 24 or 32 bytes: AES-128, 192 or 256
  int refreshPackets = 0;       // the stream key is replaced after this many packets (0: libsrt's 2^24)
};

class SrtServer {
 public:
  // The key of a connection, looked up while it is being accepted: every stream has its own,
  // and it changes over time. `params` are those of the stream id.
  using KeyFn = std::function<SrtKey(const std::string& stream, bool publish,
                                     const std::map<std::string, std::string>& params)>;
  SrtServer(Config cfg, hub::StreamHub& hub, KeyFn keys);
  ~SrtServer();
  bool start();  // config: /srt/{enabled,bind,port,latency_ms,max_clients}
  void stop();
  void kick(const std::string& stream);  // disconnects its players
  json stats() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace vss::srt
