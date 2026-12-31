#pragma once
// Live HLS and DASH of one camera, kept in memory and served by the web server.
//
//   HLS   MPEG-TS segments (fragmented MP4 for H.265), METHOD=AES-128. The playlist names the key
//         of every segment, so a rotation is just another EXT-X-KEY line.
//   DASH  one fragmented MP4 per track, Common Encryption ("cenc") with W3C Clear Key. A new key
//         starts a new Period with its own init segments.
//
// Segments are cut at keyframes. All URLs in playlists get the query of the request (the access
// token), because players do not repeat it on their own.
#include <deque>
#include <mutex>
#include <optional>

#include "hub/Sink.h"
#include "media/ByteMuxer.h"
#include "security/KeyRing.h"

namespace relay {

struct PackagerOptions {
  bool hls = true, dash = true;
  double segmentSeconds = 2;
  int window = 8;  // segments in the playlist
};

class Packager : public vss::hub::AsyncSink {
 public:
  // Without `keys` nothing is encrypted.
  Packager(std::string name, PackagerOptions options, std::shared_ptr<KeyRing> keys);
  ~Packager() override;

  struct File {
    std::shared_ptr<const std::string> data;
    std::string type;
    bool playlist = false;
  };
  // `query`: "token=..." to add to all URLs, may be empty.
  std::optional<File> hls(const std::string& file, const std::string& query) const;
  // `base`: absolute address of the folder. Players resolve the license address against the web
  // page they run in, not against the manifest.
  std::optional<File> dash(const std::string& file, const std::string& query, const std::string& base) const;
  // True for a file that exists in a moment: playlists before the first segment, and the DASH
  // segment that is being written. Requests wait for it, because FFmpeg gives up otherwise.
  bool upcoming(const std::string& protocol, const std::string& file) const;
  double segmentSeconds() const { return options_.segmentSeconds; }

 protected:
  void handleStart(const vss::media::StreamInfoPtr& info) override;
  void handlePacket(const vss::media::PacketPtr& pkt) override;
  void handleEnd() override;

 private:
  using Data = std::shared_ptr<const std::string>;
  struct HlsSegment {
    uint64_t number;
    double seconds;
    int64_t wallMs;
    std::string kid;  // hex, empty: not encrypted
    bool discontinuity;
    Data data;
  };
  struct Output {  // one muxer
    vss::media::ByteMuxer mux;
    std::string buffer;
  };
  struct DashSegment {
    uint64_t number;
    int64_t time, duration;  // in the time scale of the track
    Data data;
  };
  struct DashTrack {
    std::string id, codecs, attributes;
    bool video = false;
    int source = 0, timeScale = 1;
    int64_t offset = 0;
    size_t peakBitrate = 0;
    Data init;
    std::deque<DashSegment> segments;
  };
  struct Period {
    uint32_t id = 0;
    double start = 0;  // seconds since availabilityStartTime
    int64_t firstUs = 0;
    std::string kid;
    std::vector<DashTrack> tracks;
  };

  bool openHls();
  bool openDash(const KeyEpochPtr& epoch, bool contiguous);
  void beginSegment(const vss::media::Packet& first);
  void endSegment(int64_t endUs);
  void write(const vss::media::Packet& p);
  void release(int64_t duration);  // writes held_
  std::string hlsPlaylist(const std::string& query) const;
  std::string dashManifest(const std::string& query, const std::string& base) const;

  const std::string name_;
  const PackagerOptions options_;
  const std::shared_ptr<KeyRing> keys_;

  // Used by the worker thread only.
  vss::media::StreamInfoPtr info_;
  // The last picture. MP4 needs to know how long it is shown, which the next one tells.
  std::shared_ptr<vss::media::Packet> held_;
  Output hls_;
  std::vector<std::unique_ptr<Output>> dash_;
  KeyEpochPtr epoch_;
  std::vector<int64_t> trackStart_;  // first timestamp of each track in this segment, us
  int64_t segmentUs_ = AV_NOPTS_VALUE, lastUs_ = AV_NOPTS_VALUE, segmentWallMs_ = 0;
  bool discontinuity_ = false, restart_ = true;
  uint64_t number_ = 0;
  uint32_t periodId_ = 0;

  mutable std::mutex mu_;
  bool live_ = false;
  bool fragmented_ = false;  // HLS segment format
  uint32_t hlsInitId_ = 0;
  Data hlsInit_;
  std::deque<HlsSegment> segments_;
  uint64_t droppedDiscontinuities_ = 0;
  int64_t availabilityMs_ = 0;
  std::deque<Period> periods_;
};

// AES-128-CBC with PKCS #7 padding, as used by HLS.
std::string aesCbcEncrypt(std::string_view key, std::string_view iv, std::string_view plain);
std::optional<std::string> aesCbcDecrypt(std::string_view key, std::string_view iv, std::string_view data);
std::string hlsIv(uint64_t mediaSequence);

}  // namespace relay
