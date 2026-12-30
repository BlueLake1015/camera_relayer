#pragma once
// Reads DASH manifests (ISO/IEC 23009-1) of any server: segment timelines, numbered segments of
// a fixed length, segment lists, several periods. Of every period the best video and the first
// audio representation are used.
#include <optional>
#include <vector>

#include "Common.h"

namespace relay {

struct DashSegment {
  int64_t startUs = 0, durationUs = 0;  // on the time line of the presentation
  std::string url;
};

struct DashTrack {
  bool video = false;
  std::string format;      // FFmpeg demuxer
  std::string init;        // address, may be empty
  std::string kid;         // key id in hex if the segments are encrypted
  bool encrypted = false;
  int64_t shiftUs = 0;     // added to the time stamps in the segments
  std::vector<DashSegment> segments;
};

struct DashManifest {
  bool live = false;
  double updateSeconds = 0;  // shortest time between two requests, 0: does not change
  std::vector<DashTrack> tracks;  // of all periods, in order
};

// `now`: clock of the server in ms. Segments that do not exist yet are left out.
std::optional<DashManifest> parseDash(const std::string& text, const std::string& url, int64_t now, std::string* err);

// "PT1H2M3.5S" in seconds, "2026-01-31T12:00:00.5Z" in ms. Nothing if it is not one.
std::optional<double> isoDuration(const std::string& text);
std::optional<int64_t> isoDate(const std::string& text);
// "Wed, 30 Dec 2026 01:02:03 GMT" in ms
std::optional<int64_t> httpDate(const std::string& text);

}  // namespace relay
