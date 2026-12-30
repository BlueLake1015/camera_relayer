#pragma once
// The server and its SDK use the same pinned FFmpeg release.
#include <libavutil/ffversion.h>
#include <string_view>
static_assert(std::string_view(FFMPEG_VERSION) == "9.1", "VSS requires bundled FFmpeg 9.1");

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavformat/avformat.h>
#include <libavformat/avio.h>
#include <libavutil/avutil.h>
#include <libavutil/channel_layout.h>
#include <libavutil/dict.h>
#include <libavutil/mathematics.h>
#include <libavutil/opt.h>
#include <libavutil/time.h>
}

#include <map>
#include <memory>
#include <string>

#include "core/Json.h"

namespace vss::media {

// For ABR ladders muxed into one DASH adaptation set: give every video stream the
// display aspect ratio of the first one (854x480 vs 1280x720 differ by rounding,
// which FFmpeg's dash muxer rejects) by adjusting the sample aspect ratio.
void alignVideoAspect(AVFormatContext* oc);

// Global one-time init: network, log bridge (FFmpeg -> vss log).
void initFFmpeg();
std::string averr(int err);

struct AVDictDeleter {
  void operator()(AVDictionary* d) const { av_dict_free(&d); }
};

// RAII dictionary built from a JSON object ({"rtsp_transport":"tcp","timeout":5000000}).
class Dict {
 public:
  Dict() = default;
  explicit Dict(const json& obj) { set(obj); }
  Dict(const Dict&) = delete;
  Dict& operator=(const Dict&) = delete;
  ~Dict() { av_dict_free(&d_); }
  void set(const json& obj);
  void set(const std::string& k, const std::string& v) { av_dict_set(&d_, k.c_str(), v.c_str(), 0); }
  void setIfMissing(const std::string& k, const std::string& v) {
    if (!av_dict_get(d_, k.c_str(), nullptr, 0)) set(k, v);
  }
  AVDictionary** ptr() { return &d_; }
  AVDictionary* get() const { return d_; }
  std::string leftovers() const;  // options not consumed by FFmpeg

 private:
  AVDictionary* d_ = nullptr;
};

}  // namespace vss::media
