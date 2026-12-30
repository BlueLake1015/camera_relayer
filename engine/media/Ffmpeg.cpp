#include "media/Ffmpeg.h"

#include <cstdarg>
#include <cstdio>
#include <map>
#include <mutex>

#include "core/Log.h"

namespace vss::media {

static void ffLogCallback(void* avcl, int level, const char* fmt, va_list vl) {
  if (level > AV_LOG_WARNING) return;  // keep FFmpeg chatter to warnings and errors
  if (level > av_log_get_level()) return;
  char line[1024];
  int prefix = 1;
  av_log_format_line2(avcl, level, fmt, vl, line, sizeof(line), &prefix);
  std::string s(line);
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
  if (s.empty()) return;
  // A damaged stream can cause the same message for every packet: once in 10 seconds is enough.
  {
    static std::mutex mu;
    static std::map<std::string, int64_t> seen;
    const auto at = s.find("] ");
    const int64_t now = av_gettime_relative();
    std::lock_guard<std::mutex> lk(mu);
    if (seen.size() > 200) seen.clear();
    auto& last = seen[at == std::string::npos ? s : s.substr(at)];
    if (last && now - last < 10000000) return;
    last = now;
  }
  if (level <= AV_LOG_ERROR)
    LOGE("ffmpeg", "{}", s);
  else
    LOGW("ffmpeg", "{}", s);
}

void initFFmpeg() {
  static std::once_flag once;
  std::call_once(once, [] {
    avformat_network_init();
    av_log_set_level(AV_LOG_WARNING);
    av_log_set_callback(ffLogCallback);
    LOGI("media", "FFmpeg libavformat {} libavcodec {} libavutil {}", LIBAVFORMAT_IDENT,
         LIBAVCODEC_IDENT, LIBAVUTIL_IDENT);
  });
}

void alignVideoAspect(AVFormatContext* oc) {
  AVRational dar{0, 1};
  for (unsigned i = 0; i < oc->nb_streams; ++i) {
    AVCodecParameters* p = oc->streams[i]->codecpar;
    if (p->codec_type != AVMEDIA_TYPE_VIDEO || p->width <= 0 || p->height <= 0) continue;
    AVRational sar = p->sample_aspect_ratio.num > 0 ? p->sample_aspect_ratio : AVRational{1, 1};
    if (!dar.num) {
      av_reduce(&dar.num, &dar.den, static_cast<int64_t>(p->width) * sar.num,
                static_cast<int64_t>(p->height) * sar.den, 1 << 30);
      continue;
    }
    // sar = dar / (w/h) = dar.num*h / (dar.den*w)
    AVRational nsar;
    av_reduce(&nsar.num, &nsar.den, static_cast<int64_t>(dar.num) * p->height,
              static_cast<int64_t>(dar.den) * p->width, 1 << 30);
    p->sample_aspect_ratio = nsar;
    oc->streams[i]->sample_aspect_ratio = nsar;
  }
}

std::string averr(int err) {
  char buf[AV_ERROR_MAX_STRING_SIZE] = {0};
  av_strerror(err, buf, sizeof(buf));
  return buf;
}

void Dict::set(const json& obj) {
  if (!obj.is_object()) return;
  for (auto& [k, v] : obj.items()) {
    if (v.is_string())
      set(k, v.get<std::string>());
    else if (v.is_boolean())
      set(k, v.get<bool>() ? "1" : "0");
    else if (!v.is_null())
      set(k, v.dump());
  }
}

std::string Dict::leftovers() const {
  std::string out;
  const AVDictionaryEntry* e = nullptr;
  while ((e = av_dict_get(d_, "", e, AV_DICT_IGNORE_SUFFIX))) {
    if (!out.empty()) out += ",";
    out += e->key;
  }
  return out;
}

}  // namespace vss::media
