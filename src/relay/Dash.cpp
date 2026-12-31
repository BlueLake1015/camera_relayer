#include "relay/Dash.h"

#include <algorithm>
#include <cmath>
#include <cstring>

#include "core/Xml.h"
#include "relay/Http.h"

namespace relay {
namespace {

using vss::xml::Node;

constexpr size_t kLiveSegments = 30;    // more than that behind the live picture is not needed
constexpr size_t kMaxSegments = 20000;  // of one track, against damaged manifests

double real(const std::string& s, double def) {
  char* end = nullptr;
  const double v = std::strtod(s.c_str(), &end);
  return s.empty() || end == s.c_str() || !std::isfinite(v) ? def : v;
}
int64_t whole(const std::string& s, int64_t def) { return s.empty() ? def : std::strtoll(s.c_str(), nullptr, 10); }

std::vector<const Node*> children(const Node& n, std::string_view name) {
  std::vector<const Node*> out;
  for (const auto& c : n.children)
    if (c.name == name) out.push_back(&c);
  return out;
}

std::string baseUrl(const std::string& base, const Node& n) {
  const auto* b = n.child("BaseURL");
  return b && !b->text.empty() ? resolveUrl(base, b->text) : base;
}

// SegmentTemplate and SegmentList can be on three levels; the inner ones add to the outer ones.
struct Inherited {
  std::vector<const Node*> levels;  // inner first
  std::string attr(std::string_view name) const {
    for (const auto* n : levels)
      if (auto v = n->attr(name); !v.empty()) return v;
    return {};
  }
  const Node* child(std::string_view name) const {
    for (const auto* n : levels)
      if (const auto* c = n->child(name)) return c;
    return nullptr;
  }
  std::vector<const Node*> all(std::string_view name) const {
    for (const auto* n : levels)
      if (auto c = children(*n, name); !c.empty()) return c;
    return {};
  }
};

// $RepresentationID$, $Bandwidth$, $Number%05d$, $Time$ and $$
std::string fill(const std::string& t, const std::string& id, int64_t bandwidth, int64_t number, int64_t time) {
  std::string out;
  for (size_t at = 0; at < t.size();) {
    const auto a = t.find('$', at);
    const auto b = a == t.npos ? a : t.find('$', a + 1);
    if (b == t.npos) return out + t.substr(at);
    out += t.substr(at, a - at);
    at = b + 1;
    std::string name = t.substr(a + 1, b - a - 1);
    int width = 0;
    if (const auto p = name.find('%'); p != name.npos) {
      width = std::clamp(std::atoi(name.c_str() + p + 1), 0, 40);
      name.resize(p);
    }
    if (name.empty()) out += '$';
    else if (name == "RepresentationID") out += id;
    else if (name == "Number" || name == "Time" || name == "Bandwidth") out += std::format("{:0{}}", name == "Number" ? number : name == "Time" ? time : bandwidth, width);
    else out += "$" + name + "$";
  }
  return out;
}

int64_t days(int y, unsigned m, unsigned d) {  // since 1970, proleptic Gregorian calendar
  y -= m <= 2;
  const int era = (y >= 0 ? y : y - 399) / 400;
  const auto yoe = static_cast<unsigned>(y - era * 400), doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  return era * int64_t{146097} + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
}

}  // namespace

std::optional<double> isoDuration(const std::string& s) {
  if (s.empty() || s[0] != 'P') return std::nullopt;
  double total = 0;
  bool time = false;
  for (size_t i = 1; i < s.size();) {
    if (s[i] == 'T') {
      time = true;
      ++i;
      continue;
    }
    char* end = nullptr;
    const double v = std::strtod(s.c_str() + i, &end);
    const size_t next = static_cast<size_t>(end - s.c_str());
    if (next == i || next >= s.size()) return std::nullopt;
    switch (s[next]) {
      case 'Y': total += v * 365 * 86400; break;
      case 'M': total += v * (time ? 60 : 30 * 86400); break;
      case 'W': total += v * 7 * 86400; break;
      case 'D': total += v * 86400; break;
      case 'H': total += v * 3600; break;
      case 'S': total += v; break;
      default: return std::nullopt;
    }
    i = next + 1;
  }
  return total;
}

std::optional<int64_t> isoDate(const std::string& s) {
  int y, mo, d, h, mi, n = 0;
  if (std::sscanf(s.c_str(), "%d-%d-%dT%d:%d:%n", &y, &mo, &d, &h, &mi, &n) != 5 || !n) return std::nullopt;
  char* end = nullptr;
  const double sec = std::strtod(s.c_str() + n, &end);
  if (end == s.c_str() + n || !(sec >= 0 && sec < 100) || y < 1970 || y > 9999 || mo < 1 || mo > 12 || d < 0 || d > 31 || h < 0 || h > 24 || mi < 0 || mi > 60) return std::nullopt;
  int64_t ms = (days(y, static_cast<unsigned>(mo), static_cast<unsigned>(d)) * 86400 + h * 3600 + mi * 60) * 1000 + std::llround(sec * 1000);
  int zh = 0, zm = 0;
  if ((*end == '+' || *end == '-') && std::sscanf(end + 1, "%2d:%2d", &zh, &zm) >= 1) ms -= (*end == '+' ? 1 : -1) * (zh * 60 + zm) * int64_t{60000};
  return ms;
}

std::optional<int64_t> httpDate(const std::string& s) {
  char month[4] = {};
  int d, y, h, mi, sec;
  const auto comma = s.find(',');
  if (comma == s.npos || std::sscanf(s.c_str() + comma + 1, " %d %3s %d %d:%d:%d", &d, month, &y, &h, &mi, &sec) != 6) return std::nullopt;
  static const char* names = "JanFebMarAprMayJunJulAugSepOctNovDec";
  const char* at = std::strstr(names, month);
  if (!at || std::strlen(month) != 3) return std::nullopt;
  return (days(y, static_cast<unsigned>((at - names) / 3 + 1), static_cast<unsigned>(d)) * 86400 + h * 3600 + mi * 60 + sec) * 1000;
}

std::optional<DashManifest> parseDash(const std::string& text, const std::string& url, int64_t now, std::string* err) {
  std::string why;
  const auto mpd = vss::xml::parse(text, &why);
  if (!mpd || mpd->name != "MPD") {
    *err = "not a DASH manifest" + (why.empty() ? "" : ": " + why);
    return std::nullopt;
  }
  DashManifest out;
  out.live = mpd->attr("type") == "dynamic";
  out.updateSeconds = isoDuration(mpd->attr("minimumUpdatePeriod")).value_or(-1);
  if (out.updateSeconds == 0) out.updateSeconds = 1;  // as often as possible
  if (out.updateSeconds < 0) out.updateSeconds = 0;
  for (const auto* t : children(*mpd, "UTCTiming"))
    if (t->attr("schemeIdUri") == "urn:mpeg:dash:utc:direct:2014")
      if (const auto exact = isoDate(t->attr("value"))) now = *exact;
  const double started = static_cast<double>(isoDate(mpd->attr("availabilityStartTime")).value_or(0)) / 1000;
  const double elapsed = static_cast<double>(now) / 1000 - started;  // on the time line of the presentation
  const auto total = isoDuration(mpd->attr("mediaPresentationDuration"));
  const std::string top = baseUrl(url, *mpd);

  const auto periods = children(*mpd, "Period");
  double start = 0;
  bool encrypted = false;
  for (size_t p = 0; p < periods.size(); ++p) {
    const Node& period = *periods[p];
    start = isoDuration(period.attr("start")).value_or(start);
    std::optional<double> end;
    if (const auto d = isoDuration(period.attr("duration"))) end = start + *d;
    else if (p + 1 < periods.size()) end = isoDuration(periods[p + 1]->attr("start"));
    else if (total) end = *total;
    const std::string periodBase = baseUrl(top, period);
    bool have[2] = {};
    for (const auto* set : children(period, "AdaptationSet")) {
      const auto reps = children(*set, "Representation");
      if (reps.empty()) continue;
      const Node* rep = *std::max_element(reps.begin(), reps.end(), [](auto* a, auto* b) { return whole(a->attr("bandwidth"), 0) < whole(b->attr("bandwidth"), 0); });
      const auto attr = [&](const char* name) { return rep->attr(name).empty() ? set->attr(name) : rep->attr(name); };
      const std::string mime = attr("mimeType"), codecs = attr("codecs");
      std::string kind = attr("contentType");
      if (kind.empty()) kind = mime.substr(0, mime.find('/'));
      if (kind != "video" && kind != "audio") continue;
      DashTrack t;
      t.video = kind == "video";
      if (have[t.video]) continue;  // another language or camera angle
      t.format = mime.find("webm") != mime.npos ? "matroska" : mime.find("mp2t") != mime.npos ? "mpegts" : "mov";
      for (const auto* level : {static_cast<const Node*>(rep), set})
        for (const auto* cp : children(*level, "ContentProtection")) {
          t.encrypted = true;
          if (auto k = cp->attr("default_KID"); !k.empty() && t.kid.empty()) t.kid = util::toLower(util::replaceAll(k, "-", ""));
        }
      encrypted |= t.encrypted;

      const std::string base = baseUrl(baseUrl(periodBase, *set), *rep), id = rep->attr("id");
      const int64_t bandwidth = whole(rep->attr("bandwidth"), 0);
      Inherited tmpl, list;
      for (const auto* level : {static_cast<const Node*>(rep), set, &period}) {
        if (const auto* n = level->child("SegmentTemplate")) tmpl.levels.push_back(n);
        if (const auto* n = level->child("SegmentList")) list.levels.push_back(n);
      }
      const bool isList = tmpl.levels.empty();
      const Inherited& from = isList ? list : tmpl;
      if (from.levels.empty()) continue;  // one file for everything: not a camera
      const double scale = std::max(1.0, real(from.attr("timescale"), 1));
      const int64_t first = whole(from.attr("startNumber"), 1), length = whole(from.attr("duration"), 0);
      const double offset = real(from.attr("presentationTimeOffset"), 0) / scale;
      t.shiftUs = std::llround((start - offset) * 1e6);
      const std::string media = from.attr("media");
      if (isList) {
        if (const auto* i = from.child("Initialization"); i && !i->attr("sourceURL").empty()) t.init = resolveUrl(base, i->attr("sourceURL"));
      } else if (const auto i = from.attr("initialization"); !i.empty()) {
        t.init = resolveUrl(base, fill(i, id, bandwidth, 0, 0));
      }

      // ---- number, media time and duration of every segment
      struct Slot {
        int64_t number, time, duration;
      };
      std::vector<Slot> slots;
      const auto urls = isList ? list.all("SegmentURL") : std::vector<const Node*>{};
      const double mediaNow = (elapsed - start + offset) * scale;
      const double mediaEnd = end ? (*end - start + offset) * scale : INFINITY;
      if (const auto* line = from.child("SegmentTimeline")) {
        int64_t time = 0, number = first;
        const auto entries = children(*line, "S");
        for (size_t k = 0; k < entries.size() && slots.size() < kMaxSegments; ++k) {
          time = whole(entries[k]->attr("t"), time);
          const int64_t d = whole(entries[k]->attr("d"), 0);
          if (d <= 0) continue;
          int64_t repeat = whole(entries[k]->attr("r"), 0);
          if (repeat < 0) {  // up to the next entry, the end of the period or now
            const std::string next = k + 1 < entries.size() ? entries[k + 1]->attr("t") : "";
            const double until = !next.empty() ? static_cast<double>(whole(next, 0)) : std::min(mediaEnd, out.live ? mediaNow - static_cast<double>(d) : INFINITY);
            repeat = std::isfinite(until) ? static_cast<int64_t>(std::ceil((until - static_cast<double>(time)) / static_cast<double>(d))) - 1 : 0;
          }
          for (int64_t r = 0; r <= repeat && slots.size() < kMaxSegments; ++r, time += d) slots.push_back({number++, time, d});
        }
      } else if (length > 0) {
        int64_t count = isList ? static_cast<int64_t>(urls.size()) : INT64_MAX;
        if (std::isfinite(mediaEnd)) count = std::min(count, static_cast<int64_t>(std::ceil((mediaEnd - offset * scale) / static_cast<double>(length) - 1e-6)));
        int64_t k = 0;
        if (out.live) {
          const double early = real(from.attr("availabilityTimeOffset"), 0);
          count = std::min(count, static_cast<int64_t>(std::floor((elapsed - start + (std::isfinite(early) ? early : 0)) * scale / static_cast<double>(length))));
          k = std::max<int64_t>(0, count - static_cast<int64_t>(kLiveSegments));
        }
        if (count == INT64_MAX) count = 0;
        // Media times count from the start of the period plus its offset.
        const auto zero = static_cast<int64_t>(std::llround(offset * scale));
        for (; k < count && slots.size() < kMaxSegments; ++k) slots.push_back({first + k, zero + k * length, length});
      } else if (isList) {  // a single segment
        if (urls.size() == 1 && end) slots.push_back({first, 0, static_cast<int64_t>((*end - start) * scale)});
      }
      size_t skip = out.live && slots.size() > kLiveSegments ? slots.size() - kLiveSegments : 0;
      for (; skip < slots.size(); ++skip) {
        const Slot& s = slots[skip];
        std::string address;
        if (isList) {
          const auto k = static_cast<size_t>(s.number - first);
          if (k < urls.size()) address = resolveUrl(base, urls[k]->attr("media"));
        } else {
          address = resolveUrl(base, fill(media, id, bandwidth, s.number, s.time));
        }
        if (address.empty()) continue;
        t.segments.push_back({std::llround(static_cast<double>(s.time) / scale * 1e6) + t.shiftUs, std::llround(static_cast<double>(s.duration) / scale * 1e6), address});
      }
      have[t.video] = true;
      out.tracks.push_back(std::move(t));
    }
    if (end) start = *end;
  }
  if (out.tracks.empty()) {
    *err = "the DASH manifest has no video or audio in segments";
    return std::nullopt;
  }
  return out;
}

}  // namespace relay
