#include "webrtc/Sdp.h"

#include <algorithm>
#include <map>

namespace relay::webrtc {

// ---------------------------------------------------------------- Codec

bool Codec::is(const char* other) const { return util::toLower(name) == util::toLower(other); }

std::string Codec::parameter(const std::string& key) const {
  for (const auto& p : util::split(format, ';')) {
    const auto part = util::trim(p);
    const auto eq = part.find('=');
    if (util::toLower(part.substr(0, eq)) == key) return eq == part.npos ? "" : part.substr(eq + 1);
  }
  return {};
}

// ---------------------------------------------------------------- Sdp

std::optional<Sdp> Sdp::parse(const std::string& text, std::string* err) {
  Sdp s;
  if (text.rfind("v=", 0) != 0) {
    *err = "not a session description";
    return std::nullopt;
  }
  Media* m = nullptr;
  std::string direction = "sendrecv";
  std::map<int, std::pair<std::string, std::vector<std::string>>> details;  // of the current media: format and feedback
  const auto finish = [&] {
    if (!m) return;
    for (auto& c : m->codecs) {
      c.format = details[c.payload].first;
      c.feedback = details[c.payload].second;
      for (const auto& f : details[-1].second) c.feedback.push_back(f);  // "a=rtcp-fb:*"
    }
    details.clear();
  };
  for (std::string line : util::split(text, '\n')) {
    line = util::trim(line);
    if (line.size() < 2 || line[1] != '=') continue;
    const std::string value = line.substr(2);
    if (line[0] == 'm') {
      finish();
      const auto f = util::split(value, ' ');
      if (f.size() < 4 || s.media.size() >= 32) {
        *err = "damaged session description";
        return std::nullopt;
      }
      m = &s.media.emplace_back();
      m->kind = f[0];
      m->used = f[1] != "0";
      m->protocol = f[2];
      m->direction = direction;
      if (f[2].find("RTP") == f[2].npos) {
        m->other = util::join({f.begin() + 3, f.end()}, " ");
        continue;
      }
      for (size_t i = 3; i < f.size(); ++i) {
        Codec c;
        c.payload = std::atoi(f[i].c_str());
        if (c.payload == 0) c.name = "PCMU", c.clock = 8000;  // fixed numbers need no description
        if (c.payload == 8) c.name = "PCMA", c.clock = 8000;
        m->codecs.push_back(c);
      }
      continue;
    }
    if (line[0] != 'a') continue;
    const auto colon = value.find(':');
    const std::string name = value.substr(0, colon), arg = colon == value.npos ? "" : value.substr(colon + 1);
    const auto space = arg.find(' ');
    const std::string rest = space == arg.npos ? "" : util::trim(arg.substr(space + 1));
    if (name == "ice-ufrag" && s.ufrag.empty()) s.ufrag = arg;  // the first one: everything is bundled
    else if (name == "ice-pwd" && s.pwd.empty()) s.pwd = arg;
    else if (name == "fingerprint" && s.fingerprint.empty()) s.fingerprint = util::toLower(arg.substr(0, space)) + " " + rest;
    else if (name == "setup" && s.setup.empty()) s.setup = arg;
    else if (name == "ice-lite") s.lite = true;
    else if (name == "sendrecv" || name == "sendonly" || name == "recvonly" || name == "inactive") (m ? m->direction : direction) = name;
    else if (name == "candidate") {
      // foundation component protocol priority address port typ ...
      const auto f = util::split(arg, ' ');
      if (f.size() >= 8 && f[1] == "1" && util::toLower(f[2]) == "udp" && f[4].find_first_not_of("0123456789.") == f[4].npos && s.candidates.size() < 32)
        s.candidates.push_back({f[4], std::atoi(f[5].c_str())});
    } else if (m && name == "mid") m->mid = arg;
    else if (m && (name == "rtpmap" || name == "fmtp" || name == "rtcp-fb")) {
      const int payload = arg.rfind("*", 0) == 0 ? -1 : std::atoi(arg.c_str());
      if (name == "fmtp") details[payload].first = rest;
      else if (name == "rtcp-fb") details[payload].second.push_back(rest);
      else
        for (auto& c : m->codecs)
          if (c.payload == payload) {
            const auto f = util::split(rest, '/');
            c.name = f.empty() ? "" : f[0];
            c.clock = f.size() > 1 ? std::atoi(f[1].c_str()) : 90000;
            c.channels = f.size() > 2 ? std::atoi(f[2].c_str()) : 1;
          }
    }
  }
  finish();
  if (s.ufrag.empty() || s.pwd.empty() || s.fingerprint.size() < 10 || s.media.empty()) {
    *err = "the session description has no WebRTC connection";
    return std::nullopt;
  }
  return s;
}

std::string Sdp::write() const {
  std::string bundle;
  for (const auto& m : media)
    if (m.used) bundle += " " + m.mid;
  std::string s = "v=0\r\no=- " + std::to_string(util::nowMs()) + " 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE" + bundle + "\r\n";
  if (lite) s += "a=ice-lite\r\n";
  s += "a=msid-semantic: WMS *\r\n";
  for (const auto& m : media) {
    s += "m=" + m.kind + (m.used ? " 9 " : " 0 ") + m.protocol;
    for (const auto& c : m.codecs) s += " " + std::to_string(c.payload);
    if (m.codecs.empty()) s += " " + (m.other.empty() ? "0" : m.other);
    s += "\r\nc=IN IP4 0.0.0.0\r\na=mid:" + m.mid + "\r\n";
    if (!m.used) {
      s += "a=inactive\r\n";
      continue;
    }
    s += "a=" + m.direction + "\r\na=rtcp-mux\r\na=rtcp-rsize\r\na=ice-ufrag:" + ufrag + "\r\na=ice-pwd:" + pwd + "\r\na=fingerprint:" + fingerprint + "\r\na=setup:" + setup + "\r\n";
    for (const auto& c : m.codecs) {
      const auto p = std::to_string(c.payload);
      s += "a=rtpmap:" + p + " " + c.name + "/" + std::to_string(c.clock) + (c.channels > 1 ? "/" + std::to_string(c.channels) : "") + "\r\n";
      if (!c.format.empty()) s += "a=fmtp:" + p + " " + c.format + "\r\n";
      for (const auto& f : c.feedback) s += "a=rtcp-fb:" + p + " " + f + "\r\n";
    }
    if (m.ssrc) s += "a=msid:camera camera-" + m.kind + "\r\na=ssrc:" + std::to_string(m.ssrc) + " cname:camera\r\n";
    int priority = 65535;
    for (size_t i = 0; i < candidates.size(); ++i, --priority)
      s += std::format("a=candidate:{} 1 udp {} {} {} typ host\r\n", i + 1, uint32_t{126} << 24 | static_cast<uint32_t>(priority) << 8 | 255, candidates[i].ip, candidates[i].port);
    s += "a=end-of-candidates\r\n";
  }
  return s;
}

// ---------------------------------------------------------------- codecs

// What the relay answers with: feedback that it knows.
static std::vector<std::string> feedback(bool video) {
  return video ? std::vector<std::string>{"nack", "nack pli", "ccm fir", "goog-remb"} : std::vector<std::string>{};
}
Codec accepted(const Codec& offered, bool video) {
  Codec c = offered;
  std::erase_if(c.feedback, [&](const std::string& f) {
    const auto known = feedback(video);
    return std::find(known.begin(), known.end(), f) == known.end();
  });
  return c;
}

const Codec* match(const Media& offered, const vss::media::Track& track) {
  const auto want = describe(track, 0);
  if (!want) return nullptr;
  const Codec* best = nullptr;
  int score = 0;
  for (const auto& c : offered.codecs) {
    if (!c.is(want->name.c_str()) || c.clock != want->clock || c.channels != want->channels) continue;
    int s = 1;
    if (want->name == "H264") {
      if (c.parameter("packetization-mode") != "1") continue;  // our pictures need more than one packet
      const auto profile = util::toLower(c.parameter("profile-level-id")), own = want->parameter("profile-level-id");
      if (profile.size() == 6 && own.size() == 6) {
        if (profile.substr(0, 2) == own.substr(0, 2)) s += 2;
        if (profile.substr(0, 2) >= own.substr(0, 2)) s += 1;  // a higher one can do it as well, usually
      }
    }
    if (s > score) best = &c, score = s;
  }
  return best;
}

const Codec* choose(const Media& offered) {
  const Codec* best = nullptr;
  int score = 0;
  for (const auto& c : offered.codecs) {
    int s = 0;
    if (offered.kind == "video") {
      // H.264 and H.265 are passed on as they are, the others have to be converted. FFmpeg cannot
      // receive VP9 reliably.
      s = c.is("H264") ? (c.parameter("packetization-mode") == "1" ? 6 : 5) : c.is("H265") ? 4 : c.is("VP8") ? 2 : c.is("AV1") ? 1 : 0;
    } else {
      s = c.is("opus") ? 3 : c.is("PCMA") ? 2 : c.is("PCMU") ? 1 : 0;
    }
    if (s > score) best = &c, score = s;
  }
  return best;
}

std::optional<Codec> describe(const vss::media::Track& track, int payload) {
  Codec c;
  c.payload = payload;
  const auto& p = *track.par;
  switch (p.codec_id) {
    case AV_CODEC_ID_H264: {
      c.name = "H264";
      std::string profile = "42e01f";
      // Annex B or avcC: the three bytes behind the SPS header or the version.
      const auto* d = p.extradata;
      for (int i = 0; d && i + 7 < p.extradata_size; ++i)
        if (d[0] == 1 ? i == 0 : d[i] == 0 && d[i + 1] == 0 && d[i + 2] == 1 && (d[i + 3] & 31) == 7) {
          const int at = d[0] == 1 ? 1 : i + 4;
          profile = std::format("{:02x}{:02x}{:02x}", d[at], d[at + 1], d[at + 2]);
          break;
        }
      c.format = "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=" + profile;
      c.feedback = feedback(true);
      break;
    }
    case AV_CODEC_ID_HEVC:
      c.name = "H265";
      c.feedback = feedback(true);
      break;
    case AV_CODEC_ID_OPUS:
      c.name = "opus";
      c.clock = 48000;
      c.channels = 2;  // always, also for mono
      c.format = "minptime=10;useinbandfec=1";
      break;
    case AV_CODEC_ID_PCM_ALAW:
    case AV_CODEC_ID_PCM_MULAW:
      if (p.sample_rate != 8000 || p.ch_layout.nb_channels != 1) return std::nullopt;
      c.name = p.codec_id == AV_CODEC_ID_PCM_ALAW ? "PCMA" : "PCMU";
      c.clock = 8000;
      break;
    default: return std::nullopt;
  }
  return c;
}

std::vector<Codec> receivable(bool video) {
  std::vector<Codec> out;
  int payload = 96;
  const auto add = [&](const char* name, int clock, int channels, const std::string& format, int fixed = 0) {
    out.push_back({fixed ? fixed : payload++, name, clock, channels, format, feedback(video)});
  };
  if (video) {
    for (const char* profile : {"640032", "4d0032", "42e032", "420032"}) add("H264", 90000, 1, std::string("level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=") + profile);
    add("H265", 90000, 1, "");
    add("VP8", 90000, 1, "");
    add("AV1", 90000, 1, "");
  } else {
    payload = 111;
    add("opus", 48000, 2, "minptime=10;useinbandfec=1");
    add("PCMA", 8000, 1, "", 8);
    out.push_back({0, "PCMU", 8000, 1, "", {}});
  }
  return out;
}

std::string plainSdp(const std::vector<Media>& media) {
  std::string s = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n";
  for (const auto& m : media) {
    if (!m.used || m.codecs.empty()) continue;
    const auto& c = m.codecs.front();
    const auto p = std::to_string(c.payload);
    s += "m=" + m.kind + " 0 RTP/AVP " + p + "\r\na=rtpmap:" + p + " " + c.name + "/" + std::to_string(c.clock) + (c.channels > 1 ? "/" + std::to_string(c.channels) : "") + "\r\n";
    if (!c.format.empty()) s += "a=fmtp:" + p + " " + c.format + "\r\n";
  }
  return s;
}

}  // namespace relay::webrtc
