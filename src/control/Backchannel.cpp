#include "control/Backchannel.h"

#include <algorithm>

namespace relay {

static constexpr const char* kRequire = "Require: www.onvif.org/ver20/backchannel";
static constexpr int kTimeoutMs = 5000;

Backchannel::Backchannel(const std::string& url, bool verifyTls) : verifyTls_(verifyTls) {
  if (const auto u = util::Url::parse(url)) {
    tls_ = u->scheme == "rtsps";
    user_ = u->user, password_ = u->password, host_ = u->host;
    port_ = u->portOr(tls_ ? 322 : 554);
    url_ = u->scheme + "://" + u->host + (u->port ? ":" + std::to_string(u->port) : "") + u->pathAndQuery();
  }
}

Backchannel::~Backchannel() {
  muxer_.close(false);
  if (!session_.empty() && socket_.valid() && !broken_) request("TEARDOWN", url_);
}

// ---------------------------------------------------------------- RTSP

// Digest (RFC 2617, RFC 7616) or Basic, whatever the camera has asked for.
std::string Backchannel::authorization(const std::string& method, const std::string& url) const {
  if (challenge_.empty() || user_.empty()) return {};
  if (util::toLower(challenge_).rfind("basic", 0) == 0) return "Authorization: Basic " + crypto::base64(user_ + ":" + password_);
  const auto value = [&](const std::string& key) -> std::string {
    const auto low = util::toLower(challenge_);
    for (size_t at = 0; (at = low.find(key + "=", at)) != low.npos; at += key.size()) {
      if (at && low[at - 1] != ' ' && low[at - 1] != ',') continue;
      at += key.size() + 1;
      if (at < challenge_.size() && challenge_[at] == '"') return challenge_.substr(at + 1, challenge_.find('"', at + 1) - at - 1);
      return challenge_.substr(at, challenge_.find_first_of(", ", at) - at);
    }
    return {};
  };
  const auto algorithm = value("algorithm"), realm = value("realm"), nonce = value("nonce"), opaque = value("opaque");
  const bool sha = util::toLower(algorithm).rfind("sha-256", 0) == 0;
  const auto h = [&](const std::string& s) { return crypto::hex(sha ? crypto::sha256(s) : crypto::md5(s)); };
  const auto a1 = h(user_ + ":" + realm + ":" + password_), a2 = h(method + ":" + url);
  std::string out = "Authorization: Digest username=\"" + user_ + "\", realm=\"" + realm + "\", nonce=\"" + nonce + "\", uri=\"" + url + "\"";
  if (value("qop").empty()) {
    out += ", response=\"" + h(a1 + ":" + nonce + ":" + a2) + "\"";
  } else {
    const auto own = crypto::hex(crypto::randomBytes(8));
    out += ", qop=auth, nc=00000001, cnonce=\"" + own + "\", response=\"" + h(a1 + ":" + nonce + ":00000001:" + own + ":auth:" + a2) + "\"";
  }
  if (!algorithm.empty()) out += ", algorithm=" + algorithm;
  if (!opaque.empty()) out += ", opaque=\"" + opaque + "\"";
  return out;
}

bool Backchannel::fill(int timeoutMs) {
  char buf[8192];
  socket_.setRecvTimeout(std::max(1, timeoutMs));
  const int n = socket_.recvSome(buf, sizeof(buf));
  if (n > 0) buffer_.append(buf, static_cast<size_t>(n));
  if (n == 0 || n == -1) broken_ = true;
  return n > 0;
}

// Removes media packets at the front of the buffer. True if something else begins there.
static bool skipPackets(std::string& b) {
  while (b.size() >= 4 && b[0] == '$') {
    const size_t n = 4 + (static_cast<uint8_t>(b[2]) << 8 | static_cast<uint8_t>(b[3]));
    if (b.size() < n) return false;
    b.erase(0, n);
  }
  return !b.empty() && b[0] != '$';
}

Backchannel::Reply Backchannel::request(const std::string& method, const std::string& url, const std::vector<std::string>& headers) {
  for (int attempt = 0; attempt < 2; ++attempt) {
    if (broken_) return {};
    std::string m = method + " " + url + " RTSP/1.0\r\nCSeq: " + std::to_string(++sequence_) + "\r\nUser-Agent: camera-relayer\r\n";
    if (const auto a = authorization(method, url); !a.empty()) m += a + "\r\n";
    if (!session_.empty()) m += "Session: " + session_ + "\r\n";
    for (const auto& h : headers) m += h + "\r\n";
    m += "\r\n";
    if (!socket_.sendAll(m.data(), m.size())) return broken_ = true, Reply{};
    Reply r;
    const int64_t end = util::steadyMs() + kTimeoutMs;
    while (true) {
      size_t head = std::string::npos;
      if (skipPackets(buffer_)) head = buffer_.find("\r\n\r\n");
      if (head != std::string::npos) {
        const auto lines = util::split(buffer_.substr(0, head), '\n');
        r = {};
        for (const auto& l : lines)
          if (const auto colon = l.find(':'); colon != l.npos && &l != &lines[0]) {
            auto& v = r.headers[util::toLower(l.substr(0, colon))];
            // The better one if a camera offers several ways to log in
            const auto next = util::trim(l.substr(colon + 1));
            if (v.empty() || util::toLower(v).rfind("basic", 0) == 0) v = next;
          }
        const size_t size = static_cast<size_t>(std::clamp(std::atoi(r.headers["content-length"].c_str()), 0, 1 << 20));
        if (buffer_.size() >= head + 4 + size) {
          r.body = buffer_.substr(head + 4, size);
          buffer_.erase(0, head + 4 + size);
          const auto space = lines[0].find(' ');
          // A request of the camera, or a late answer to an earlier one of ours
          if (lines[0].rfind("RTSP/", 0) != 0 || std::atoi(r.headers["cseq"].c_str()) != sequence_) continue;
          r.status = space == std::string::npos ? 0 : std::atoi(lines[0].c_str() + space);
          break;
        }
      }
      const auto left = static_cast<int>(end - util::steadyMs());
      if (left <= 0 || (!fill(left) && broken_) || buffer_.size() > (4u << 20)) return broken_ = true, Reply{};
    }
    if (r.status == 401 && attempt == 0 && !user_.empty()) {
      challenge_ = r.headers["www-authenticate"];
      continue;
    }
    return r;
  }
  return {};
}

// ---------------------------------------------------------------- session

bool Backchannel::describe(const std::string& sdp) {
  struct Media {
    bool audio = false, toCamera = false;
    std::string control;
    std::vector<int> payloads;
    std::map<int, std::string> maps, formats;
  };
  std::vector<Media> all;
  for (auto line : util::split(sdp, '\n')) {
    line = util::trim(line);
    if (line.rfind("m=", 0) == 0) {
      const auto f = util::split(line.substr(2), ' ');
      Media m;
      m.audio = !f.empty() && f[0] == "audio";
      for (size_t i = 3; i < f.size(); ++i) m.payloads.push_back(std::atoi(f[i].c_str()));
      all.push_back(std::move(m));
    } else if (!all.empty()) {
      auto& m = all.back();
      const auto space = line.find(' ');
      if (line == "a=sendonly") m.toCamera = true;  // seen from us
      else if (line.rfind("a=control:", 0) == 0) m.control = line.substr(10);
      else if (line.rfind("a=rtpmap:", 0) == 0 && space != line.npos) m.maps[std::atoi(line.c_str() + 9)] = util::toLower(util::trim(line.substr(space + 1)));
      else if (line.rfind("a=fmtp:", 0) == 0 && space != line.npos) m.formats[std::atoi(line.c_str() + 7)] = line.substr(space + 1);
    }
  }
  int best = 0;
  for (const auto& m : all) {
    if (!m.audio || !m.toCamera) continue;
    for (const int p : m.payloads) {
      const auto map = m.maps.count(p) ? m.maps.at(p) : p == 0 ? "pcmu/8000" : p == 8 ? "pcma/8000" : "";
      const auto f = util::split(map, '/');
      if (f.size() < 2) continue;
      const int rate = std::atoi(f[1].c_str()), channels = f.size() > 2 ? std::max(1, std::atoi(f[2].c_str())) : 1;
      // The better sound first
      const std::string encoder = f[0] == "mpeg4-generic" ? "aac" : f[0] == "pcmu" ? "pcm_mulaw" : f[0] == "pcma" ? "pcm_alaw" : "";
      const int score = encoder.empty() || rate < 8000 || rate > 48000 ? 0 : (encoder == "aac" ? 1 : 2) + rate / 8000 * 2;
      if (score <= best) continue;
      best = score;
      format_ = {encoder, rate, channels};
      payload_ = p;
      control_ = m.control;
    }
  }
  return best > 0;
}

Backchannel::Answer Backchannel::look(std::string* err) {
  if (host_.empty() || !socket_.connect(host_, port_, kTimeoutMs)) {
    *err = "the camera does not answer";
    return Answer::Unreachable;
  }
  socket_.setNoDelay(true);
  socket_.setSendTimeout(kTimeoutMs);
  if (tls_ && !socket_.connectTls(host_, verifyTls_ ? HttpClient::trustFile() : "", kTimeoutMs, err)) {
    *err = "no encrypted connection to the camera: " + *err;
    return Answer::Unreachable;
  }
  const auto r = request("DESCRIBE", url_, {"Accept: application/sdp", kRequire});
  if (!r.status) {
    *err = "the camera does not answer";
    return Answer::Unreachable;
  }
  if (r.status == 401 || r.status == 403) *err = "the camera refuses the user name or password";
  else if (r.status != 200 || !describe(r.body)) *err = "this camera does not take sound";
  else {
    std::string base = r.headers.count("content-base") ? r.headers.at("content-base") : url_;
    if (control_.find("://") == control_.npos) control_ = base + (base.ends_with('/') || control_.empty() ? "" : "/") + control_;
    // The host as we reach it, not as the camera sees itself
    const auto u = util::Url::parse(control_), own = util::Url::parse(url_);
    if (u && u->host != own->host) control_ = own->scheme + "://" + own->host + (own->port ? ":" + std::to_string(own->port) : "") + u->pathAndQuery();
    return Answer::Yes;
  }
  return Answer::No;
}

bool Backchannel::open(std::string* err) {
  auto r = request("SETUP", control_, {"Transport: RTP/AVP/TCP;unicast;interleaved=0-1", kRequire});
  if (r.status == 200) {
    session_ = r.headers["session"];
    if (const auto t = session_.find("timeout="); t != session_.npos) keepEveryMs_ = std::clamp(std::atoi(session_.c_str() + t + 8), 10, 120) * 1000 / 2;
    session_ = util::trim(session_.substr(0, session_.find(';')));
    if (const auto t = r.headers["transport"].find("interleaved="); t != std::string::npos) channel_ = std::clamp(std::atoi(r.headers["transport"].c_str() + t + 12), 0, 254);
    r = request("PLAY", url_, {"Range: npt=0.000-", kRequire});
  }
  if (r.status != 200) {
    *err = r.status == 453 || r.status == 503 ? "the camera is busy, maybe somebody else is speaking" : r.status ? "the camera refuses the sound (RTSP status " + std::to_string(r.status) + ")" : "the camera does not answer";
    return false;
  }
  playing_ = true;
  keptMs_ = util::steadyMs();
  return true;
}

bool Backchannel::start(const vss::media::StreamInfo& info, std::string* err) {
  vss::media::ByteMuxer::Options o;
  o.format = "rtp";
  o.tracks = {0};
  o.maxPacketSize = 1400;
  o.bufferSize = 4096;
  o.muxOptions = {{"payload_type", payload_}};
  if (!muxer_.open(info, o, [this](const uint8_t* d, size_t n) {
        if (n < 2 || n > 65535 || broken_) return;
        const bool rtcp = d[1] >= 192 && d[1] <= 223;
        std::string frame = {'$', static_cast<char>(channel_ + (rtcp ? 1 : 0)), static_cast<char>(n >> 8), static_cast<char>(n)};
        frame.append(reinterpret_cast<const char*>(d), n);
        if (!socket_.sendAll(frame.data(), frame.size())) broken_ = true;
      })) {
    *err = muxer_.error();
    return false;
  }
  return true;
}

bool Backchannel::drain() {
  while (!broken_ && fill(1)) {
    skipPackets(buffer_);
    if (buffer_.size() > (1u << 20)) buffer_.clear();
  }
  return !broken_;
}

bool Backchannel::write(const vss::media::Packet& packet) {
  if (broken_ || !playing_ || !muxer_.write(packet)) return false;
  if (util::steadyMs() - keptMs_ > keepEveryMs_) {
    keptMs_ = util::steadyMs();
    request("OPTIONS", url_);
  }
  return drain();
}

}  // namespace relay
