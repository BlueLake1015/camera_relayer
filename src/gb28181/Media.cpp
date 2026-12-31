#include "gb28181/Media.h"

#include <algorithm>
#include <cstring>

#include "Common.h"

namespace relay::gb {

using namespace vss::media;

static constexpr size_t kPayload = 1400;
static constexpr size_t kEarly = 200;      // packets that wait for a missing one
static constexpr int64_t kEarlyMs = 120;

// ---------------------------------------------------------------- Session

std::optional<Session> Session::parse(const std::string& sdp, bool wantAudio) {
  Session s;
  std::vector<int> payloads;
  std::map<int, std::string> codecs;
  bool inside = false, any = false;
  std::string common;
  for (const auto& raw : util::split(sdp, '\n')) {
    const auto l = util::trim(raw);
    if (l.size() < 2 || l[1] != '=') continue;
    const auto v = util::trim(l.substr(2));
    if (l[0] == 's') s.name = v;
    if (l[0] == 'y') s.ssrc = v.substr(0, v.find_first_not_of("0123456789"));
    if (l[0] == 'c')
      if (const auto parts = util::split(v, ' '); parts.size() >= 3) (any && inside ? s.address : common) = parts[2].substr(0, parts[2].find('/'));
    if (l[0] == 'm') {
      const auto parts = util::split(v, ' ');
      const bool audio = !parts.empty() && parts[0] == "audio";
      inside = !any && parts.size() >= 4 && audio == wantAudio;
      if (!inside) continue;
      any = true;
      s.audio = audio;
      s.port = std::atoi(parts[1].c_str());
      s.protocol = parts[2];
      for (size_t i = 3; i < parts.size(); ++i) payloads.push_back(std::atoi(parts[i].c_str()));
    }
    if (l[0] == 'a' && inside) {
      if (v.rfind("setup:", 0) == 0) s.setup = v.substr(6);
      if (v.rfind("rtpmap:", 0) == 0)
        if (const auto space = v.find(' '); space != v.npos) codecs[std::atoi(v.c_str() + 7)] = v.substr(space + 1, v.find('/', space) - space - 1);
    }
  }
  if (!any || s.port < 0 || s.port > 65535) return std::nullopt;
  if (s.address.empty()) s.address = common;
  // The first one is used. Without a description 96 is a program stream and 8 G.711.
  s.payload = payloads.front();
  for (const int p : payloads)
    if (codecs.count(p) && codecs[p] == "PS") {
      s.payload = p;
      break;
    }
  s.codec = codecs.count(s.payload) ? codecs[s.payload] : s.payload == 8 ? "PCMA" : s.payload == 98 ? "H264" : "PS";
  return s;
}

// ---------------------------------------------------------------- PortPool

int PortPool::take(const std::function<bool(int)>& open) {
  std::lock_guard lock(mu_);
  // Not the one that was just used: old packets may still arrive there. Even numbers, as for all RTP.
  for (int i = 0; i < count_ / 2; ++i) {
    const int port = first_ + (first_ & 1) + next_ * 2;
    next_ = (next_ + 1) % (count_ / 2);
    if (port < first_ + count_ && !used_.count(port) && open(port)) {
      used_.insert(port);
      return port;
    }
  }
  return 0;
}

void PortPool::give(int port) {
  std::lock_guard lock(mu_);
  used_.erase(port);
}

// ---------------------------------------------------------------- MediaPort

bool MediaPort::open(Way way) {
  way_ = way;
  port_ = ports_.take([&](int port) { return way == Way::Udp ? udp_.bind(bind_, port) : way == Way::Connect || listener_.listen(bind_, port, 4); });
  return port_ != 0;
}

void MediaPort::remote(std::vector<std::string> addresses, int port) {
  addresses_ = std::move(addresses);
  remotePort_ = port;
}

bool MediaPort::allowed(const std::string& ip) const { return std::find(addresses_.begin(), addresses_.end(), ip) != addresses_.end(); }

void MediaPort::close() {
  stop_ = true;
  if (tcp_) tcp_->shutdown();
  if (thread_.joinable()) thread_.join();
  tcp_.reset();
  listener_.close();
  udp_.close();
  if (port_) ports_.give(port_);
  port_ = 0;
}

void MediaPort::receive(Receive fn) {
  receive_ = std::move(fn);
  thread_ = std::thread([this] { run(); });
}

// The TCP connection, whoever opens it.
bool MediaPort::attach(const std::atomic<bool>& stop, int timeoutMs) {
  const int64_t end = util::steadyMs() + timeoutMs;
  while (!stop && util::steadyMs() < end) {
    if (way_ == Way::Connect) {
      for (const auto& a : addresses_) {
        auto s = std::make_unique<vss::net::TcpSocket>();
        if (stop || !s->connect(a, remotePort_, 2000)) continue;
        tcp_ = std::move(s);
        return true;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
    } else if (auto s = listener_.accept(200)) {
      if (!allowed(s->peerIp())) {
        LOGW("gb28181", "port {}: connection from {} refused, it is not the other side of the call", port_, s->peerIp());
        continue;
      }
      tcp_ = std::move(s);
      return true;
    }
  }
  return false;
}

void MediaPort::run() {
  util::setThreadName("gb-media");
  std::vector<uint8_t> buf(65536);
  if (way_ == Way::Udp) {
    while (!stop_) {
      std::string ip;
      int port = 0;
      const int n = udp_.recvFrom(buf.data(), buf.size(), &ip, &port, 40);
      if (n > 0 && allowed(ip)) arrived(buf.data(), static_cast<size_t>(n));
      else if (n < 0) std::this_thread::sleep_for(std::chrono::milliseconds(20));
      release(false);
    }
    return;
  }
  if (!attach(stop_, 15000)) return;
  tcp_->setRecvTimeout(1000);
  std::string data;
  while (!stop_) {
    const int n = tcp_->recvSome(buf.data(), buf.size());
    if (n == -2) continue;
    if (n <= 0) return;
    data.append(reinterpret_cast<const char*>(buf.data()), static_cast<size_t>(n));
    size_t at = 0;
    while (data.size() - at >= 2) {
      const size_t size = static_cast<size_t>(static_cast<uint8_t>(data[at]) << 8 | static_cast<uint8_t>(data[at + 1]));
      if (data.size() - at < 2 + size) break;
      inOrder(reinterpret_cast<const uint8_t*>(data.data()) + at + 2, size);
      at += 2 + size;
    }
    data.erase(0, at);
  }
}

// UDP can change the order.
void MediaPort::arrived(const uint8_t* d, size_t n) {
  if (n < 13 || (d[0] >> 6) != 2 || (d[1] >= 200 && d[1] <= 206)) return;  // RTCP
  const auto sequence = static_cast<uint16_t>(d[2] << 8 | d[3]);
  const uint32_t ssrc = static_cast<uint32_t>(d[8]) << 24 | static_cast<uint32_t>(d[9]) << 16 | static_cast<uint32_t>(d[10]) << 8 | d[11];
  if (!running_ || ssrc != ssrc_) {
    gap_ = running_;
    running_ = true;
    ssrc_ = ssrc;
    next_ = sequence;
    waiting_.clear();
  }
  const auto ahead = static_cast<int16_t>(sequence - next_);
  if (ahead < 0) {
    if (ahead > -1000) return;  // twice, or too late
    next_ = sequence;           // the camera has started again
    gap_ = true;
    waiting_.clear();
  }
  if (ahead > 0) {
    waiting_.emplace(sequence, std::pair{util::steadyMs(), std::string(reinterpret_cast<const char*>(d), n)});
    return;
  }
  inOrder(d, n);
  ++next_;
  release(false);
}

void MediaPort::release(bool all) {
  while (!waiting_.empty()) {
    auto it = waiting_.find(next_);
    if (it == waiting_.end()) {
      if (!all && waiting_.size() < kEarly &&
          std::none_of(waiting_.begin(), waiting_.end(), [now = util::steadyMs()](auto& w) { return now - w.second.first > kEarlyMs; }))
        return;
      // Lost: go on with the next one that is there.
      it = std::min_element(waiting_.begin(), waiting_.end(), [&](auto& a, auto& b) { return static_cast<uint16_t>(a.first - next_) < static_cast<uint16_t>(b.first - next_); });
      lost_ += static_cast<uint16_t>(it->first - next_);
      next_ = it->first;
      gap_ = true;
    }
    const auto packet = std::move(it->second.second);
    waiting_.erase(it);
    inOrder(reinterpret_cast<const uint8_t*>(packet.data()), packet.size());
    ++next_;
  }
}

void MediaPort::inOrder(const uint8_t* d, size_t n) {
  if (n < 13 || (d[0] >> 6) != 2 || (d[1] >= 200 && d[1] <= 206)) return;
  heard_ = util::steadyMs();
  bytes_ += n;
  receive_(d, n, std::exchange(gap_, false));
}

bool MediaPort::connect(const std::atomic<bool>& stop, int timeoutMs) {
  if (way_ == Way::Udp) return true;
  if (!attach(stop, timeoutMs)) return false;
  tcp_->setSendTimeout(3000);
  return true;
}

bool MediaPort::send(const uint8_t* d, size_t n) {
  bytes_ += n;
  if (way_ == Way::Udp) {
    udp_.sendTo(addresses_.front(), remotePort_, d, n);
    return true;  // nobody says whether it arrives
  }
  std::string framed(2 + n, 0);
  framed[0] = static_cast<char>(n >> 8), framed[1] = static_cast<char>(n);
  std::memcpy(framed.data() + 2, d, n);
  return tcp_ && tcp_->sendAll(framed.data(), framed.size());
}

// ---------------------------------------------------------------- PackCollector

// Position and size of the payload
static std::pair<size_t, size_t> payloadOf(const uint8_t* d, size_t n) {
  size_t at = 12 + 4 * static_cast<size_t>(d[0] & 15);
  if (d[0] & 0x10) {
    if (n < at + 4) return {0, 0};
    at += 4 + 4 * static_cast<size_t>(d[at + 2] << 8 | d[at + 3]);
  }
  const size_t padding = d[0] & 0x20 ? d[n - 1] : 0;
  return n <= at + padding ? std::pair<size_t, size_t>{0, 0} : std::pair{at, n - at - padding};
}

void PackCollector::flush() {
  if (!begun_ && !damaged_ && !pack_.empty()) {
    if (!firstMs_) firstMs_ = util::steadyMs();
    // Some cameras never send the list.
    begun_ = std::string_view(pack_).substr(0, 400).find(std::string_view("\0\0\1\xBC", 4)) != std::string_view::npos || util::steadyMs() - firstMs_ > 5000;
  }
  if (begun_ && !damaged_ && !pack_.empty()) out_->write(reinterpret_cast<const uint8_t*>(pack_.data()), pack_.size(), 200);
  pack_.clear();
}

void PackCollector::packet(const uint8_t* d, size_t n, bool lost) {
  const auto [at, size] = payloadOf(d, n);
  if (!size) return;
  const uint32_t time = static_cast<uint32_t>(d[4]) << 24 | static_cast<uint32_t>(d[5]) << 16 | static_cast<uint32_t>(d[6]) << 8 | d[7];
  const bool begins = size >= 4 && !std::memcmp(d + at, "\0\0\1\xBA", 4);
  if (lost) damaged_ = true;  // the one that is being put together, and this one if its beginning is missing
  if (!any_ || time != time_) {
    if (lost) pack_.clear();
    flush();
    if (any_ && !lost) damaged_ = false;
    time_ = time;
    any_ = true;
  }
  if (begins && damaged_) pack_.clear(), damaged_ = false;
  if (!damaged_) pack_.append(reinterpret_cast<const char*>(d + at), size);
  if ((d[1] & 0x80) || pack_.size() > (4u << 20)) flush();
}

// ---------------------------------------------------------------- PackWriter

void PackWriter::start(int codec, bool audio) {
  codec_ = codec;
  audio_ = audio;
}

static uint32_t crc32Mpeg(const std::string& s) {
  uint32_t crc = 0xFFFFFFFF;
  for (const char c : s) {
    crc ^= static_cast<uint32_t>(static_cast<uint8_t>(c)) << 24;
    for (int i = 0; i < 8; ++i) crc = crc << 1 ^ (crc & 0x80000000 ? 0x04C11DB7 : 0);
  }
  return crc;
}

static void put(std::string& s, std::initializer_list<uint64_t> bytes) {
  for (const auto b : bytes) s += static_cast<char>(b);
}

std::string PackWriter::head(int64_t clock, bool map) const {
  const auto t = static_cast<uint64_t>(std::max<int64_t>(0, clock)) & 0x1FFFFFFFF;
  constexpr uint32_t rate = 25000;  // in 50 bytes/s: 10 Mbit/s
  std::string s;
  put(s, {0, 0, 1, 0xBA, 0x44 | (t >> 30 & 7) << 3 | (t >> 28 & 3), t >> 20, 0x04 | (t >> 15 & 31) << 3 | (t >> 13 & 3), t >> 5, 0x04 | (t & 31) << 3, 1, rate >> 14, rate >> 6, (rate & 63) << 2 | 3, 0xF8});
  if (!map) return s;
  // System header, then the map that names the codecs
  std::string streams, types;
  if (codec_) {
    put(streams, {0xE0, 0xE8, 0x00});  // 2 MB
    put(types, {codec_ == AV_CODEC_ID_HEVC ? 0x24u : 0x1Bu, 0xE0, 0, 0});
  }
  if (audio_) {
    put(streams, {0xC0, 0xC0, 0x40});
    put(types, {0x90, 0xC0, 0, 0});  // G.711 A-law
  }
  put(s, {0, 0, 1, 0xBB, 0, 6 + streams.size(), 0x80 | rate >> 15, rate >> 7, (rate & 127) << 1 | 1, (audio_ ? 1u : 0u) << 2, 0xE0 | (codec_ ? 1u : 0u), 0xFF});
  s += streams;
  std::string psm;
  put(psm, {0, 0, 1, 0xBC, 0, 10 + types.size(), 0xE1, 0xFF, 0, 0, 0, types.size()});
  psm += types;
  const auto crc = crc32Mpeg(psm);
  put(psm, {crc >> 24, crc >> 16, crc >> 8, crc});
  return s + psm;
}

void PackWriter::pes(std::string& out, uint8_t id, const uint8_t* d, size_t n, int64_t pts, int64_t dts) {
  const auto time = [&](uint8_t mark, int64_t v) {
    const auto t = static_cast<uint64_t>(v) & 0x1FFFFFFFF;
    put(out, {uint64_t{mark} << 4 | (t >> 30 & 7) << 1 | 1, t >> 22, (t >> 15 & 127) << 1 | 1, t >> 7, (t & 127) << 1 | 1});
  };
  bool first = true;
  do {
    const bool both = first && pts != dts;
    const size_t header = first ? (both ? 10 : 5) : 0, part = std::min<size_t>(n, 65000);
    const size_t length = 3 + header + part;
    put(out, {0, 0, 1, id, length >> 8, length, 0x80u | (first ? 4u : 0u), first ? (both ? 0xC0u : 0x80u) : 0u, header});
    if (first) time(both ? 3 : 2, pts);
    if (both) time(1, dts);
    out.append(reinterpret_cast<const char*>(d), part);
    d += part, n -= part;
    first = false;
  } while (n);
}

std::string PackWriter::video(const uint8_t* d, size_t n, int64_t pts, int64_t dts, bool key) {
  auto s = head(dts, key);
  pes(s, 0xE0, d, n, pts, dts);
  return s;
}

std::string PackWriter::audio(const uint8_t* d, size_t n, int64_t pts) {
  auto s = head(pts, !codec_);
  pes(s, 0xC0, d, n, pts, pts);
  return s;
}

// ---------------------------------------------------------------- PackSender

std::string rtp(int payload, bool marker, uint16_t sequence, uint32_t time, uint32_t ssrc, const char* d, size_t n) {
  std::string s;
  s.reserve(12 + n);
  put(s, {0x80, (marker ? 0x80u : 0u) | static_cast<unsigned>(payload), static_cast<uint64_t>(sequence >> 8), sequence, time >> 24, time >> 16, time >> 8, time, ssrc >> 24, ssrc >> 16, ssrc >> 8, ssrc});
  return s.append(d, n);
}

PackSender::PackSender(std::unique_ptr<MediaPort> port, uint32_t ssrc, int payload) : AsyncSink("gb28181", 1500), port_(std::move(port)), ssrc_(ssrc), payload_(payload) {}

PackSender::~PackSender() {
  stop_ = true;
  stopWorker();
}

void PackSender::handleStart(const StreamInfoPtr& info) {
  info_ = info;
  waitKey_ = true;
  video_ = info->firstVideo();
  audio_ = info->firstAudio();
  encoder_.reset();
  if (audio_ >= 0) {
    vss::transcode::AudioSettings s;  // G.711 is what all platforms know
    s.encoder = "pcm_alaw";
    s.sampleRate = 8000;
    s.channels = 1;
    s.bitrate = 64000;
    s.frameSamples = 320;
    std::string err;
    encoder_ = std::make_unique<vss::transcode::AudioTranscoder>();
    if (!encoder_->open(info->tracks[static_cast<size_t>(audio_)], s, &err)) {
      LOGW("gb28181", "without sound: {}", err);
      encoder_.reset();
      audio_ = -1;
    }
  }
  writer_.start(video_ >= 0 ? info->tracks[static_cast<size_t>(video_)].par->codec_id : 0, audio_ >= 0);
}

void PackSender::handleEnd() { info_.reset(); }

void PackSender::handlePacket(const PacketPtr& p) {
  if (!info_ || failed_ || (p->track() != video_ && p->track() != audio_)) return;
  if (waitKey_ && video_ >= 0 && !(p->isVideo() && p->isKey())) return;
  if (!based_ && !port_->connect(stop_, 15000)) {
    failed_ = true;
    return;
  }
  const auto to90 = [](int64_t t, AVRational tb) { return av_rescale_q(t, tb, {1, 90000}); };
  // The time goes on when the camera comes back.
  if (waitKey_) base_ = (based_ ? newest_ + 3600 : 90000) - to90(p->dts(), p->timeBase());
  waitKey_ = false;
  based_ = true;
  if (p->isVideo()) {
    const int64_t dts = to90(p->dts(), p->timeBase()) + base_, pts = to90(p->pts(), p->timeBase()) + base_;
    newest_ = std::max(newest_, dts);
    send(writer_.video(p->av()->data, static_cast<size_t>(p->size()), pts, dts, p->isKey()), dts);
  } else {
    encoder_->push(p->av(), [&](AVPacket* a, AVRational tb) {
      const int64_t t = to90(a->pts, tb) + base_;
      if (t >= 0) send(writer_.audio(a->data, static_cast<size_t>(a->size), t), t);
    });
  }
}

void PackSender::send(const std::string& pack, int64_t time) {
  for (size_t at = 0, count = 0; at < pack.size() && !failed_ && !stop_; at += kPayload) {
    const size_t n = std::min(kPayload, pack.size() - at);
    const auto packet = rtp(payload_, at + n == pack.size(), sequence_++, static_cast<uint32_t>(time), ssrc_, pack.data() + at, n);
    if (!port_->send(reinterpret_cast<const uint8_t*>(packet.data()), packet.size())) failed_ = true;
    if (++count % 40 == 0) std::this_thread::sleep_for(std::chrono::milliseconds(1));  // large pictures must not fill the buffers on the way
  }
}

}  // namespace relay::gb
