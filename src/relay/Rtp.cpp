#include "relay/Rtp.h"

#include <cstring>

namespace relay {

using namespace vss::media;

static uint32_t random32() {
  uint32_t v;
  std::memcpy(&v, crypto::randomBytes(4).data(), 4);
  return v ? v : 1;
}

static std::vector<int> rtpTracks(const StreamInfo& info) {
  std::vector<int> out;
  if (info.firstVideo() >= 0) out.push_back(info.firstVideo());
  if (info.firstAudio() >= 0) out.push_back(info.firstAudio());
  return out;
}

static ByteMuxer::Options options(int track, size_t position, uint32_t ssrc) {
  ByteMuxer::Options o;
  o.format = "rtp";
  o.tracks = {track};
  o.maxPacketSize = 1400 - 32;  // room for the SRTP tag
  o.bufferSize = 4096;
  o.muxOptions = {{"payload_type", 96 + static_cast<int>(position)}};
  if (ssrc) o.muxOptions["ssrc"] = ByteMuxer::rtpSsrcOption(ssrc);
  return o;
}

std::string rtpSdp(const StreamInfo& src, const std::string& title, const std::string& address, int port, const std::string& master) {
  StreamInfo info = src;
  info.metadata["title"] = title;
  std::vector<std::unique_ptr<ByteMuxer>> muxers;
  std::vector<ByteMuxer*> list;
  for (int t : rtpTracks(info)) {
    auto m = std::make_unique<ByteMuxer>();
    if (!m->open(info, options(t, muxers.size(), 0), [](const uint8_t*, size_t) {})) continue;
    list.push_back(m.get());
    muxers.push_back(std::move(m));
  }
  std::string out;
  int media = 0;
  for (std::string line : util::split(ByteMuxer::sdp(list), '\n')) {
    line = util::trim(line);
    if (line.rfind("c=", 0) == 0 || line.rfind("a=control:", 0) == 0) continue;
    if (line.rfind("m=", 0) == 0) {
      // "m=video 0 RTP/AVP 96"
      auto f = util::split(line, ' ');
      if (f.size() < 4) continue;
      f[1] = std::to_string(port + 2 * media++);
      if (!master.empty()) f[2] = "RTP/SAVP";
      line = util::join(f, " ") + "\r\nc=IN IP4 " + address;
      if (!master.empty()) line += "\r\na=crypto:" + srtpCryptoLine(master);
    }
    out += line + "\r\n";
  }
  return out;
}

// ---------------------------------------------------------------- RtpSender

RtpSender::RtpSender(std::string host, int port, std::shared_ptr<KeyRing> keys) : host_(std::move(host)), port_(port), keys_(std::move(keys)) {}

bool RtpSender::open(const StreamInfo& info, std::string* err) {
  close();
  for (const auto& a : vss::net::resolve(host_))
    if (a.find(':') == std::string::npos) {
      address_ = a;
      break;
    }
  if (address_.empty() || !socket_.bind("", 0)) {
    *err = address_.empty() ? "unknown host " + host_ : "cannot open a UDP socket";
    return false;
  }
  socket_.setBroadcast(true);
  for (int t : rtpTracks(info)) {
    auto m = std::make_unique<ByteMuxer>();
    const size_t k = muxers_.size();
    const uint32_t ssrc = random32();
    if (m->open(info, options(t, k, ssrc), [this, k, ssrc](const uint8_t* d, size_t n) { send(k, ssrc, d, n); })) muxers_.push_back(std::move(m));
    else LOGW("rtp", "{}: {}", info.tracks[t].codecName(), m->error());
  }
  if (muxers_.empty()) *err = "no track can be sent over RTP";
  return !muxers_.empty();
}

void RtpSender::close() {
  for (auto& m : muxers_) m->close(false);
  muxers_.clear();
  socket_.close();
  address_.clear();
  epoch_.reset();
}

bool RtpSender::write(const Packet& pkt) {
  if (keys_) {
    if (const auto e = keys_->current(); !epoch_ || e->id != epoch_->id) {
      epoch_ = e;
      srtp_ = std::make_unique<SrtpSender>(e->srtpKey());
      ssrcMask_ = random32();
    }
  }
  bool ok = true;
  for (auto& m : muxers_) ok &= m->write(pkt);
  return ok;
}

void RtpSender::send(size_t track, uint32_t ssrc, const uint8_t* data, size_t size) {
  if (size < 8) return;
  const bool rtcp = data[1] >= 192 && data[1] <= 223;
  const int port = port_ + static_cast<int>(track) * 2 + (rtcp ? 1 : 0);
  std::string packet(reinterpret_cast<const char*>(data), size);
  if (srtp_) {
    const auto put = [&](size_t at) {
      const uint32_t v = ssrc ^ ssrcMask_;
      for (int i = 0; i < 4; ++i) packet[at + i] = static_cast<char>(v >> (24 - 8 * i));
    };
    if (!rtcp) {
      put(8);
    } else {  // sender report, description and goodbye in one packet
      const std::string own = {char(ssrc >> 24), char(ssrc >> 16), char(ssrc >> 8), char(ssrc)};
      for (size_t at = 0; at + 8 <= size; at += 4 + 4 * size_t(data[at + 2] << 8 | data[at + 3]))
        if (packet.compare(at + 4, 4, own) == 0) put(at + 4);
    }
    packet = srtp_->protect(reinterpret_cast<const uint8_t*>(packet.data()), packet.size());
  }
  if (!packet.empty() && socket_.sendTo(address_, port, packet.data(), packet.size())) bytes_ += packet.size();
}

// ---------------------------------------------------------------- SrtpListener

SrtpListener::SrtpListener(std::string bind, int port, std::shared_ptr<PacketQueue> out) : bind_(std::move(bind)), port_(port), out_(std::move(out)) {}

SrtpListener::~SrtpListener() {
  stop_ = true;
  if (thread_.joinable()) thread_.join();
}

bool SrtpListener::start() {
  for (int i = 0; i < 4; ++i)
    if (!sockets_[i].bind(bind_, port_ + i)) return false;
  thread_ = std::thread([this] { run(); });
  return true;
}

void SrtpListener::setKeys(const std::vector<std::string>& masters, bool plain) {
  std::lock_guard lock(mu_);
  srtp_.setKeys(masters);
  plain_ = plain;
}

uint64_t SrtpListener::refused() const {
  std::lock_guard lock(mu_);
  return srtp_.refused();
}

json SrtpListener::status() const {
  std::lock_guard lock(mu_);
  return {{"accepted", srtp_.accepted()}, {"refused", srtp_.refused()}};
}

void SrtpListener::run() {
  util::setThreadName("srtp-in");
  std::vector<uint8_t> buf(65536);
  while (!stop_) {
    bool any = false;
    for (int i = 0; i < 4; ++i)
      for (int k = 0; k < 64; ++k) {
        const int n = sockets_[i].recvFrom(buf.data(), buf.size(), nullptr, nullptr, 0);
        if (n <= 0) break;
        any = true;
        std::string plain;
        {
          std::lock_guard lock(mu_);
          plain = plain_ ? std::string(buf.begin(), buf.begin() + n) : srtp_.unprotect(buf.data(), static_cast<size_t>(n));
        }
        if (!plain.empty()) out_->push(reinterpret_cast<const uint8_t*>(plain.data()), plain.size());
      }
    if (!any) std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
}

}  // namespace relay
