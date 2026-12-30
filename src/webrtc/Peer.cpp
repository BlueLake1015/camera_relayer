#include "webrtc/Peer.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace relay::webrtc {
namespace {

constexpr int64_t kConnectMs = 15000;    // to find a way and agree on keys
constexpr int64_t kSilenceMs = 20000;    // without a sign of life
constexpr int64_t kKeyframeMs = 2000;    // cameras send keyframes only on request: segments need them
constexpr int64_t kReorderMs = 15;       // before a packet counts as lost
constexpr int64_t kGiveUpMs = 400;       // for a lost packet
constexpr size_t kHistory = 2048;        // packets that can be sent again

uint32_t be32(const uint8_t* p) { return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3]; }
uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>(p[0] << 8 | p[1]); }
std::string be32(uint32_t v) { return {char(v >> 24), char(v >> 16), char(v >> 8), char(v)}; }
std::string be16(uint32_t v) { return {char(v >> 8), char(v)}; }
const uint8_t* u8(const std::string& s) { return reinterpret_cast<const uint8_t*>(s.data()); }

std::string letters(size_t n) {  // ICE only allows letters, digits, + and /
  auto s = crypto::hex(crypto::randomBytes(n));
  return s;
}
uint32_t random32() { return be32(u8(crypto::randomBytes(4))) | 1; }

// Middle 32 bits of the NTP time, as in RTCP reports.
uint32_t ntpNow() {
  const int64_t ms = util::nowMs();
  return static_cast<uint32_t>((ms / 1000 + 2208988800) << 16 | (ms % 1000) * 65536 / 1000);
}

// Header of one RTCP packet. `body` starts behind the first SSRC.
std::string control(int count, int type, uint32_t ssrc, const std::string& body) {
  return std::string{char(0x80 | count), char(type)} + be16(static_cast<uint32_t>(4 + body.size()) / 4) + be32(ssrc) + body;
}

bool knowsKeyframes(const std::string& codec) { return codec == "H264" || codec == "H265"; }

// Does a keyframe begin in this payload?
bool keyframe(const std::string& codec, const uint8_t* p, size_t n) {
  if (n < 4) return false;
  if (codec == "H264") {
    const int type = p[0] & 31;
    if (type == 28) return p[1] & 0x80 && ((p[1] & 31) == 5 || (p[1] & 31) == 7);
    if (type == 24) return (p[3] & 31) == 7 || (p[3] & 31) == 5;
    return type == 5 || type == 7;
  }
  if (codec == "H265") {
    const auto key = [](int t) { return (t >= 16 && t <= 21) || t == 32 || t == 33; };
    const int type = p[0] >> 1 & 63;
    if (type == 49) return p[2] & 0x80 && key(p[2] & 63);
    if (type == 48) return n > 4 && key(p[4] >> 1 & 63);
    return key(type);
  }
  return false;
}

size_t payloadAt(const std::string& p) {
  size_t h = 12 + 4 * size_t(u8(p)[0] & 15);
  if (u8(p)[0] & 0x10 && h + 4 <= p.size()) h += 4 + 4 * size_t{be16(u8(p) + h + 2)};
  return std::min(h, p.size());
}

}  // namespace

Peer::Peer(Send send, Receive receive)
    : send_(std::move(send)),
      receive_(std::move(receive)),
      ufrag_(letters(4)),
      pwd_(letters(16)),
      startedMs_(util::steadyMs()),
      dtls_([this](const uint8_t* d, size_t n) {
        if (remote_.port) send_(remote_, d, n);
      }),
      ssrc_(random32()) {}

std::string Peer::error() const {
  std::lock_guard lock(mu_);
  return error_;
}

json Peer::status() const {
  std::lock_guard lock(mu_);
  return {{"remote", remote_.port ? remote_.text() : ""}, {"cipher", dtls_.cipher()}, {"bytes", bytes_}, {"rtt_ms", std::round(rttMs_ * 10) / 10}, {"lost", lost_}, {"sent_again", sentAgain_}};
}

void Peer::connect(const Sdp& remote, bool offered) {
  std::lock_guard lock(mu_);
  remoteUfrag_ = remote.ufrag;
  remotePwd_ = remote.pwd;
  remoteFingerprint_ = remote.fingerprint;
  // Whoever answers chooses. We begin when we may, which saves a round trip.
  client_ = remote.setup != "active";
  controlling_ = offered || remote.lite;
  searching_ = offered || remote.lite;
  if (searching_)
    for (const auto& c : remote.candidates)
      if (std::none_of(candidates_.begin(), candidates_.end(), [&](auto& x) { return x.address == c; })) candidates_.push_back({c});
  ready_ = true;
}

void Peer::expect(const std::vector<Media>& media) {
  std::lock_guard lock(mu_);
  for (const auto& m : media)
    for (const auto& c : m.codecs) {
      Incoming i;
      i.video = m.kind == "video";
      i.clock = c.clock;
      i.codec = c.name;
      expected_[c.payload] = i;
    }
}

// ---------------------------------------------------------------- the way to the other side

void Peer::check(Candidate& c) {
  Stun s;
  s.id = crypto::randomBytes(12);
  s.attributes[Stun::Username] = remoteUfrag_ + ":" + ufrag_;
  s.attributes[Stun::Priority] = be32(0x6E7F00FF);
  s.attributes[controlling_ ? Stun::IceControlling : Stun::IceControlled] = tieBreaker_;
  if (controlling_) s.attributes[Stun::UseCandidate] = "";
  if (asked_.size() > 500) asked_.clear();
  asked_.insert(s.id);
  c.sentMs = util::steadyMs();
  ++c.tries;
  const auto m = s.write(remotePwd_);
  send_(c.address, u8(m), m.size());
}

void Peer::use(const Address& a) {
  remote_ = a;
  if (!dtls_.started()) dtls_.start(client_, remoteFingerprint_);
}

void Peer::stun(const Address& from, const uint8_t* data, size_t size) {
  const auto m = Stun::parse(data, size);
  if (!m) return;
  const auto has = [&](uint16_t a) { return m->attributes.count(a) > 0; };
  if (m->type == Stun::Request) {
    const auto user = m->attributes.find(Stun::Username);
    if (user == m->attributes.end() || user->second != ufrag_ + ":" + remoteUfrag_ || !Stun::authentic(data, size, pwd_)) return;
    heardMs_ = util::steadyMs();
    if (known_.size() > 100) known_.clear();
    known_.insert(from);
    Stun answer;
    answer.type = Stun::Success;
    answer.id = m->id;
    answer.attributes[Stun::XorMappedAddress] = answer.xorAddress(from);
    const auto out = answer.write(pwd_);
    send_(from, u8(out), out.size());
    if (!searching_) {
      if (!remote_.port || has(Stun::UseCandidate)) use(from);
    } else if (std::none_of(candidates_.begin(), candidates_.end(), [&](auto& c) { return c.address == from; }) && candidates_.size() < 64) {
      candidates_.push_back({from});  // not announced, for example behind a router
    }
    return;
  }
  if (!asked_.erase(m->id) || !Stun::authentic(data, size, remotePwd_)) return;
  if (m->type == Stun::Error) {
    const auto e = m->attributes.find(Stun::ErrorCode);
    if (e != m->attributes.end() && e->second.size() >= 4 && e->second[2] == 4 && e->second[3] == 87) controlling_ = !controlling_;  // role conflict
  } else if (m->type == Stun::Success) {
    heardMs_ = util::steadyMs();
    known_.insert(from);
    if (!remote_.port) use(from);
  }
}

// ---------------------------------------------------------------- packets

void Peer::receive(const Address& from, const uint8_t* data, size_t size) {
  std::lock_guard lock(mu_);
  if (!ready_ || state_ == State::Closed || size < 2) return;
  if (Stun::is(data, size)) return stun(from, data, size);
  if (!known_.count(from)) return;
  if (data[0] >= 20 && data[0] <= 63) {
    if (!dtls_.started()) use(from);
    dtls_.receive(data, size);
    if (dtls_.closed()) return end(dtls_.error());
    if (dtls_.connected() && state_ == State::Waiting) {
      tx_ = std::make_unique<SrtpSender>(dtls_.sendKey());
      rx_.setKeys({dtls_.receiveKey()});
      state_ = State::Connected;
    }
    return;
  }
  if (data[0] < 128 || data[0] > 191 || state_ != State::Connected) return;
  const auto plain = rx_.unprotect(data, size);
  if (plain.size() < 8) return;
  heardMs_ = util::steadyMs();
  if (u8(plain)[1] >= 192 && u8(plain)[1] <= 223) rtcp(plain);
  else rtp(plain);
  if (receive_) receive_(u8(plain), plain.size());
}

void Peer::send(const uint8_t* data, size_t size) {
  std::lock_guard lock(mu_);
  if (state_ != State::Connected || !tx_ || size < 12) return;
  auto packet = tx_->protect(data, size);
  if (packet.empty()) return;
  send_(remote_, u8(packet), packet.size());
  bytes_ += packet.size();
  if (data[1] >= 192 && data[1] <= 223) return;
  auto& history = sent_[be32(data + 8)];
  history.resize(kHistory);
  history[be16(data + 2) % kHistory] = std::move(packet);
}

void Peer::sendAgain(uint32_t ssrc, uint16_t seq) {
  const auto it = sent_.find(ssrc);
  if (it == sent_.end()) return;
  const auto& p = it->second[seq % kHistory];
  if (p.size() < 4 || be16(u8(p) + 2) != seq) return;
  send_(remote_, u8(p), p.size());
  bytes_ += p.size();
  ++sentAgain_;
}

void Peer::rtp(const std::string& p) {
  if (p.size() < 12) return;
  const uint32_t ssrc = be32(u8(p) + 8);
  auto it = incoming_.find(ssrc);
  if (it == incoming_.end()) {
    const auto e = expected_.find(u8(p)[1] & 127);
    if (e == expected_.end() || incoming_.size() >= 16) return;
    it = incoming_.emplace(ssrc, e->second).first;
  }
  Incoming& in = it->second;
  const int64_t now = util::steadyMs();
  const uint16_t seq = be16(u8(p) + 2);
  if (!in.started) {
    in.started = true;
    in.top = in.base = 65536 + uint64_t{seq};
    in.keyframeMs = now;
  }
  ++in.received;
  const auto step = static_cast<int16_t>(seq - static_cast<uint16_t>(in.top));
  const uint64_t index = in.top + static_cast<uint64_t>(static_cast<int64_t>(step));
  if (step > 0) {
    if (in.video && step < 1000)
      for (uint64_t i = in.top + 1; i < index; ++i) in.missing[i] = {now};
    in.top = index;
  } else {
    in.missing.erase(index);
  }
  const double transit = static_cast<double>(now) * in.clock / 1000 - be32(u8(p) + 4);
  if (in.received > 1 && std::abs(transit - in.transit) < in.clock * 10.0) in.jitter += (std::abs(transit - in.transit) - in.jitter) / 16;
  in.transit = transit;
  const size_t at = payloadAt(p);
  if (in.video && keyframe(in.codec, u8(p) + at, p.size() - at)) in.keyframeMs = now;
}

void Peer::rtcp(const std::string& all) {
  for (size_t at = 0; at + 8 <= all.size();) {
    const uint8_t* p = u8(all) + at;
    const size_t size = 4 + 4 * size_t{be16(p + 2)};
    if (at + size > all.size()) return;
    const int count = p[0] & 31, type = p[1];
    if (type == 200 && size >= 28) {
      if (const auto it = incoming_.find(be32(p + 4)); it != incoming_.end()) {
        it->second.reportId = be32(p + 10);
        it->second.reportMs = util::steadyMs();
      }
    }
    if (type == 200 || type == 201)
      for (size_t b = type == 200 ? 28 : 8, i = 0; i < static_cast<size_t>(count) && b + 24 <= size; ++i, b += 24) {
        if (!sent_.count(be32(p + b))) continue;
        lost_ = std::max<int64_t>(lost_, static_cast<int32_t>(be32(p + b + 4) << 8) >> 8);
        if (const uint32_t last = be32(p + b + 16)) {
          const double ms = static_cast<int32_t>(ntpNow() - last - be32(p + b + 20)) * 1000.0 / 65536;
          if (ms >= 0 && ms < 10000) rttMs_ = rttMs_ ? rttMs_ * 0.8 + ms * 0.2 : ms;
        }
      }
    if (type == 205 && count == 1)
      for (size_t f = 12; f + 4 <= size; f += 4) {
        const uint16_t first = be16(p + f), more = be16(p + f + 2);
        sendAgain(be32(p + 8), first);
        for (int i = 0; i < 16; ++i)
          if (more >> i & 1) sendAgain(be32(p + 8), static_cast<uint16_t>(first + 1 + i));
      }
    at += size;
  }
}

void Peer::sendControl(const std::string& packets) {
  const auto p = tx_->protect(u8(packets), packets.size());
  send_(remote_, u8(p), p.size());
}

// Reports, requests for lost packets and for keyframes.
void Peer::feedback(int64_t now) {
  std::string out;
  const auto begin = [&] {  // every compound packet starts with a report
    if (out.empty()) out = control(0, 201, ssrc_, "");
  };
  const bool report = now - reportedMs_ >= 1000;
  if (report && !incoming_.empty()) {
    reportedMs_ = now;
    std::string blocks, ssrcs;
    int count = 0;
    for (auto& [ssrc, in] : incoming_) {
      const uint64_t expected = in.top - in.base + 1;
      const int64_t newly = static_cast<int64_t>(expected - in.expectedBefore) - static_cast<int64_t>(in.received - in.receivedBefore);
      const uint64_t span = expected - in.expectedBefore;
      const auto fraction = newly > 0 && span ? static_cast<uint32_t>(std::min<int64_t>(255, newly * 256 / static_cast<int64_t>(span))) : 0;
      const auto lost = static_cast<uint32_t>(std::clamp<int64_t>(static_cast<int64_t>(expected) - static_cast<int64_t>(in.received), 0, 0x7FFFFF));
      in.expectedBefore = expected;
      in.receivedBefore = in.received;
      blocks += be32(ssrc) + be32(fraction << 24 | lost) + be32(static_cast<uint32_t>(in.top - 65536)) + be32(static_cast<uint32_t>(in.jitter)) + be32(in.reportId) +
                be32(in.reportId ? static_cast<uint32_t>((now - in.reportMs) * 65536 / 1000) : 0);
      ssrcs += be32(ssrc);
      ++count;
    }
    out = control(count, 201, ssrc_, blocks);
    // Browsers begin with a very low bit rate if nobody tells them that there is more: 30 Mbit/s.
    constexpr uint32_t kBitrate = 30000000 >> 7;
    out += control(15, 206, ssrc_, be32(uint32_t{0}) + "REMB" + be32(static_cast<uint32_t>(count) << 24 | uint32_t{7} << 18 | kBitrate) + ssrcs);
  }
  for (auto& [ssrc, in] : incoming_) {
    if (!in.video) continue;
    std::vector<uint16_t> ask;
    bool gone = false;
    const int64_t again = std::clamp<int64_t>(static_cast<int64_t>(rttMs_ * 1.5), 40, 200);
    std::erase_if(in.missing, [&](auto& m) {
      if (now - m.second.sinceMs > kGiveUpMs) return gone = true;
      if (now - m.second.sinceMs >= kReorderMs && now - m.second.askedMs >= again) {
        m.second.askedMs = now;
        ask.push_back(static_cast<uint16_t>(m.first));
      }
      return false;
    });
    if (!ask.empty()) {
      begin();
      std::string list;
      for (size_t i = 0; i < ask.size();) {
        const uint16_t first = ask[i++];
        uint32_t more = 0;
        for (; i < ask.size() && static_cast<uint16_t>(ask[i] - first) <= 16; ++i) more |= 1u << static_cast<uint16_t>(ask[i] - first - 1);
        list += be16(first) + be16(more);
        if (list.size() >= 800) break;
      }
      out += control(1, 205, ssrc_, be32(ssrc) + list);
    }
    // The picture is damaged until the next keyframe, or there has been none for too long.
    if ((gone || now - in.keyframeMs > kKeyframeMs) && now - in.askedMs > 500) {
      in.askedMs = now;
      if (!knowsKeyframes(in.codec)) in.keyframeMs = now;  // it will come
      begin();
      out += control(1, 206, ssrc_, be32(ssrc));
    }
  }
  if (!out.empty()) sendControl(out);
}

// ---------------------------------------------------------------- time

void Peer::end(const std::string& why) {
  if (state_ == State::Closed) return;
  error_ = why;
  state_ = State::Closed;
}

void Peer::close(const std::string& why) {
  std::lock_guard lock(mu_);
  dtls_.close();
  end(why);
}

void Peer::tick() {
  std::lock_guard lock(mu_);
  if (!ready_ || state_ == State::Closed) return;
  const int64_t now = util::steadyMs();
  dtls_.tick();
  if (dtls_.closed()) return end(dtls_.error());
  if (state_ == State::Waiting && now - startedMs_ > kConnectMs)
    return end(!heardMs_ ? "nothing arrives from the other side: is UDP blocked by a firewall?" : "the connection was not made in time");
  if (state_ == State::Connected && now - heardMs_ > kSilenceMs) return end("connection lost");
  if (searching_) {
    if (!remote_.port) {
      for (auto& c : candidates_)
        if (now - c.sentMs >= std::min(100 << std::min(c.tries, 4), 1000)) check(c);
    } else if (now - checkedMs_ > 2500) {  // shows that both sides still agree
      checkedMs_ = now;
      Candidate c{remote_};
      check(c);
    }
  }
  if (state_ == State::Connected) feedback(now);
}

}  // namespace relay::webrtc
