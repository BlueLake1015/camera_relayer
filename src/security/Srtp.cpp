#include "security/Srtp.h"

#include <openssl/evp.h>

#include <cstring>

namespace relay {
namespace {

constexpr size_t kTag = 10;
constexpr uint32_t kMaxRollover = 4096;  // about 270 million packets

uint32_t be32(const uint8_t* p) { return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3]; }
std::string be32(uint32_t v) { return {char(v >> 24), char(v >> 16), char(v >> 8), char(v)}; }

std::string aesCtr(std::string_view key, const std::string& iv, std::string_view in) {
  std::string out(in.size(), '\0');
  EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
  int n = 0;
  EVP_EncryptInit_ex(c, EVP_aes_128_ctr(), nullptr, reinterpret_cast<const uint8_t*>(key.data()), reinterpret_cast<const uint8_t*>(iv.data()));
  EVP_EncryptUpdate(c, reinterpret_cast<uint8_t*>(out.data()), &n, reinterpret_cast<const uint8_t*>(in.data()), static_cast<int>(in.size()));
  EVP_CIPHER_CTX_free(c);
  return out;
}

// RFC 3711, 4.3.1 with a key derivation rate of zero.
std::string kdf(std::string_view master, uint8_t label, size_t n) {
  std::string iv(master.substr(16, 14));
  iv[7] = static_cast<char>(iv[7] ^ label);
  iv.append(2, '\0');
  return aesCtr(master.substr(0, 16), iv, std::string(n, '\0'));
}

std::string cipherIv(const std::string& salt, uint32_t ssrc, uint64_t index) {  // 4.1.1
  std::string iv = salt + std::string(2, '\0');
  for (int i = 0; i < 4; ++i) iv[4 + i] = static_cast<char>(iv[4 + i] ^ static_cast<char>(ssrc >> (24 - 8 * i)));
  for (int i = 0; i < 6; ++i) iv[8 + i] = static_cast<char>(iv[8 + i] ^ static_cast<char>(index >> (40 - 8 * i)));
  return iv;
}

std::string tag(const std::string& key, std::string_view packet, uint32_t roc) {
  return crypto::hmacSha1(key, std::string(packet) + be32(roc)).substr(0, kTag);
}

// Bytes before the payload, 0 if the packet is malformed.
size_t rtpHeader(const uint8_t* d, size_t n) {
  if (n < 12 || d[0] >> 6 != 2) return 0;
  size_t h = 12 + 4 * size_t(d[0] & 0x0F);
  if (d[0] & 0x10) {
    if (h + 4 > n) return 0;
    h += 4 + 4 * size_t(d[h + 2] << 8 | d[h + 3]);
  }
  return h <= n ? h : 0;
}

bool isRtcp(const uint8_t* d) { return d[1] >= 192 && d[1] <= 223; }

}  // namespace

SrtpKeys::SrtpKeys(std::string_view m) {
  rtp = {kdf(m, 0, 16), kdf(m, 2, 14), kdf(m, 1, 20)};
  rtcp = {kdf(m, 3, 16), kdf(m, 5, 14), kdf(m, 4, 20)};
}

std::string SrtpSender::protect(const uint8_t* d, size_t n) {
  if (n < 8 || d[0] >> 6 != 2) return {};
  const std::string_view in(reinterpret_cast<const char*>(d), n);
  if (isRtcp(d)) {
    const uint32_t ssrc = be32(d + 4);
    const uint32_t index = streams_[ssrc].rtcpIndex++ & 0x7FFFFFFF;
    std::string out(in.substr(0, 8));
    out += aesCtr(keys_.rtcp.key, cipherIv(keys_.rtcp.salt, ssrc, index), in.substr(8));
    out += be32(index | 0x80000000);
    return out + crypto::hmacSha1(keys_.rtcp.auth, out).substr(0, kTag);
  }
  const size_t h = rtpHeader(d, n);
  if (!h) return {};
  const uint32_t ssrc = be32(d + 8);
  const auto seq = static_cast<uint16_t>(d[2] << 8 | d[3]);
  Stream& s = streams_[ssrc];
  if (s.started && seq < s.seq && s.seq - seq > 0x8000) ++s.roc;
  s.started = true;
  s.seq = seq;
  std::string out(in.substr(0, h));
  out += aesCtr(keys_.rtp.key, cipherIv(keys_.rtp.salt, ssrc, uint64_t(s.roc) << 16 | seq), in.substr(h));
  return out + tag(keys_.rtp.auth, out, s.roc);
}

void SrtpReceiver::setKeys(const std::vector<std::string>& masters) {
  std::map<std::string, SrtpKeys> next;
  for (const auto& m : masters)
    if (m.size() == 30) next.emplace(m, SrtpKeys(m));
  keys_ = std::move(next);
}

std::string SrtpReceiver::unprotect(const uint8_t* d, size_t n) {
  std::string out;
  if (n >= 12 + kTag && d[0] >> 6 == 2) out = isRtcp(d) ? rtcp(d, n, be32(d + 4)) : rtp(d, n, be32(d + 8));
  ++(out.empty() ? refused_ : accepted_);
  return out;
}

std::string SrtpReceiver::rtp(const uint8_t* d, size_t n, uint32_t ssrc) {
  const std::string_view in(reinterpret_cast<const char*>(d), n);
  const size_t h = rtpHeader(d, n - kTag);
  if (!h) return {};
  const auto body = in.substr(0, n - kTag), sent = in.substr(n - kTag);
  const auto seq = static_cast<uint16_t>(d[2] << 8 | d[3]);
  const auto known = streams_.find(ssrc);
  Stream s = known == streams_.end() ? Stream{} : known->second;
  const auto matches = [&](const SrtpKeys& k, uint32_t roc) { return crypto::constantTimeEquals(tag(k.rtp.auth, body, roc), sent); };

  uint32_t roc = 0;
  const SrtpKeys* use = nullptr;
  if (const auto k = keys_.find(s.master); s.started && k != keys_.end()) {  // 3.3.1
    roc = static_cast<uint32_t>(s.top >> 16);
    const int diff = int(seq) - int(s.top & 0xFFFF);
    if (diff < -0x8000) ++roc;
    else if (diff > 0x8000 && roc) --roc;
    if (matches(k->second, roc)) use = &k->second;
  }
  if (!use) {
    // New sender, new key, or we joined late: the rollover counter is not transmitted, so try
    // them all. Limited, because anybody can send packets that match nothing.
    const int64_t now = util::steadyMs();
    if (s.searchedMs && now - s.searchedMs < 500) return {};
    if (known == streams_.end() && streams_.size() >= 64) streams_.clear();
    streams_[ssrc].searchedMs = now;
    for (auto& [master, k] : keys_)
      for (uint32_t r = 0; r < kMaxRollover && !use; ++r)
        if (matches(k, r)) {
          use = &k;
          roc = r;
          s = Stream{};
          s.master = master;
        }
    if (!use) return {};
  }
  const uint64_t index = uint64_t(roc) << 16 | seq;
  if (!s.started || index > s.top) {
    const uint64_t shift = s.started ? index - s.top : s.window.size();
    if (shift >= s.window.size()) s.window.reset();
    else s.window <<= shift;
    s.window.set(0);
    s.top = index;
  } else {
    const uint64_t age = s.top - index;
    if (age >= s.window.size() || s.window[age]) return {};  // replayed, or too old to tell
    s.window.set(age);
  }
  s.started = true;
  streams_[ssrc] = s;
  return std::string(body.substr(0, h)) + aesCtr(use->rtp.key, cipherIv(use->rtp.salt, ssrc, index), body.substr(h));
}

std::string SrtpReceiver::rtcp(const uint8_t* d, size_t n, uint32_t ssrc) {
  const std::string_view in(reinterpret_cast<const char*>(d), n);
  const auto body = in.substr(0, n - kTag), sent = in.substr(n - kTag);
  for (auto& [master, k] : keys_) {
    if (!crypto::constantTimeEquals(crypto::hmacSha1(k.rtcp.auth, body).substr(0, kTag), sent)) continue;
    const uint32_t e = be32(d + n - kTag - 4), index = e & 0x7FFFFFFF;
    if (auto it = streams_.find(ssrc); it != streams_.end() && it->second.master == master) {
      if (it->second.rtcpTop && index + 1 <= it->second.rtcpTop) return {};
      it->second.rtcpTop = uint64_t{index} + 1;
    }
    const auto payload = body.substr(8, body.size() - 12);
    return std::string(body.substr(0, 8)) +
           (e & 0x80000000 ? aesCtr(k.rtcp.key, cipherIv(k.rtcp.salt, ssrc, index), payload) : std::string(payload));
  }
  return {};
}

std::string srtpCryptoLine(std::string_view master) {
  return "1 AES_CM_128_HMAC_SHA1_80 inline:" + crypto::base64(master);
}

}  // namespace relay
