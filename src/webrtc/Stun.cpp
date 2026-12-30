#include "webrtc/Stun.h"

#include <array>

#include "net/Socket.h"

namespace relay::webrtc {
namespace {

constexpr uint32_t kCookie = 0x2112A442;

uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>(p[0] << 8 | p[1]); }
std::string be16(size_t v) { return {char(v >> 8), char(v)}; }
std::string be32(uint32_t v) { return {char(v >> 24), char(v >> 16), char(v >> 8), char(v)}; }

uint32_t crc32(std::string_view s) {
  static const auto table = [] {
    std::array<uint32_t, 256> t{};
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (int k = 0; k < 8; ++k) c = c & 1 ? 0xEDB88320u ^ c >> 1 : c >> 1;
      t[i] = c;
    }
    return t;
  }();
  uint32_t c = 0xFFFFFFFF;
  for (const char ch : s) c = table[(c ^ static_cast<uint8_t>(ch)) & 0xFF] ^ c >> 8;
  return ~c;
}

void setLength(std::string& m, size_t length) { m.replace(2, 2, be16(length)); }

void append(std::string& m, uint16_t type, std::string_view value) {
  m += be16(type) + be16(value.size());
  m += value;
  m.append((4 - value.size() % 4) % 4, '\0');
}

}  // namespace

bool Stun::is(const uint8_t* d, size_t n) { return n >= 20 && d[0] < 4 && d[4] == 0x21 && d[5] == 0x12 && d[6] == 0xA4 && d[7] == 0x42; }

std::optional<Stun> Stun::parse(const uint8_t* d, size_t n) {
  if (!is(d, n) || size_t{be16(d + 2)} + 20 != n || n % 4) return std::nullopt;
  Stun s;
  s.type = be16(d);
  s.id.assign(reinterpret_cast<const char*>(d) + 8, 12);
  for (size_t at = 20; at + 4 <= n;) {
    const size_t size = be16(d + at + 2);
    if (at + 4 + size > n) return std::nullopt;
    s.attributes.emplace(be16(d + at), std::string(reinterpret_cast<const char*>(d) + at + 4, size));
    at += 4 + (size + 3) / 4 * 4;
  }
  return s;
}

bool Stun::authentic(const uint8_t* d, size_t n, const std::string& password) {
  for (size_t at = 20; at + 4 <= n;) {
    const size_t size = be16(d + at + 2);
    if (be16(d + at) == Integrity) {
      if (size != 20 || at + 24 > n) return false;
      // Covers everything in front of it, with a length that ends behind it.
      std::string head(reinterpret_cast<const char*>(d), at);
      setLength(head, at + 24 - 20);
      return crypto::constantTimeEquals(crypto::hmacSha1(password, head), std::string_view(reinterpret_cast<const char*>(d) + at + 4, 20));
    }
    at += 4 + (size + 3) / 4 * 4;
  }
  return false;
}

std::string Stun::write(const std::string& password) const {
  std::string m = be16(type) + be16(size_t{0}) + be32(kCookie) + id;
  for (const auto& [t, value] : attributes)
    if (t != Integrity && t != Fingerprint) append(m, t, value);
  setLength(m, m.size() + 24 - 20);
  append(m, Integrity, crypto::hmacSha1(password, m));
  setLength(m, m.size() + 8 - 20);
  append(m, Fingerprint, be32(crc32(m) ^ 0x5354554E));
  return m;
}

std::string Stun::xorAddress(const Address& a) const {
  uint32_t ip = 0;
  for (const auto& part : util::split(a.ip, '.')) ip = ip << 8 | static_cast<uint32_t>(std::atoi(part.c_str()) & 0xFF);
  return std::string{'\0', '\1'} + be16(static_cast<size_t>(a.port) ^ kCookie >> 16) + be32(ip ^ kCookie);
}

}  // namespace relay::webrtc
