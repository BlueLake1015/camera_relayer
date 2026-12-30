#pragma once
// STUN messages (RFC 8489) as far as ICE needs them.
#include <map>
#include <optional>

#include "Common.h"

namespace relay::webrtc {

struct Address {
  std::string ip;  // IPv4
  int port = 0;
  auto operator<=>(const Address&) const = default;
  std::string text() const { return ip + ":" + std::to_string(port); }
};

struct Stun {
  enum Type : uint16_t { Request = 0x0001, Indication = 0x0011, Success = 0x0101, Error = 0x0111 };
  enum Attribute : uint16_t {
    MappedAddress = 0x0001, Username = 0x0006, Integrity = 0x0008, ErrorCode = 0x0009, XorMappedAddress = 0x0020,
    Priority = 0x0024, UseCandidate = 0x0025, Fingerprint = 0x8028, IceControlled = 0x8029, IceControlling = 0x802A
  };
  uint16_t type = Request;
  std::string id;  // 12 bytes
  std::map<uint16_t, std::string> attributes;

  static bool is(const uint8_t* data, size_t size);
  static std::optional<Stun> parse(const uint8_t* data, size_t size);
  // Was the message made with this password?
  static bool authentic(const uint8_t* data, size_t size, const std::string& password);
  std::string write(const std::string& password) const;  // with integrity and fingerprint

  std::string xorAddress(const Address& a) const;
};

}  // namespace relay::webrtc
