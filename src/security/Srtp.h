#pragma once
// SRTP / SRTCP (RFC 3711) with AES_CM_128_HMAC_SHA1_80, the profile every implementation has.
#include <bitset>
#include <cstdint>
#include <deque>
#include <map>
#include <vector>

#include "security/Vault.h"

namespace relay {

// Session keys of one master key.
class SrtpKeys {
 public:
  explicit SrtpKeys(std::string_view master30);  // 16 bytes key, 14 bytes salt
  struct Set {
    std::string key, salt, auth;
  };
  Set rtp, rtcp;
};

// Protects the packets of any number of SSRCs. The receiver starts counting at zero as well, so
// every new key must be used with new SSRCs.
class SrtpSender {
 public:
  explicit SrtpSender(std::string_view master) : keys_(master) {}
  // RTP or RTCP packet, told apart as in RFC 5761. Empty on malformed input.
  std::string protect(const uint8_t* data, size_t size);

 private:
  struct Stream {
    bool started = false;
    uint16_t seq = 0;
    uint32_t roc = 0, rtcpIndex = 0;
  };
  SrtpKeys keys_;
  std::map<uint32_t, Stream> streams_;
};

// Decrypts with several keys, because sender and receiver do not change them at the same moment.
class SrtpReceiver {
 public:
  void setKeys(const std::vector<std::string>& masters);
  std::string unprotect(const uint8_t* data, size_t size);  // empty: refused
  uint64_t accepted() const { return accepted_; }
  uint64_t refused() const { return refused_; }

 private:
  struct Stream {
    std::string master;       // key that this SSRC is protected with
    uint64_t top = 0;         // highest packet index
    // Replay protection: the indexes up to `top`. Wide enough for packets that are sent again.
    std::bitset<2048> window;
    bool started = false;
    uint64_t rtcpTop = 0;
    int64_t searchedMs = 0;
  };
  std::string rtp(const uint8_t* data, size_t size, uint32_t ssrc);
  std::string rtcp(const uint8_t* data, size_t size, uint32_t ssrc);

  std::map<std::string, SrtpKeys> keys_;
  std::map<uint32_t, Stream> streams_;
  uint64_t accepted_ = 0, refused_ = 0;
};

// Value of "a=crypto:" in an SDP (RFC 4568).
std::string srtpCryptoLine(std::string_view master);

}  // namespace relay
