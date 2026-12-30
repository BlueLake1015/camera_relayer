#pragma once
// Encryption keys of one camera. Time is divided into epochs, each with its own random secret,
// from which the keys of all protocols are derived:
//
//      previous            current               next
//   ──────────────┼─────────────────────┼─────────────────►  time
//                 rotation              rotation
//
// The next epoch always exists already, so that receivers can fetch it before it is used and
// the change does not interrupt them. Old epochs stay available for a while because HLS and DASH
// players are behind the live picture.
#include <deque>
#include <mutex>

#include "security/Vault.h"

namespace relay {

struct KeyEpoch {
  uint32_t id = 0;
  std::string secret;      // 32 random bytes
  int64_t fromMs = 0;      // start of use (expected start for the next epoch)
  int64_t untilMs = 0;     // end of use, 0 while current or next
  bool revoked = false;    // replaced because it may be known to others: no new connections

  std::string kid() const { return deriveKey(secret, "kid", 16); }
  std::string hlsKey() const { return deriveKey(secret, "hls-aes-128", 16); }
  std::string cencKey() const { return deriveKey(secret, "cenc", 16); }
  std::string srtPassphrase() const { return crypto::base64Url(deriveKey(secret, "srt", 24)); }
  std::string srtpKey() const { return deriveKey(secret, "srtp", 30); }  // 16 bytes key, 14 bytes salt
  json toJson(bool withKeys) const;
};
using KeyEpochPtr = std::shared_ptr<const KeyEpoch>;

class KeyRing {
 public:
  static constexpr int64_t kGraceMs = 60 * 1000;         // old epoch still accepted for connections
  static constexpr int64_t kRetainMs = 15 * 60 * 1000;   // old epoch still available to players

  KeyRing(const Vault& vault, const json& saved, int rotateSeconds);
  json save() const;
  void setInterval(int rotateSeconds);

  // Starts the next epoch when it is due. True when the current epoch changed.
  bool tick(int64_t nowMs);
  // Starts a new epoch now. `revoke`: also discard the prepared one and refuse the old one at once.
  void rotate(int64_t nowMs, bool revoke);

  KeyEpochPtr current() const;
  KeyEpochPtr next() const;
  KeyEpochPtr find(uint32_t id) const;
  KeyEpochPtr findKid(const std::string& hexKid) const;
  // The epoch a new connection uses: the requested one if it is valid now, otherwise the current.
  KeyEpochPtr forConnection(uint32_t requestedId, int64_t nowMs) const;
  // {"current","next","previous","rotate_s"}: with keys for authorized receivers, without for the UI.
  json toJson(bool withKeys) const;

 private:
  std::shared_ptr<KeyEpoch> make(int64_t fromMs);
  void advance(int64_t nowMs);

  const Vault& vault_;
  mutable std::mutex mu_;
  std::deque<std::shared_ptr<KeyEpoch>> epochs_;  // old ones, current, next
  uint32_t lastId_ = 0;
  int rotateS_;
};

}  // namespace relay
