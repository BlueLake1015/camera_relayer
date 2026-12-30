#pragma once
// Video authenticity with ONVIF Media Signing: every GOP is hashed, and an SEI in the next access
// unit carries the hashes, the signature and the certificate. It is part of the video, so it
// passes through every protocol, container and recording that does not re-encode.
//
// The standard allows one key per stream. A rotation therefore closes the signed stream with a
// final signature and starts a new one at the same keyframe. Verifier follows that; other ONVIF
// validators report the change and have to be started again there.
#include <functional>

#include "media/Nal.h"
#include "security/Identity.h"

struct _onvif_media_signing_t;

namespace relay {

class Signer {
 public:
  using KeyFn = std::function<SigningKeyPtr()>;
  Signer(int codecId, KeyFn key, std::string relayName, std::string camera);
  ~Signer();
  Signer(const Signer&) = delete;
  Signer& operator=(const Signer&) = delete;

  // Appends the access unit with its signatures to `out`.
  void write(const std::vector<nal::Unit>& units, bool keyframe, int64_t wallMs, std::string& out);
  uint64_t signatures() const { return signatures_; }
  const std::string& serial() const { return serial_; }
  const std::string& error() const { return error_; }

 private:
  bool open(const SigningKeyPtr& key);
  void close();
  void take(const nal::Unit* before, int64_t ts, std::string& out);
  void finish(const std::vector<nal::Unit>& units, int64_t ts, std::string& out);

  int codec_;
  KeyFn key_;
  std::string relay_, camera_, serial_, error_;
  _onvif_media_signing_t* session_ = nullptr;
  bool started_ = false;
  uint64_t signatures_ = 0;
};

class Verifier {
 public:
  enum class State { Waiting, Unsigned, Valid, Invalid, Untrusted };
  static const char* stateName(State s);

  // `rootPem`: accepted root certificates. Without one a valid signature is reported as
  // untrusted: the video is unchanged since it was signed, by whomever.
  Verifier(int codecId, std::string rootPem);
  ~Verifier();
  Verifier(const Verifier&) = delete;
  Verifier& operator=(const Verifier&) = delete;

  // All units of one access unit, with their signatures. Returns true if this completed the check
  // of a GOP; state() then has the result.
  bool check(const std::vector<nal::Unit>& units, bool keyframe);
  State state() const { return state_; }
  json toJson() const;

 private:
  void close();
  void restart(const std::string& chain);
  bool add(const std::string& unit);  // true if a GOP has been checked
  bool signature(nal::Unit unit);

  int codec_;
  std::string root_;
  _onvif_media_signing_t* session_ = nullptr;
  std::string chain_;             // certificates of the current session
  // Units of the last two GOPs: a new key shows only in the signature that follows them.
  std::vector<std::string> last_, before_;
  bool joined_ = false;           // starts at the first keyframe
  bool closed_ = false;           // had its final signature, see Signer::write
  int slices_ = 0;                // covered slices after the keyframe
  int mustCover_ = -1;            // slices that the first signature after a key change has to cover
  State state_ = State::Waiting;
  bool seen_ = false;             // any signature
  int gopsWithout_ = 0;
  uint64_t valid_ = 0, invalid_ = 0, missing_ = 0, keyChanges_ = 0;
  int64_t lastMs_ = 0, signedAtMs_ = 0;
  std::string vendor_, detail_;
};

}  // namespace relay
