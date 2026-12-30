#include "security/MediaSigning.h"

extern "C" {
#include "includes/onvif_media_signing_common.h"
#include "includes/onvif_media_signing_signer.h"
#include "includes/onvif_media_signing_validator.h"
}

#include <cstdlib>

namespace relay {
namespace {

// 100 ns units since 1601, the clock of the standard.
constexpr int64_t kEpoch1601 = 116444736000000000;
int64_t toOnvif(int64_t ms) { return ms * 10000 + kEpoch1601; }
int64_t fromOnvif(int64_t t) { return (t - kEpoch1601) / 10000; }

// With long keyframe intervals ("smart" codecs) sign in between, so that changes show quickly.
constexpr unsigned kMaxFramesPerSignature = 150;
constexpr int kGopsUntilUnsigned = 3;

MediaSigningCodec codecOf(int id) { return id == AV_CODEC_ID_HEVC ? OMS_CODEC_H265 : OMS_CODEC_H264; }
const uint8_t* bytes(const std::string& s) { return reinterpret_cast<const uint8_t*>(s.data()); }

// Slices that signatures cover, as in the library: the pictures others depend on.
bool covered(int codec, nal::Unit u) {
  if (nal::kind(codec, u) != nal::Kind::Slice) return false;
  const int h264 = u[0] & 0x1F, h265 = (static_cast<uint8_t>(u[0]) >> 1) & 0x3F;
  return codec == AV_CODEC_ID_H264 ? h264 == 1 || h264 == 5 : h265 <= 1 || (h265 >= 16 && h265 <= 21);
}

// The certificates are PEM text inside the SEI.
std::string certificatesIn(nal::Unit sei) {
  static constexpr std::string_view kBegin = "-----BEGIN CERTIFICATE-----", kEnd = "-----END CERTIFICATE-----";
  const auto a = sei.find(kBegin), b = sei.rfind(kEnd);
  return a == sei.npos || b == sei.npos || b < a ? std::string() : std::string(sei.substr(a, b + kEnd.size() - a)) + "\n";
}

}  // namespace

// ---------------------------------------------------------------- Signer

Signer::Signer(int codecId, KeyFn key, std::string relayName, std::string camera)
    : codec_(codecId), key_(std::move(key)), relay_(std::move(relayName)), camera_(std::move(camera)) {}

Signer::~Signer() { close(); }

void Signer::close() {
  if (session_) onvif_media_signing_free(session_);
  session_ = nullptr;
  started_ = false;
}

bool Signer::open(const SigningKeyPtr& key) {
  close();
  session_ = onvif_media_signing_create(codecOf(codec_));
  onvif_media_signing_vendor_info_t vendor{};
  std::snprintf(vendor.firmware_version, sizeof(vendor.firmware_version), "%s", kVersion);
  std::snprintf(vendor.serial_number, sizeof(vendor.serial_number), "%s", camera_.c_str());
  std::snprintf(vendor.manufacturer, sizeof(vendor.manufacturer), "Camera Relayer %s", relay_.c_str());
  auto rc = session_ ? OMS_OK : OMS_MEMORY;
  if (rc == OMS_OK)
    rc = onvif_media_signing_set_signing_key_pair(session_, key->keyPem.data(), key->keyPem.size(), key->chainPem.data(),
                                                  key->chainPem.size(), false);
  if (rc == OMS_OK) rc = onvif_media_signing_set_vendor_info(session_, &vendor);
  if (rc == OMS_OK) rc = onvif_media_signing_set_emulation_prevention_before_signing(session_, true);
  if (rc == OMS_OK) rc = onvif_media_signing_set_max_signing_frames(session_, kMaxFramesPerSignature);
  if (rc != OMS_OK) {
    error_ = "cannot start signing (error " + std::to_string(rc) + ")";
    close();
    return false;
  }
  error_.clear();
  serial_ = key->serial;
  return true;
}

// Moves finished signatures to the output. They are part of the signed stream themselves, except
// for the final one of a session (`before` == nullptr).
void Signer::take(const nal::Unit* before, int64_t ts, std::string& out) {
  std::string peek;
  if (before) nal::append(peek, *before);
  for (;;) {
    uint8_t* sei = nullptr;
    size_t size = 0;
    if (onvif_media_signing_get_sei(session_, &sei, &size, nullptr, before ? bytes(peek) : nullptr, peek.size(), nullptr) != OMS_OK ||
        !size)
      return;
    if (before) onvif_media_signing_add_nalu_for_signing(session_, sei, size, ts);
    out.append(reinterpret_cast<const char*>(sei), size);
    std::free(sei);
    ++signatures_;
  }
}

// Final signature of a session. The library makes it when it sees the next keyframe; that
// keyframe itself is not covered and belongs to the next session.
void Signer::finish(const std::vector<nal::Unit>& units, int64_t ts, std::string& out) {
  for (const nal::Unit& u : units) {
    if (nal::kind(codec_, u) != nal::Kind::Slice) continue;
    std::string unit;
    nal::append(unit, u);
    if (onvif_media_signing_add_nalu_for_signing(session_, bytes(unit), unit.size(), ts) == OMS_OK) take(nullptr, ts, out);
    return;
  }
}

void Signer::write(const std::vector<nal::Unit>& units, bool keyframe, int64_t wallMs, std::string& out) {
  const int64_t ts = toOnvif(wallMs);
  if (keyframe) {
    const auto key = key_();
    if (key && (!session_ || key->serial != serial_)) {
      if (session_ && started_) finish(units, ts, out);
      open(key);
    }
  }
  bool first = true;
  std::string unit;
  for (const nal::Unit& u : units) {
    unit.clear();
    nal::append(unit, u);
    if (session_ && (started_ || keyframe)) {
      if (first && nal::kind(codec_, u) == nal::Kind::Slice) {
        take(&u, ts, out);
        first = false;
      }
      if (const auto rc = onvif_media_signing_add_nalu_for_signing(session_, bytes(unit), unit.size(), ts); rc != OMS_OK) {
        error_ = "signing failed (error " + std::to_string(rc) + ")";
        close();  // starts again at the next keyframe
      } else {
        started_ = true;
      }
    }
    out += unit;
  }
}

// ---------------------------------------------------------------- Verifier

const char* Verifier::stateName(State s) {
  switch (s) {
    case State::Waiting: return "waiting";
    case State::Unsigned: return "unsigned";
    case State::Valid: return "valid";
    case State::Invalid: return "invalid";
    case State::Untrusted: return "untrusted";
  }
  return "?";
}

Verifier::Verifier(int codecId, std::string rootPem) : codec_(codecId), root_(std::move(rootPem)) { restart(""); }
Verifier::~Verifier() { close(); }

void Verifier::close() {
  if (session_) onvif_media_signing_free(session_);
  session_ = nullptr;
}

void Verifier::restart(const std::string& chain) {
  close();
  chain_ = chain;
  closed_ = false;
  mustCover_ = -1;
  session_ = onvif_media_signing_create(codecOf(codec_));
  const std::string root = findIssuer(chain, root_);
  if (session_ && !root.empty()) onvif_media_signing_set_trusted_certificate(session_, root.data(), root.size());
}

bool Verifier::check(const std::vector<nal::Unit>& units, bool keyframe) {
  if (!joined_ && !keyframe) return false;
  joined_ = true;
  if (keyframe && ++gopsWithout_ > kGopsUntilUnsigned) {
    state_ = State::Unsigned;
    detail_ = seen_ ? "the source stopped sending signatures" : "";
  }
  bool done = false;
  size_t i = 0;
  if (keyframe) {
    // Signatures in front of a keyframe close the signed stream. What follows belongs to a new
    // one, whose first signature comes later.
    for (; i < units.size() && nal::isSignature(codec_, units[i]); ++i) done |= signature(units[i]);
    if (i && !chain_.empty()) {
      closed_ = true;
      last_.clear();
    }
    before_ = std::move(last_);
    last_.clear();
    slices_ = 0;
  }
  for (; i < units.size(); ++i) {
    if (nal::isSignature(codec_, units[i])) {
      done |= signature(units[i]);
      continue;
    }
    std::string unit;
    nal::append(unit, units[i]);
    if (!closed_) done |= add(unit);
    last_.push_back(std::move(unit));
    if (!keyframe) slices_ += covered(codec_, units[i]);
  }
  return done;
}

bool Verifier::signature(nal::Unit u) {
  gopsWithout_ = 0;
  seen_ = true;
  // We joined at the last keyframe, and this signature is for the frames before it.
  if (chain_.empty() && before_.empty() && !slices_) return false;
  if (const auto chain = certificatesIn(u); !chain.empty() && (chain != chain_ || closed_)) {
    const bool joined = chain_.empty(), clean = closed_;
    if (!joined && chain != chain_) ++keyChanges_;
    restart(chain);
    int slices = 0;
    for (const auto* list : {&before_, &last_})
      for (const auto& old : *list) {
        add(old);
        slices += covered(codec_, nal::Unit(old).substr(4));
      }
    if (!joined && !clean) {
      ++missing_;
      detail_ = "the video was cut at a key change";
      LOGD("verify", "new key without a final signature of the old one");
    }
    // Nothing may be hidden between two keys: no frame without a signature is tolerated here, in
    // contrast to the start of the check in the middle of a stream.
    if (!joined && clean) mustCover_ = slices;
  }
  std::string unit;
  nal::append(unit, u);
  return add(unit);
}

bool Verifier::add(const std::string& unit) {
  if (!session_) return false;
  onvif_media_signing_authenticity_t* report = nullptr;
  onvif_media_signing_add_nalu_and_authenticate(session_, bytes(unit), unit.size(), &report);
  if (!report) return false;
  const auto& r = report->latest_validation;
  bool done = true;
  auto result = r.authenticity;
  if (r.number_of_received_hashable_nalus == 0 && result != OMS_AUTHENTICITY_NOT_OK) result = OMS_NOT_SIGNED;  // nothing was checked
  if (mustCover_ >= 0 && (result == OMS_AUTHENTICITY_OK || result == OMS_AUTHENTICITY_OK_WITH_MISSING_INFO)) {
    if (r.number_of_received_hashable_nalus + r.number_of_pending_hashable_nalus < mustCover_) result = OMS_AUTHENTICITY_NOT_OK;
    mustCover_ = -1;
  }
  if (result != OMS_AUTHENTICITY_OK || r.authenticity != result)
    LOGD("verify", "result {} ({}), {} of {} slices, {} | {}", static_cast<int>(result), static_cast<int>(r.authenticity),
         r.number_of_received_hashable_nalus, r.number_of_expected_hashable_nalus, r.nalu_str ? r.nalu_str : "", r.validation_str ? r.validation_str : "");
  switch (result) {
    case OMS_AUTHENTICITY_OK:
    case OMS_AUTHENTICITY_OK_WITH_MISSING_INFO:
      ++valid_;
      state_ = r.provenance == OMS_PROVENANCE_OK ? State::Valid : State::Untrusted;
      detail_ = state_ == State::Untrusted ? "the signer's root certificate is not trusted" : "";
      if (result == OMS_AUTHENTICITY_OK_WITH_MISSING_INFO) {
        ++missing_;
        detail_ = "frames are missing";
      }
      signedAtMs_ = fromOnvif(r.end_timestamp);
      break;
    case OMS_AUTHENTICITY_NOT_OK:
      ++invalid_;
      state_ = State::Invalid;
      detail_ = "frames were changed or added after signing";
      break;
    case OMS_AUTHENTICITY_VERSION_MISMATCH:
      state_ = State::Untrusted;
      detail_ = "signed with a newer version of the standard";
      break;
    default:
      done = false;
  }
  if (done) {
    lastMs_ = util::nowMs();
    vendor_ = util::trim(std::string(report->vendor_info.manufacturer) + " " + report->vendor_info.serial_number);
  }
  onvif_media_signing_authenticity_report_free(report);
  return done;
}

json Verifier::toJson() const {
  json j = {{"state", stateName(state_)}, {"valid", valid_},           {"invalid", invalid_},
            {"incomplete", missing_},     {"key_changes", keyChanges_}, {"checked_at", lastMs_},
            {"signed_at", signedAtMs_},   {"signer", vendor_},          {"detail", detail_}};
  if (!chain_.empty()) j["certificate"] = describeCertificate(chain_);
  return j;
}

}  // namespace relay
