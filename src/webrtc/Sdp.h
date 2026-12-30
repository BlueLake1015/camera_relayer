#pragma once
// Session descriptions of WebRTC (RFC 8866, RFC 8829) with one bundled connection for all tracks.
#include <optional>
#include <vector>

#include "media/MediaTypes.h"
#include "webrtc/Stun.h"

namespace relay::webrtc {

struct Codec {
  int payload = 0;
  std::string name;  // as in "a=rtpmap"
  int clock = 90000, channels = 1;
  std::string format;                  // "a=fmtp"
  std::vector<std::string> feedback;   // "a=rtcp-fb"
  bool is(const char* other) const;    // without regard to upper and lower case
  // Value of a parameter in `format`, "" if it is missing.
  std::string parameter(const std::string& key) const;
};

struct Media {
  std::string kind;  // audio, video or something else
  std::string mid;
  std::string direction = "sendrecv";
  bool used = true;  // false: refused, port 0
  std::string protocol = "UDP/TLS/RTP/SAVPF";
  std::vector<Codec> codecs;
  uint32_t ssrc = 0;  // written if we send
  std::string other;  // payload list of something that is not RTP
};

struct Sdp {
  std::string ufrag, pwd;
  std::string fingerprint;  // "sha-256 AB:..."
  std::string setup;        // actpass, active or passive
  bool lite = false;        // ICE lite: this side only answers checks
  std::vector<Address> candidates;  // UDP over IPv4
  std::vector<Media> media;

  static std::optional<Sdp> parse(const std::string& text, std::string* err);
  std::string write() const;
};

// The codec of `offered` that can carry the track, or nullptr.
const Codec* match(const Media& offered, const vss::media::Track& track);
// The best of the codecs that the relay can receive, or nullptr.
const Codec* choose(const Media& offered);
// An offered codec as we answer it: without extensions that we do not know.
Codec accepted(const Codec& offered, bool video);
// A track as it is offered to somebody.
std::optional<Codec> describe(const vss::media::Track& track, int payload);
// What we offer to receive.
std::vector<Codec> receivable(bool video);
// For the RTP reader of FFmpeg.
std::string plainSdp(const std::vector<Media>& media);

}  // namespace relay::webrtc
