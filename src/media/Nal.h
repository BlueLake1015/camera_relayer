#pragma once
// H.264 / H.265 access units as lists of NAL units. Every protocol packs them differently (start
// codes, length prefixes, parameter sets inside or outside of the stream). Signing and all outputs
// work on one form: Annex B, without access unit delimiters, parameter sets in every keyframe.
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "media/MediaTypes.h"

namespace relay::nal {

using Unit = std::string_view;  // NAL unit without start code or length

enum class Kind { Slice, ParameterSet, Sei, Delimiter, Other };

bool supported(int codecId);  // H.264, H.265
Kind kind(int codecId, Unit u);
// SEI with the signature of ONVIF Media Signing.
bool isSignature(int codecId, Unit u);

// Splits packets of one stream, without access unit delimiters: some protocols add them. The
// packing is taken from the codec's extradata.
class Splitter {
 public:
  explicit Splitter(const AVCodecParameters& par);
  std::vector<Unit> split(const uint8_t* data, size_t size) const;
  const std::vector<std::string>& parameterSets() const { return sets_; }

 private:
  int codec_;
  int lengthSize_ = 0;  // 0: Annex B
  std::vector<std::string> sets_;
};

void append(std::string& out, Unit u);  // with a 4 byte start code

}  // namespace relay::nal
