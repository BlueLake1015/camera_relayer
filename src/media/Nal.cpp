#include "media/Nal.h"

#include <cstring>

namespace relay::nal {

static int typeOf(int codec, Unit u) {
  return codec == AV_CODEC_ID_H264 ? u[0] & 0x1F : (static_cast<uint8_t>(u[0]) >> 1) & 0x3F;
}

bool supported(int id) { return id == AV_CODEC_ID_H264 || id == AV_CODEC_ID_HEVC; }

Kind kind(int codec, Unit u) {
  if (u.size() < 2) return Kind::Other;
  const int t = typeOf(codec, u);
  if (codec == AV_CODEC_ID_H264) {
    if (t >= 1 && t <= 5) return Kind::Slice;
    if (t == 7 || t == 8 || t == 13 || t == 15) return Kind::ParameterSet;
    return t == 6 ? Kind::Sei : t == 9 ? Kind::Delimiter : Kind::Other;
  }
  if (t < 32) return Kind::Slice;
  if (t <= 34) return Kind::ParameterSet;
  return t == 39 || t == 40 ? Kind::Sei : t == 35 ? Kind::Delimiter : Kind::Other;
}

bool isSignature(int codec, Unit u) {
  static constexpr uint8_t kUuid[16] = {0x00, 0x5b, 0xc9, 0x3f, 0x2d, 0x71, 0x5e, 0x95,
                                        0xad, 0xa4, 0x79, 0x6f, 0x90, 0x87, 0x7a, 0x6f};
  if (kind(codec, u) != Kind::Sei) return false;
  size_t i = codec == AV_CODEC_ID_H264 ? 1 : 2;
  if (i >= u.size() || u[i++] != 5) return false;  // user_data_unregistered
  while (i < u.size() && static_cast<uint8_t>(u[i]) == 0xFF) ++i;
  ++i;
  // The UUID has no byte sequence that would need emulation prevention.
  return i + 16 <= u.size() && std::memcmp(u.data() + i, kUuid, 16) == 0;
}

static std::vector<Unit> splitAnnexB(int codec, const char* p, size_t n) {
  std::vector<Unit> out;
  const auto next = [&](size_t from) {
    for (size_t i = from; i + 3 <= n; ++i)
      if (!p[i] && !p[i + 1] && p[i + 2] == 1) return i;
    return n;
  };
  for (size_t start = next(0); start < n;) {
    const size_t begin = start + 3;
    const size_t stop = next(begin);
    size_t end = stop;
    while (end > begin && !p[end - 1]) --end;  // belongs to the next start code, or is padding
    if (const Unit u(p + begin, end - begin); !u.empty() && kind(codec, u) != Kind::Delimiter) out.push_back(u);
    start = stop;
  }
  return out;
}

Splitter::Splitter(const AVCodecParameters& par) : codec_(par.codec_id) {
  const auto* d = par.extradata;
  const size_t n = static_cast<size_t>(par.extradata_size);
  if (!d || n < 7) return;
  if (d[0] != 1) {
    for (Unit u : splitAnnexB(codec_, reinterpret_cast<const char*>(d), n))
      if (kind(codec_, u) == Kind::ParameterSet) sets_.emplace_back(u);
    return;
  }
  // avcC / hvcC (MP4, FLV)
  size_t at = 0;
  const auto unit = [&] {
    if (at + 2 > n) return false;
    const size_t len = static_cast<size_t>(d[at] << 8 | d[at + 1]);
    if (at + 2 + len > n) return false;
    if (len) sets_.emplace_back(reinterpret_cast<const char*>(d) + at + 2, len);
    at += 2 + len;
    return true;
  };
  if (codec_ == AV_CODEC_ID_H264) {
    lengthSize_ = (d[4] & 3) + 1;
    int count = d[5] & 0x1F;
    at = 6;
    while (count-- > 0 && unit()) {}
    if (at < n)
      for (count = d[at++]; count-- > 0 && unit();) {}
  } else if (n >= 23) {
    lengthSize_ = (d[21] & 3) + 1;
    at = 23;
    for (int arrays = d[22]; arrays-- > 0 && at + 3 <= n;) {
      int count = d[at + 1] << 8 | d[at + 2];
      at += 3;
      while (count-- > 0 && unit()) {}
    }
  }
}

std::vector<Unit> Splitter::split(const uint8_t* data, size_t size) const {
  const char* p = reinterpret_cast<const char*>(data);
  if (!lengthSize_) return splitAnnexB(codec_, p, size);
  std::vector<Unit> out;
  const auto l = static_cast<size_t>(lengthSize_);
  size_t at = 0;
  while (at + l <= size) {
    size_t len = 0;
    for (size_t i = 0; i < l; ++i) len = len << 8 | data[at + i];
    if (len > size - at - l) break;
    at += l;
    size_t end = at + len;
    while (end > at && !p[end - 1]) --end;
    if (const Unit u(p + at, end - at); !u.empty() && kind(codec_, u) != Kind::Delimiter) out.push_back(u);
    at += len;
  }
  // Some sources announce lengths and send start codes. A length can look like a start code,
  // so this is only certain if the lengths do not add up.
  if (at != size && size > 4 && !p[0] && !p[1] && (p[2] == 1 || (!p[2] && p[3] == 1))) return splitAnnexB(codec_, p, size);
  return out;
}

void append(std::string& out, Unit u) {
  out.append("\0\0\0\1", 4);
  out.append(u);
}

}  // namespace relay::nal
