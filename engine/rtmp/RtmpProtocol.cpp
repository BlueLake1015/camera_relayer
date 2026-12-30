#include "rtmp/RtmpProtocol.h"

#include <algorithm>

namespace vss::rtmp {

bool ChunkReader::next(Message& out) {
  for (;;) {
    uint8_t b0;
    if (!read_(&b0, 1)) return false;
    uint8_t fmt = b0 >> 6;
    uint32_t id = b0 & 0x3F;
    if (id == 0) {
      uint8_t b;
      if (!read_(&b, 1)) return false;
      id = 64u + b;
    } else if (id == 1) {
      uint8_t b[2];
      if (!read_(b, 2)) return false;
      id = 64u + b[0] + 256u * b[1];
    }
    if (states_.size() >= 256 && !states_.count(id)) {
      error_ = "too many chunk streams";
      return false;
    }
    State& st = states_[id];
    if (fmt != 0 && !st.started) {
      // Some encoders use fmt1 on a fresh csid; tolerate everything but fmt3.
      if (fmt == 3) {
        error_ = "fmt3 chunk on unknown chunk stream " + std::to_string(id);
        return false;
      }
    }
    uint8_t hdr[11];
    uint32_t tsField = 0;
    bool newMessage = st.buf.empty();
    if (fmt <= 2) {
      size_t n = fmt == 0 ? 11 : (fmt == 1 ? 7 : 3);
      if (!read_(hdr, n)) return false;
      tsField = rd24(hdr);
      if (fmt <= 1) {
        st.length = rd24(hdr + 3);
        st.type = hdr[6];
      }
      if (fmt == 0) st.streamId = uint32_t(hdr[7]) | (uint32_t(hdr[8]) << 8) |
                                 (uint32_t(hdr[9]) << 16) | (uint32_t(hdr[10]) << 24);
      st.extTs = tsField == 0xFFFFFF;
    }
    if (st.extTs) {
      uint8_t e[4];
      if (!read_(e, 4)) return false;
      if (fmt <= 2) tsField = rd32(e);
    }
    if (fmt <= 2) {
      // A header in the middle of a partially received message restarts it.
      if (!newMessage) release(st);
      newMessage = true;
      if (fmt == 0) {
        st.timestamp = tsField;
        st.delta = 0;
      } else {
        st.delta = tsField;
        st.timestamp += tsField;
      }
    } else if (newMessage) {
      st.timestamp += st.delta;
    }
    st.started = true;
    if (st.length > 64 * 1024 * 1024) {
      error_ = "message too large";
      return false;
    }
    size_t remaining = st.length - st.buf.size();
    size_t take = remaining < chunkSize_ ? remaining : chunkSize_;
    if (st.length > limit_ || take > limit_ - std::min(limit_, held_)) {
      error_ = "unfinished messages exceed the receive limit";
      return false;
    }
    // A chunk may announce megabytes. Grow with the data that really arrives.
    while (take > 0) {
      const size_t old = st.buf.size(), step = std::min<size_t>(take, 64 * 1024);
      st.buf.resize(old + step);
      held_ += step;
      if (!read_(reinterpret_cast<uint8_t*>(&st.buf[old]), step)) return false;
      take -= step;
    }
    if (st.buf.size() >= st.length) {
      out.type = st.type;
      out.timestamp = st.timestamp;
      out.streamId = st.streamId;
      out.csid = id;
      out.payload.swap(st.buf);
      held_ -= out.payload.size();
      st.buf = {};  // the swapped-in buffer of the previous message
      return true;
    }
  }
}

void ChunkReader::abort(uint32_t id) {
  auto it = states_.find(id);
  if (it != states_.end()) release(it->second);
}

void ChunkReader::release(State& st) {
  held_ -= st.buf.size();
  st.buf = {};
}

void ChunkWriter::write(std::string& out, uint32_t id, uint8_t type, uint32_t ts, uint32_t streamId,
                        const uint8_t* data, size_t len) const {
  auto basic = [&](uint8_t fmt) {
    if (id < 64) {
      out.push_back(char((fmt << 6) | id));
    } else if (id < 320) {
      out.push_back(char(fmt << 6));
      out.push_back(char(id - 64));
    } else {
      out.push_back(char((fmt << 6) | 1));
      out.push_back(char((id - 64) & 0xFF));
      out.push_back(char((id - 64) >> 8));
    }
  };
  bool ext = ts >= 0xFFFFFF;
  basic(0);
  wr24(out, ext ? 0xFFFFFF : ts);
  wr24(out, static_cast<uint32_t>(len));
  out.push_back(char(type));
  out.push_back(char(streamId));
  out.push_back(char(streamId >> 8));
  out.push_back(char(streamId >> 16));
  out.push_back(char(streamId >> 24));
  if (ext) wr32(out, ts);
  size_t pos = 0;
  for (;;) {
    size_t n = len - pos < chunkSize_ ? len - pos : chunkSize_;
    out.append(reinterpret_cast<const char*>(data + pos), n);
    pos += n;
    if (pos >= len) break;
    basic(3);
    if (ext) wr32(out, ts);
  }
}

void FlvTagParser::feed(const uint8_t* data, size_t len, const TagFn& fn) {
  buf_.append(reinterpret_cast<const char*>(data), len);
  size_t pos = 0;
  const auto* p = reinterpret_cast<const uint8_t*>(buf_.data());
  if (!headerDone_) {
    if (buf_.size() < 9) return;
    size_t hlen = rd32(p + 5);
    if (hlen < 9) hlen = 9;
    if (buf_.size() < hlen + 4) return;
    pos = hlen + 4;  // header + PreviousTagSize0
    headerDone_ = true;
  }
  while (buf_.size() - pos >= 11) {
    const uint8_t* t = p + pos;
    uint32_t size = rd24(t + 1);
    if (buf_.size() - pos < 11 + size + 4) break;
    uint32_t ts = rd24(t + 4) | (uint32_t(t[7]) << 24);
    fn(static_cast<uint8_t>(t[0] & 0x1F), ts, t + 11, size);
    pos += 11 + size + 4;
  }
  buf_.erase(0, pos);
}

std::string flvHeader(bool hasAudio, bool hasVideo) {
  std::string h = {'F', 'L', 'V', 0x01};
  h.push_back(char((hasAudio ? 0x04 : 0) | (hasVideo ? 0x01 : 0)));
  wr32(h, 9);
  wr32(h, 0);
  return h;
}

void appendFlvTag(std::string& out, uint8_t type, uint32_t ts, const uint8_t* data, size_t len) {
  out.push_back(char(type));
  wr24(out, static_cast<uint32_t>(len));
  wr24(out, ts & 0xFFFFFF);
  out.push_back(char(ts >> 24));
  wr24(out, 0);
  out.append(reinterpret_cast<const char*>(data), len);
  wr32(out, static_cast<uint32_t>(len + 11));
}

}  // namespace vss::rtmp
