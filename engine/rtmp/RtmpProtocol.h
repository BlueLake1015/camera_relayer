#pragma once
// RTMP chunk stream (de)serialization and FLV tag helpers.
#include <cstdint>
#include <functional>
#include <map>
#include <string>

namespace vss::rtmp {

namespace msg {
inline constexpr uint8_t SetChunkSize = 1;
inline constexpr uint8_t Abort = 2;
inline constexpr uint8_t Ack = 3;
inline constexpr uint8_t UserControl = 4;
inline constexpr uint8_t WindowAckSize = 5;
inline constexpr uint8_t SetPeerBandwidth = 6;
inline constexpr uint8_t Audio = 8;
inline constexpr uint8_t Video = 9;
inline constexpr uint8_t DataAmf3 = 15;
inline constexpr uint8_t SharedObjAmf3 = 16;
inline constexpr uint8_t CommandAmf3 = 17;
inline constexpr uint8_t DataAmf0 = 18;
inline constexpr uint8_t SharedObjAmf0 = 19;
inline constexpr uint8_t CommandAmf0 = 20;
inline constexpr uint8_t Aggregate = 22;
}  // namespace msg

namespace uc {  // user control event types
inline constexpr uint16_t StreamBegin = 0;
inline constexpr uint16_t StreamEOF = 1;
inline constexpr uint16_t StreamDry = 2;
inline constexpr uint16_t SetBufferLength = 3;
inline constexpr uint16_t StreamIsRecorded = 4;
inline constexpr uint16_t PingRequest = 6;
inline constexpr uint16_t PingResponse = 7;
}  // namespace uc

namespace csid {  // outgoing chunk stream ids
inline constexpr uint32_t Control = 2;
inline constexpr uint32_t Command = 3;
inline constexpr uint32_t Audio = 4;
inline constexpr uint32_t Data = 5;
inline constexpr uint32_t Video = 6;
}  // namespace csid

struct Message {
  uint8_t type = 0;
  uint32_t timestamp = 0;
  uint32_t streamId = 0;
  uint32_t csid = 0;
  std::string payload;
};

inline uint32_t rd16(const uint8_t* p) { return (uint32_t(p[0]) << 8) | p[1]; }
inline uint32_t rd24(const uint8_t* p) { return (uint32_t(p[0]) << 16) | (uint32_t(p[1]) << 8) | p[2]; }
inline uint32_t rd32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}
inline void wr16(std::string& o, uint32_t v) {
  o.push_back(char(v >> 8));
  o.push_back(char(v));
}
inline void wr24(std::string& o, uint32_t v) {
  o.push_back(char(v >> 16));
  o.push_back(char(v >> 8));
  o.push_back(char(v));
}
inline void wr32(std::string& o, uint32_t v) {
  o.push_back(char(v >> 24));
  o.push_back(char(v >> 16));
  o.push_back(char(v >> 8));
  o.push_back(char(v));
}

// Reassembles RTMP messages from chunks. `readExact` pulls bytes from the socket.
class ChunkReader {
 public:
  using ReadFn = std::function<bool(uint8_t* buf, size_t len)>;
  explicit ChunkReader(ReadFn fn) : read_(std::move(fn)) {}
  // Blocks until a full message is available. False on I/O or protocol error.
  bool next(Message& out);
  void setChunkSize(uint32_t n) { chunkSize_ = n; }
  void abort(uint32_t csid);
  // Bytes of unfinished messages held across all chunk streams. Small until the
  // client may publish, so unauthenticated peers cannot make the server allocate.
  void setLimit(size_t bytes) { limit_ = bytes; }
  const std::string& error() const { return error_; }

 private:
  struct State {
    uint32_t timestamp = 0;
    uint32_t delta = 0;
    uint32_t length = 0;
    uint8_t type = 0;
    uint32_t streamId = 0;
    bool extTs = false;
    bool started = false;
    std::string buf;
  };
  void release(State& st);
  ReadFn read_;
  uint32_t chunkSize_ = 128;
  size_t limit_ = 1024 * 1024, held_ = 0;
  std::map<uint32_t, State> states_;
  std::string error_;
};

// Serializes messages into chunks (fmt 0 for the first chunk, fmt 3 continuations).
class ChunkWriter {
 public:
  void setChunkSize(uint32_t n) { chunkSize_ = n; }
  uint32_t chunkSize() const { return chunkSize_; }
  void write(std::string& out, uint32_t csid, uint8_t type, uint32_t timestamp, uint32_t streamId,
             const uint8_t* data, size_t len) const;

 private:
  uint32_t chunkSize_ = 128;
};

// Incremental parser for an FLV byte stream (header + tags) as produced by FFmpeg's FLV muxer.
class FlvTagParser {
 public:
  using TagFn = std::function<void(uint8_t type, uint32_t timestamp, const uint8_t* data, size_t len)>;
  void reset() {
    buf_.clear();
    headerDone_ = false;
  }
  void feed(const uint8_t* data, size_t len, const TagFn& fn);

 private:
  std::string buf_;
  bool headerDone_ = false;
};

// FLV file header (9 bytes) + PreviousTagSize0.
std::string flvHeader(bool hasAudio, bool hasVideo);
// One FLV tag + trailing PreviousTagSize.
void appendFlvTag(std::string& out, uint8_t type, uint32_t timestamp, const uint8_t* data, size_t len);

}  // namespace vss::rtmp
