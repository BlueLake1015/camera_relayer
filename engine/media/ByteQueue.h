#pragma once
// Thread-safe byte FIFO bridging a network reader (producer) and an FFmpeg
// demuxer running on its own thread (consumer, via a custom AVIOContext).
// write() blocks when more than `maxBytes` are buffered (TCP back-pressure).
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>

namespace vss::media {

class ByteQueue {
 public:
  explicit ByteQueue(size_t maxBytes = 8 * 1024 * 1024) : max_(maxBytes) {}

  // Returns false once the queue is closed.
  bool write(const uint8_t* data, size_t len, int timeoutMs = 10000);
  // Blocks up to timeoutMs; returns bytes read, 0 on timeout, -1 on closed+empty (EOF).
  int read(uint8_t* out, int maxLen, int timeoutMs = 1000);
  void close();
  bool closed() const;
  size_t size() const;

 private:
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::deque<std::string> chunks_;
  size_t offset_ = 0;  // consumed bytes of chunks_.front()
  size_t bytes_ = 0;
  size_t max_;
  bool closed_ = false;
};

// Datagrams (RTP packets) with their boundaries. When it is full the oldest one is dropped, like
// in a socket buffer.
class PacketQueue {
 public:
  explicit PacketQueue(size_t maxPackets = 8192) : max_(maxPackets) {}
  void push(const uint8_t* data, size_t len);
  int pop(uint8_t* out, int maxLen, int timeoutMs);  // bytes, 0 on timeout, -1 on closed+empty
  void clear();  // also opens it again
  void close();
  void wake();

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<std::string> q_;
  size_t max_;
  bool closed_ = false;
};

}  // namespace vss::media
