#include "media/ByteQueue.h"

#include <algorithm>
#include <chrono>
#include <cstring>

namespace vss::media {

bool ByteQueue::write(const uint8_t* data, size_t len, int timeoutMs) {
  std::unique_lock<std::mutex> lk(mu_);
  if (!cv_.wait_for(lk, std::chrono::milliseconds(timeoutMs),
                    [&] { return closed_ || bytes_ < max_; }))
    return !closed_;  // timed out: consumer stalled; drop nothing, report alive
  if (closed_) return false;
  chunks_.emplace_back(reinterpret_cast<const char*>(data), len);
  bytes_ += len;
  cv_.notify_all();
  return true;
}

int ByteQueue::read(uint8_t* out, int maxLen, int timeoutMs) {
  std::unique_lock<std::mutex> lk(mu_);
  if (!cv_.wait_for(lk, std::chrono::milliseconds(timeoutMs),
                    [&] { return closed_ || bytes_ > 0; }))
    return 0;
  if (bytes_ == 0) return -1;  // closed and drained
  int n = 0;
  while (n < maxLen && !chunks_.empty()) {
    auto& c = chunks_.front();
    size_t take = std::min(c.size() - offset_, static_cast<size_t>(maxLen - n));
    std::memcpy(out + n, c.data() + offset_, take);
    n += static_cast<int>(take);
    offset_ += take;
    bytes_ -= take;
    if (offset_ == c.size()) {
      chunks_.pop_front();
      offset_ = 0;
    }
  }
  cv_.notify_all();
  return n;
}

void ByteQueue::close() {
  std::lock_guard<std::mutex> lk(mu_);
  closed_ = true;
  cv_.notify_all();
}

bool ByteQueue::closed() const {
  std::lock_guard<std::mutex> lk(mu_);
  return closed_;
}

size_t ByteQueue::size() const {
  std::lock_guard<std::mutex> lk(mu_);
  return bytes_;
}

void PacketQueue::push(const uint8_t* data, size_t len) {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (q_.size() >= max_) q_.pop_front();
    q_.emplace_back(reinterpret_cast<const char*>(data), len);
  }
  cv_.notify_one();
}

int PacketQueue::pop(uint8_t* out, int maxLen, int timeoutMs) {
  std::unique_lock<std::mutex> lk(mu_);
  if (q_.empty() && !closed_) cv_.wait_for(lk, std::chrono::milliseconds(timeoutMs));
  if (q_.empty()) return closed_ ? -1 : 0;
  const std::string p = std::move(q_.front());
  q_.pop_front();
  const int n = std::min(maxLen, static_cast<int>(p.size()));
  std::memcpy(out, p.data(), static_cast<size_t>(n));
  return n;
}

void PacketQueue::clear() {
  std::lock_guard<std::mutex> lk(mu_);
  q_.clear();
  closed_ = false;
}

void PacketQueue::close() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    closed_ = true;
  }
  cv_.notify_all();
}

void PacketQueue::wake() { cv_.notify_all(); }

}  // namespace vss::media
