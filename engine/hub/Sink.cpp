#include "hub/Sink.h"

#include "core/Log.h"
#include "core/Util.h"

namespace vss::hub {

AsyncSink::AsyncSink(std::string name, size_t maxQueue, bool drainOnStop)
    : name_(std::move(name)), maxQueue_(maxQueue), drainOnStop_(drainOnStop) {}

AsyncSink::~AsyncSink() { stopWorker(); }

void AsyncSink::startWorker() {
  if (th_.joinable()) return;
  quit_ = false;
  th_ = std::thread([this] { run(); });
}

void AsyncSink::stopWorker() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    // A recorder must flush accepted packets and close its muxer before
    // stopWorker returns, even if the publisher is still connected.
    if (!quit_ && drainOnStop_) q_.push_back({Item::End, nullptr, nullptr});
    quit_ = true;
    if (!drainOnStop_) stopped_ = true;
  }
  cv_.notify_all();
  if (th_.joinable() && th_.get_id() != std::this_thread::get_id()) th_.join();
  stopped_ = true;
}

uint64_t AsyncSink::queuedPackets() const {
  std::lock_guard<std::mutex> lk(mu_);
  return queuedPkts_;
}

void AsyncSink::enqueue(Item it) {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (quit_) return;
    q_.push_back(std::move(it));
  }
  cv_.notify_one();
}

void AsyncSink::onStart(const StreamInfoPtr& info) {
  {
    std::lock_guard<std::mutex> lk(mu_);
    hasVideo_ = info && info->hasVideo();
    waitKey_ = false;
  }
  enqueue({Item::Start, info, nullptr});
}

void AsyncSink::onEnd() { enqueue({Item::End, nullptr, nullptr}); }

void AsyncSink::onPacket(const PacketPtr& pkt) {
  std::lock_guard<std::mutex> lk(mu_);
  if (quit_) return;
  if (waitKey_) {
    if (hasVideo_ && !(pkt->isVideo() && pkt->isKey())) {
      ++dropped_;
      return;
    }
    waitKey_ = false;
  }
  if (queuedPkts_ >= maxQueue_) {
    // Consumer is too slow: flush queued media and resync on the next keyframe.
    size_t before = queuedPkts_;
    std::deque<Item> kept;
    for (auto& it : q_)
      if (it.kind != Item::Pkt) kept.push_back(std::move(it));
    q_.swap(kept);
    queuedPkts_ = 0;
    dropped_ += before;
    LOGW("sink", "{}: queue overflow, dropped {} packets", name_, before);
    if (hasVideo_ && !(pkt->isVideo() && pkt->isKey())) {
      waitKey_ = true;
      ++dropped_;
      return;
    }
  }
  q_.push_back({Item::Pkt, nullptr, pkt});
  ++queuedPkts_;
  cv_.notify_one();
}

void AsyncSink::run() {
  util::setThreadName(("sink:" + name_).c_str());
  int64_t lastTick = util::steadyMs();
  for (;;) {
    if (util::steadyMs() - lastTick >= 200) {
      lastTick = util::steadyMs();
      try {
        handleTick();
      } catch (const std::exception& e) {
        LOGE("sink", "{}: {}", name_, e.what());
      }
    }
    Item it;
    {
      std::unique_lock<std::mutex> lk(mu_);
      cv_.wait_for(lk, std::chrono::milliseconds(200), [&] { return quit_ || !q_.empty(); });
      if (quit_ && (!drainOnStop_ || q_.empty())) return;
      if (q_.empty()) {
        lk.unlock();
        handleIdle();
        continue;
      }
      it = std::move(q_.front());
      q_.pop_front();
      if (it.kind == Item::Pkt) --queuedPkts_;
    }
    try {
      switch (it.kind) {
        case Item::Start: handleStart(it.info); break;
        case Item::Pkt: handlePacket(it.pkt); break;
        case Item::End: handleEnd(); break;
      }
    } catch (const std::exception& e) {
      LOGE("sink", "{}: {}", name_, e.what());
    }
  }
}

}  // namespace vss::hub
