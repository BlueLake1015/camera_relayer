#pragma once
// Subscriber side of the hub.
//
// IStreamSink callbacks run on the *publisher's* thread while the stream mutex
// is held, so they must be fast and non-blocking and must never call back into
// the Stream/StreamHub. Anything that does I/O should derive from AsyncSink,
// which moves the work onto its own thread behind a bounded queue.
#include <atomic>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "core/Json.h"
#include "media/MediaTypes.h"

namespace vss::hub {

using media::PacketPtr;
using media::StreamInfoPtr;

class IStreamSink {
 public:
  virtual ~IStreamSink() = default;
  virtual void onStart(const StreamInfoPtr& info) = 0;  // before packets; again after re-publish
  virtual void onPacket(const PacketPtr& pkt) = 0;
  virtual void onEnd() = 0;                             // publisher stopped (may start again)
  virtual bool alive() const { return true; }           // false => stream detaches the sink
  virtual bool isViewer() const { return false; }       // counts as a viewer in stats
  virtual json describe() const { return json::object(); }
};

// Queue + worker-thread adapter. Derived classes implement handle*() and MUST
// call stopWorker() at the start of their destructor.
class AsyncSink : public IStreamSink {
 public:
  explicit AsyncSink(std::string name, size_t maxQueuePackets = 4000, bool drainOnStop = false);
  ~AsyncSink() override;

  void onStart(const StreamInfoPtr& info) final;
  void onPacket(const PacketPtr& pkt) final;
  void onEnd() final;
  bool alive() const override { return !stopped_; }

  void startWorker();
  void stopWorker();  // idempotent; joins the worker thread
  uint64_t droppedPackets() const { return dropped_; }
  uint64_t queuedPackets() const;
  const std::string& sinkName() const { return name_; }

 protected:
  virtual void handleStart(const StreamInfoPtr& info) = 0;
  virtual void handlePacket(const PacketPtr& pkt) = 0;
  virtual void handleEnd() = 0;
  virtual void handleIdle() {}  // ~every 200 ms while the queue is empty
  virtual void handleTick() {}  // at least every ~200 ms, also while packets are flowing (timers, reconnects)
  // Request detaching from the stream (e.g. fatal output error); thread-safe.
  void markStopped() { stopped_ = true; cv_.notify_all(); }

 private:
  struct Item {
    enum Kind { Start, Pkt, End } kind;
    StreamInfoPtr info;
    PacketPtr pkt;
  };
  void run();
  void enqueue(Item it);

  std::string name_;
  size_t maxQueue_;
  const bool drainOnStop_;
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::deque<Item> q_;
  size_t queuedPkts_ = 0;
  bool hasVideo_ = false;
  bool waitKey_ = false;
  std::atomic<bool> stopped_{false};
  std::atomic<bool> quit_{false};
  std::atomic<uint64_t> dropped_{0};
  std::thread th_;
};

}  // namespace vss::hub
