#pragma once
// Shows a camera as an NDI source in the network. NDI has its own compression without a key: the
// pictures are decoded, and neither encryption nor signature remain.
#include "hub/Sink.h"
#include "ndi/Library.h"

namespace relay::ndi {

class Output : public vss::hub::AsyncSink {
 public:
  Output(std::string camera, std::string name);
  ~Output() override;
  json status() const;  // like that of a PushOutput, for the interface

 protected:
  void handleStart(const vss::media::StreamInfoPtr& info) override;
  void handlePacket(const vss::media::PacketPtr& pkt) override;
  void handleEnd() override;
  void handleTick() override;

 private:
  struct Decoders;
  bool connect();
  void picture(const AVFrame& f);
  void sound(const AVFrame& f);

  const std::string camera_, name_;
  const NDIlib_v5* lib_ = nullptr;
  NDIlib_send_instance_t sender_ = nullptr;
  vss::media::StreamInfoPtr info_;
  std::unique_ptr<Decoders> decoders_;
  int64_t retryAt_ = 0, checkAt_ = 0;
  bool waitKey_ = true;

  mutable std::mutex mu_;
  std::string shown_, error_;
  int receivers_ = 0;
  uint64_t bytes_ = 0;
  int64_t since_ = 0;
};

}  // namespace relay::ndi
