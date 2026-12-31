#pragma once
// Receives an NDI source, and moves the camera behind it.
#include "capture/LivePublisher.h"
#include "control/PlainControl.h"
#include "ndi/Library.h"

namespace relay::ndi {

class Source {
 public:
  // `address`: host:port, or "" to find the source by its name.
  Source(vss::hub::StreamHub& hub, const std::string& stream, const std::string& camera, std::string name, std::string address);
  ~Source() { stop(); }
  void start();
  void stop();
  json status() const;

  bool movable() const { return movable_; }
  // Calls `fn` with the connection. False if there is none.
  bool with(const std::function<bool(const NDIlib_v5&, NDIlib_recv_instance_t)>& fn);

 private:
  void run();
  void session(const NDIlib_v5& lib);
  void picture(const NDIlib_video_frame_v2_t& f);
  void sound(const NDIlib_audio_frame_v2_t& f);
  void setError(const std::string& error);

  const std::string camera_, name_, address_;
  capture::LivePublisher publisher_;
  std::atomic<bool> stop_{false}, movable_{false};
  std::thread thread_;

  // Of the receiving thread
  std::optional<vss::media::Track> video_, audio_;
  bool open_ = false;
  int64_t firstMs_ = 0;

  mutable std::mutex mu_;
  bool running_ = false;
  std::string error_;
  std::mutex receiverMu_;
  const NDIlib_v5* lib_ = nullptr;
  NDIlib_recv_instance_t receiver_ = nullptr;
};

class Control : public PlainControl {
 public:
  explicit Control(std::shared_ptr<Source> source);
  ~Control() override { stop(); }
  void start() override;
  void stop() override;

 private:
  void drive(double x, double y, double zoom) override;
  void position(const std::string& action, const std::string& preset, const std::string& name) override;
  const std::shared_ptr<Source> source_;
  std::thread look_;
};

}  // namespace relay::ndi
