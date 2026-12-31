#pragma once
// For cameras that are only told what to do and neither answer nor stop by themselves: NDI and
// GB/T 28181. A movement ends when nobody repeats it.
#include "control/Control.h"

namespace relay {

class PlainControl : public CameraControl {
 public:
  ~PlainControl() override { PlainControl::stop(); }
  void start() override;
  // Derived classes call this in their destructor: it may still have to stop the camera.
  void stop() override;
  void command(const json& c) override;
  std::unique_ptr<VoiceOutput> voice(std::string* err) override;

 protected:
  // Speeds from -1 to 1: right, up and closer are positive. All 0: stop. These throw
  // std::invalid_argument.
  virtual void drive(double x, double y, double zoom) = 0;
  virtual void position(const std::string& action, const std::string& preset, const std::string& name) = 0;  // goto, save, delete
  virtual void home();

 private:
  void watch();
  std::mutex driveMu_;
  std::condition_variable driveCv_;
  int64_t movingUntil_ = 0;
  std::thread thread_;
};

}  // namespace relay
