#include "control/PlainControl.h"

#include <algorithm>
#include <cmath>

namespace relay {

using onvif::bad;

void PlainControl::start() {
  thread_ = std::thread([this] { watch(); });
}

void PlainControl::stop() {
  {
    std::lock_guard lock(driveMu_);
    stop_ = true;
  }
  driveCv_.notify_all();
  wake();
  if (thread_.joinable()) thread_.join();
}

void PlainControl::watch() {
  util::setThreadName("ptz");
  std::unique_lock lock(driveMu_);
  while (true) {
    if (!movingUntil_) driveCv_.wait(lock, [&] { return stop_ || movingUntil_; });
    else driveCv_.wait_for(lock, std::chrono::milliseconds(std::max<int64_t>(1, movingUntil_ - util::steadyMs())));
    if (movingUntil_ && (stop_ || util::steadyMs() >= movingUntil_)) {
      movingUntil_ = 0;
      try {
        drive(0, 0, 0);
      } catch (const std::exception& e) {
        LOGW("control", "cannot stop the camera: {}", e.what());
      }
    }
    if (stop_) return;
  }
}

void PlainControl::command(const json& c) {
  const auto text = [&](const char* k) { return c.contains(k) && c[k].is_string() ? util::trim(c[k].get<std::string>()) : std::string(); };
  const auto number = [&](const char* k, double def) {
    const double v = c.contains(k) && c[k].is_number() ? c[k].get<double>() : def;
    return std::isfinite(v) ? v : def;
  };
  const auto speed = [&](const char* k) { return std::clamp(number(k, 0), -1.0, 1.0); };
  const auto action = text("action"), preset = text("preset"), name = text("name");
  if (status()["ptz"].is_null()) bad("This camera cannot be moved");
  std::lock_guard lock(driveMu_);
  if (stop_) bad("The relay stops");
  if (action == "move" || action == "stop") {
    const bool halt = action == "stop";
    const double x = halt ? 0 : speed("x"), y = halt ? 0 : speed("y"), zoom = halt ? 0 : speed("zoom");
    const bool moving = x != 0 || y != 0 || zoom != 0;
    drive(x, y, zoom);
    movingUntil_ = moving ? util::steadyMs() + static_cast<int64_t>(std::clamp(number("seconds", 2.5), 0.1, 60.0) * 1000) : 0;
    driveCv_.notify_all();
  } else if (action == "home") {
    home();
  } else if (action == "goto" || action == "delete") {
    if (preset.empty()) bad("Choose a position");
    position(action, preset, name);
  } else if (action == "save") {
    if (name.empty() || name.size() > 64) bad("Enter a name for the position");
    position(action, preset, name);
  } else {
    bad("Unknown command");
  }
}

void PlainControl::home() { bad("This camera has no home position"); }

std::unique_ptr<VoiceOutput> PlainControl::voice(std::string* err) {
  *err = "it is not possible to speak through this camera";
  return nullptr;
}

}  // namespace relay
