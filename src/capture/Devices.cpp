#include "capture/Devices.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <tuple>

namespace relay::capture {

json Device::toJson() const {
  json m = json::array(), c = json::array();
  for (const auto& x : modes) {
    auto fps = x.fps;
    for (auto& f : fps) f = std::round(f * 100) / 100;
    m.push_back({{"format", x.format}, {"width", x.width}, {"height", x.height}, {"fps", fps}});
  }
  for (const auto& x : connectors) c.push_back({{"id", x.id}, {"name", x.name}});
  return {{"id", id}, {"name", name}, {"place", place}, {"error", error}, {"modes", m}, {"connectors", c}};
}

bool testDevice() {
  const char* v = std::getenv("CAMERA_RELAYER_TEST_DEVICE");
  return v && *v == '1';
}

std::optional<Mode> choose(const std::vector<Mode>& modes, const Wish& wish) {
  // Uncompressed pictures are the best and cost the least time. The H.264 of cheap cameras is poor.
  static const std::vector<std::string> best = {"nv12", "yuyv422", "uyvy422", "yuv420p", "yuv422p", "nv16", "mjpeg", "bgr24", "rgb24", "bgr0", "h264"};
  const double want = wish.fps > 0 ? wish.fps : 30;
  std::optional<Mode> found;
  std::tuple<bool, double, bool, int64_t, double, ptrdiff_t> foundKey;
  for (const auto& m : modes) {
    if (!wish.format.empty() && m.format != wish.format) continue;
    if (wish.width && (m.width != wish.width || m.height != wish.height)) continue;
    for (const double fps : m.fps.empty() ? std::vector<double>{0} : m.fps) {
      const bool slow = fps > 0 && fps < want * 0.8, big = m.width > 1920 || m.height > 1088;
      const int64_t area = int64_t{m.width} * m.height;
      const auto key = std::make_tuple(slow, slow ? -fps : 0, big, big ? area : -area, fps > 0 ? std::round(std::abs(fps - want) * 10) : 0,
                                       std::find(best.begin(), best.end(), m.format) - best.begin());
      if (found && !(key < foundKey)) continue;
      foundKey = key;
      found = Mode{m.format, m.width, m.height, fps > 0 ? std::vector<double>{fps} : std::vector<double>{}};
    }
  }
  return found;
}

}  // namespace relay::capture
