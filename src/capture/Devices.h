#pragma once
// Cameras and capture cards of this computer: Video4Linux on Linux, DirectShow on Windows. FFmpeg
// reads the pictures; this finds the devices and decides what to ask them for.
#include <optional>
#include <vector>

#include "Common.h"

namespace relay::capture {

struct Mode {
  std::string format;       // name of the pixel format or codec in FFmpeg: yuyv422, mjpeg, h264, ...
  int width = 0, height = 0;
  std::vector<double> fps;  // empty: the device does not say
};

struct Connector {
  int id;
  std::string name;  // HDMI, Composite, ...
};

struct Device {
  std::string id;            // stays the same when it is connected again, as far as that is possible
  std::string name, place;   // place: of the connection, tells equal devices apart
  std::string error;         // why it cannot be used
  std::vector<Mode> modes;
  std::vector<Connector> connectors;  // of capture cards that have several
  json toJson() const;
};

std::vector<Device> devices();

// What the user wants. Everything may be left open.
struct Wish {
  int width = 0, height = 0;
  double fps = 0;
  std::string format;
  int connector = -1;
};

// The mode that fits best, with one frame rate or none. Nothing if the device does not have the size
// or format. Without wishes: up to 1920x1080 with about 30 pictures per second.
std::optional<Mode> choose(const std::vector<Mode>& modes, const Wish& wish);

// How FFmpeg opens the device. Selects the connector and adjusts to its signal. Throws
// std::runtime_error with a text for the user.
struct Opening {
  std::string format, url;
  json options = json::object();
  int codec = 0;  // AVCodecID, if the device compresses the pictures
};
Opening prepare(const std::string& id, const Wish& wish);
// An AVFieldOrder, when the device is open: analog signals come in half pictures.
int fieldOrder(const std::string& id);

// With CAMERA_RELAYER_TEST_DEVICE=1 there is a device that only exists in the program, for the tests.
inline constexpr const char* kTestDevice = "test";
bool testDevice();

}  // namespace relay::capture
