#pragma once
// Microphones of this computer and the sound of capture cards, over ALSA or WASAPI.
#include <functional>
#include <memory>
#include <vector>

#include "Common.h"

struct ma_device;

namespace relay::capture {

struct Microphone {
  std::string id, name;  // id: the name, with a number if there are several of it
};
std::vector<Microphone> microphones();

class SoundInput {
 public:
  static constexpr int kRate = 48000, kChannels = 2;
  // 16 bit, both channels in turn, on a thread of the sound system
  using Receive = std::function<void(const int16_t* samples, size_t frames)>;
  SoundInput();
  ~SoundInput();
  std::string open(const std::string& id, Receive receive);  // "" or what is wrong

 private:
  static void data(ma_device* d, void*, const void* in, unsigned frames);
  Receive receive_;
  std::unique_ptr<ma_device> device_;
};

}  // namespace relay::capture
