#include "Audio.h"

#include <QCoreApplication>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <iterator>
#include <vector>

#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wall"
#pragma GCC diagnostic ignored "-Wextra"
#pragma GCC diagnostic ignored "-Wunused-function"
#endif
#define MA_NO_DECODING
#define MA_NO_ENCODING
#define MA_NO_GENERATION
#define MA_NO_RESOURCE_MANAGER
#define MA_NO_NODE_GRAPH
#define MA_NO_ENGINE
#define MINIAUDIO_IMPLEMENTATION
#include "miniaudio/miniaudio.h"
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif

bool Audio::simulated = false;

static constexpr size_t kReserve = 48000 * 2 / 10;   // 100 ms
static constexpr size_t kMost = 48000 * 2 / 2;       // half a second, then the sound is too late

// One connection to the sound system for the whole program. Without the "null" device, which would
// hide that there is no microphone.
static ma_context* context() {
  static ma_context c;
  static const bool ok = [] {
    std::vector<ma_backend> real;
    for (int b = 0; b < ma_backend_null; ++b)
      if (b != ma_backend_custom) real.push_back(static_cast<ma_backend>(b));
    static const ma_backend none = ma_backend_null;
    return ma_context_init(Audio::simulated ? &none : real.data(), Audio::simulated ? 1 : static_cast<ma_uint32>(real.size()), nullptr, &c) == MA_SUCCESS;
  }();
  return ok ? &c : nullptr;
}

// ---------------------------------------------------------------- Speaker

Speaker::Speaker() = default;
Speaker::~Speaker() { stop(); }

bool Speaker::start(QString* error) {
  if (running_) return true;
  auto config = ma_device_config_init(ma_device_type_playback);
  config.playback.format = ma_format_s16;
  config.playback.channels = 2;
  config.sampleRate = 48000;
  config.dataCallback = reinterpret_cast<ma_device_data_proc>(&Speaker::play);
  config.pUserData = this;
  device_ = std::make_unique<ma_device>();
  auto* c = context();
  if (!c || ma_device_init(c, &config, device_.get()) != MA_SUCCESS) {
    device_.reset();
    *error = QCoreApplication::translate("Audio", "This computer has no loudspeaker that can be used.");
    return false;
  }
  filling_ = true;
  running_ = ma_device_start(device_.get()) == MA_SUCCESS;
  return running_;
}

void Speaker::stop() {
  running_ = false;
  if (device_) ma_device_uninit(device_.get());
  device_.reset();
  std::lock_guard lock(mutex_);
  samples_.clear();
}

void Speaker::write(const int16_t* s, size_t frames) {
  std::lock_guard lock(mutex_);
  samples_.insert(samples_.end(), s, s + frames * 2);
  if (samples_.size() > kMost) samples_.erase(samples_.begin(), samples_.end() - static_cast<std::ptrdiff_t>(kReserve));
}

void Speaker::play(ma_device* d, void* out, const void*, unsigned frames) {
  auto* self = static_cast<Speaker*>(d->pUserData);
  auto* to = static_cast<int16_t*>(out);
  const size_t want = size_t{frames} * 2;
  std::lock_guard lock(self->mutex_);
  if (self->filling_ && self->samples_.size() < kReserve) return;  // silence, the buffer is cleared before
  self->filling_ = false;
  const size_t n = std::min(want, self->samples_.size());
  if (!self->quiet_) std::copy_n(self->samples_.begin(), n, to);
  self->samples_.erase(self->samples_.begin(), self->samples_.begin() + static_cast<std::ptrdiff_t>(n));
  if (n < want) self->filling_ = true;
}

// ---------------------------------------------------------------- Microphone

Microphone::Microphone() = default;
Microphone::~Microphone() { stop(); }

bool Microphone::start(Heard heard, QString* error) {
  stop();
  heard_ = std::move(heard);
  if (Audio::simulated) {
    stop_ = false;
    tone_ = std::thread([this] {
      int16_t s[160];
      int at = 0;
      for (auto next = std::chrono::steady_clock::now(); !stop_; std::this_thread::sleep_until(next)) {
        for (auto& x : s) x = static_cast<int16_t>(8000 * std::sin(2 * 3.14159265358979 * 440 * at++ / 8000));
        heard_(s, std::size(s));
        next += std::chrono::milliseconds(20);
      }
    });
    return true;
  }
  auto config = ma_device_config_init(ma_device_type_capture);
  config.capture.format = ma_format_s16;
  config.capture.channels = 1;
  config.sampleRate = 8000;
  config.periodSizeInMilliseconds = 20;
  config.dataCallback = reinterpret_cast<ma_device_data_proc>(&Microphone::capture);
  config.pUserData = this;
  device_ = std::make_unique<ma_device>();
  auto* c = context();
  if (!c || ma_device_init(c, &config, device_.get()) != MA_SUCCESS) {
    device_.reset();
    *error = QCoreApplication::translate("Audio", "This computer has no microphone that can be used, or the program may not use it.");
    return false;
  }
  running_ = ma_device_start(device_.get()) == MA_SUCCESS;
  if (!running_) *error = QCoreApplication::translate("Audio", "The microphone cannot be started.");
  return running_;
}

void Microphone::stop() {
  stop_ = true;
  if (tone_.joinable()) tone_.join();
  if (device_) ma_device_uninit(device_.get());
  device_.reset();
  running_ = false;
}

void Microphone::capture(ma_device* d, void*, const void* in, unsigned frames) {
  auto* self = static_cast<Microphone*>(d->pUserData);
  if (in) self->heard_(static_cast<const int16_t*>(in), frames);
}

uint8_t toALaw(int16_t sample) {
  int v = sample >> 3;
  const int sign = v >= 0 ? 0x80 : 0;
  if (v < 0) v = -v - 1;
  int e = 0;
  while (v >> (e + 5) && e < 7) ++e;
  return static_cast<uint8_t>((sign | e << 4 | (v >> (e ? e : 1) & 15)) ^ 0x55);
}
