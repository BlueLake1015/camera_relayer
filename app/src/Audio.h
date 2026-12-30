#pragma once
// Loudspeaker and microphone of this computer, with miniaudio: Qt's own module is not part of every
// Qt installation.
#include <QString>
#include <atomic>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>

struct ma_device;

namespace Audio {
// For tests on computers without sound: nothing is played, and the microphone hears 440 Hz.
extern bool simulated;
}  // namespace Audio

// Plays 16 bit stereo with 48 kHz.
class Speaker {
 public:
  Speaker();
  ~Speaker();
  bool start(QString* error);
  void stop();
  bool running() const { return running_; }
  void setQuiet(bool on) { quiet_ = on; }  // while somebody speaks here, against echoes
  void write(const int16_t* samples, size_t frames);

 private:
  static void play(ma_device* d, void* out, const void*, unsigned frames);
  std::unique_ptr<ma_device> device_;
  std::atomic<bool> running_{false}, quiet_{false};
  std::mutex mutex_;
  std::deque<int16_t> samples_;
  bool filling_ = true;  // waits for a small reserve
};

// Hands out 16 bit mono with 8 kHz, from another thread.
class Microphone {
 public:
  using Heard = std::function<void(const int16_t*, size_t)>;
  Microphone();
  ~Microphone();
  bool start(Heard heard, QString* error);
  void stop();

 private:
  static void capture(ma_device* d, void*, const void* in, unsigned frames);
  std::unique_ptr<ma_device> device_;
  Heard heard_;
  bool running_ = false;
  std::atomic<bool> stop_{false};
  std::thread tone_;
};

// G.711 A-law
uint8_t toALaw(int16_t sample);
