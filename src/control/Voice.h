#pragma once
// Somebody speaks through a camera. One at a time: the sound is decoded, brought into the format of
// the camera, and sent at an even pace.
#include "control/Control.h"
#include "transcode/AudioTranscoder.h"

namespace relay {

class Voice {
 public:
  using Open = std::function<std::unique_ptr<VoiceOutput>(std::string* err)>;
  explicit Voice(Open open) : open_(std::move(open)) {}
  ~Voice() { stop(); }

  // Returns the id of the session when the camera listens. Throws std::invalid_argument with a text
  // for the user, also if somebody else is speaking. It ends after some seconds without sound.
  std::string begin(const std::string& who);
  // One packet: Opus at 48 kHz, or G.711. False if the session is over.
  bool sound(const std::string& session, int codecId, int rate, int channels, const uint8_t* data, size_t size);
  void end(const std::string& session);
  void stop();
  json status() const;  // {"who","since"} or null

 private:
  struct Piece {
    int codec, rate, channels;
    std::string data;
  };
  void run();
  void close(std::unique_lock<std::mutex>& lock);

  const Open open_;
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::string session_, who_;
  int64_t since_ = 0;
  bool speaking_ = false, over_ = false, stopped_ = false;
  std::deque<Piece> packets_;
  std::unique_ptr<VoiceOutput> output_;
  std::thread thread_;
};

}  // namespace relay
