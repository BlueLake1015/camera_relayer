#pragma once
// Sound to a camera over RTSP, as ONVIF describes it for Profile T: a session of its own, with only
// the track that goes from us to the camera. FFmpeg cannot do this.
#include "control/Control.h"
#include "media/ByteMuxer.h"
#include "net/Socket.h"

namespace relay {

class Backchannel : public VoiceOutput {
 public:
  Backchannel(const std::string& url, bool verifyTls);
  ~Backchannel() override;

  enum class Answer { Yes, No, Unreachable };
  Answer look(std::string* err);   // does the camera take sound?
  bool open(std::string* err);     // after look()

  Format format() const override { return format_; }
  bool start(const vss::media::StreamInfo& info, std::string* err) override;
  bool write(const vss::media::Packet& packet) override;

 private:
  struct Reply {
    int status = 0;  // 0: no connection
    std::map<std::string, std::string> headers;  // names in lower case
    std::string body;
  };
  Reply request(const std::string& method, const std::string& url, const std::vector<std::string>& headers = {});
  std::string authorization(const std::string& method, const std::string& url) const;
  bool describe(const std::string& sdp);
  bool fill(int timeoutMs);  // reads more into buffer_
  bool drain();              // what the camera sends meanwhile; false if it has closed

  std::string url_, user_, password_, host_, control_, session_, challenge_, problem_;
  int port_ = 554;
  bool tls_ = false, verifyTls_, playing_ = false, broken_ = false;
  vss::net::TcpSocket socket_;
  std::string buffer_;
  int sequence_ = 0, payload_ = 0, channel_ = 0;
  int64_t keptMs_ = 0, keepEveryMs_ = 25000;
  Format format_;
  vss::media::ByteMuxer muxer_;
};

}  // namespace relay
