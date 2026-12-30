#pragma once
// One WebRTC connection: finds the way to the other side (ICE), agrees on keys (DTLS), encrypts and
// decrypts (SRTP), and has lost packets sent again in both directions (RTCP). It does no network
// input and output itself, so that a server can use one port for all connections.
#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <set>

#include "security/Srtp.h"
#include "webrtc/Dtls.h"
#include "webrtc/Sdp.h"

namespace relay::webrtc {

class Peer {
 public:
  enum class State { Waiting, Connected, Closed };
  using Send = std::function<void(const Address&, const uint8_t*, size_t)>;
  using Receive = std::function<void(const uint8_t*, size_t)>;  // decrypted RTP and RTCP

  explicit Peer(Send send, Receive receive = {});

  const std::string& ufrag() const { return ufrag_; }
  const std::string& pwd() const { return pwd_; }
  std::string fingerprint() const { return dtls_.fingerprint(); }

  // `offered`: we have made the offer and `remote` is the answer. Our side searches for the way if
  // it made the offer or the other one cannot; otherwise it only answers (ICE lite).
  void connect(const Sdp& remote, bool offered);
  // What the other side sends: codecs by payload type.
  void expect(const std::vector<Media>& media);

  void receive(const Address& from, const uint8_t* data, size_t size);
  void tick();  // at least every 50 ms
  void close(const std::string& why);

  // RTP or RTCP. Before the connection is made it is dropped.
  void send(const uint8_t* data, size_t size);

  State state() const { return state_; }
  std::string error() const;
  // {"remote","cipher","bytes","rtt_ms","lost","sent_again"}
  json status() const;

 private:
  struct Candidate {
    Address address;
    int64_t sentMs = 0;
    int tries = 0;
  };
  struct Missing {
    int64_t sinceMs, askedMs = 0;
  };
  struct Incoming {  // one SSRC of the other side
    bool video = false;
    int clock = 90000;
    std::string codec;
    bool started = false;
    uint64_t top = 0, base = 0;  // sequence numbers without overflow
    uint64_t received = 0, expectedBefore = 0, receivedBefore = 0;
    double jitter = 0, transit = 0;
    uint32_t reportId = 0;  // of the last sender report
    int64_t reportMs = 0;
    int64_t keyframeMs = 0, askedMs = 0;
    std::map<uint64_t, Missing> missing;
  };

  // All with the lock held
  void stun(const Address& from, const uint8_t* data, size_t size);
  void check(Candidate& c);
  void use(const Address& a);
  void rtp(const std::string& packet);
  void rtcp(const std::string& packets);
  void sendAgain(uint32_t ssrc, uint16_t seq);
  void feedback(int64_t now);
  void sendControl(const std::string& packets);
  void end(const std::string& why);

  const Send send_;
  const Receive receive_;
  const std::string ufrag_, pwd_;
  mutable std::mutex mu_;
  std::atomic<State> state_{State::Waiting};
  std::string error_;
  const int64_t startedMs_;
  int64_t heardMs_ = 0, checkedMs_ = 0, reportedMs_ = 0;

  // ICE
  std::string remoteUfrag_, remotePwd_, remoteFingerprint_;
  bool ready_ = false, searching_ = false, controlling_ = false, client_ = false;
  const std::string tieBreaker_ = crypto::randomBytes(8);
  std::vector<Candidate> candidates_;
  std::set<std::string> asked_;   // ids of our own checks
  std::set<Address> known_;       // have proven that they know the password
  Address remote_;

  // DTLS and SRTP
  Dtls dtls_;
  std::unique_ptr<SrtpSender> tx_;
  SrtpReceiver rx_;
  std::map<int, Incoming> expected_;  // by payload type
  std::map<uint32_t, Incoming> incoming_;
  std::map<uint32_t, std::vector<std::string>> sent_;  // encrypted, for repetition
  const uint32_t ssrc_;  // of our reports
  uint64_t bytes_ = 0, sentAgain_ = 0;
  int64_t lost_ = 0;
  double rttMs_ = 0;
};

}  // namespace relay::webrtc
