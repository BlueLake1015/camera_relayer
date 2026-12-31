#pragma once
// Logins of ONVIF clients. The password is an access token, the user name does not matter:
//   WS-Security     in the message, with a digest
//   digest of HTTP
//   basic           or the password as text, only over TLS or on this computer
#include <map>
#include <mutex>
#include <set>

#include "onvif/Message.h"

namespace relay {
class Relay;
}

namespace relay::onvif {

class Access {
 public:
  explicit Access(Relay& relay) : relay_(relay) {}
  struct Result {
    std::optional<AccessToken> token;
    bool tried = false;  // there was a login
    bool stale = false;  // it was right, but too old
  };
  // `envelope`: for the login in the message, or null
  Result check(const Request& r, const Node* envelope);
  std::string challenge(bool stale) const;

 private:
  bool once(const std::string& proof, const std::string& remote);
  bool ownNonce(const std::string& nonce, bool* old) const;
  void failed(const Request& r, const std::string& user, const std::string& why);
  void welcome(const Request& r, const AccessToken& token);

  Relay& relay_;
  const std::string secret_ = crypto::randomBytes(32);
  std::mutex mu_;
  std::map<std::string, std::pair<std::string, int64_t>> used_;  // login -> from where, until when
  int64_t cleaned_ = 0;
  std::map<std::string, int64_t> failures_;                      // address -> last report
  std::set<std::string> known_;
};

}  // namespace relay::onvif
