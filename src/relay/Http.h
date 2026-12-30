#pragma once
// HTTP(S) requests that keep their connection: playlists, segments, keys, ONVIF and WebRTC.
#include <map>

#include "Common.h"

namespace httplib {
class Client;
}

namespace relay {

class HttpClient {
 public:
  using Headers = std::map<std::string, std::string>;
  // `redirect`: goes to another address if the server says so.
  explicit HttpClient(bool verify = true, bool redirect = false);
  ~HttpClient();
  struct Reply {
    int status = 0;  // 0: no answer, see error
    std::string body, error;
    std::string url;             // of the answer, without redirects the requested one
    std::string location, date;  // headers
    bool ok() const { return status >= 200 && status < 300; }
  };
  // User and password in the address are used if the server asks for them.
  Reply get(const std::string& url, const Headers& headers = {}) { return send("GET", url, {}, {}, headers); }
  Reply send(const std::string& method, const std::string& url, const std::string& body, const std::string& type, const Headers& headers = {});

  // PEM file with the roots accepted for all outgoing connections.
  static void setTrustFile(const std::string& path);

 private:
  const bool verify_, redirect_;
  std::string origin_;
  std::unique_ptr<httplib::Client> client_;
};

// Resolves a reference in a document at `base`: absolute URL, absolute path or relative path. User
// and password of `base` are kept.
std::string resolveUrl(const std::string& base, const std::string& ref);

}  // namespace relay
