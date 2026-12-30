#pragma once
// HTTP(S) GET that keeps its connection, for playlists, segments and keys.
#include <map>

#include "Common.h"

namespace httplib {
class Client;
}

namespace relay {

class HttpGet {
 public:
  explicit HttpGet(bool verify = true);
  ~HttpGet();
  struct Reply {
    int status = 0;  // 0: no answer, see error
    std::string body, error;
    bool ok() const { return status == 200; }
  };
  Reply get(const std::string& url, const std::map<std::string, std::string>& headers = {});

  // PEM file with the roots accepted for all outgoing connections.
  static void setTrustFile(const std::string& path);

 private:
  bool verify_;
  std::string origin_;
  std::unique_ptr<httplib::Client> client_;
};

// Resolves a reference in a document at `base`: absolute URL, absolute path or relative path.
std::string resolveUrl(const std::string& base, const std::string& ref);

}  // namespace relay
