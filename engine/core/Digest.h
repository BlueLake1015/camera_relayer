#pragma once
// Digest login (RFC 2617, MD5 with or without qop) seen from the server, for HTTP and RTSP.
#include <optional>
#include <string>

namespace vss {

struct Digest {
  std::string user, realm, nonce, uri, response, qop, nc, cnonce;
  // Value of the header Authorization; nothing if it is another kind of login or incomplete.
  static std::optional<Digest> parse(const std::string& header);
  // Whether the client knows this password.
  bool matches(const std::string& method, const std::string& password) const;
  // Value of the header WWW-Authenticate.
  static std::string challenge(const std::string& realm, const std::string& nonce, bool stale = false);
};

}  // namespace vss
