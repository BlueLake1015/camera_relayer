#pragma once
// Digest login (RFC 2617, RFC 7616) for HTTP, RTSP and SIP. As a server only MD5, which all know.
#include <optional>
#include <string>

namespace vss {

struct Digest {
  std::string user, realm, nonce, uri, response, qop, nc, cnonce;
  // Value of the header Authorization; nothing if it is another kind of login or incomplete.
  static std::optional<Digest> parse(const std::string& header);
  // Whether the client knows this password.
  bool matches(const std::string& method, const std::string& password) const;
  // The other side: value of the header Authorization for the challenge of a server, with MD5, SHA-256
  // or SM3 as it demands. "" if it wants something else.
  static std::string answer(const std::string& challenge, const std::string& method, const std::string& uri, const std::string& user, const std::string& password);
  // Value of the header WWW-Authenticate.
  static std::string challenge(const std::string& realm, const std::string& nonce, bool stale = false);
};

}  // namespace vss
