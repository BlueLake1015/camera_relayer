#include "core/Digest.h"

#include <algorithm>

#include "core/Crypto.h"
#include "core/Util.h"

namespace vss {

std::optional<Digest> Digest::parse(const std::string& h) {
  if (h.size() > 4096 || util::toLower(h.substr(0, 7)) != "digest ") return std::nullopt;
  Digest d;
  std::string algorithm;
  for (size_t i = 7; i < h.size();) {
    while (i < h.size() && (h[i] == ' ' || h[i] == ',' || h[i] == '\t')) ++i;
    const auto eq = h.find('=', i);
    if (eq == h.npos) break;
    const auto key = util::toLower(util::trim(h.substr(i, eq - i)));
    std::string value;
    i = eq + 1;
    while (i < h.size() && h[i] == ' ') ++i;
    if (i < h.size() && h[i] == '"') {
      for (++i; i < h.size() && h[i] != '"'; ++i) {
        if (h[i] == '\\' && i + 1 < h.size()) ++i;
        value += h[i];
      }
      ++i;
    } else {
      const auto end = std::min(h.find(',', i), h.size());
      value = util::trim(h.substr(i, end - i));
      i = end;
    }
    if (key == "username") d.user = value;
    else if (key == "realm") d.realm = value;
    else if (key == "nonce") d.nonce = value;
    else if (key == "uri") d.uri = value;
    else if (key == "response") d.response = util::toLower(value);
    else if (key == "qop") d.qop = value;
    else if (key == "nc") d.nc = value;
    else if (key == "cnonce") d.cnonce = value;
    else if (key == "algorithm") algorithm = util::toLower(value);
  }
  if (d.nonce.empty() || d.response.size() != 32 || (!algorithm.empty() && algorithm != "md5") || (!d.qop.empty() && d.qop != "auth")) return std::nullopt;
  return d;
}

bool Digest::matches(const std::string& method, const std::string& password) const {
  const auto h = [](const std::string& s) { return crypto::hex(crypto::md5(s)); };
  const auto a1 = h(user + ":" + realm + ":" + password), a2 = h(method + ":" + uri);
  return crypto::constantTimeEquals(response, h(a1 + ":" + nonce + (qop.empty() ? "" : ":" + nc + ":" + cnonce + ":" + qop) + ":" + a2));
}

std::string Digest::challenge(const std::string& realm, const std::string& nonce, bool stale) {
  return "Digest realm=\"" + realm + "\", qop=\"auth\", nonce=\"" + nonce + "\", algorithm=MD5" + (stale ? ", stale=true" : "");
}

}  // namespace vss
