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

std::string Digest::answer(const std::string& challenge, const std::string& method, const std::string& uri, const std::string& user, const std::string& password) {
  const auto low = util::toLower(challenge);
  if (low.rfind("digest", 0) != 0) return {};
  const auto value = [&](const std::string& key) -> std::string {
    for (size_t at = 0; (at = low.find(key + "=", at)) != low.npos; at += key.size()) {
      if (at && low[at - 1] != ' ' && low[at - 1] != ',') continue;
      at += key.size() + 1;
      if (at < challenge.size() && challenge[at] == '"') return challenge.substr(at + 1, challenge.find('"', at + 1) - at - 1);
      return challenge.substr(at, challenge.find_first_of(", ", at) - at);
    }
    return {};
  };
  const auto algorithm = value("algorithm"), realm = value("realm"), nonce = value("nonce"), opaque = value("opaque"), kind = util::toLower(algorithm);
  if (!kind.empty() && kind != "md5" && kind != "sha-256" && kind != "sm3") return {};
  const auto h = [&](const std::string& s) { return crypto::hex(kind == "sha-256" ? crypto::sha256(s) : kind == "sm3" ? crypto::sm3(s) : crypto::md5(s)); };
  const auto a1 = h(user + ":" + realm + ":" + password), a2 = h(method + ":" + uri);
  std::string out = "Digest username=\"" + user + "\", realm=\"" + realm + "\", nonce=\"" + nonce + "\", uri=\"" + uri + "\"";
  if (value("qop").empty()) {
    out += ", response=\"" + h(a1 + ":" + nonce + ":" + a2) + "\"";
  } else {
    const auto own = crypto::hex(crypto::randomBytes(8));
    out += ", qop=auth, nc=00000001, cnonce=\"" + own + "\", response=\"" + h(a1 + ":" + nonce + ":00000001:" + own + ":auth:" + a2) + "\"";
  }
  if (!algorithm.empty()) out += ", algorithm=" + algorithm;
  if (!opaque.empty()) out += ", opaque=\"" + opaque + "\"";
  return out;
}

std::string Digest::challenge(const std::string& realm, const std::string& nonce, bool stale) {
  return "Digest realm=\"" + realm + "\", qop=\"auth\", nonce=\"" + nonce + "\", algorithm=MD5" + (stale ? ", stale=true" : "");
}

}  // namespace vss
