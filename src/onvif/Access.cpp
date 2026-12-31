#include "onvif/Access.h"

#include <cmath>

#include "core/Digest.h"
#include "net/Socket.h"
#include "relay/Dash.h"
#include "relay/Relay.h"

namespace relay::onvif {

static constexpr const char* kRealm = "camera-relayer";
static constexpr int64_t kValidMs = 5 * 60 * 1000;  // clocks may differ by this much

static bool safe(const Request& r) { return r.tls || r.remote == "127.0.0.1" || r.remote == "::1" || r.remote == "::ffff:127.0.0.1"; }

static std::string sign(const std::string& secret, const std::string& time) { return crypto::hex(crypto::hmacSha256(secret, time)).substr(0, 32); }

std::string Access::challenge(bool stale) const {
  const auto now = std::to_string(util::steadyMs());
  return vss::Digest::challenge(kRealm, now + "-" + sign(secret_, now), stale);
}

bool Access::ownNonce(const std::string& nonce, bool* old) const {
  const auto dash = nonce.find('-');
  if (dash == nonce.npos || dash > 19 || nonce.find_first_not_of("0123456789") != dash) return false;
  const auto time = nonce.substr(0, dash);
  if (!crypto::constantTimeEquals(nonce.substr(dash + 1), sign(secret_, time))) return false;
  *old = util::steadyMs() - std::strtoll(time.c_str(), nullptr, 10) > kValidMs;
  return true;
}

// Neither login protects the content of a request. Somebody who has recorded one in the network must
// not be able to use it for another request, so it is only accepted again from the same address:
// there are clients that send it several times.
bool Access::once(const std::string& proof, const std::string& remote) {
  const int64_t now = util::steadyMs();
  std::lock_guard lock(mu_);
  if (now - cleaned_ > 10000) {  // not every time: a busy system has thousands of them
    cleaned_ = now;
    std::erase_if(used_, [&](auto& u) { return u.second.second < now; });
  }
  const auto [it, fresh] = used_.try_emplace(crypto::sha256(proof), remote, now + 3 * kValidMs);
  return fresh || it->second.first == remote;
}

void Access::failed(const Request& r, const std::string& user, const std::string& why) {
  {
    const int64_t now = util::steadyMs();
    std::lock_guard lock(mu_);
    std::erase_if(failures_, [&](auto& f) { return now - f.second > 60000; });
    if (failures_.size() > 1000 || !failures_.try_emplace(r.remote, now).second) return;
  }
  std::string name;  // from a stranger: nothing that could look like another line of the log
  for (const char c : user.substr(0, 40))
    if (static_cast<unsigned char>(c) >= 0x20 && c != 0x7F) name += c;
  relay_.event("warn", "", "ONVIF: login of '" + name + "' from " + r.remote + " refused: " + why);
}

void Access::welcome(const Request& r, const AccessToken& token) {
  {
    std::lock_guard lock(mu_);
    if (known_.size() > 1000) known_.clear();
    if (!known_.insert(token.id + " " + r.remote).second) return;
  }
  relay_.event("info", "", "ONVIF: " + token.name + " connects from " + r.remote);
}

Access::Result Access::check(const Request& r, const Node* envelope) {
  Result out;
  std::string user, why = "wrong password (it must be an access token)";
  Proof proof;
  std::string recorded;  // what must not be used again
  const Node* header = envelope ? envelope->child("Header") : nullptr;
  if (const Node* login = header ? header->find("UsernameToken") : nullptr) {
    out.tried = true;
    user = login->path({"Username"});
    const Node* password = login->find("Password");
    const auto value = password ? password->text : "", type = password ? password->attr("Type") : "";
    if (type.ends_with("#PasswordDigest")) {
      const auto nonce = crypto::base64Decode(login->path({"Nonce"}));
      const auto created = login->path({"Created"});
      const auto made = isoDate(created);
      if (!nonce || !made) {
        why = "the login has no valid time";
      } else if (const auto off = *made - util::nowMs(); std::abs(off) > kValidMs) {
        why = std::format("its clock differs by {} minutes from the one of the relay", std::abs(off) / 60000);
      } else {
        recorded = *nonce + created;
        proof = [nonce, created, value](const std::string& secret) { return crypto::constantTimeEquals(crypto::base64(crypto::sha1(*nonce + created + secret)), value); };
      }
    } else if (safe(r)) {
      proof = knows(value);
    } else {
      why = "it sends the password as text, which needs HTTPS";
    }
  } else if (auto digest = vss::Digest::parse(r.authorization)) {
    bool old = false;
    out.tried = true;
    user = digest->user;
    // The address in the login is the one of this request, with or without the server in front of it.
    if (!ownNonce(digest->nonce, &old) || !digest->uri.substr(0, digest->uri.find('?')).ends_with(r.path)) {
      out.stale = true;  // from before a restart: ask again without a report
      return out;
    }
    if (old && relay_.settings().authorize([&](const std::string& s) { return digest->matches(r.method, s); })) {
      out.stale = true;
      return out;
    }
    recorded = r.authorization;
    if (!old) proof = [d = *digest, method = r.method](const std::string& secret) { return d.matches(method, secret); };
  } else if (const auto kind = util::toLower(r.authorization.substr(0, r.authorization.find(' '))); (kind == "basic" || kind == "bearer") && safe(r)) {
    out.tried = true;
    const auto value = util::trim(r.authorization.substr(kind.size()));
    if (kind == "bearer") proof = knows(value);
    else if (const auto text = crypto::base64Decode(value)) user = text->substr(0, text->find(':')), proof = knows(text->substr(std::min(text->size(), text->find(':') + 1)));
  } else if (!r.token.empty()) {
    out.tried = true;
    proof = knows(r.token);
  }
  if (!out.tried) return out;
  if (proof) out.token = relay_.settings().authorize(proof);
  if (out.token && !recorded.empty() && !once(recorded, r.remote)) {
    out.token.reset();
    why = "the same login was used from another address";
  }
  if (out.token) welcome(r, *out.token);
  else failed(r, user, why);
  return out;
}

}  // namespace relay::onvif
