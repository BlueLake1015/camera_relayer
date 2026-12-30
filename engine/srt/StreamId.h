#pragma once
// SRT streamid parsing (header-only, unit-testable). Supported forms:
//   "#!::r=live/cam1,m=publish,u=alice,key=abc"   SRT Access Control syntax
//   "publish:live/cam1?key=abc" / "play:live/cam1" / "request:live/cam1"
//   "live/cam1?token=xyz"                         (defaults to play)
#include <map>
#include <optional>
#include <string>

#include "core/Util.h"

namespace vss::srt {

struct StreamIdInfo {
  std::string resource;                       // normalized stream name
  bool publish = false;                       // m=publish
  std::string user;                           // u=
  std::map<std::string, std::string> params;  // extra keys (+ "user") for the authorizer
};

inline std::optional<StreamIdInfo> parseStreamId(const std::string& sid) {
  StreamIdInfo out;
  std::string mode = "request";
  std::string resource;
  if (sid.rfind("#!::", 0) == 0) {
    for (auto& kv : util::split(sid.substr(4), ',')) {
      auto eq = kv.find('=');
      std::string k = util::trim(kv.substr(0, eq));
      std::string v = eq == std::string::npos ? "" : util::trim(kv.substr(eq + 1));
      if (k == "r") resource = v;
      else if (k == "m") mode = util::toLower(v);
      else if (k == "u") out.user = v;
      else if (!k.empty()) out.params[k] = v;
    }
  } else {
    std::string s = sid;
    for (const char* pfx : {"publish:", "play:", "request:"}) {
      std::string p(pfx);
      if (s.rfind(p, 0) == 0) {
        mode = p == "publish:" ? "publish" : "request";
        s = s.substr(p.size());
        break;
      }
    }
    if (auto q = s.find('?'); q != std::string::npos) {
      out.params = util::parseQuery(s.substr(q + 1));
      s = s.substr(0, q);
    }
    resource = s;
  }
  if (mode == "play") mode = "request";
  if (mode != "publish" && mode != "request") return std::nullopt;
  out.publish = mode == "publish";
  out.resource = util::normalizeStreamName(resource);
  if (!util::isValidStreamName(out.resource)) return std::nullopt;
  if (!out.user.empty()) out.params["user"] = out.user;
  return out;
}

}  // namespace vss::srt
