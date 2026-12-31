#include "onvif/Topics.h"

#include <cctype>
#include <map>

namespace relay::onvif {

std::string escaped(const std::string& text) {
  std::string clean;
  for (const char c : json::parse(json(text).dump(-1, ' ', false, json::error_handler_t::replace)).get<std::string>())
    if (static_cast<unsigned char>(c) >= 0x20 || c == '\t' || c == '\n') clean += c;
  return vss::xml::escape(clean);
}

const std::vector<Topic>& topics() {
  static constexpr const char* rule = "VideoSourceConfigurationToken VideoAnalyticsConfigurationToken Rule";
  // Programs look for motion in one of two places, so it is in both. Names below MyRuleDetector are
  // not in the standard, but several manufacturers use them and programs know them.
  static const std::vector<Topic> list = {
      {"motion", "VideoSource/MotionAlarm", "Source", "State", true, false},
      {"motion", "RuleEngine/CellMotionDetector/Motion", rule, "IsMotion", true, false},
      {"tamper", "VideoSource/GlobalSceneChange/ImagingService", "Source", "State", true, false},
      {"video", "VideoSource/SignalLoss", "Source", "State", true, false},
      {"input", "Device/Trigger/DigitalInput", "InputToken", "LogicalState", true, true},
      {"relay", "Device/Trigger/Relay", "RelayToken", "LogicalState", true, true},
      {"line", "RuleEngine/LineDetector/Crossed", rule, "ObjectId", false, true},
      {"area", "RuleEngine/FieldDetector/ObjectsInside", rule, "IsInside", true, true},
      {"sound", "AudioAnalytics/Audio/DetectedSound", "AudioSourceConfigurationToken AudioAnalyticsConfigurationToken Rule", "IsSoundDetected", true, false},
      {"person", "RuleEngine/MyRuleDetector/PeopleDetect", "Source", "State", true, false},
      {"vehicle", "RuleEngine/MyRuleDetector/VehicleDetect", "Source", "State", true, false},
      {"face", "RuleEngine/MyRuleDetector/FaceDetect", "Source", "State", true, false},
      {"plate", "RuleEngine/MyRuleDetector/LicensePlateDetect", "Source", "State", true, false},
      {"doorbell", "RuleEngine/MyRuleDetector/Visitor", "Source", "State", true, false},
      {"storage", "Device/HardwareFailure/StorageFailure", "Token", "Failed", true, false},
  };
  return list;
}

Notice notice(const Topic& t, const std::string& camera, const std::string& where, bool on, const std::string& operation, int64_t ms) {
  Notice n{camera, t.path, t.state ? operation : "", ms, {}, {}};
  for (const auto& name : util::split(t.source, ' ')) {
    std::string value = camera;
    if (name == "Rule") value = where.empty() ? t.kind : where;
    else if (name.find("Analytics") != name.npos) value = "analytics";
    else if ((name == "InputToken" || name == "RelayToken") && !where.empty()) value = (camera + "/" + where).substr(0, 64);
    n.source.push_back({name, value});
  }
  const bool relay = std::string_view(t.kind) == "relay";
  n.data.push_back({t.data, !t.state ? "0" : relay ? (on ? "active" : "inactive") : on ? "true" : "false"});
  return n;
}

std::string Notice::xml() const {
  const auto list = [](const Items& items) {
    std::string out;
    for (const auto& [name, value] : items) out += "<tt:SimpleItem Name=\"" + escaped(name) + "\" Value=\"" + escaped(value) + "\"/>";
    return out;
  };
  return "<wsnt:NotificationMessage><wsnt:Topic Dialect=\"http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet\">tns1:" + topic + "</wsnt:Topic><wsnt:Message><tt:Message UtcTime=\"" + util::isoTime(ms) + "\"" +
         (operation.empty() ? "" : " PropertyOperation=\"" + operation + "\"") + ">" + element("tt:Source", list(source)) + element("tt:Data", list(data)) + "</tt:Message></wsnt:Message></wsnt:NotificationMessage>";
}

namespace {
struct Branch {
  std::map<std::string, Branch> children;
  std::string description;
};
std::string print(const Branch& b, bool top) {
  std::string out = b.description;
  for (const auto& [name, child] : b.children) {
    const auto full = (top ? "tns1:" : "") + name;
    out += "<" + full + (child.description.empty() ? "" : " wstop:topic=\"true\"") + ">" + print(child, false) + "</" + full + ">";
  }
  return out;
}
}  // namespace

std::string topicSet() {
  Branch root;
  for (const auto& t : topics()) {
    Branch* at = &root;
    for (const auto& part : util::split(t.path, '/')) at = &at->children[part];
    const auto item = [](const std::string& name, const std::string& type) { return "<tt:SimpleItemDescription Name=\"" + name + "\" Type=\"" + type + "\"/>"; };
    std::string source;
    for (const auto& name : util::split(t.source, ' ')) source += item(name, name == "Rule" ? "xs:string" : "tt:ReferenceToken");
    at->description = std::string("<tt:MessageDescription IsProperty=\"") + (t.state ? "true" : "false") + "\">" + element("tt:Source", source) +
                      element("tt:Data", item(t.data, !t.state ? "xs:integer" : std::string_view(t.kind) == "relay" ? "tt:RelayLogicalState" : "xs:boolean")) + "</tt:MessageDescription>";
  }
  return element("wstop:TopicSet", print(root, true));
}

// ---------------------------------------------------------------- filters

static bool pathMatches(const std::vector<std::string>& want, size_t i, const std::vector<std::string>& have, size_t j) {
  if (i == want.size()) return j == have.size();
  if (want[i].empty()) {  // from "//": any depth
    for (size_t k = j; k <= have.size(); ++k)
      if (pathMatches(want, i + 1, have, k)) return true;
    return false;
  }
  if (want[i] == ".") return pathMatches(want, i + 1, have, j);
  return j < have.size() && (want[i] == "*" || want[i] == have[j]) && pathMatches(want, i + 1, have, j + 1);
}

bool topicMatches(const std::string& expression, const std::string& topic) {
  const auto have = util::split(topic, '/');
  for (const auto& one : util::split(expression, '|')) {
    auto want = util::split(util::trim(one), '/', false);
    if (want.size() > 1 && want[0].empty() && !want[1].empty()) want.erase(want.begin());  // "/a" is "a", only "//a" is any depth
    if (want.size() > 12) continue;
    for (auto& w : want) {
      w = util::trim(w);
      w.erase(0, w.find(':') + 1);  // prefix of the name space
    }
    if (pathMatches(want, 0, have, 0)) return true;
  }
  return false;
}

namespace {
struct Unsupported {};

class Expression {
 public:
  Expression(const std::string& s, const Items& items) : s_(s), items_(items) {}
  bool all() {
    const bool v = any();
    space();
    if (at_ != s_.size()) throw Unsupported{};
    return v;
  }

 private:
  void space() {
    while (at_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[at_]))) ++at_;
  }
  bool take(std::string_view word) {
    space();
    if (s_.compare(at_, word.size(), word) != 0) return false;
    at_ += word.size();
    return true;
  }
  void need(std::string_view word) {
    if (!take(word)) throw Unsupported{};
  }
  bool any() {
    bool v = both();
    while (take("or")) v = both() || v;
    return v;
  }
  bool both() {
    bool v = one();
    while (take("and")) v = one() && v;
    return v;
  }
  bool one() {
    if (++depth_ > 50) throw Unsupported{};
    bool v;
    if (take("not(")) v = !any(), need(")");
    else if (take("boolean(")) v = any(), need(")");
    else if (take("(")) v = any(), need(")");
    else v = item();
    --depth_;
    return v;
  }
  bool item() {
    need("//");
    const auto open = s_.find('[', at_);
    if (open == s_.npos || !util::trim(s_.substr(at_, open - at_)).ends_with("SimpleItem")) throw Unsupported{};
    at_ = open + 1;
    std::optional<std::string> name, value;
    do {
      need("@");
      auto& field = take("Name") ? name : (need("Value"), value);
      need("=");
      space();
      const char quote = at_ < s_.size() ? s_[at_] : 0;
      const auto end = quote == '"' || quote == '\'' ? s_.find(quote, at_ + 1) : s_.npos;
      if (end == s_.npos) throw Unsupported{};
      field = s_.substr(at_ + 1, end - at_ - 1);
      at_ = end + 1;
    } while (take("and"));
    need("]");
    for (const auto& [n, v] : items_)
      if ((!name || *name == n) && (!value || *value == v)) return true;
    return false;
  }

  const std::string& s_;
  const Items& items_;
  size_t at_ = 0;
  int depth_ = 0;
};
}  // namespace

std::optional<bool> contentMatches(const std::string& expression, const Items& items) {
  try {
    return Expression(expression, items).all();
  } catch (const Unsupported&) {
    return std::nullopt;
  }
}

}  // namespace relay::onvif
