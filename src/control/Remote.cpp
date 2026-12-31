// Control of a camera that another relay has: the same requests, one relay further.
#include "control/Control.h"

namespace relay {

RemoteControl::RemoteControl(std::string url, std::string camera, std::string token, bool verifyTls)
    : base_(resolveUrl(url + "/", "control/" + camera)), token_(std::move(token)), verifyTls_(verifyTls), watcher_(verifyTls), commander_(verifyTls) {}

void RemoteControl::start() {
  thread_ = std::thread([this] { run(); });
}

void RemoteControl::stop() {
  stop_ = true;
  wake();
  watcher_.cancel();
  commander_.cancel();
  if (thread_.joinable()) thread_.join();
}

static std::string problem(const HttpClient::Reply& r) {
  const auto j = json::parse(r.body, nullptr, false);
  return j.is_object() && j.contains("error") && j["error"].is_string() ? j["error"].get<std::string>() : r.error;
}

void RemoteControl::run() {
  util::setThreadName("control");
  uint64_t after = 0;
  bool first = true;
  while (!stop_) {
    const int64_t asked = util::steadyMs();
    const auto r = watcher_.get(base_ + "?after=" + std::to_string(after) + "&wait=" + (first ? "0" : "7"), {{"Authorization", "Bearer " + token_}});
    const auto j = json::parse(r.body, nullptr, false);
    if (!r.ok() || !j.is_object() || !j.contains("events")) {
      if (stop_) return;
      set("state", "error");
      set("error", "the other relay: " + (r.status == 404 ? "it does not know control, a newer version is needed" : problem(r)));
      set("ptz", nullptr);
      set("talk", false);
      clearActive();
      first = true;
      for (int i = 0; i < 100 && !stop_; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
      continue;
    }
    const bool allowed = j.value("allowed", false);
    {
      std::lock_guard lock(mu_);
      const auto s = j.value("control", json::object());
      for (const char* k : {"state", "error", "events"})
        if (s.contains(k)) status_[k] = s[k];
      status_["ptz"] = allowed && s.contains("ptz") ? s["ptz"] : json();
      status_["talk"] = allowed && s.value("talk", false);
      active_.clear();
      for (const auto& a : s.value("active", json::array())) {
        CameraEvent e;
        e.kind = a.value("kind", ""), e.text = a.value("text", ""), e.ms = a.value("since", int64_t{0}), e.state = true;
        active_[e.kind + e.text] = e;
      }
    }
    for (const auto& x : j["events"]) {
      after = std::max(after, x.value("id", uint64_t{0}));
      CameraEvent e;
      e.ms = x.value("ms", int64_t{0}), e.kind = x.value("kind", ""), e.text = x.value("text", ""), e.topic = x.value("topic", ""), e.source = x.value("source", "");
      e.state = x.contains("active"), e.active = x.value("active", true);
      report(std::move(e));
    }
    // The other relay was started again and counts from one.
    if (j["events"].empty()) after = std::min(after, j.value("control", json::object()).value("last_event", after));
    // With many receivers it answers at once instead of waiting.
    if (!first && j["events"].empty())
      while (!stop_ && util::steadyMs() - asked < 2000) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    first = false;
  }
}

void RemoteControl::command(const json& c) {
  std::lock_guard lock(commandMu_);
  const auto r = commander_.send("POST", base_, c.dump(), "application/json", {{"Authorization", "Bearer " + token_}});
  if (!r.ok()) onvif::bad(problem(r));
}

namespace {
class RemoteVoice : public VoiceOutput {
 public:
  RemoteVoice(std::string base, std::string token, bool verifyTls) : base_(std::move(base)), headers_{{"Authorization", "Bearer " + token}}, http_(verifyTls) {}
  ~RemoteVoice() override {
    if (!session_.empty()) http_.send("DELETE", base_ + "/talk/" + session_, "", "", headers_);
  }
  bool open(std::string* err) {
    const auto r = http_.send("POST", base_ + "/talk", "{}", "application/json", headers_);
    const auto j = json::parse(r.body, nullptr, false);
    if (r.ok() && j.is_object()) session_ = j.value("session", "");
    if (session_.empty()) *err = problem(r);
    return !session_.empty();
  }
  Format format() const override { return {}; }  // G.711 A-law
  bool start(const vss::media::StreamInfo&, std::string*) override { return true; }
  bool write(const vss::media::Packet& p) override {
    waiting_.append(reinterpret_cast<const char*>(p.av()->data), static_cast<size_t>(p.size()));
    if (waiting_.size() < 480) return true;  // 60 ms
    const auto r = http_.send("POST", base_ + "/talk/" + session_, waiting_, "audio/PCMA", headers_);
    waiting_.clear();
    return r.ok();
  }

 private:
  const std::string base_;
  const HttpClient::Headers headers_;
  HttpClient http_;
  std::string session_, waiting_;
};
}  // namespace

std::unique_ptr<VoiceOutput> RemoteControl::voice(std::string* err) {
  auto v = std::make_unique<RemoteVoice>(base_, token_, verifyTls_);
  return v->open(err) ? std::move(v) : nullptr;
}

}  // namespace relay
