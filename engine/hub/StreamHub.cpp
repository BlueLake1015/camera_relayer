#include "hub/StreamHub.h"

#include <algorithm>

#include "core/Log.h"
#include "core/Util.h"

namespace vss::hub {

// ============================================================================ Stream

Stream::Stream(std::string name, size_t gopMaxPackets)
    : name_(std::move(name)), gopMax_(gopMaxPackets) {
  createdMs_ = util::nowMs();
  idleSince_ = util::steadyMs();
}

void Stream::start(StreamInfoPtr info) {
  std::vector<std::shared_ptr<IStreamSink>> sinks;
  {
    std::lock_guard<std::mutex> lk(mu_);
    info_ = std::move(info);
    live_ = true;
    publishedMs_ = util::nowMs();
    gop_.clear();
    gopValid_ = false;
    lastMediaMs_ = winStart_ = util::steadyMs();
    winBytes_ = winFrames_ = 0;
    for (auto& s : sinks_) s->onStart(info_);
  }
  LOGI("hub", "stream '{}' started: {}", name_, info_ ? info_->toJson()["tracks"].dump() : "[]");
  if (hub_) hub_->notify({HubEvent::Started, name_, publisher()});
}

void Stream::push(const PacketPtr& pkt) {
  std::lock_guard<std::mutex> lk(mu_);
  if (!live_ || !info_) return;
  // ---- stats
  bytesIn_ += static_cast<uint64_t>(pkt->size());
  ++packetsIn_;
  winBytes_ += static_cast<uint64_t>(pkt->size());
  if (pkt->isVideo()) {
    ++videoFrames_;
    ++winFrames_;
  }
  int64_t now = util::steadyMs();
  // An open RTSP session (or audio alone on a video channel) does not
  // establish that pictures are still arriving.
  if (pkt->isVideo() || !info_->hasVideo()) lastMediaMs_ = now;
  if (now - winStart_ >= 2000) {
    double secs = static_cast<double>(now - winStart_) / 1000.0;
    bitrateKbps_ = static_cast<double>(winBytes_) * 8.0 / 1000.0 / secs;
    fps_ = static_cast<double>(winFrames_) / secs;
    winBytes_ = winFrames_ = 0;
    winStart_ = now;
  }
  // ---- GOP cache: everything since the last video keyframe (fast start for players)
  if (info_->hasVideo()) {
    if (pkt->isVideo() && pkt->isKey()) {
      gop_.clear();
      gopValid_ = true;
    }
    if (gopValid_) {
      gop_.push_back(pkt);
      if (gop_.size() > gopMax_) {
        gop_.clear();
        gopValid_ = false;
      }
    }
  } else {
    gop_.push_back(pkt);
    if (gop_.size() > 50) gop_.erase(gop_.begin());
  }
  // ---- fan-out
  bool dead = false;
  for (auto& s : sinks_) {
    if (s->alive())
      s->onPacket(pkt);
    else
      dead = true;
  }
  if (dead) {
    size_t before = sinks_.size();
    sinks_.erase(std::remove_if(sinks_.begin(), sinks_.end(),
                                [](const std::shared_ptr<IStreamSink>& s) { return !s->alive(); }),
                 sinks_.end());
    if (sinks_.empty() && before) idleSince_ = util::steadyMs();
  }
}

void Stream::end() {
  bool wasLive;
  {
    std::lock_guard<std::mutex> lk(mu_);
    wasLive = live_;
    live_ = false;
    gop_.clear();
    gopValid_ = false;
    bitrateKbps_ = fps_ = 0;
    if (wasLive)
      for (auto& s : sinks_) s->onEnd();
  }
  if (wasLive) {
    LOGI("hub", "stream '{}' ended", name_);
    if (hub_) hub_->notify({HubEvent::Ended, name_, publisher()});
  }
}

void Stream::setKickHandler(std::function<void()> fn) {
  std::lock_guard<std::mutex> lk(mu_);
  kick_ = std::move(fn);
}

void Stream::kick() {
  std::function<void()> fn;
  {
    std::lock_guard<std::mutex> lk(mu_);
    fn = kick_;
  }
  if (fn) fn();
}

void Stream::addSink(const std::shared_ptr<IStreamSink>& sink) {
  std::lock_guard<std::mutex> lk(mu_);
  sinks_.push_back(sink);
  idleSince_ = 0;
  if (live_ && info_) {
    sink->onStart(info_);
    for (auto& p : gop_) sink->onPacket(p);
  }
}

void Stream::removeSink(const IStreamSink* sink) {
  std::lock_guard<std::mutex> lk(mu_);
  sinks_.erase(std::remove_if(sinks_.begin(), sinks_.end(),
                              [&](const std::shared_ptr<IStreamSink>& s) { return s.get() == sink; }),
               sinks_.end());
  if (sinks_.empty()) idleSince_ = util::steadyMs();
}

bool Stream::live() const {
  std::lock_guard<std::mutex> lk(mu_);
  return live_;
}

bool Stream::hasPublisher() const {
  std::lock_guard<std::mutex> lk(mu_);
  return hasPublisher_;
}

StreamInfoPtr Stream::info() const {
  std::lock_guard<std::mutex> lk(mu_);
  return info_;
}

PublisherInfo Stream::publisher() const {
  std::lock_guard<std::mutex> lk(mu_);
  return publisher_;
}

size_t Stream::sinkCount() const {
  std::lock_guard<std::mutex> lk(mu_);
  return static_cast<size_t>(std::count_if(sinks_.begin(), sinks_.end(),
                                           [](auto& s) { return s->alive(); }));
}

size_t Stream::viewerCount() const {
  std::lock_guard<std::mutex> lk(mu_);
  return static_cast<size_t>(std::count_if(
      sinks_.begin(), sinks_.end(), [](auto& s) { return s->alive() && s->isViewer(); }));
}

int64_t Stream::idleSinceMs() const {
  std::lock_guard<std::mutex> lk(mu_);
  return sinks_.empty() ? idleSince_ : 0;
}

json Stream::toJson(bool detailed) const {
  std::lock_guard<std::mutex> lk(mu_);
  size_t viewers = 0;
  for (auto& s : sinks_)
    if (s->alive() && s->isViewer()) ++viewers;
  const auto age = live_ ? util::steadyMs() - lastMediaMs_ : 0;
  // Leave the publisher lifecycle intact: a stalled stream may resume
  // without a new start event or a replacement connection.
  const bool stalled = live_ && age >= 3000;
  json j = {{"name", name_},
            {"live", live_ && !stalled},
            {"stalled", stalled},
            {"media_idle_ms", age},
            {"publishing", hasPublisher_},
            {"viewers", viewers},
            {"sinks", sinks_.size()},
            {"bitrate_kbps", stalled ? 0 : static_cast<int64_t>(bitrateKbps_)},
            {"fps", stalled ? 0.0 : static_cast<double>(static_cast<int>(fps_ * 10)) / 10.0},
            {"bytes_in", bytesIn_},
            {"packets_in", packetsIn_},
            {"created_at", util::isoTime(createdMs_)}};
  if (hasPublisher_) {
    j["publisher"] = {{"protocol", publisher_.protocol},
                      {"remote", publisher_.remote},
                      {"id", publisher_.id}};
    if (publishedMs_) {
      j["published_at"] = util::isoTime(publishedMs_);
      j["uptime_s"] = (util::nowMs() - publishedMs_) / 1000;
    }
  }
  if (info_) j["media"] = info_->toJson();
  if (detailed) {
    json arr = json::array();
    for (auto& s : sinks_)
      if (s->alive()) arr.push_back(s->describe());
    j["subscribers"] = arr;
  }
  return j;
}

// ============================================================================ StreamHub

StreamHub::StreamHub(size_t gopMaxPackets) : gopMax_(gopMaxPackets) {}

std::shared_ptr<Stream> StreamHub::acquire(const std::string& name, const PublisherInfo& who,
                                           bool takeover) {
  std::shared_ptr<Stream> s;
  std::shared_ptr<Stream> kicked;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto& slot = streams_[name];
    if (!slot) {
      slot = std::make_shared<Stream>(name, gopMax_);
      slot->hub_ = this;
    }
    s = slot;
  }
  {
    std::unique_lock<std::mutex> lk(s->mu_);
    if (s->hasPublisher_) {
      if (!takeover) {
        LOGW("hub", "publish rejected: '{}' is already published by {} {}", name,
             s->publisher_.protocol, s->publisher_.remote);
        return nullptr;
      }
      kicked = s;
    }
  }
  if (kicked) {
    LOGI("hub", "takeover of '{}' by {} {}", name, who.protocol, who.remote);
    kicked->kick();
    kicked->end();
  }
  {
    std::lock_guard<std::mutex> lk(s->mu_);
    s->hasPublisher_ = true;
    s->publisher_ = who;
    s->kick_ = nullptr;
  }
  LOGI("hub", "'{}' acquired by {} {}", name, who.protocol, who.remote);
  notify({HubEvent::Published, name, who});
  return s;
}

void StreamHub::release(const std::shared_ptr<Stream>& s) {
  if (!s) return;
  s->end();
  PublisherInfo who;
  {
    std::lock_guard<std::mutex> lk(s->mu_);
    if (!s->hasPublisher_) return;
    who = s->publisher_;
    s->hasPublisher_ = false;
    s->kick_ = nullptr;
    s->info_.reset();
  }
  LOGI("hub", "'{}' released by {} {}", s->name(), who.protocol, who.remote);
  notify({HubEvent::Unpublished, s->name(), who});
}

std::shared_ptr<Stream> StreamHub::subscribe(const std::string& name,
                                             const std::shared_ptr<IStreamSink>& sink) {
  std::shared_ptr<Stream> s;
  std::function<void(const std::string&)> demand;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto& slot = streams_[name];
    if (!slot) {
      slot = std::make_shared<Stream>(name, gopMax_);
      slot->hub_ = this;
    }
    s = slot;
    demand = demand_;
  }
  s->addSink(sink);
  notify({HubEvent::SinkAdded, name, {}});
  if (!s->hasPublisher() && demand) demand(name);
  return s;
}

void StreamHub::unsubscribe(const std::string& name, const IStreamSink* sink) {
  auto s = find(name);
  if (!s) return;
  s->removeSink(sink);
  notify({HubEvent::SinkRemoved, name, {}});
}

std::shared_ptr<Stream> StreamHub::find(const std::string& name) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = streams_.find(name);
  return it == streams_.end() ? nullptr : it->second;
}

std::vector<std::shared_ptr<Stream>> StreamHub::list() const {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<std::shared_ptr<Stream>> out;
  for (auto& [k, v] : streams_) out.push_back(v);
  return out;
}

bool StreamHub::kick(const std::string& name) {
  auto s = find(name);
  if (!s || !s->hasPublisher()) return false;
  s->kick();
  return true;
}

void StreamHub::gc() {
  std::lock_guard<std::mutex> lk(mu_);
  for (auto it = streams_.begin(); it != streams_.end();) {
    auto& s = it->second;
    if (!s->hasPublisher() && s->sinkCount() == 0 && s.use_count() == 1)
      it = streams_.erase(it);
    else
      ++it;
  }
}

void StreamHub::setAuthorizer(std::function<AuthResult(const AuthRequest&)> fn) {
  std::lock_guard<std::mutex> lk(mu_);
  authorizer_ = std::move(fn);
}

AuthResult StreamHub::authorize(const AuthRequest& req) const {
  std::function<AuthResult(const AuthRequest&)> fn;
  {
    std::lock_guard<std::mutex> lk(mu_);
    fn = authorizer_;
  }
  if (!util::isValidStreamName(req.stream)) return AuthResult::deny("invalid stream name");
  return fn ? fn(req) : AuthResult::allow();
}

void StreamHub::setDemandHandler(std::function<void(const std::string&)> fn) {
  std::lock_guard<std::mutex> lk(mu_);
  demand_ = std::move(fn);
}

int StreamHub::addListener(std::function<void(const HubEvent&)> fn) {
  std::lock_guard<std::mutex> lk(mu_);
  listeners_[nextListener_] = std::move(fn);
  return nextListener_++;
}

void StreamHub::notify(const HubEvent& ev) {
  std::vector<std::function<void(const HubEvent&)>> ls;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [id, fn] : listeners_) ls.push_back(fn);
  }
  for (auto& fn : ls) fn(ev);
}

}  // namespace vss::hub
