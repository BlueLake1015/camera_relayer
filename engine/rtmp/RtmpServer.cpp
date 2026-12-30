#include "rtmp/RtmpServer.h"

#include <algorithm>
#include <map>
#include <mutex>

#include "core/Log.h"
#include "net/Socket.h"
#include "rtmp/RtmpSession.h"

namespace vss::rtmp {

struct RtmpServer::Impl {
  Impl(Config c, hub::StreamHub& h, std::shared_ptr<net::TlsContext> t) : cfg(std::move(c)), shared{h}, tls(std::move(t)) {
    if (tls) shared.protocol = "rtmps";
  }
  Config cfg;
  ServerShared shared;
  std::shared_ptr<net::TlsContext> tls;
  net::TcpServer tcp;
  bool enabled = true;
  bool running = false;
  int port = 1935;
  std::atomic<uint64_t> nextId{1};
  mutable std::mutex mu;
  std::map<uint64_t, std::weak_ptr<Session>> sessions;

  void handle(const std::shared_ptr<net::TcpSocket>& sock) {
    uint64_t id = nextId++;
    auto s = std::make_shared<Session>(shared, sock, id);
    {
      std::lock_guard<std::mutex> lk(mu);
      sessions[id] = s;
    }
    s->run();
    std::lock_guard<std::mutex> lk(mu);
    sessions.erase(id);
  }
};

RtmpServer::RtmpServer(Config cfg, hub::StreamHub& hub, std::shared_ptr<net::TlsContext> tls)
    : impl_(std::make_unique<Impl>(std::move(cfg), hub, std::move(tls))) {}

RtmpServer::~RtmpServer() { stop(); }

bool RtmpServer::start() {
  auto& d = *impl_;
  if (d.running) return true;
  d.enabled = d.cfg.get<bool>("/rtmp/enabled", true);
  if (!d.enabled) {
    LOGI("rtmp", "RTMP server disabled");
    return true;
  }
  d.port = d.cfg.get<int>("/rtmp/port", 1935);
  int cs = d.cfg.get<int>("/rtmp/chunk_size", 4096);
  d.shared.chunkSize = static_cast<uint32_t>(cs < 128 ? 128 : (cs > 65536 ? 65536 : cs));
  d.shared.ackWindow = static_cast<uint32_t>(d.cfg.get<int>("/rtmp/ack_window", 5000000));
  d.shared.timeoutMs = d.cfg.get<int>("/rtmp/timeout_ms", 30000);
  d.shared.analyzeMs = d.cfg.get<int>("/rtmp/analyze_ms", 1000);
  std::string bind = d.cfg.get<std::string>("/rtmp/bind", "127.0.0.1");
  if (!d.tcp.start(bind, d.port, [this](const std::shared_ptr<net::TcpSocket>& s) { impl_->handle(s); },
                   d.shared.protocol, static_cast<size_t>(std::max(1, d.cfg.get<int>("/rtmp/max_clients", 1000))), d.tls)) {
    LOGE("rtmp", "cannot listen on port {}", d.port);
    return false;
  }
  d.port = d.tcp.port();
  d.running = true;
  return true;
}

void RtmpServer::stop() {
  if (!impl_ || !impl_->running) return;
  impl_->tcp.stop();
  impl_->running = false;
  LOGI("rtmp", "RTMP server stopped");
}

int RtmpServer::updateKeys() { return impl_->running ? impl_->tcp.updateKeys() : 0; }

void RtmpServer::kick(const std::string& stream) {
  std::vector<std::shared_ptr<Session>> hit;
  {
    std::lock_guard<std::mutex> lk(impl_->mu);
    for (auto& [id, w] : impl_->sessions)
      if (auto s = w.lock(); s && s->mode() == "play" && s->streamName() == stream) hit.push_back(s);
  }
  for (auto& s : hit) s->kick();
}

json RtmpServer::stats() const {
  auto& d = *impl_;
  json sessions = json::array();
  int publishers = 0, players = 0;
  {
    std::lock_guard<std::mutex> lk(d.mu);
    for (auto& [id, w] : d.sessions) {
      if (auto s = w.lock()) {
        json j = s->info();
        std::string mode = j.value("mode", "");
        if (mode.find("publish") != std::string::npos) ++publishers;
        if (mode.find("play") != std::string::npos) ++players;
        sessions.push_back(std::move(j));
      }
    }
  }
  return {{"enabled", d.enabled},
          {"port", d.port},
          {"connections", d.running ? d.tcp.connections() : 0},
          {"publishers", publishers},
          {"players", players},
          {"sessions", sessions}};
}

}  // namespace vss::rtmp
