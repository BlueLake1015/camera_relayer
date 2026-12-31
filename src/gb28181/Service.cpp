#include "gb28181/Service.h"

#include <algorithm>

namespace relay::gb {

Core::Core(const GbSettings& s, const std::string& b, int port, std::function<std::string(const std::string&)> address, fs::path data, const Host& host, Registrar::Event event)
    : bind(b),
      ports(s.mediaPort, GbSettings::kMediaPorts),
      sip(b, port,
          [this](const SipMessage& m, const SipPeer& from) -> std::optional<SipMessage> {
            for (const auto& l : all())
              if (l->mine(m, from)) return l->handle(m, from);
            return registrar.handle(m, from);
          },
          std::move(address)),
      registrar(sip, s.id, s.password, std::move(data), event),
      host_(host),
      event_(event) {}

bool Core::start() {
  if (!sip.start()) return false;
  registrar.start();
  return true;
}

void Core::stop() {
  if (stopped_.exchange(true)) return;
  sip.hurry();
  platforms({});  // they say goodbye
  sip.stop();
  registrar.stop();
}

std::vector<std::shared_ptr<Link>> Core::all() const {
  std::lock_guard lock(mu_);
  return links_;
}

void Core::platforms(const std::vector<GbPlatform>& list) {
  const auto before = all();
  std::vector<std::shared_ptr<Link>> now;
  for (const auto& p : list) {
    if (!p.enabled) continue;
    const auto same = std::find_if(before.begin(), before.end(), [&](auto& l) { return l->config() == p; });
    now.push_back(same != before.end() ? *same : std::make_shared<Link>(sip, ports, bind, p, host_, event_));
  }
  // The old ones first: a platform only knows one of them.
  for (const auto& l : before)
    if (std::find(now.begin(), now.end(), l) == now.end()) l->stop();
  {
    std::lock_guard lock(mu_);
    links_ = now;
  }
  for (const auto& l : now)
    if (std::find(before.begin(), before.end(), l) == before.end()) l->start();
}

json Core::links() const {
  json out = json::array();
  for (const auto& l : all()) out.push_back(l->status());
  return out;
}

bool Service::start(const GbSettings& settings, const std::string& bind, int port, std::function<std::string(const std::string&)> address) {
  auto plain = settings;
  plain.platforms.clear();
  // The own address is part of all messages, so the connections begin again if it is another one.
  const auto where = bind + ":" + std::to_string(port) + " " + address("8.8.8.8");
  auto core = this->core();
  if (!core || !settings.enabled || plain != now_ || where != where_) {
    stop();
    if (!settings.enabled) return true;
    core = std::make_shared<Core>(settings, bind, port, std::move(address), data_, host_, event_);
    if (!core->start()) return false;
    std::lock_guard lock(mu_);
    core_ = core;
    now_ = plain;
    where_ = where;
  }
  core->platforms(settings.platforms);
  return true;
}

void Service::stop() {
  std::shared_ptr<Core> old;
  {
    std::lock_guard lock(mu_);
    old.swap(core_);
  }
  if (old) old->stop();
}

void Service::hurry() {
  if (const auto c = core()) c->sip.hurry();
}

std::shared_ptr<Core> Service::core() const {
  std::lock_guard lock(mu_);
  return core_;
}

json Service::find() {
  const auto c = core();
  if (!c) return {{"enabled", false}, {"devices", json::array()}};
  c->registrar.refresh();
  return {{"enabled", true}, {"devices", c->registrar.list()}};
}

json Service::links() const {
  const auto c = core();
  return c ? c->links() : json::array();
}

}  // namespace relay::gb
