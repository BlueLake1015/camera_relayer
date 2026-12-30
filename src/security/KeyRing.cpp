#include "security/KeyRing.h"

#include <algorithm>

namespace relay {

json KeyEpoch::toJson(bool withKeys) const {
  json j = {{"id", id}, {"kid", crypto::hex(kid())}, {"from", fromMs}, {"until", untilMs}, {"revoked", revoked}};
  if (withKeys) {
    j["srt_passphrase"] = srtPassphrase();
    j["srtp_key"] = crypto::base64(srtpKey());
    j["cenc_key"] = crypto::hex(cencKey());
  }
  return j;
}

KeyRing::KeyRing(const Vault& vault, const json& saved, int rotateSeconds)
    : vault_(vault), rotateS_(std::max(0, rotateSeconds)) {
  const int64_t now = util::nowMs();
  if (saved.is_object() && saved.contains("epochs")) {
    lastId_ = saved.value("last_id", 0u);
    for (const auto& e : saved["epochs"]) {
      auto secret = vault_.open(e.value("secret", ""), "epoch");
      if (!secret || secret->size() != 32) continue;
      auto k = std::make_shared<KeyEpoch>();
      *k = {e.value("id", 0u), *secret, e.value("from", int64_t{0}), e.value("until", int64_t{0}), e.value("revoked", false)};
      lastId_ = std::max(lastId_, k->id);
      epochs_.push_back(std::move(k));
    }
  }
  while (epochs_.size() < 2) epochs_.push_back(make(now));
  setInterval(rotateS_);
}

std::shared_ptr<KeyEpoch> KeyRing::make(int64_t fromMs) {
  auto k = std::make_shared<KeyEpoch>();
  k->id = ++lastId_;
  k->secret = crypto::randomBytes(32);
  k->fromMs = fromMs;
  return k;
}

json KeyRing::save() const {
  std::lock_guard lock(mu_);
  json list = json::array();
  for (const auto& e : epochs_)
    list.push_back({{"id", e->id}, {"secret", vault_.seal(e->secret, "epoch")}, {"from", e->fromMs},
                    {"until", e->untilMs}, {"revoked", e->revoked}});
  return {{"last_id", lastId_}, {"epochs", list}};
}

// Published epochs are immutable: readers may hold them without a lock.
void KeyRing::setInterval(int rotateSeconds) {
  std::lock_guard lock(mu_);
  rotateS_ = std::max(0, rotateSeconds);
  auto next = std::make_shared<KeyEpoch>(*epochs_.back());
  next->fromMs = rotateS_ ? epochs_[epochs_.size() - 2]->fromMs + rotateS_ * int64_t{1000} : 0;
  epochs_.back() = std::move(next);
}

void KeyRing::advance(int64_t now) {
  const size_t n = epochs_.size();
  auto old = std::make_shared<KeyEpoch>(*epochs_[n - 2]);
  auto cur = std::make_shared<KeyEpoch>(*epochs_[n - 1]);
  old->untilMs = now;
  cur->fromMs = now;
  epochs_[n - 2] = std::move(old);
  epochs_[n - 1] = std::move(cur);
  epochs_.push_back(make(rotateS_ ? now + rotateS_ * int64_t{1000} : 0));
}

bool KeyRing::tick(int64_t now) {
  std::lock_guard lock(mu_);
  while (epochs_.size() > 2 && now - epochs_.front()->untilMs > kRetainMs) epochs_.pop_front();
  if (!rotateS_ || now < epochs_.back()->fromMs) return false;
  advance(now);
  return true;
}

void KeyRing::rotate(int64_t now, bool revoke) {
  std::lock_guard lock(mu_);
  if (revoke) {
    for (size_t i = 0; i + 1 < epochs_.size(); ++i) {
      auto e = std::make_shared<KeyEpoch>(*epochs_[i]);
      e->revoked = true;
      epochs_[i] = std::move(e);
    }
    epochs_.back() = make(now);
  }
  advance(now);
}

KeyEpochPtr KeyRing::current() const {
  std::lock_guard lock(mu_);
  return epochs_[epochs_.size() - 2];
}

KeyEpochPtr KeyRing::next() const {
  std::lock_guard lock(mu_);
  return epochs_.back();
}

KeyEpochPtr KeyRing::find(uint32_t id) const {
  std::lock_guard lock(mu_);
  for (const auto& e : epochs_)
    if (e->id == id) return e;
  return nullptr;
}

KeyEpochPtr KeyRing::findKid(const std::string& hexKid) const {
  std::lock_guard lock(mu_);
  for (const auto& e : epochs_)
    if (crypto::hex(e->kid()) == hexKid) return e;
  return nullptr;
}

KeyEpochPtr KeyRing::forConnection(uint32_t id, int64_t now) const {
  std::lock_guard lock(mu_);
  for (const auto& e : epochs_)
    if (e->id == id && !e->revoked && (!e->untilMs || now - e->untilMs <= kGraceMs)) return e;
  return epochs_[epochs_.size() - 2];
}

json KeyRing::toJson(bool withKeys) const {
  std::lock_guard lock(mu_);
  const size_t n = epochs_.size();
  json j = {{"current", epochs_[n - 2]->toJson(withKeys)}, {"next", epochs_[n - 1]->toJson(withKeys)}, {"rotate_s", rotateS_}};
  if (n > 2 && !epochs_[n - 3]->revoked) j["previous"] = epochs_[n - 3]->toJson(withKeys);
  return j;
}

}  // namespace relay
