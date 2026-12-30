#pragma once
// Read-only settings of one protocol server, addressed by JSON pointer:
//   cfg.get<int>("/rtmp/port", 1935)
#include <utility>

#include "core/Json.h"

namespace vss {

class Config {
 public:
  Config() = default;
  explicit Config(json j) : raw_(std::move(j)) {}
  template <typename T>
  T get(const char* pointer, T def) const {
    return jget<T>(raw_, pointer, def);
  }

 private:
  json raw_ = json::object();
};

}  // namespace vss
