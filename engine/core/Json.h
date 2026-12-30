#pragma once
#include <nlohmann/json.hpp>

namespace vss {
using json = nlohmann::json;

// Safe JSON-pointer lookup with default: jget<int>(j, "/http/port", 8080)
template <typename T>
T jget(const json& j, const char* pointer, T def) {
  try {
    const json::json_pointer p(pointer);
    if (!j.contains(p)) return def;
    const json& v = j.at(p);
    if (v.is_null()) return def;
    return v.get<T>();
  } catch (...) {
    return def;
  }
}
}  // namespace vss
