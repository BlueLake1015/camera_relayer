#pragma once
// Thread-safe logger with an in-memory ring buffer (exposed via the admin API).
#include <cstdint>
#include <format>
#include <string>
#include <vector>

namespace vss::log {

enum class Level : int { Trace = 0, Debug, Info, Warn, Error, Off };

struct Entry {
  int64_t tsMs = 0;
  Level level = Level::Info;
  std::string tag;
  std::string msg;
};

void init(Level level, const std::string& file = {}, bool structured = false, size_t rotateMB = 64);
bool enabled(Level level, const char* tag);
uint64_t dropped();
void setLevel(Level level);
Level level();
Level parseLevel(const std::string& s);
const char* levelName(Level l);
void write(Level level, const char* tag, const std::string& msg);
std::vector<Entry> recent(size_t max = 500, Level minLevel = Level::Trace);

}  // namespace vss::log

#define VSS_LOG_(lvl, tag, ...)                                                   \
  do {                                                                            \
    if (::vss::log::enabled(lvl, tag))                                            \
      ::vss::log::write(lvl, tag, std::format(__VA_ARGS__));                      \
  } while (0)

#define LOGT(tag, ...) VSS_LOG_(::vss::log::Level::Trace, tag, __VA_ARGS__)
#define LOGD(tag, ...) VSS_LOG_(::vss::log::Level::Debug, tag, __VA_ARGS__)
#define LOGI(tag, ...) VSS_LOG_(::vss::log::Level::Info, tag, __VA_ARGS__)
#define LOGW(tag, ...) VSS_LOG_(::vss::log::Level::Warn, tag, __VA_ARGS__)
#define LOGE(tag, ...) VSS_LOG_(::vss::log::Level::Error, tag, __VA_ARGS__)
