#include "core/Log.h"
#include "core/Json.h"
#include "core/Util.h"
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <thread>

namespace vss::log {
namespace {
std::atomic<Level> g_level{Level::Info};
constexpr size_t kRingMax=4000;
std::atomic<uint64_t> lost{};

std::string sanitize(std::string msg) {
  if (msg.size()>4096) {
    msg.resize(4096);
    while (!msg.empty() && static_cast<unsigned char>(msg.back())>=128) msg.pop_back();
  }
  for (char& ch:msg) if (static_cast<unsigned char>(ch)<32) ch=' ';
  // Discard the whole payload when arbitrary library errors contain credentials.
  const auto lower=util::toLower(msg);
  for (auto key:{"authorization","bearer ","cookie","password=","password:","password\"","passphrase=",
                 "secret=","secret\"","token=","token\"","api_key","api-key","private key-----",
                 "signature=","stream_key","/s/","/t/","/v/","eyj"})
    if (lower.find(key)!=std::string::npos) return "[sensitive message suppressed]";
  for (auto pos=msg.find("://");pos!=std::string::npos;pos=msg.find("://",pos+1)) {
    const auto end=msg.find_first_of(" \t",pos);
    msg.replace(pos,end==std::string::npos?end:end-pos,":[redacted]");
  }
  return msg;
}

struct Logger {
  std::mutex mu;
  std::condition_variable cv;
  std::deque<Entry> queue, ring;
  bool stopping=false, structured=false;
  std::string path;
  size_t maxBytes=0;
  std::ofstream file;
  std::thread thread;

  ~Logger() {
    { std::lock_guard lock(mu); stopping=true; }
    cv.notify_one();
    if (thread.joinable()) thread.join();
  }
  void output(const Entry& e) {
    std::string line;
    if (structured) {
      const json j={{"timestamp",util::isoTime(e.tsMs)},{"severity",levelName(e.level)},{"component",e.tag},{"message",e.msg}};
      line=j.dump(-1,' ',false,json::error_handler_t::replace);
    } else {
      line=std::format("{} {:<5} [{}] {}",util::isoTime(e.tsMs),levelName(e.level),e.tag,e.msg);
    }
    auto& os=e.level>=Level::Warn?std::cerr:std::cout;
    os<<line<<'\n';
    if (!file.is_open()) { if (!path.empty()) ++lost; return; }
    if (maxBytes && file.tellp()>=std::streamoff(maxBytes)) {
      file.close();
      std::error_code ec;
      std::filesystem::remove(path+".1",ec);
      std::filesystem::rename(path,path+".1",ec);
      if (!ec) file.open(path,std::ios::app);
    }
    if (!file.is_open() || !(file<<line<<'\n')) ++lost;
  }
  void run() {
    for (;;) {
      std::deque<Entry> batch;
      {
        std::unique_lock lock(mu);
        cv.wait(lock,[&]{return stopping || !queue.empty();});
        if (queue.empty() && stopping) break;
        batch.swap(queue);
      }
      for (auto& e:batch) {
        try { output(e); } catch (...) { ++lost; }
      }
      std::cout.flush();
      if (file.is_open()) file.flush();
    }
  }
};
Logger& logger() { static Logger sink; return sink; }
}  // namespace

void init(Level lvl,const std::string& path,bool structured,size_t rotateMB) {
  setLevel(lvl);
  auto& s=logger();
  std::lock_guard lock(s.mu);
  if (s.thread.joinable()) return;
  s.structured=structured;
  s.path=path;
  s.maxBytes=rotateMB*1024*1024;
  if (!path.empty()) {
    s.file.open(path,std::ios::app);
    if (!s.file) { ++lost; std::cerr<<"cannot open log file\n"; }
  }
  s.thread=std::thread([&s]{s.run();});
}
bool enabled(Level lvl,const char*) { return lvl>=level(); }
uint64_t dropped() { return lost.load(); }
void setLevel(Level l) { g_level.store(l); }
Level level() { return static_cast<Level>(g_level.load(std::memory_order_relaxed)); }

Level parseLevel(const std::string& s) {
  if (s == "trace") return Level::Trace;
  if (s == "debug") return Level::Debug;
  if (s == "warn" || s == "warning") return Level::Warn;
  if (s == "error") return Level::Error;
  if (s == "off") return Level::Off;
  return Level::Info;
}

const char* levelName(Level l) {
  switch (l) {
    case Level::Trace: return "TRACE";
    case Level::Debug: return "DEBUG";
    case Level::Info: return "INFO";
    case Level::Warn: return "WARN";
    case Level::Error: return "ERROR";
    default: return "OFF";
  }
}

void write(Level lvl,const char* tag,const std::string& msg) {
  Entry e{util::nowMs(),lvl,tag,sanitize(msg)};
  auto& s=logger();
  {
    std::lock_guard lock(s.mu);
    if (s.ring.size()>=kRingMax) s.ring.pop_front();
    s.ring.push_back(e);
    if (s.queue.size()>=2048) { ++lost; return; }
    s.queue.push_back(std::move(e));
  }
  s.cv.notify_one();
}
std::vector<Entry> recent(size_t max,Level minLevel) {
  auto& s=logger();
  std::lock_guard lock(s.mu);
  std::vector<Entry> out;
  for (auto it=s.ring.rbegin();it!=s.ring.rend() && out.size()<max;++it)
    if (it->level>=minLevel) out.push_back(*it);
  return {out.rbegin(),out.rend()};
}
}  // namespace vss::log
