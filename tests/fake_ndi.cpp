// A stand-in for the NDI library: the same functions, but pictures go over a TCP connection on this
// computer and sources are files in FAKE_NDI_DIR. Lets the tests run without the real library, which
// may not be passed on with this program.
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using Socket = SOCKET;
static void closeSocket(Socket s) { closesocket(s); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
using Socket = int;
static void closeSocket(Socket s) { ::close(s); }
#endif

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#define PROCESSINGNDILIB_EXPORTS
#include "ndi/Processing.NDI.Lib.h"

namespace fs = std::filesystem;
static constexpr Socket kNone = static_cast<Socket>(-1);

static fs::path folder() { return std::getenv("FAKE_NDI_DIR"); }
static void log(const std::string& line) {
  static std::mutex mu;
  std::lock_guard lock(mu);
  std::ofstream(folder() / "moves.txt", std::ios::app) << line << "\n";
}
static bool sendAll(Socket s, const void* d, size_t n) {
  for (const char* p = static_cast<const char*>(d); n;) {
#ifdef _WIN32
    const int k = ::send(s, p, static_cast<int>(n), 0);
#else
    const auto k = ::send(s, p, n, MSG_NOSIGNAL);
#endif
    if (k <= 0) return false;
    p += k, n -= static_cast<size_t>(k);
  }
  return true;
}
static bool recvAll(Socket s, void* d, size_t n) {
  for (char* p = static_cast<char*>(d); n;) {
    const auto k = ::recv(s, p, static_cast<int>(n > 1 << 20 ? 1 << 20 : n), 0);
    if (k <= 0) return false;
    p += k, n -= static_cast<size_t>(k);
  }
  return true;
}
static bool readable(Socket s, int ms) {
  fd_set set;
  FD_ZERO(&set);
  FD_SET(s, &set);
  timeval t{ms / 1000, ms % 1000 * 1000};
  return select(static_cast<int>(s) + 1, &set, nullptr, nullptr, &t) > 0;
}

struct Header {
  int32_t kind, a, b, fourcc, n, d, stride, size;
  int64_t time;
};
static int64_t now() { return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count() / 100; }

struct Sender {
  std::string name;
  NDIlib_source_t source;
  Socket listener = kNone;
  std::mutex mu;
  std::vector<Socket> clients;
  std::atomic<bool> stop{false};
  std::thread thread;
  void send(const Header& h, const void* data) {
    std::lock_guard lock(mu);
    for (auto& c : clients)
      if (!sendAll(c, &h, sizeof(h)) || !sendAll(c, data, static_cast<size_t>(h.size))) closeSocket(c), c = kNone;
    std::erase(clients, kNone);
  }
};
struct Receiver {
  std::string name;
  Socket socket = kNone;
  bool told = false;
  bool connect() {
    if (socket != kNone) return true;
    int port = 0;
    if (!(std::ifstream(folder() / (name + ".ndi")) >> port)) return false;
    const Socket s = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<uint16_t>(port));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(s, reinterpret_cast<sockaddr*>(&a), sizeof(a))) return closeSocket(s), false;
    socket = s;
    told = false;
    return true;
  }
};
struct Finder {
  std::vector<std::string> names;
  std::vector<NDIlib_source_t> list;
};
static Sender* S(NDIlib_send_instance_t p) { return reinterpret_cast<Sender*>(p); }
static Receiver* R(NDIlib_recv_instance_t p) { return reinterpret_cast<Receiver*>(p); }

static NDIlib_v5 table() {
  NDIlib_v5 t;
  std::memset(static_cast<void*>(&t), 0, sizeof(t));
  t.initialize = [] {
#ifdef _WIN32
    WSADATA d;
    WSAStartup(MAKEWORD(2, 2), &d);
#endif
    return true;
  };
  t.version = [] { return "simulated"; };
  t.find_create_v2 = [](const NDIlib_find_create_t*) {
    auto* f = new Finder;
    for (const auto& e : fs::directory_iterator(folder()))
      if (e.path().extension() == ".ndi") f->names.push_back(e.path().stem().string());
    for (const auto& n : f->names) f->list.emplace_back(n.c_str(), "127.0.0.1:5961");
    return reinterpret_cast<NDIlib_find_instance_t>(f);
  };
  t.find_wait_for_sources = [](NDIlib_find_instance_t, uint32_t ms) {
    std::this_thread::sleep_for(std::chrono::milliseconds(ms < 200 ? ms : 200));
    return false;
  };
  t.find_get_current_sources = [](NDIlib_find_instance_t p, uint32_t* n) {
    const auto* f = reinterpret_cast<Finder*>(p);
    *n = static_cast<uint32_t>(f->list.size());
    return f->list.data();
  };
  t.find_destroy = [](NDIlib_find_instance_t p) { delete reinterpret_cast<Finder*>(p); };

  t.send_create = [](const NDIlib_send_create_t* c) {
    auto* s = new Sender;
    s->name = std::string("TESTER (") + c->p_ndi_name + ")";
    s->source = NDIlib_source_t(s->name.c_str());
    s->listener = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(s->listener, reinterpret_cast<sockaddr*>(&a), sizeof(a));
    ::listen(s->listener, 4);
    socklen_t size = sizeof(a);
    getsockname(s->listener, reinterpret_cast<sockaddr*>(&a), &size);
    std::ofstream(folder() / (s->name + ".ndi")) << ntohs(a.sin_port);
    s->thread = std::thread([s] {
      while (!s->stop)
        if (readable(s->listener, 50)) {
          const Socket c = ::accept(s->listener, nullptr, nullptr);
          std::lock_guard lock(s->mu);
          if (c != kNone) s->clients.push_back(c);
        }
    });
    return reinterpret_cast<NDIlib_send_instance_t>(s);
  };
  t.send_destroy = [](NDIlib_send_instance_t p) {
    auto* s = S(p);
    s->stop = true;
    s->thread.join();
    closeSocket(s->listener);
    for (const auto c : s->clients) closeSocket(c);
    std::error_code ec;
    fs::remove(folder() / (s->name + ".ndi"), ec);
    delete s;
  };
  t.send_get_no_connections = [](NDIlib_send_instance_t p, uint32_t) {
    std::lock_guard lock(S(p)->mu);
    return static_cast<int>(S(p)->clients.size());
  };
  t.send_get_source_name = [](NDIlib_send_instance_t p) -> const NDIlib_source_t* { return &S(p)->source; };
  t.send_send_video_v2 = [](NDIlib_send_instance_t p, const NDIlib_video_frame_v2_t* f) {
    S(p)->send({1, f->xres, f->yres, static_cast<int32_t>(f->FourCC), f->frame_rate_N, f->frame_rate_D, f->line_stride_in_bytes, f->line_stride_in_bytes * f->yres, now()}, f->p_data);
  };
  t.send_send_audio_v2 = [](NDIlib_send_instance_t p, const NDIlib_audio_frame_v2_t* f) {
    S(p)->send({2, f->sample_rate, f->no_channels, 0, f->no_samples, 0, f->channel_stride_in_bytes, f->channel_stride_in_bytes * f->no_channels, now()}, f->p_data);
  };

  t.recv_create_v3 = [](const NDIlib_recv_create_v3_t* c) {
    auto* r = new Receiver;
    r->name = c->source_to_connect_to.p_ndi_name;
    return reinterpret_cast<NDIlib_recv_instance_t>(r);
  };
  t.recv_destroy = [](NDIlib_recv_instance_t p) {
    if (R(p)->socket != kNone) closeSocket(R(p)->socket);
    delete R(p);
  };
  t.recv_get_no_connections = [](NDIlib_recv_instance_t p) { return R(p)->socket == kNone ? 0 : 1; };
  t.recv_capture_v2 = [](NDIlib_recv_instance_t p, NDIlib_video_frame_v2_t* v, NDIlib_audio_frame_v2_t* a, NDIlib_metadata_frame_t*, uint32_t ms) {
    auto* r = R(p);
    if (!r->connect()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(ms));
      return NDIlib_frame_type_none;
    }
    if (!r->told) {
      r->told = true;
      return NDIlib_frame_type_status_change;
    }
    if (!readable(r->socket, static_cast<int>(ms))) return NDIlib_frame_type_none;
    Header h;
    uint8_t* data = nullptr;
    if (!recvAll(r->socket, &h, sizeof(h)) || !recvAll(r->socket, data = static_cast<uint8_t*>(std::malloc(static_cast<size_t>(h.size))), static_cast<size_t>(h.size))) {
      std::free(data);
      closeSocket(r->socket);
      r->socket = kNone;
      return NDIlib_frame_type_none;
    }
    if (h.kind == 1) {
      *v = NDIlib_video_frame_v2_t(h.a, h.b, static_cast<NDIlib_FourCC_video_type_e>(h.fourcc), h.n, h.d, 0, NDIlib_frame_format_type_progressive, h.time, data, h.stride, nullptr, h.time);
      return NDIlib_frame_type_video;
    }
    *a = NDIlib_audio_frame_v2_t(h.a, h.b, h.n, h.time, reinterpret_cast<float*>(data), h.stride, nullptr, h.time);
    return NDIlib_frame_type_audio;
  };
  t.recv_free_video_v2 = [](NDIlib_recv_instance_t, const NDIlib_video_frame_v2_t* f) { std::free(f->p_data); };
  t.recv_free_audio_v2 = [](NDIlib_recv_instance_t, const NDIlib_audio_frame_v2_t* f) { std::free(f->p_data); };
  t.recv_ptz_is_supported = [](NDIlib_recv_instance_t p) { return R(p)->name.find("PTZ") != std::string::npos; };
  t.recv_ptz_pan_tilt_speed = [](NDIlib_recv_instance_t, const float x, const float y) { return log("move " + std::to_string(x) + " " + std::to_string(y)), true; };
  t.recv_ptz_zoom_speed = [](NDIlib_recv_instance_t, const float z) { return log("zoom " + std::to_string(z)), true; };
  t.recv_ptz_store_preset = [](NDIlib_recv_instance_t, const int n) { return log("store " + std::to_string(n)), true; };
  t.recv_ptz_recall_preset = [](NDIlib_recv_instance_t, const int n, const float) { return log("recall " + std::to_string(n)), true; };
  return t;
}

PROCESSINGNDILIB_API const NDIlib_v5* NDIlib_v5_load(void) {
  static const NDIlib_v5 t = table();
  return &t;
}
