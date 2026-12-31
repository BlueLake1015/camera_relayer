#include "http/WebServer.h"

#include <httplib.h>
#include <openssl/pem.h>

#include <condition_variable>
#include <deque>
#include <stdexcept>
#include <system_error>

namespace relay {
namespace {

constexpr int64_t kSessionMs = 12 * 3600 * 1000;
constexpr int kMaxWaiting = 32;       // requests that wait for a segment must not block the others
constexpr size_t kMaxTunnels = 400;   // each needs two threads
constexpr size_t kMaxThreads = 1000;  // for each listener

// Threads for connections. Most of them wait for something, so there are as many as are needed, and
// they end when they have had nothing to do for a while.
class Threads : public httplib::TaskQueue {
 public:
  bool enqueue(std::function<void()> fn) override {
    std::lock_guard lock(mu_);
    if (jobs_.size() > 1000) return false;
    jobs_.push_back(std::move(fn));
    if (idle_ < jobs_.size() && running_ < kMaxThreads) {
      try {
        std::thread([this] { work(); }).detach();
        ++running_;
      } catch (const std::system_error& e) {  // no more threads: the others will come to it
        LOGE("http", "no thread for a connection: {}", e.what());
        if (!running_) return jobs_.pop_back(), false;
      }
    }
    news_.notify_one();
    return true;
  }
  void shutdown() override {
    std::unique_lock lock(mu_);
    over_ = true;
    news_.notify_all();
    empty_.wait(lock, [&] { return !running_; });
  }

 private:
  void work() {
    util::setThreadName("http");
    std::unique_lock lock(mu_);
    while (true) {
      ++idle_;
      const bool woken = news_.wait_for(lock, std::chrono::seconds(20), [&] { return over_ || !jobs_.empty(); });
      --idle_;
      if (!woken || jobs_.empty()) break;
      auto job = std::move(jobs_.front());
      jobs_.pop_front();
      lock.unlock();
      job();
      job = nullptr;
      lock.lock();
    }
    --running_;
    empty_.notify_all();  // with the lock held: shutdown() may destroy this right afterwards
  }

  std::mutex mu_;
  std::condition_variable news_, empty_;
  std::deque<std::function<void()>> jobs_;
  size_t idle_ = 0, running_ = 0;
  bool over_ = false;
};

bool loopback(const std::string& ip) { return ip == "127.0.0.1" || ip == "::1" || ip == "::ffff:127.0.0.1"; }

void reply(httplib::Response& res, const json& j, int status = 200) {
  res.status = status;
  res.set_header("Cache-Control", "no-store");
  res.set_content(j.dump(-1, ' ', false, json::error_handler_t::replace), "application/json");
}
void fail(httplib::Response& res, int status, const std::string& text) { reply(res, {{"error", text}}, status); }

json body(const httplib::Request& req) {
  // Only scripts of our own page can send this type without asking the browser first.
  if (req.get_header_value("Content-Type").rfind("application/json", 0) != 0) throw std::invalid_argument("expected JSON");
  auto j = json::parse(req.body, nullptr, false);
  if (j.is_discarded()) throw std::invalid_argument("invalid JSON");
  return j;
}

std::string cookie(const httplib::Request& req, const std::string& name) {
  for (const auto& part : util::split(req.get_header_value("Cookie"), ';')) {
    const auto p = util::trim(part);
    if (p.rfind(name + "=", 0) == 0) return p.substr(name.size() + 1);
  }
  return {};
}

std::string bearer(const httplib::Request& req) {
  const auto h = req.get_header_value("Authorization");
  return h.rfind("Bearer ", 0) == 0 ? h.substr(7) : req.get_param_value("token");
}

struct Certificate {
  std::unique_ptr<X509, decltype(&X509_free)> cert{nullptr, X509_free};
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{nullptr, EVP_PKEY_free};
  explicit Certificate(const ServerCert& c) {
    std::unique_ptr<BIO, decltype(&BIO_free)> a(BIO_new_mem_buf(c.certPem.data(), static_cast<int>(c.certPem.size())), BIO_free);
    std::unique_ptr<BIO, decltype(&BIO_free)> b(BIO_new_mem_buf(c.keyPem.data(), static_cast<int>(c.keyPem.size())), BIO_free);
    cert.reset(PEM_read_bio_X509(a.get(), nullptr, nullptr, nullptr));
    key.reset(PEM_read_bio_PrivateKey(b.get(), nullptr, nullptr, nullptr));
  }
};

// Intermediate certificates of an own server certificate.
void addChain(SSL_CTX* ctx, const std::string& pem) {
  SSL_CTX_clear_extra_chain_certs(ctx);
  std::unique_ptr<BIO, decltype(&BIO_free)> b(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
  bool leaf = true;
  while (X509* c = PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr)) {
    if (leaf) X509_free(c);
    else SSL_CTX_add_extra_chain_cert(ctx, c);
    leaf = false;
  }
  ERR_clear_error();
}

}  // namespace

WebServer::WebServer(Relay& relay, fs::path webRoot, std::function<void(bool)> control)
    : relay_(relay), web_(std::move(webRoot)), control_(std::move(control)), onvif_(relay) {}
WebServer::~WebServer() { stop(); }

bool WebServer::start(std::string* err) {
  const auto s = relay_.settings().server();
  const auto listen = [&](httplib::Server& server, const std::string& bind, int port) {
    server.new_task_queue = [] { return new Threads; };
    server.set_payload_max_length(1024 * 1024);
    server.set_keep_alive_max_count(1000);
    server.set_keep_alive_timeout(15);
    server.set_tcp_nodelay(true);
#ifndef _WIN32
    server.set_socket_options([](socket_t sock) {
      int one = 1;
      setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
    });
#endif
    if (!server.bind_to_port(bind.empty() ? "0.0.0.0" : bind, port)) {
      *err = "Port " + std::to_string(port) + " is not available";
      return false;
    }
    threads_.emplace_back([&server] { server.listen_after_bind(); });
    return true;
  };
  if (s.ports.at("https")) {
    const auto pem = relay_.serverCert();
    const Certificate c(pem);
    secure_ = std::make_unique<httplib::SSLServer>(c.cert.get(), c.key.get());
    if (!secure_->is_valid()) {
      *err = "The server certificate cannot be used";
      return false;
    }
    addChain(secure_->ssl_context(), pem.certPem);
    routes(*secure_, true);
    if (!listen(*secure_, s.bind, s.ports.at("https"))) return false;
    relay_.onServerCert([this](const ServerCert& next) {
      const Certificate n(next);
      if (!n.cert || !n.key) return;
      secure_->update_certs(n.cert.get(), n.key.get());
      addChain(secure_->ssl_context(), next.certPem);
    });
  }
  if (s.ports.at("http")) {
    plain_ = std::make_unique<httplib::Server>();
    routes(*plain_, false);
    if (!listen(*plain_, s.httpBind, s.ports.at("http"))) {
      if (!secure_) return false;
      relay_.event("error", "", "Web page without encryption: " + *err);
      plain_.reset();
    }
  }
  if (s.ports.at("onvif")) {
    vms_ = std::make_unique<httplib::Server>();
    onvifRoutes(*vms_, false);
    if (!listen(*vms_, s.bind, s.ports.at("onvif"))) {
      relay_.event("error", "", "ONVIF for video management systems: " + *err);
      vms_.reset();
    }
  }
  onvif_.start();
  return true;
}

void WebServer::stop() {
  stop_ = true;
  relay_.onServerCert(nullptr);
  onvif_.stop();  // ends requests that wait for events
  {
    std::lock_guard lock(mu_);
    for (auto& [key, socket] : tunnels_) socket->shutdown();
  }
  for (httplib::Server* s : {plain_.get(), static_cast<httplib::Server*>(secure_.get()), vms_.get()})
    if (s) s->stop();
  for (auto& t : threads_) t.join();
  threads_.clear();
}

// ---------------------------------------------------------------- sign-in

bool WebServer::signedIn(const Req& req) const {
  const auto id = cookie(req, "relay_session");
  if (id.empty()) return false;
  const int64_t now = util::steadyMs();
  std::lock_guard lock(mu_);
  std::erase_if(sessions_, [&](auto& s) { return now - s.second > kSessionMs; });
  const auto it = sessions_.find(crypto::sha256(id));
  if (it == sessions_.end()) return false;
  it->second = now;
  return true;
}

bool WebServer::admin(const Req& req, Res& res) const {
  if (signedIn(req)) return true;
  fail(res, 401, "Sign in first");
  return false;
}

void WebServer::login(const Req& req, Res& res, bool tls) {
  const auto password = body(req).value("password", "");
  const int64_t now = util::steadyMs();
  {
    std::lock_guard lock(mu_);
    std::erase_if(failures_, [&](auto& f) { return now - f.second.second > 10 * 60 * 1000; });
    if (const auto it = failures_.find(req.remote_addr); it != failures_.end() && it->second.first >= 5 && now - it->second.second < 30000)
      return fail(res, 429, "Too many attempts. Wait 30 seconds");
  }
  if (!relay_.settings().checkPassword(password)) {
    {
      std::lock_guard lock(mu_);
      auto& f = failures_[req.remote_addr];
      ++f.first;
      f.second = now;
    }
    relay_.event("warn", "", "Failed sign-in from " + req.remote_addr);
    return fail(res, 401, "Wrong password");
  }
  const auto id = crypto::randomToken(32);
  {
    std::lock_guard lock(mu_);
    failures_.erase(req.remote_addr);
    sessions_[crypto::sha256(id)] = now;
  }
  res.set_header("Set-Cookie", "relay_session=" + id + "; Path=/; HttpOnly; SameSite=Strict" + (tls ? "; Secure" : ""));
  reply(res, {{"ok", true}});
}

// ---------------------------------------------------------------- HLS and DASH

void WebServer::media(const Req& req, Res& res, const std::string& protocol, bool tls) {
  const std::string id = req.matches[1], file = req.matches[2];
  res.set_header("Access-Control-Allow-Origin", "*");
  const auto token = req.get_param_value("token");
  if (!signedIn(req))
    if (const auto why = relay_.authorizePlay(id, protocol, token); !why.empty()) return fail(res, why == "unknown camera" ? 404 : 403, why);
  const auto keys = relay_.keys(id);
  const std::string query = token.empty() ? "" : "token=" + util::urlEncode(token);

  if (protocol == "hls" && file.rfind("key-", 0) == 0 && file.size() == 40) {
    const auto epoch = keys ? keys->findKid(file.substr(4, 32)) : nullptr;
    if (!epoch) return fail(res, 404, "unknown key");
    res.set_header("Cache-Control", "no-store");
    return res.set_content(epoch->hlsKey(), "application/octet-stream");
  }
  if (protocol == "dash" && file == "license") {  // W3C Clear Key: {"kids":["base64url"]} -> {"keys":[...]}
    const auto j = json::parse(req.body, nullptr, false);
    json list = json::array();
    if (j.is_object() && j.contains("kids") && j["kids"].is_array() && keys)
      for (const auto& k : j["kids"]) {
        const auto raw = k.is_string() ? crypto::base64Decode(k.get<std::string>()) : std::nullopt;
        if (const auto epoch = raw ? keys->findKid(crypto::hex(*raw)) : nullptr)
          list.push_back({{"kty", "oct"}, {"kid", crypto::base64Url(epoch->kid())}, {"k", crypto::base64Url(epoch->cencKey())}});
      }
    return list.empty() ? fail(res, 404, "unknown key") : reply(res, {{"keys", list}, {"type", "temporary"}});
  }
  const auto packager = relay_.packager(id);
  std::string base = req.get_header_value("Host");
  if (base.empty() || base.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]") != base.npos) base.clear();
  else base = (tls ? "https://" : "http://") + base + "/dash/" + id + "/";
  const auto load = [&] { return protocol == "hls" ? packager->hls(file, query) : packager->dash(file, query, base); };
  auto f = packager ? load() : std::nullopt;
  if (!f && packager && packager->upcoming(protocol, file)) {
    if (++waiting_ <= kMaxWaiting)
      for (int64_t end = util::steadyMs() + static_cast<int64_t>(packager->segmentSeconds() * 2500); !f && !stop_ && util::steadyMs() < end;) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        f = load();
      }
    --waiting_;
  }
  if (!f) return fail(res, 404, "not found");
  res.set_header("Cache-Control", f->playlist ? "no-store" : "max-age=60");
  relay_.countHttp(id, protocol, req.remote_addr, f->data->size());
  const auto data = f->data;
  res.set_content_provider(data->size(), f->type, [data](size_t at, size_t n, httplib::DataSink& sink) { return sink.write(data->data() + at, n); });
}

// ---------------------------------------------------------------- WebRTC

// WHEP (play), WHIP (publish) and the same for sound to a camera (speak): the offer comes in, the
// answer goes out.
void WebServer::webrtc(const Req& req, Res& res, Direction direction) {
  const bool publish = direction == Direction::Publish;
  const std::string id = req.matches[1];
  res.set_header("Access-Control-Allow-Origin", "*");
  res.set_header("Access-Control-Expose-Headers", "Location, Relay-Renew");
  if (util::toLower(req.get_header_value("Content-Type")).rfind("application/sdp", 0) != 0) return fail(res, 415, "expected application/sdp");
  auto host = req.get_header_value("Host");
  host = host.substr(0, host.rfind(':'));
  std::string secret = bearer(req);
  if (publish && secret.empty()) secret = req.get_param_value("key");
  const std::vector<std::string> hosts = {host, req.local_addr};
  std::string who;
  if (direction == Direction::Speak && (who = controller(req, res)).empty()) return;
  const auto a = !who.empty() ? relay_.webrtcSpeak(id, req.body, who, req.remote_addr, hosts) : publish ? relay_.webrtcPublish(id, req.body, secret, req.remote_addr, hosts) : relay_.webrtcPlay(id, req.body, secret, signedIn(req), req.remote_addr, hosts);
  if (a.status != 201) return fail(res, a.status, a.text);
  res.status = 201;
  res.set_header("Cache-Control", "no-store");
  res.set_header("Location", (publish ? "/whip/" : direction == Direction::Speak ? "/speak/" : "/whep/") + id + "/" + a.session);
  // When a player should connect again to get new keys, in seconds.
  if (const auto keys = direction == Direction::Play ? relay_.keys(id) : nullptr)
    if (const auto next = keys->next(); next && next->fromMs > util::nowMs()) res.set_header("Relay-Renew", std::to_string((next->fromMs - util::nowMs()) / 1000 + 1));
  res.set_content(a.text, "application/sdp");
}

// ---------------------------------------------------------------- control

std::string WebServer::controller(const Req& req, Res& res) const {
  const std::string id = req.matches[1];
  if (signedIn(req)) return "The administrator";
  auto who = relay_.mayControl(id, bearer(req));
  if (who.empty()) fail(res, 403, relay_.settings().authorize(bearer(req), id) ? "this access token does not allow control" : "invalid access token");
  return who;
}

void WebServer::controlRoutes(httplib::Server& s) {
  // State and events, for everybody who may see the camera. Waits up to `wait` seconds for an event
  // after the one with the number `after`.
  s.Get(R"(/control/([\w-]+))", [this](const Req& q, Res& r) {
    const std::string id = q.matches[1];
    const bool admin = signedIn(q);
    if (!admin && !relay_.settings().authorize(bearer(q), id)) return fail(r, 403, "invalid access token");
    const auto c = relay_.control(id);
    if (!c) return fail(r, 404, "unknown camera");
    const auto after = std::strtoull(q.get_param_value("after").c_str(), nullptr, 10);
    int wait = std::clamp(std::atoi(q.get_param_value("wait").c_str()), 0, 20) * 1000;
    if (++waiting_ > kMaxWaiting) wait = 0;
    json list = json::array();
    for (const auto& e : c->events(after, wait)) list.push_back(e.toJson());
    --waiting_;
    reply(r, {{"allowed", admin || !relay_.mayControl(id, bearer(q)).empty()}, {"control", c->status()}, {"speaker", relay_.voice(id)->status()}, {"events", list}});
  });
  s.Post(R"(/control/([\w-]+))", [this](const Req& q, Res& r) {
    if (controller(q, r).empty()) return;
    const auto c = relay_.control(q.matches[1]);
    if (!c) return fail(r, 404, "unknown camera");
    const auto j = body(q);
    if (!j.is_object()) throw std::invalid_argument("expected a command");
    c->command(j);
    reply(r, {{"ok", true}});
  });
  // Speaking without WebRTC: begin, G.711 with 8 kHz in pieces, end.
  s.Post(R"(/control/([\w-]+)/talk)", [this](const Req& q, Res& r) {
    const auto who = controller(q, r);
    if (who.empty()) return;
    body(q);
    if (!relay_.voice(q.matches[1])) return fail(r, 404, "unknown camera");
    try {
      reply(r, {{"session", relay_.speak(q.matches[1], who)}}, 201);
    } catch (const std::invalid_argument& e) {
      fail(r, 409, e.what());
    }
  });
  s.Post(R"(/control/([\w-]+)/talk/([\w-]+))", [this](const Req& q, Res& r) {
    if (controller(q, r).empty()) return;
    const auto type = util::toLower(q.get_header_value("Content-Type"));
    const int codec = type.rfind("audio/pcma", 0) == 0 ? AV_CODEC_ID_PCM_ALAW : type.rfind("audio/pcmu", 0) == 0 ? AV_CODEC_ID_PCM_MULAW : 0;
    if (!codec) return fail(r, 415, "expected audio/PCMA or audio/PCMU");
    const auto v = relay_.voice(q.matches[1]);
    if (!v || q.body.size() > 16000 || !v->sound(q.matches[2], codec, 8000, 1, reinterpret_cast<const uint8_t*>(q.body.data()), q.body.size())) return fail(r, 410, "the conversation has ended");
    reply(r, {{"ok", true}});
  });
  s.Delete(R"(/control/([\w-]+)/talk/([\w-]+))", [this](const Req& q, Res& r) {
    if (controller(q, r).empty()) return;
    if (const auto v = relay_.voice(q.matches[1])) v->end(q.matches[2]);
    reply(r, {{"ok", true}});
  });
  s.Post(R"(/speak/([\w-]+))", [this](const Req& q, Res& r) { webrtc(q, r, Direction::Speak); });
  s.Delete(R"(/speak/([\w-]+)/([\w-]+))", [this](const Req& q, Res& r) { r.status = relay_.webrtcEnd(q.matches[2]) ? 200 : 404; });
}

// ---------------------------------------------------------------- ONVIF

void WebServer::onvifRoutes(httplib::Server& s, bool tls) {
  // While RTSP comes in through HTTP, a client is silent between its requests.
  s.set_read_timeout(75);
  const auto request = [tls](const Req& q) {
    onvif::Request r{q.method, q.path, q.body, q.get_header_value("Authorization"), q.get_param_value("token"), q.get_header_value("Host"), q.local_addr, q.remote_addr, tls};
    if (r.host.empty() || r.host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]") != r.host.npos) r.host = q.local_addr + ":" + std::to_string(q.local_port);
    return r;
  };
  const auto answer = [](Res& r, onvif::Answer a) {
    r.status = a.status;
    r.set_header("Cache-Control", "no-store");
    if (!a.challenge.empty()) r.set_header("WWW-Authenticate", a.challenge);
    r.set_content(std::move(a.body), a.type);
  };
  s.Post(R"(/onvif/.+)", [this, request, answer](const Req& q, Res& r) { answer(r, onvif_.call(request(q))); });
  s.Get(R"(/onvif/snapshot/([\w-]+)\.jpg)", [this, request, answer](const Req& q, Res& r) { answer(r, onvif_.picture(request(q), q.matches[1])); });

  // RTSP through HTTP (as QuickTime does it): a GET whose answer is what the server sends, and a POST
  // with what the client sends, in Base64. The same x-sessioncookie makes them belong together.
  static constexpr const char* kStream = R"(/live/[\w-]+)";
  const auto key = [](const Req& q) { return q.remote_addr + " " + q.get_header_value("x-sessioncookie"); };
  s.Get(kStream, [this, key, tls](const Req& q, Res& r) {
    if (!q.has_header("x-sessioncookie") || q.get_header_value("x-sessioncookie").size() > 200) return fail(r, 400, "this address is for RTSP over HTTP");
    {
      std::lock_guard lock(mu_);
      if (tunnels_.size() >= kMaxTunnels) return fail(r, 503, "too many connections");
    }
    const auto socket = relay_.rtspTunnel(q.remote_addr, tls ? "HTTPS" : "");
    if (!socket) return fail(r, 503, "RTSP is switched off");
    socket->setRecvTimeout(1000);
    {
      std::lock_guard lock(mu_);
      if (stop_ || !tunnels_.try_emplace(key(q), socket).second) return fail(r, 409, "this connection exists already");
    }
    // FFmpeg asks for "bytes=0-", which the library would refuse for an answer without an end.
    const_cast<Req&>(q).ranges.clear();
    r.set_header("Cache-Control", "no-store");
    r.set_header("Connection", "close");
    r.set_content_provider(
        "application/x-rtsp-tunnelled",
        [socket, buf = std::make_shared<std::vector<char>>(65536)](size_t, httplib::DataSink& sink) {
          const int n = socket->recvSome(buf->data(), buf->size());
          if (n == -2) return true;  // nothing for a second
          return n > 0 && sink.write(buf->data(), static_cast<size_t>(n));
        },
        [this, socket, k = key(q)](bool) {
          socket->shutdown();
          std::lock_guard lock(mu_);
          tunnels_.erase(k);
        });
  });
  s.Post(kStream, [this, key](const Req& q, Res& r, const httplib::ContentReader& content) {
    std::shared_ptr<vss::net::TcpSocket> socket;
    for (int i = 0; i < 40 && !socket && !stop_; ++i) {  // it may be faster than the GET
      if (i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
      std::lock_guard lock(mu_);
      if (const auto it = tunnels_.find(key(q)); it != tunnels_.end()) socket = it->second;
    }
    if (!socket) return fail(r, 404, "there is no connection with this cookie");
    std::string group;
    content([&](const char* data, size_t n) {
      std::string plain;
      for (size_t i = 0; i < n; ++i) {
        if (std::isspace(static_cast<unsigned char>(data[i]))) continue;
        group += data[i];
        if (group.size() < 4) continue;  // every request may be padded for itself
        if (const auto d = crypto::base64Decode(group)) plain += *d;
        group.clear();
      }
      return plain.empty() || socket->sendAll(plain.data(), plain.size());
    });
    r.set_header("Connection", "close");
    r.status = 200;
  });
}

// ---------------------------------------------------------------- routes

void WebServer::routes(httplib::Server& s, bool tls) {
  s.set_default_headers({{"X-Content-Type-Options", "nosniff"}, {"Referrer-Policy", "no-referrer"}});
  s.set_exception_handler([](const Req&, Res& res, std::exception_ptr e) {
    try {
      std::rethrow_exception(e);
    } catch (const std::invalid_argument& x) {
      fail(res, 400, x.what());
    } catch (const json::exception&) {
      fail(res, 400, "a field is missing or has the wrong type");
    } catch (const std::exception& x) {
      LOGE("http", "{}", x.what());
      fail(res, 500, x.what());
    }
  });
  if (!tls)
    s.set_pre_routing_handler([this](const Req& req, Res& res) {
      if (loopback(req.remote_addr)) return httplib::Server::HandlerResponse::Unhandled;
      // Cameras that send over WebRTC may not know HTTPS, like with RTMP.
      if (req.path == "/root.pem" || req.path == "/api/time" || req.path.rfind("/whip/", 0) == 0) return httplib::Server::HandlerResponse::Unhandled;
      if (req.path.rfind("/hls/", 0) == 0 || req.path.rfind("/dash/", 0) == 0 || req.path.rfind("/whep/", 0) == 0) {
        const auto parts = util::split(req.path, '/');
        const auto c = parts.size() > 1 ? relay_.settings().camera(parts[1]) : std::nullopt;
        if (c && !c->encrypt) return httplib::Server::HandlerResponse::Unhandled;
      }
      const auto server = relay_.settings().server();
      auto host = req.get_header_value("Host");
      host = host.substr(0, host.find(':'));
      if (server.ports.at("https") && req.method == "GET" && !host.empty())
        res.set_redirect("https://" + host + ":" + std::to_string(server.ports.at("https")) + req.path, 307);
      else
        fail(res, 403, "Use HTTPS");
      return httplib::Server::HandlerResponse::Handled;
    });

  // ---- receivers
  s.Get(R"(/hls/([\w-]+)/([\w.-]+))", [this, tls](const Req& q, Res& r) { media(q, r, "hls", tls); });
  s.Get(R"(/dash/([\w-]+)/([\w.-]+))", [this, tls](const Req& q, Res& r) { media(q, r, "dash", tls); });
  s.Post(R"(/dash/([\w-]+)/(license))", [this, tls](const Req& q, Res& r) { media(q, r, "dash", tls); });
  s.Options(R"(/(hls|dash)/.*)", [](const Req&, Res& r) {
    r.set_header("Access-Control-Allow-Origin", "*");
    r.set_header("Access-Control-Allow-Headers", "Content-Type, Range");
    r.set_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    r.status = 204;
  });
  for (const bool publish : {false, true}) {
    const std::string path = publish ? R"(/whip/([\w-]+))" : R"(/whep/([\w-]+))";
    s.Post(path, [this, publish](const Req& q, Res& r) { webrtc(q, r, publish ? Direction::Publish : Direction::Play); });
    s.Delete(path + R"(/([\w-]+))", [this](const Req& q, Res& r) {
      r.set_header("Access-Control-Allow-Origin", "*");
      r.status = relay_.webrtcEnd(q.matches[2]) ? 200 : 404;
    });
    // Later candidates are not needed: the relay sees where the packets come from.
    s.Patch(path + R"(/([\w-]+))", [](const Req&, Res& r) {
      r.set_header("Access-Control-Allow-Origin", "*");
      r.status = 204;
    });
    s.Options(publish ? R"(/whip/.*)" : R"(/whep/.*)", [](const Req&, Res& r) {
      r.set_header("Access-Control-Allow-Origin", "*");
      r.set_header("Access-Control-Allow-Headers", "Authorization, Content-Type, If-Match");
      r.set_header("Access-Control-Allow-Methods", "POST, PATCH, DELETE, OPTIONS");
      r.status = 204;
    });
  }
  controlRoutes(s);
  onvifRoutes(s, tls);
  s.Get(R"(/api/pull/([\w-]+))", [this](const Req& q, Res& r) {
    const std::string id = q.matches[1];
    if (!signedIn(q) && !relay_.settings().authorize(bearer(q), id)) return fail(r, 403, "invalid access token");
    const auto info = relay_.pullInfo(id);
    if (info.is_null()) return fail(r, 404, "unknown camera");
    reply(r, info);
  });
  s.Get(R"(/sdp/([\w-]+)/([\w-]+)\.sdp)", [this](const Req& q, Res& r) {
    const std::string id = q.matches[1];
    if (!signedIn(q) && !relay_.settings().authorize(bearer(q), id)) return fail(r, 403, "invalid access token");
    const auto sdp = relay_.sdp(id, q.matches[2]);
    if (sdp.empty()) return fail(r, 404, "no live RTP output with this id");
    r.set_header("Cache-Control", "no-store");
    r.set_content(sdp, "application/sdp");
  });
  s.Get("/api/time", [](const Req&, Res& r) {
    r.set_header("Access-Control-Allow-Origin", "*");
    r.set_header("Cache-Control", "no-store");
    r.set_content(util::isoTime(util::nowMs()), "text/plain");
  });
  s.Get("/root.pem", [this](const Req&, Res& r) {
    r.set_header("Content-Disposition", "attachment; filename=\"camera-relayer-root.pem\"");
    r.set_content(relay_.identity().rootPem(), "application/x-pem-file");
  });

  // ---- administration
  s.Post("/api/login", [this, tls](const Req& q, Res& r) { login(q, r, tls); });
  s.Post("/api/logout", [this](const Req& q, Res& r) {
    {
      std::lock_guard lock(mu_);
      sessions_.erase(crypto::sha256(cookie(q, "relay_session")));
    }
    r.set_header("Set-Cookie", "relay_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict");
    reply(r, {{"ok", true}});
  });
  const auto on = [this](auto fn) {
    return [this, fn](const Req& q, Res& r) {
      if (admin(q, r)) fn(q, r);
    };
  };
  s.Get("/api/status", on([this](const Req& q, Res& r) {
    json j = relay_.status(), events = json::array();
    const auto after = std::strtoull(q.get_param_value("after").c_str(), nullptr, 10);
    for (const auto& e : relay_.events(after)) events.push_back({{"id", e.id}, {"ms", e.ms}, {"level", e.level}, {"camera", e.camera}, {"text", e.text}});
    j["events"] = events;
    j["viewers"] = relay_.viewers();
    reply(r, j);
  }));
  s.Get(R"(/api/history/([\w-]+))", on([this](const Req& q, Res& r) { reply(r, relay_.history(q.matches[1])); }));
  s.Get(R"(/api/cameras/([\w-]+))", on([this](const Req& q, Res& r) {
    const auto c = relay_.settings().camera(q.matches[1]);
    if (!c) return fail(r, 404, "unknown camera");
    reply(r, c->toJson(false));
  }));
  s.Post("/api/cameras", on([this](const Req& q, Res& r) {
    relay_.putCamera(body(q), true);
    reply(r, {{"ok", true}}, 201);
  }));
  s.Put(R"(/api/cameras/([\w-]+))", on([this](const Req& q, Res& r) {
    auto j = body(q);
    j["id"] = std::string(q.matches[1]);
    relay_.putCamera(j, false);
    reply(r, {{"ok", true}});
  }));
  s.Delete(R"(/api/cameras/([\w-]+))", on([this](const Req& q, Res& r) {
    relay_.removeCamera(q.matches[1]);
    reply(r, {{"ok", true}});
  }));
  s.Post(R"(/api/cameras/([\w-]+)/keys)", on([this](const Req& q, Res& r) {
    relay_.rotateKeys(q.matches[1], body(q).value("revoke", false));
    reply(r, {{"ok", true}});
  }));
  // For the live picture of the Qt interface: a token for one RTSP(S) connection made right now.
  s.Post(R"(/api/cameras/([\w-]+)/preview)", on([this](const Req& q, Res& r) {
    body(q);
    reply(r, {{"token", relay_.previewToken(q.matches[1])}});
  }));
  // ONVIF: cameras in the network, and the streams of one of them.
  s.Post("/api/onvif/find", on([this](const Req& q, Res& r) {
    body(q);
    reply(r, relay_.findCameras());
  }));
  s.Post("/api/onvif/streams", on([this](const Req& q, Res& r) { reply(r, relay_.askCamera(body(q))); }));
  // Cameras and microphones of this computer, sources of NDI
  s.Post("/api/devices/find", on([this](const Req& q, Res& r) {
    body(q);
    reply(r, relay_.findDevices());
  }));
  s.Post("/api/gb28181/find", on([this](const Req& q, Res& r) {
    body(q);
    reply(r, relay_.findGb());
  }));
  s.Post("/api/ndi/find", on([this](const Req& q, Res& r) { reply(r, relay_.findNdi(body(q).value("hosts", ""))); }));
  for (const bool restart : {true, false})
    s.Post(restart ? "/api/restart" : "/api/stop", on([this, restart](const Req& q, Res& r) {
      body(q);
      relay_.event("warn", "", std::string("The relay is ") + (restart ? "restarted" : "stopped") + " by " + q.remote_addr);
      reply(r, {{"ok", true}});
      control_(restart);
    }));
  s.Post("/api/signing/key", on([this](const Req& q, Res& r) {
    body(q);
    relay_.rotateSigning();
    reply(r, {{"ok", true}});
  }));
  s.Post("/api/signing/root", on([this](const Req& q, Res& r) {
    const auto j = body(q);
    std::string err;
    if (!relay_.importRoot(j.value("cert", ""), j.value("key", ""), &err)) return fail(r, 400, "The root cannot be used: " + err);
    reply(r, {{"ok", true}});
  }));
  s.Get("/api/tokens", on([this](const Req&, Res& r) {
    json list = json::array();
    for (const auto& t : relay_.settings().tokens()) list.push_back(t.toJson());
    reply(r, list);
  }));
  s.Post("/api/tokens", on([this](const Req& q, Res& r) {
    const auto j = body(q);
    const auto name = util::trim(j.value("name", ""));
    if (name.empty() || name.size() > 100) throw std::invalid_argument("Enter a name for the receiver");
    const auto t = relay_.settings().addToken(name, j.value("cameras", std::vector<std::string>{}), j.value("expires", int64_t{0}), j.value("control", false));
    relay_.event("info", "", "Access token created for " + name + (t.control ? ", with control of the cameras" : ""));
    reply(r, t.toJson(), 201);
  }));
  s.Delete(R"(/api/tokens/(\w+))", on([this](const Req& q, Res& r) {
    if (!relay_.settings().removeToken(q.matches[1])) return fail(r, 404, "unknown token");
    relay_.event("info", "", "Access token removed");
    reply(r, {{"ok", true}});
  }));
  s.Get("/api/settings", on([this](const Req&, Res& r) { reply(r, relay_.settings().server().toJson(false)); }));
  s.Put("/api/settings", on([this](const Req& q, Res& r) { reply(r, {{"restart", relay_.putServer(body(q))}}); }));
  s.Post("/api/password", on([this](const Req& q, Res& r) {
    const auto j = body(q);
    const auto next = j.value("new", "");
    if (!relay_.settings().checkPassword(j.value("old", ""))) return fail(r, 403, "The current password is wrong");
    if (next.size() < 10) return fail(r, 400, "Use at least 10 characters");
    relay_.changePassword(next);
    {
      const auto own = crypto::sha256(cookie(q, "relay_session"));
      std::lock_guard lock(mu_);
      std::erase_if(sessions_, [&](auto& e) { return e.first != own; });
    }
    relay_.event("info", "", "Password changed");
    reply(r, {{"ok", true}});
  }));
  s.Get("/api/log", on([](const Req&, Res& r) {
    json list = json::array();
    for (const auto& e : vss::log::recent(500)) list.push_back({{"ms", e.tsMs}, {"level", vss::log::levelName(e.level)}, {"tag", e.tag}, {"text", e.msg}});
    reply(r, list);
  }));

  // ---- web page
  s.Get(R"(/(|[\w.-]+|vendor/[\w.-]+))", [this](const Req& q, Res& r) {
    const std::string name = q.matches[1].str().empty() ? "index.html" : q.matches[1].str();
    const auto data = name.find("..") == name.npos ? util::readFile(web_ / name) : std::nullopt;
    if (!data) return fail(r, 404, "not found");
    r.set_header("Cache-Control", "no-cache");
    r.set_header("Content-Security-Policy", "default-src 'self'; media-src 'self' blob:; worker-src 'self' blob:; img-src 'self' data:; "
                                            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    r.set_content(*data, util::mimeType(name));
  });
}

}  // namespace relay
