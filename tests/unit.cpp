// Unit tests: unit <folder for temporary files> [H.264 or H.265 clips ...]
#include <cstdio>
#include <iostream>
#include <set>

#include <openssl/ssl.h>

#include "media/Ffmpeg.h"
#include "net/Socket.h"
#include "relay/Http.h"
#include "relay/Packager.h"
#include "relay/Settings.h"
#include "security/KeyRing.h"
#include "security/MediaSigning.h"
#include "security/Srtp.h"

using namespace relay;

static int failures = 0;
#define CHECK(x)                                                              \
  do {                                                                        \
    if (!(x)) {                                                               \
      ++failures;                                                             \
      std::cerr << __FILE__ << ":" << __LINE__ << ": failed: " #x << std::endl; \
    }                                                                         \
  } while (0)
template <typename Fn>
static std::string thrown(Fn fn) {
  try {
    fn();
  } catch (const std::exception& e) {
    return e.what();
  }
  return {};
}

static const uint8_t* u8(const std::string& s) { return reinterpret_cast<const uint8_t*>(s.data()); }

// ---------------------------------------------------------------- SRTP

static std::string rtpPacket(uint16_t seq, uint32_t ssrc, const std::string& payload) {
  std::string p = {char(0x80), char(96), char(seq >> 8), char(seq), 0, 0, 0, 1, char(ssrc >> 24), char(ssrc >> 16), char(ssrc >> 8), char(ssrc)};
  return p + payload;
}

static void srtp() {
  // RFC 3711, appendix B.3
  const std::string master = crypto::unhex("E1F97A0D3E018BE0D64FA32C06DE41390EC675AD498AFEEBB6960B3AABE6");
  const SrtpKeys k(master);
  CHECK(crypto::hex(k.rtp.key) == "c61e7a93744f39ee10734afe3ff7a087");
  CHECK(crypto::hex(k.rtp.salt) == "30cbbc08863d8c85d49db34a9ae1");
  CHECK(crypto::hex(k.rtp.auth) == "cebe321f6ff7716b6fd4ab49af256a156d38baa4");
  // Packet of the libsrtp and RFC 7714 test suites for this key
  const std::string plain = crypto::unhex("800f1234decafbadcafebabeabababababababababababababababab");
  SrtpSender vector(master);
  CHECK(crypto::hex(vector.protect(u8(plain), plain.size())) ==
        "800f1234decafbadcafebabe4e55dc4ce79978d88ca4d215949d2402b78d6acc99ea179b8dbb");

  const std::string key1 = crypto::randomBytes(30), key2 = crypto::randomBytes(30);
  SrtpSender tx(key1);
  SrtpReceiver rx;
  rx.setKeys({key1, key2});
  int good = 0;
  std::string last;
  for (int i = 0; i < 140000; ++i) {  // the sequence number wraps twice
    const auto p = rtpPacket(static_cast<uint16_t>(65000 + i), 7, "payload " + std::to_string(i));
    last = tx.protect(u8(p), p.size());
    if (i % 1000 == 13) continue;  // lost
    good += rx.unprotect(u8(last), last.size()) == p;
  }
  CHECK(good == 139860);
  CHECK(rx.unprotect(u8(last), last.size()).empty());  // replayed
  last[20] = static_cast<char>(last[20] ^ 1);
  CHECK(rx.unprotect(u8(last), last.size()).empty());  // changed

  SrtpReceiver late;  // starts after the wraps
  late.setKeys({key2, key1});
  const auto p = rtpPacket(static_cast<uint16_t>(65000 + 140000), 7, "x");
  auto s = tx.protect(u8(p), p.size());
  CHECK(late.unprotect(u8(s), s.size()) == p);

  SrtpSender next(key2);  // new key, new SSRC
  const auto q = rtpPacket(5, 8, "y");
  s = next.protect(u8(q), q.size());
  CHECK(rx.unprotect(u8(s), s.size()) == q);

  const std::string rtcp = crypto::unhex("80c8000600000007") + std::string(20, 'r');
  s = tx.protect(u8(rtcp), rtcp.size());
  CHECK(s.size() == rtcp.size() + 14 && s.find("rrrr") == s.npos);
  CHECK(rx.unprotect(u8(s), s.size()) == rtcp);
  CHECK(rx.unprotect(u8(s), s.size()).empty());
  SrtpReceiver other;
  other.setKeys({key2});
  CHECK(other.unprotect(u8(s), s.size()).empty());
}

// ---------------------------------------------------------------- keys and secrets

static void vault(const fs::path& dir) {
  Vault a(dir / "master.key"), b(dir / "master.key");
  const auto s = a.seal("secret", "x");
  CHECK(Vault::sealed(s) && s.find("secret") == s.npos);
  CHECK(b.open(s, "x") == "secret");
  CHECK(!b.open(s, "y"));
  Vault other(dir / "other.key");
  CHECK(!other.open(s, "x"));
  // RFC 5869, test case 1 (expand step)
  CHECK(crypto::hex(deriveKey(crypto::unhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"), crypto::unhex("f0f1f2f3f4f5f6f7f8f9"), 42)) ==
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
}

static void keyRing(const fs::path& dir) {
  Vault v(dir / "master.key");
  KeyRing r(v, json(), 60);
  const auto first = r.current(), prepared = r.next();
  CHECK(first->id != prepared->id && first->secret != prepared->secret);
  CHECK(prepared->fromMs == first->fromMs + 60000);
  CHECK(!r.tick(first->fromMs + 59000));
  CHECK(r.tick(first->fromMs + 60000));
  CHECK(r.current()->id == prepared->id);  // what receivers were told is what gets used
  const int64_t now = first->fromMs + 60000;
  CHECK(r.forConnection(first->id, now + 1000)->id == first->id);
  CHECK(r.forConnection(first->id, now + KeyRing::kGraceMs + 1000)->id == prepared->id);
  CHECK(r.findKid(crypto::hex(first->kid())) != nullptr);

  const json saved = r.save();
  CHECK(saved.dump().find(crypto::hex(first->secret)) == std::string::npos);
  KeyRing again(v, saved, 60);
  CHECK(again.current()->secret == r.current()->secret && again.next()->secret == r.next()->secret);

  const auto known = r.next(), old = r.current();
  r.rotate(now + 5000, true);
  CHECK(r.current()->id != known->id);  // the prepared key may have leaked as well
  CHECK(r.forConnection(old->id, now + 5001)->id == r.current()->id);
  CHECK(!r.toJson(true).contains("previous"));
  CHECK(r.findKid(crypto::hex(old->kid())) != nullptr);  // running players still need it
  CHECK(r.toJson(false).dump().find(crypto::hex(r.current()->cencKey())) == std::string::npos);
  CHECK(r.toJson(true).dump().find(r.current()->srtPassphrase()) != std::string::npos);

  r.setInterval(0);
  CHECK(!r.tick(now + 1000000000));
  std::set<std::string> keys = {old->kid(), old->hlsKey(), old->cencKey(), old->srtpKey().substr(0, 16)};
  CHECK(keys.size() == 4);
}

static void identity(const fs::path& dir) {
  Vault v(dir / "master.key");
  Identity a(v, dir / "identity.json", "test");
  const auto key = a.signingKey();
  CHECK(!findIssuer(key->chainPem.substr(0, key->chainPem.find("-----END") + 26), a.rootPem()).empty());
  CHECK(util::readFile(dir / "identity.json")->find("PRIVATE KEY") == std::string::npos);
  CHECK(Identity(v, dir / "identity.json", "test").signingKey()->serial == key->serial);
  const int64_t now = util::nowMs();
  CHECK(a.tick(now, 24, 90, {"localhost", "127.0.0.1"}) == std::pair(false, false));
  CHECK(a.tick(now, 24, 90, {"cam.example", "10.0.0.1"}) == std::pair(false, true));
  CHECK(a.tick(now + 24 * 3600000, 24, 90, {"cam.example", "10.0.0.1"}) == std::pair(true, false));
  CHECK(a.signingKey()->serial != key->serial);
  std::string err;
  CHECK(!a.importRoot(key->chainPem, key->keyPem, &err) && err.find("not a CA") != err.npos);
  Identity b(v, dir / "identity2.json", "other");
  CHECK(findIssuer(key->chainPem.substr(0, key->chainPem.find("-----END") + 26), b.rootPem()).empty());
}

static void settings(const fs::path& dir) {
  Vault v(dir / "master.key");
  const auto file = dir / "settings.json";
  Settings s(v, file);
  const json cam = {{"id", "gate"}, {"input", {{"type", "pull"}, {"url", "rtsp://admin:hunter22@10.0.0.9/s1"}}},
                    {"push", {{{"id", "p1"}, {"url", "srt://1.2.3.4:9000"}, {"passphrase", "0123456789ab"}}}}};
  s.putCamera(Camera::fromJson(cam, nullptr));
  CHECK(util::readFile(file)->find("hunter22") == std::string::npos);
  CHECK(Settings(v, file).camera("gate")->url == "rtsp://admin:hunter22@10.0.0.9/s1");
  const auto old = *s.camera("gate");
  json shown = old.toJson(false);
  CHECK(shown.dump().find("hunter22") == std::string::npos && shown.dump().find("0123456789ab") == std::string::npos);
  CHECK(Camera::fromJson(shown, &old) == old);
  shown["input"]["url"] = "rtsp://admin:********@evil.example/s1";
  CHECK(thrown([&] { Camera::fromJson(shown, &old); }).find("password again") != std::string::npos);

  const auto bad = [&](json change) {
    json j = cam;
    j.merge_patch(change);
    return thrown([&] { Camera::fromJson(j, nullptr); });
  };
  CHECK(bad(json::object()).empty());
  CHECK(!bad({{"id", "../x"}}).empty());
  CHECK(!bad({{"input", {{"url", "file:///etc/passwd"}}}}).empty());
  CHECK(!bad({{"input", {{"url", "concat:a|b"}}}}).empty());
  CHECK(!bad({{"push", {{{"url", "rtmp://live.example/a/b"}}}}}).empty());  // would leave the relay in the clear
  CHECK(!bad({{"push", {{{"url", "srt://1.2.3.4:9000"}}}}}).empty());
  CHECK(bad({{"push", {{{"url", "rtmp://live.example/a/b"}}}}, {"security", {{"encrypt", false}}}}).empty());
  CHECK(!bad({{"security", {{"rotate_seconds", 1}}}}).empty());
  CHECK(!bad({{"input", {{"type", "relay"}, {"url", "http://10.0.0.1:8080"}, {"camera", "a"}, {"token", "t"}}}}).empty());

  const auto t = s.addToken("vms", {"gate"}, 0), expired = s.addToken("old", {}, 1000);
  CHECK(s.authorize(t.secret, "gate") && !s.authorize(t.secret, "door") && !s.authorize("", "gate"));
  CHECK(!s.authorize(expired.secret, "gate"));
  CHECK(util::readFile(file)->find(t.secret) == std::string::npos);
  s.setPassword("correct horse");
  CHECK(s.checkPassword("correct horse") && !s.checkPassword("wrong horse"));
}

static void urls() {
  CHECK(resolveUrl("https://a:1/x/y.m3u8?token=1", "seg.ts?token=1") == "https://a:1/x/seg.ts?token=1");
  CHECK(resolveUrl("https://a:1/x/y", "/z") == "https://a:1/z");
  CHECK(resolveUrl("https://a:1/x", "http://b/c") == "http://b/c");
  const std::string key = crypto::randomBytes(16), text(1000, 'x');
  CHECK(aesCbcDecrypt(key, hlsIv(5), aesCbcEncrypt(key, hlsIv(5), text)) == text);
  CHECK(crypto::hex(hlsIv(258)) == "00000000000000000000000000000102");
}

// ---------------------------------------------------------------- TLS

// The server replaces the traffic keys of a connection that is in use.
static void tlsKeyUpdate(const fs::path& dir) {
  Vault v(dir / "master.key");
  Identity id(v, dir / "tls.json", "test");
  auto tls = std::make_shared<vss::net::TlsContext>();
  std::string err;
  CHECK(tls->load(id.serverCert().certPem, id.serverCert().keyPem, &err));
  CHECK(!tls->load(id.serverCert().certPem, id.signingKey()->keyPem, &err) && !err.empty());
  std::atomic<bool> stop{false};
  vss::net::TcpServer server;
  CHECK(server.start("127.0.0.1", 0, [&](const std::shared_ptr<vss::net::TcpSocket>& s) {
    const std::string block(4000, 'x');
    while (!stop && s->sendAll(block.data(), block.size())) std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }, "test", 10, tls));

  vss::net::TcpSocket tcp;
  CHECK(tcp.connect("127.0.0.1", server.port()));
  SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
  SSL* ssl = SSL_new(ctx);
  SSL_set_fd(ssl, static_cast<int>(tcp.fd()));
  int updates = 0, bad = 0;
  SSL_set_msg_callback_arg(ssl, &updates);
  SSL_set_msg_callback(ssl, [](int out, int, int type, const void* data, size_t n, SSL*, void* arg) {
    if (!out && type == SSL3_RT_HANDSHAKE && n && *static_cast<const uint8_t*>(data) == SSL3_MT_KEY_UPDATE) ++*static_cast<int*>(arg);
  });
  CHECK(SSL_connect(ssl) == 1);
  char buf[4096];
  size_t total = 0;
  const auto read = [&](size_t more) {
    for (const size_t end = total + more; total < end;) {
      const int n = SSL_read(ssl, buf, sizeof(buf));
      if (n <= 0) return false;
      for (int i = 0; i < n; ++i) bad += buf[i] != 'x';
      total += static_cast<size_t>(n);
    }
    return true;
  };
  CHECK(read(100000) && updates == 0);
  for (int i = 1; i <= 3; ++i) {
    CHECK(server.updateKeys() == 1);
    CHECK(read(200000) && updates == i);
  }
  CHECK(bad == 0);
  stop = true;
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  tcp.close();
  server.stop();
}

// ---------------------------------------------------------------- signatures

struct Clip {
  int codec = 0;
  std::vector<std::pair<std::string, bool>> units;  // access unit, keyframe
};

static Clip load(const std::string& file) {
  Clip c;
  AVFormatContext* ic = nullptr;
  if (avformat_open_input(&ic, file.c_str(), nullptr, nullptr) < 0 || avformat_find_stream_info(ic, nullptr) < 0) return c;
  c.codec = ic->streams[0]->codecpar->codec_id;
  const nal::Splitter split(*ic->streams[0]->codecpar);
  AVPacket* p = av_packet_alloc();
  while (av_read_frame(ic, p) >= 0) {
    std::string au;
    for (auto u : split.split(p->data, static_cast<size_t>(p->size)))
      if (nal::kind(c.codec, u) != nal::Kind::Delimiter) nal::append(au, u);
    c.units.emplace_back(au, p->flags & AV_PKT_FLAG_KEY);
    av_packet_unref(p);
  }
  av_packet_free(&p);
  avformat_close_input(&ic);
  return c;
}

static std::vector<nal::Unit> split(const Clip& c, const std::string& au) {
  AVCodecParameters* par = avcodec_parameters_alloc();
  par->codec_id = static_cast<AVCodecID>(c.codec);
  auto out = nal::Splitter(*par).split(u8(au), au.size());
  avcodec_parameters_free(&par);
  return out;
}

static json verify(const Clip& c, const std::vector<std::string>& stream, const std::string& root, size_t from = 0) {
  Verifier v(c.codec, root);
  for (size_t i = from; i < stream.size(); ++i) v.check(split(c, stream[i]), c.units[i].second);
  return v.toJson();
}

static void signatures(const fs::path& dir, const std::string& file) {
  const Clip c = load(file);
  CHECK(c.units.size() > 100);
  if (c.units.size() <= 100) return;
  Vault v(dir / "master.key");
  Identity id(v, dir / "signer.json", "test");
  const int64_t t0 = util::nowMs();
  // Signs the clip; the key is replaced in the middle of a GOP, in effect at the next keyframe.
  const auto sign = [&](std::vector<size_t> rotations) {
    Signer s(c.codec, [&] { return id.signingKey(); }, "test", "cam");
    std::vector<std::string> out;
    for (size_t i = 0; i < c.units.size(); ++i) {
      if (std::find(rotations.begin(), rotations.end(), i) != rotations.end()) id.rotateSigning(t0);
      out.emplace_back();
      s.write(split(c, c.units[i].first), c.units[i].second, t0 + static_cast<int64_t>(i) * 40, out.back());
    }
    CHECK(s.error().empty());
    CHECK(s.signatures() >= 3);
    return out;
  };
  const auto plain = sign({});
  auto r = verify(c, plain, id.rootPem());
  std::cout << fs::path(file).filename().string() << ": " << r.dump() << std::endl;
  CHECK(r["state"] == "valid" && r["invalid"] == 0 && r["incomplete"] == 0 && r["valid"] >= 3 && r["key_changes"] == 0);
  CHECK(verify(c, plain, "")["state"] == "untrusted");

  std::vector<size_t> joins = {7, 107};
  for (size_t i = 1; i + 60 < c.units.size(); ++i)
    if (c.units[i].second) joins.push_back(i);  // here the first signature is for frames before that
  CHECK(joins.size() >= 4);
  for (size_t from : joins) {
    r = verify(c, plain, id.rootPem(), from);
    if (r["state"] != "valid" || r["incomplete"] != 0 || r["invalid"] != 0) std::cout << "  joined at " << from << ": " << r.dump() << std::endl;
    CHECK(r["state"] == "valid" && r["incomplete"] == 0 && r["invalid"] == 0);
  }

  const auto rotated = sign({60, 130});
  for (size_t from : joins) {
    r = verify(c, rotated, id.rootPem(), from);
    if (r["state"] != "valid" || r["incomplete"] != 0 || r["invalid"] != 0) std::cout << "  joined rotated at " << from << ": " << r.dump() << std::endl;
    CHECK(r["state"] == "valid" && r["incomplete"] == 0 && r["invalid"] == 0);
  }
  r = verify(c, rotated, id.rootPem());
  std::cout << "  with two rotations: " << r.dump() << std::endl;
  CHECK(r["state"] == "valid" && r["invalid"] == 0 && r["incomplete"] == 0 && r["key_changes"] == 2);
  CHECK(r["valid"] >= verify(c, plain, id.rootPem())["valid"]);  // nothing is left unchecked around a rotation

  // Frames smuggled in at a key change: a GOP is replaced by another one between the final
  // signature of the old key and the first one of the new key.
  size_t start = 0;
  for (size_t i = 61; i < c.units.size() && !start; ++i)
    if (c.units[i].second) start = i;
  Clip longer = c;
  auto smuggled = rotated;
  const std::vector<std::string> extra(smuggled.begin(), smuggled.begin() + 5);
  longer.units.insert(longer.units.begin() + start, c.units.begin(), c.units.begin() + 5);
  smuggled.insert(smuggled.begin() + start, extra.begin(), extra.end());
  std::swap(smuggled[start], smuggled[start + 5]);  // the final signature stays in front
  r = verify(longer, smuggled, id.rootPem());
  std::cout << "  smuggled: " << r.dump() << std::endl;
  CHECK(r["invalid"] >= 1 || r["incomplete"] >= 1);

  auto changed = plain;
  changed[60][changed[60].size() / 2 + 20] ^= 1;
  r = verify(c, changed, id.rootPem());
  CHECK(r["invalid"] >= 1);
  Identity other(v, dir / "other.json", "other");
  CHECK(verify(c, plain, other.rootPem())["state"] == "untrusted");

  std::vector<std::string> stripped;
  for (const auto& [au, key] : c.units) stripped.push_back(au);
  CHECK(verify(c, stripped, id.rootPem())["state"] == "unsigned");
}

int main(int argc, char** argv) {
  if (argc < 2) return 2;
  av_log_set_level(AV_LOG_ERROR);
  const fs::path dir = fs::path(argv[1]) / ("unit-" + crypto::hex(crypto::randomBytes(4)));
  fs::create_directories(dir);
  srtp();
  vault(dir);
  keyRing(dir);
  identity(dir);
  settings(dir);
  urls();
  tlsKeyUpdate(dir);
  for (int i = 2; i < argc; ++i) signatures(dir, argv[i]);
  std::error_code ec;
  fs::remove_all(dir, ec);
  std::cout << (failures ? "FAILED" : "ok") << std::endl;
  return failures ? 1 : 0;
}
