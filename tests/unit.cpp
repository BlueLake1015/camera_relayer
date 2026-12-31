// Unit tests: unit <folder for temporary files> [H.264 or H.265 clips ...]
#include <cstdio>
#include <cmath>
#include <cstring>
#include <deque>
#include <future>
#include <iostream>
#include <set>
#include <thread>

#include <openssl/ssl.h>

#include "capture/Devices.h"
#include "capture/LivePublisher.h"
#include "control/Soap.h"
#include "core/Digest.h"
#include "gb28181/Media.h"
#include "gb28181/Sip.h"
#include "gb28181/Text.h"
#include "media/Ffmpeg.h"
#include "net/Socket.h"
#include "onvif/Announcer.h"
#include "onvif/Topics.h"
#include "relay/Dash.h"
#include "relay/Http.h"
#include "relay/Packager.h"
#include "relay/Settings.h"
#include "security/KeyRing.h"
#include "security/MediaSigning.h"
#include "security/Srtp.h"
#include "webrtc/Peer.h"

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

  const auto t = s.addToken("vms", {"gate"}, 0, false), expired = s.addToken("old", {}, 1000, false);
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
// ---------------------------------------------------------------- DASH of other servers

static void dash() {
  CHECK(isoDuration("PT1H2M3.5S") == 3723.5);
  CHECK(isoDuration("P1DT1S") == 86401);
  CHECK(!isoDuration("1S") && !isoDuration("PT5") && !isoDuration("PTxS"));
  CHECK(isoDate("1970-01-02T00:00:01.5Z") == 86401500);
  CHECK(isoDate("2026-12-30T02:00:00+02:00") == isoDate("2026-12-30T00:00:00Z"));
  CHECK(httpDate("Wed, 30 Dec 2026 01:02:03 GMT") == isoDate("2026-12-30T01:02:03Z"));
  CHECK(!isoDate("yesterday") && !httpDate("yesterday"));

  std::string err;
  const std::string base = "http://camera/live/a.mpd?x=1";
  const int64_t start = *isoDate("2026-01-01T00:00:00Z");
  const auto wrap = [](const std::string& attributes, const std::string& body) { return "<?xml version=\"1.0\"?><MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\" " + attributes + ">" + body + "</MPD>"; };
  const std::string live = "type=\"dynamic\" availabilityStartTime=\"2026-01-01T00:00:00Z\" minimumUpdatePeriod=\"PT2S\"";

  // Numbers and a fixed length. 100.5 s after the start, segments of 2 s: 0 to 49 are complete.
  auto m = parseDash(wrap(live, "<Period start=\"PT0S\"><AdaptationSet mimeType=\"video/mp4\"><SegmentTemplate timescale=\"1000\" duration=\"2000\" startNumber=\"5\" "
                                "initialization=\"$RepresentationID$/i.mp4\" media=\"$RepresentationID$/$Number%04d$-$Bandwidth$.m4s\"/>"
                                "<Representation id=\"low\" bandwidth=\"100\"/><Representation id=\"high\" bandwidth=\"900\"/></AdaptationSet></Period>"), base, start + 100500, &err);
  CHECK(m && m->live && m->updateSeconds == 2 && m->tracks.size() == 1);
  if (m && m->tracks.size() == 1) {
    const auto& t = m->tracks[0];
    CHECK(t.video && t.format == "mov" && t.init == "http://camera/live/high/i.mp4" && t.segments.size() == 30);
    CHECK(t.segments.back().url == "http://camera/live/high/0054-900.m4s" && t.segments.back().startUs == 98000000 && t.segments.back().durationUs == 2000000);
  }
  CHECK(!parseDash(wrap(live, "<Period/>"), base, start, &err) && !err.empty());

  // Time line with repetitions, two periods with a time offset, address levels and encryption
  m = parseDash(wrap(live, "<BaseURL>http://cdn/x/</BaseURL><Period start=\"PT0S\"><AdaptationSet contentType=\"audio\" mimeType=\"audio/webm\"><BaseURL>a/</BaseURL>"
                           "<Representation id=\"1\"><SegmentTemplate timescale=\"10\" media=\"t$Time$$$.webm\"><SegmentTimeline><S t=\"0\" d=\"20\" r=\"1\"/><S d=\"10\"/></SegmentTimeline></SegmentTemplate></Representation></AdaptationSet></Period>"
                           "<Period start=\"PT5S\"><AdaptationSet contentType=\"video\" mimeType=\"video/mp4\"><ContentProtection cenc:default_KID=\"00112233-4455-6677-8899-AABBCCDDEEFF\" xmlns:cenc=\"urn:mpeg:cenc:2013\"/>"
                           "<SegmentTemplate timescale=\"10\" presentationTimeOffset=\"1000\" media=\"/v$Number$\"><SegmentTimeline><S t=\"1000\" d=\"20\" r=\"-1\"/></SegmentTimeline></SegmentTemplate>"
                           "<Representation id=\"2\"/></AdaptationSet></Period>"), base, start + 10100, &err);
  CHECK(m && m->tracks.size() == 2);
  if (m && m->tracks.size() == 2) {
    const auto &a = m->tracks[0], &v = m->tracks[1];
    CHECK(!a.video && a.format == "matroska" && a.segments.size() == 3 && a.segments[2].url == "http://cdn/x/a/t40$.webm" && a.segments[2].startUs == 4000000 && a.segments[2].durationUs == 1000000);
    // From 5 s on: complete are 5-7 and 7-9, at 10.1 s.
    CHECK(v.encrypted && v.kid == "00112233445566778899aabbccddeeff" && v.shiftUs == -95000000);
    CHECK(v.segments.size() == 2 && v.segments[1].url == "http://cdn/v2" && v.segments[1].startUs == 7000000);
  }

  // Segment list of a recording
  m = parseDash(wrap("type=\"static\" mediaPresentationDuration=\"PT3S\"", "<Period><AdaptationSet><Representation id=\"1\" mimeType=\"video/mp4\"><SegmentList timescale=\"1\" duration=\"2\"><Initialization sourceURL=\"i\"/>"
                                                                       "<SegmentURL media=\"s1\"/><SegmentURL media=\"s2\"/></SegmentList></Representation></AdaptationSet></Period>"), base, 0, &err);
  CHECK(m && !m->live && m->tracks.size() == 1 && m->tracks[0].segments.size() == 2 && m->tracks[0].segments[1].url == "http://camera/live/s2" && m->tracks[0].init == "http://camera/live/i");
  // Damaged ones must neither crash nor use up the memory.
  CHECK(!parseDash("<html/>", base, 0, &err) && !parseDash("<MPD", base, 0, &err));
  m = parseDash(wrap("type=\"static\"", "<Period><AdaptationSet mimeType=\"video/mp4\"><SegmentTemplate media=\"$Number%999999999d$$\"><SegmentTimeline><S t=\"0\" d=\"1\" r=\"999999999999\"/></SegmentTimeline></SegmentTemplate>"
                                      "<Representation id=\"1\"/></AdaptationSet></Period>"), base, 0, &err);
  CHECK(m && m->tracks[0].segments.size() <= 20000);
}

// ---------------------------------------------------------------- ONVIF

static void onvifTexts() {
  using namespace relay::onvif;
  // RFC 2617, 3.5
  const std::string header = "Digest username=\"Mufasa\", realm=\"testrealm@host.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", uri=\"/dir/index.html\", qop=auth, nc=00000001, cnonce=\"0a4f113b\", response=\"";
  auto d = vss::Digest::parse(header + "6629fae49393a05397450978507c4ef1\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"");
  CHECK(d && d->user == "Mufasa" && d->uri == "/dir/index.html" && d->matches("GET", "Circle Of Life") && !d->matches("GET", "Circle of Life") && !d->matches("POST", "Circle Of Life"));
  d = vss::Digest::parse("digest username=\"a\\\"b, c\",realm=r,nonce=n, uri=\"*\",response=\"" + crypto::hex(crypto::md5(crypto::hex(crypto::md5("a\"b, c:r:p")) + ":n:" + crypto::hex(crypto::md5("OPTIONS:*")))) + "\"");
  CHECK(d && d->user == "a\"b, c" && d->matches("OPTIONS", "p") && !d->matches("OPTIONS", ""));  // without qop
  for (const char* bad : {"", "Digest", "Digest ", "Basic abc", "Digest nonce=\"a", "Digest nonce=a, response=1234", "Digest =,=,=\"", "Digest response=\"\\"}) CHECK(!vss::Digest::parse(bad));
  CHECK(!vss::Digest::parse(header + "6629fae49393a05397450978507c4ef1\", algorithm=SHA-256"));

  const std::string motion = "RuleEngine/CellMotionDetector/Motion";
  for (const char* yes : {"tns1:RuleEngine/CellMotionDetector/Motion", "tns1:RuleEngine//.", "tns1:Device/A | tns1:RuleEngine/tns1:CellMotionDetector/*", "tns1:RuleEngine/*/Motion", "\n tns1:RuleEngine/CellMotionDetector//. ", "//Motion"}) CHECK(topicMatches(yes, motion));
  for (const char* no : {"", "|", "tns1:RuleEngine", "tns1:RuleEngine/CellMotionDetector", "tns1:VideoSource//.", "tns1:RuleEngine/CellMotionDetector/Motion/X", "tns1:RuleEngine/*", "/tns1:Motion"}) CHECK(!topicMatches(no, motion));
  CHECK(!topicMatches(std::string(3000, '/') + "x", motion));  // must not take for ever

  const Items items = {{"Source", "gate"}, {"State", "true"}};
  for (const char* yes : {"boolean(//tt:SimpleItem[@Name=\"Source\" and @Value=\"gate\"])", "boolean(//tt:SimpleItem[@Name='State' and @Value='true']) and boolean(//tt:SimpleItem[@Name='Source'])",
                          "not(//tt:SimpleItem[@Value='yard']) and (//tt:SimpleItem[@Name='x'] or //tt:Data/tt:SimpleItem[@Name='State'])"}) CHECK(contentMatches(yes, items) == true);
  CHECK(contentMatches("boolean(//tt:SimpleItem[@Name=\"Source\" and @Value=\"true\"])", items) == false);
  for (const char* bad : {"", "true()", "//tt:SimpleItem", "//tt:SimpleItem[@Name=", "//tt:SimpleItem[@Name='a'", "//tt:SimpleItem[@Id='a']", "boolean(//tt:SimpleItem[@Name='a']) x", "count(//*) > 1"}) CHECK(!contentMatches(bad, items));
  CHECK(!contentMatches(std::string(100000, '('), items));

  std::set<std::string> paths;
  for (const auto& t : topics()) CHECK(paths.insert(t.path).second);
  const auto set = vss::xml::parse("<x xmlns:tns1='a'>" + topicSet() + "</x>");
  CHECK(set && set->findAll("MessageDescription").size() == topics().size());
  const auto n = notice(topics()[1], "gate", "", true, "Changed", 0);
  const auto text = vss::xml::parse(n.xml());
  CHECK(text && text->path({"Topic"}) == "tns1:" + motion && text->findAll("SimpleItem").size() == 4 && text->findAll("SimpleItem").back()->attr("Value") == "true");
  CHECK(escaped(std::string("a<\x01&\xff\n")) == "a&lt;&amp;\xef\xbf\xbd\n");

  const auto own = Announcer::scopes("Gate 1 & 2");
  CHECK(Announcer::matches("", "", own) && Announcer::matches("dn:NetworkVideoTransmitter", "onvif://www.onvif.org/name/Gate%201%20%26%202 onvif://www.onvif.org/type", own) && Announcer::matches("tds:Device\n", "onvif://www.onvif.org/", own));
  CHECK(!Announcer::matches("dn:NetworkVideoDisplay", "", own) && !Announcer::matches("", "onvif://www.onvif.org/na", own) && !Announcer::matches("", "onvif://www.onvif.org/type onvif://www.onvif.org/name/x", own));
  CHECK(endpoint("00112233445566778899aabbccddeeff") == "urn:uuid:00112233-4455-4677-8899-aabbccddeeff");
  CHECK(!isoDate("99999999-01-01T00:00:00Z") && !isoDate("2026-01-01T00:00:1e99Z") && !isoDate("2026-01-99T00:00:00Z"));

  // Two sockets in one process, for RTSP through HTTP
  auto [inner, outer] = vss::net::TcpSocket::pair("192.0.2.7", "HTTPS");
  CHECK(inner && outer && inner->peerIp() == "192.0.2.7" && inner->tlsInfo() == "HTTPS" && outer->sendAll("hello", 5));
  char buf[8] = {};
  CHECK(inner && inner->recvExact(buf, 5) && std::string(buf) == "hello");
}

// ---------------------------------------------------------------- WebRTC

static void webrtcMessages() {
  using namespace relay::webrtc;
  // RFC 5769, 2.1 and 2.2
  const std::string pwd = "VOkJxbRl1RmTxUk/WvJxBt";
  std::string request = crypto::unhex(
      "000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74002400046e0001ff80290008932ff9b151263b36"
      "00060009" "6576746a3a68367659202020" "000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf");
  CHECK(Stun::is(u8(request), request.size()) && Stun::authentic(u8(request), request.size(), pwd) && !Stun::authentic(u8(request), request.size(), "other"));
  auto s = Stun::parse(u8(request), request.size());
  CHECK(s && s->type == Stun::Request && s->attributes[Stun::Username] == "evtj:h6vY");
  request[30] = static_cast<char>(request[30] ^ 1);
  CHECK(!Stun::authentic(u8(request), request.size(), pwd));
  const std::string response = crypto::unhex(
      "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000080001a147e112a643"
      "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96");
  s = Stun::parse(u8(response), response.size());
  CHECK(s && Stun::authentic(u8(response), response.size(), pwd) && s->attributes[Stun::XorMappedAddress] == Stun().xorAddress({"192.0.2.1", 32853}));
  // What we write, including the check sum
  Stun again;
  again.type = Stun::Success;
  again.id = s->id;
  again.attributes = {{0x8022, "test vector"}, {Stun::XorMappedAddress, again.xorAddress({"192.0.2.1", 32853})}};
  const auto own = again.write(pwd);
  CHECK(Stun::parse(u8(own), own.size()) && Stun::authentic(u8(own), own.size(), pwd) && own.size() == response.size());
  for (size_t n = 0; n < response.size(); ++n) {  // cut off
    const std::string part = response.substr(0, n);
    CHECK(!Stun::parse(u8(part), part.size()));
    (void)Stun::authentic(u8(part), part.size(), pwd);
  }

  std::string err;
  Sdp sdp;
  sdp.ufrag = "abcd", sdp.pwd = "0123456789012345678901", sdp.fingerprint = "sha-256 AA:BB", sdp.setup = "actpass", sdp.lite = true;
  sdp.candidates = {{"192.0.2.1", 8189}};
  Media video{"video", "v0"};
  video.codecs = receivable(true);
  Media refused{"application", "2"};
  refused.used = false, refused.protocol = "UDP/DTLS/SCTP", refused.other = "webrtc-datachannel";
  sdp.media = {video, refused};
  const auto back = Sdp::parse(sdp.write(), &err);
  CHECK(back && back->lite && back->ufrag == "abcd" && back->fingerprint == sdp.fingerprint && back->candidates == sdp.candidates && back->media.size() == 2);
  if (back && back->media.size() == 2) {
    CHECK(back->media[0].codecs.size() == video.codecs.size() && back->media[0].codecs[0].parameter("profile-level-id") == "640032" && back->media[0].codecs[0].feedback.size() == 4);
    CHECK(!back->media[1].used && back->media[1].other == "webrtc-datachannel");
    CHECK(choose(back->media[0]) == &back->media[0].codecs[0]);
  }
  CHECK(!Sdp::parse("", &err) && !Sdp::parse("v=0\r\nm=video\r\n", &err) && !Sdp::parse("v=0\r\n", &err));
}

// Two ends in one process: DTLS in both roles, media, a lost packet, a wrong certificate.
static void webrtcPeers(bool answererBegins, bool wrongCertificate) {
  using namespace relay::webrtc;
  std::unique_ptr<Peer> a, b;
  std::deque<std::pair<bool, std::string>> wire;  // to b?, packet
  bool lose = false;
  std::vector<std::string> arrived;
  const Address atA{"10.0.0.1", 1}, atB{"10.0.0.2", 2};
  const auto to = [&](bool b) {
    return [&, b](const Address&, const uint8_t* d, size_t n) {
      if (!lose) wire.emplace_back(b, std::string(reinterpret_cast<const char*>(d), n));
    };
  };
  a = std::make_unique<Peer>(to(true));
  b = std::make_unique<Peer>(to(false), [&](const uint8_t* d, size_t n) { arrived.emplace_back(reinterpret_cast<const char*>(d), n); });
  const auto describe = [&](Peer& p, const Address& at, const char* setup) {
    Sdp s;
    s.ufrag = p.ufrag(), s.pwd = p.pwd(), s.fingerprint = p.fingerprint(), s.setup = setup, s.candidates = {at};
    return s;
  };
  auto offer = describe(*a, atA, answererBegins ? "actpass" : "active"), answer = describe(*b, atB, answererBegins ? "active" : "passive");
  if (wrongCertificate) offer.fingerprint.back() = offer.fingerprint.back() == '0' ? '1' : '0';
  Media video{"video", "0"};
  video.codecs = {{96, "H264"}};
  b->expect({video});
  b->connect(offer, false);
  a->connect(answer, true);
  const auto run = [&](int ms) {
    for (const int64_t end = util::steadyMs() + ms; util::steadyMs() < end;) {
      a->tick(), b->tick();
      for (int i = 0; i < 100 && !wire.empty(); ++i) {
        const auto [forB, p] = wire.front();
        wire.pop_front();
        (forB ? *b : *a).receive(forB ? atA : atB, u8(p), p.size());
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
  };
  run(200);
  if (wrongCertificate) {
    CHECK(b->state() == Peer::State::Closed && b->error().find("certificate") != std::string::npos);
    return;
  }
  CHECK(a->state() == Peer::State::Connected && b->state() == Peer::State::Connected);
  for (uint16_t i = 0; i < 50; ++i) {
    const auto p = rtpPacket(static_cast<uint16_t>(65520 + i), 77, "payload " + std::to_string(i));  // also across the overflow
    lose = i == 20 || i == 21;
    a->send(u8(p), p.size());
    lose = false;
  }
  run(150);
  std::set<std::string> media;
  for (const auto& p : arrived) media.insert(p);
  CHECK(media.size() == 50 && arrived.size() == 50);  // the lost ones were sent again, once
  CHECK(a->status()["sent_again"] == 2);
  // Somebody else on the network cannot put in anything.
  const auto p = rtpPacket(100, 77, "foreign");
  b->receive({"10.9.9.9", 9}, u8(p), p.size());
  b->receive(atA, u8(p), p.size());
  CHECK(arrived.size() == 50);
  a->close("");
  run(50);
  CHECK(b->state() == Peer::State::Closed);
}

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

// ---------------------------------------------------------------- devices of this computer

static void deviceModes() {
  using capture::Mode;
  const std::vector<Mode> webcam = {{"yuyv422", 640, 480, {30, 15}}, {"yuyv422", 1280, 720, {10}}, {"yuyv422", 1920, 1080, {5}}, {"mjpeg", 640, 480, {60, 30}}, {"mjpeg", 1280, 720, {30}},
                                    {"mjpeg", 1920, 1080, {30, 15}}, {"mjpeg", 3840, 2160, {30}}, {"h264", 1920, 1080, {30}}};
  const auto is = [](const std::optional<Mode>& m, const char* format, int width, double fps) { return m && m->format == format && m->width == width && (fps ? m->fps == std::vector<double>{fps} : m->fps.empty()); };
  CHECK(is(capture::choose(webcam, {}), "mjpeg", 1920, 30));  // not 5 pictures per second, not the poor H.264, not 4K
  CHECK(is(capture::choose(webcam, {.width = 640, .height = 480}), "yuyv422", 640, 30));
  CHECK(is(capture::choose(webcam, {.width = 640, .height = 480, .fps = 60}), "mjpeg", 640, 60));
  CHECK(is(capture::choose(webcam, {.width = 1280, .height = 720, .format = "yuyv422"}), "yuyv422", 1280, 10));
  CHECK(is(capture::choose(webcam, {.width = 3840, .height = 2160}), "mjpeg", 3840, 30));
  CHECK(is(capture::choose(webcam, {.fps = 15}), "mjpeg", 1920, 15));
  CHECK(is(capture::choose(webcam, {.format = "h264"}), "h264", 1920, 30));
  CHECK(!capture::choose(webcam, {.width = 800, .height = 600}) && !capture::choose(webcam, {.format = "nv12"}) && !capture::choose({}, {}));
  CHECK(is(capture::choose({{"uyvy422", 1280, 720, {}}}, {}), "uyvy422", 1280, 0));  // the device does not say how fast it is
}

static void arrivalClock() {
  capture::ArrivalClock clock;
  uint32_t random = 1;
  int64_t last = 0, most = 0, least = INT64_MAX;
  for (int i = 0; i < 25 * 600; ++i) {  // ten minutes, with a clock that is 0.02 % too fast
    random = random * 1103515245 + 12345;
    const int64_t sent = 5000000 + i * int64_t{40000}, device = 777 + i * int64_t{40008}, arrived = sent + 2000 + random / 65536 % 30000;
    const int64_t t = clock.at(device, arrived);
    CHECK(t <= arrived);
    if (i > 250) {
      most = std::max(most, t - last), least = std::min(least, t - last);
      CHECK(std::llabs(t - sent) < 40000);
    }
    last = t;
  }
  CHECK(most < 41500 && least > 38500);  // although they arrive up to 30 ms late
  CHECK(std::llabs(clock.at(5, 9000000000) - 9000000000) < 1000);  // the device has started again
}

// A bar that moves between the two halves of a picture must not become a comb.
static double comb(bool interlaced) {
  vss::media::Track t;
  t.type = AVMEDIA_TYPE_VIDEO;
  t.par = vss::media::copyCodecPar(nullptr);
  t.par->codec_type = AVMEDIA_TYPE_VIDEO;
  t.par->codec_id = AV_CODEC_ID_RAWVIDEO;
  t.par->format = AV_PIX_FMT_YUV420P;
  t.par->width = 320, t.par->height = 240;
  t.par->field_order = interlaced ? AV_FIELD_TT : AV_FIELD_PROGRESSIVE;
  t.timeBase = {1, 25};
  t.frameRate = {25, 1};
  VideoEncoder encoder;
  std::string err;
  CHECK(encoder.open(t, &err));
  AVCodecContext* decoder = nullptr;
  AVFrame* frame = av_frame_alloc();
  double difference = 0;
  int pictures = 0;
  const auto look = [&](const AVPacket& p, AVRational) {
    if (!decoder) {
      const auto* codec = avcodec_find_decoder(AV_CODEC_ID_H264);
      decoder = avcodec_alloc_context3(codec);
      avcodec_parameters_to_context(decoder, encoder.codecPar().get());
      decoder->thread_count = 1;
      avcodec_open2(decoder, codec, nullptr);
    }
    avcodec_send_packet(decoder, &p);
    while (avcodec_receive_frame(decoder, frame) >= 0) {
      ++pictures;
      for (int y = 100; y < 140; ++y)
        for (int x = 0; x < 320; ++x) difference += std::abs(frame->data[0][y * frame->linesize[0] + x] - frame->data[0][(y + 1) * frame->linesize[0] + x]);
    }
  };
  for (int i = 0; i < 20; ++i) {
    AVPacket* p = av_packet_alloc();
    av_new_packet(p, 320 * 240 * 3 / 2);
    std::memset(p->data, 128, static_cast<size_t>(p->size));
    for (int y = 0; y < 240; ++y)
      for (int x = 0; x < 320; ++x) p->data[y * 320 + x] = std::abs(x - 60 - i * 8 - (y & 1) * 4) < 8 ? 220 : 40;
    p->pts = p->dts = i;
    p->flags = AV_PKT_FLAG_KEY;
    encoder.push(p, look);
    av_packet_free(&p);
  }
  avcodec_free_context(&decoder);
  av_frame_free(&frame);
  CHECK(pictures >= 18);
  return difference / pictures;
}

static void halfPictures() {
  const double with = comb(true), without = comb(false);
  std::cout << "  lines beside each other differ by " << with << " instead of " << without << std::endl;
  CHECK(with < without * 0.25);
}

// ---------------------------------------------------------------- GB/T 28181

static void gbTexts() {
  using namespace gb;
  CHECK(util::plainText(" a\r\nb\t\x7f ") == "a  b" && util::plainText("大门", 5) == "大" && util::plainText("\xC0\x80 \xED\xA0\x80 \xF5 x") == "?? ??? ? x" && util::plainText("😀é") == "😀é" && util::plainText(std::string(300, 'x')).size() == 100);
  CHECK(json(util::plainText(crypto::randomBytes(2000), 5000)).dump().size() > 100);  // does not throw
  CHECK(crypto::hex(crypto::sm3("abc")) == "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0");  // GB/T 32905
  CHECK(fromUtf8("大门 1") == "\xB4\xF3\xC3\xC5 1" && toUtf8("\xB4\xF3\xC3\xC5 1") == "大门 1" && toUtf8("大门") == "大门" && fromUtf8("plain") == "plain");
  CHECK(toUtf8("\xFF\xFE broken").find("broken") != std::string::npos);
  const auto x = readXml("<?xml version=\"1.0\" encoding=\"GB2312\"?>\r\n<Response><CmdType>Catalog</CmdType><SumNum>1</SumNum><DeviceList Num=\"1\"><Item><Name>\xB4\xF3\xC3\xC5 &amp; Hof</Name></Item></DeviceList></Response>");
  CHECK(x && x->name == "Response" && x->path({"Name"}) == "大门 & Hof");
  CHECK(!readXml("<!DOCTYPE a [<!ENTITY b \"c\">]><a>&b;</a>") && !readXml("") && !readXml("<a><b></a>"));
  CHECK(readXml(writeXml("Query", "Catalog", 7, "34020000001320000001", element("Name", "<大门>")))->path({"Name"}) == "<大门>");

  CHECK(moveCode(0, 0, 0) == "A50F0100000000B5");
  CHECK(moveCode(1, 0, 0) == "A50F0101FF0000B5" && moveCode(-1, 1, 0) == "A50F010AFFFF00BD" && moveCode(0, 0, 0.0001) == "A50F0110000010D5");
  const auto standard = readPtz("A50F4D1000001021");  // the example in the standard: closer, slowly
  CHECK(standard && standard->kind == PtzOrder::Kind::Move && standard->zoom > 0 && standard->zoom < 0.1 && standard->x == 0);
  CHECK(!readPtz("A50F4D1000001022") && !readPtz("A50F") && !readPtz("zz0F4D1000001021") && !readPtz("B50F4D1000001031"));
  for (const double v : {-1.0, -0.5, 0.0, 0.25, 1.0}) {
    const auto o = readPtz(moveCode(v, -v, v));
    CHECK(o && std::abs(o->x - v) < 0.01 && std::abs(o->y + v) < 0.01 && std::abs(o->zoom - v) < 0.05);
  }
  const auto preset = readPtz(presetCode("save", 255));
  CHECK(preset && preset->kind == PtzOrder::Kind::Save && preset->preset == 255 && readPtz(presetCode("goto", 1))->kind == PtzOrder::Kind::Goto && readPtz(presetCode("delete", 1))->kind == PtzOrder::Kind::Delete);

  CHECK(gb::isCamera("34020000001320000001") && gb::isCamera("34020000001310000001") && !gb::isCamera("34020000001340000001") && !gb::isCamera("34020000002160000001") && !gb::isCamera("3402"));
  for (const auto& [method, type, kind] : {std::tuple(5, 2, "motion"), std::tuple(5, 5, "line"), std::tuple(2, 1, "video"), std::tuple(2, 2, "tamper")}) {
    const auto e = eventOf(*readXml(std::format("<Notify><AlarmMethod>{}</AlarmMethod><Info><AlarmType>{}</AlarmType></Info></Notify>", method, type)));
    CHECK(e.kind == kind && alarmOf(e) == std::pair(method, type));
  }
  CHECK(eventOf(*readXml("<Notify><AlarmMethod>9</AlarmMethod></Notify>")).kind == "other");
}

static void gbSessions() {
  using gb::Session;
  const std::string head = "v=0\r\no=34020000001320000001 0 0 IN IP4 10.0.0.9\r\ns=Play\r\nc=IN IP4 10.0.0.9\r\nt=0 0\r\n";
  auto s = Session::parse(head + "m=video 6000 TCP/RTP/AVP 98 96\r\na=rtpmap:96 PS/90000\r\na=rtpmap:98 H264/90000\r\na=setup:active\r\ny=0123456789\r\nf=v/2/5\r\n", false);
  CHECK(s && s->tcp() && s->port == 6000 && s->address == "10.0.0.9" && s->payload == 96 && s->codec == "PS" && s->setup == "active" && s->ssrc == "0123456789");
  s = Session::parse(head + "m=video 6000 RTP/AVP 98\r\na=rtpmap:98 H265/90000\r\n", false);
  CHECK(s && !s->tcp() && s->codec == "H265" && s->payload == 98);
  s = Session::parse(head + "m=video 6000 RTP/AVP 96\nm=audio 7000 RTP/AVP 8\nc=IN IP4 10.0.0.10\n", true);  // also with simple line ends
  CHECK(s && s->audio && s->port == 7000 && s->codec == "PCMA" && s->address == "10.0.0.10");
  CHECK(!Session::parse(head, false) && !Session::parse("", false) && !Session::parse(head + "m=video 70000 RTP/AVP 96\r\n", false) && !Session::parse(head + "m=video 6000 RTP/AVP\r\n", false));
}

static void gbPacks() {
  using namespace gb;
  PackWriter w;
  w.start(AV_CODEC_ID_H264, true);
  const std::string picture(70000, 'p'), sound(320, 's');
  std::vector<std::string> packs;
  const auto early = w.video(u8(picture), 3000, 86400, 86400, false);  // before the first keyframe: left out
  for (int i = 0; i < 5; ++i) packs.push_back(w.video(u8(picture), i ? 5000 : picture.size(), 90000 + i * 3600, 90000 + i * 3600, !i));
  packs.push_back(w.audio(u8(sound), sound.size(), 108000));
  // Lost: a packet in the middle of the second pack, the end of the third, the beginning of the fifth
  const auto bytes = std::make_shared<vss::media::ByteQueue>();
  PackCollector c(bytes);
  uint16_t number = 0;
  bool lost = false;
  for (size_t at = 0; at < early.size(); at += 1400) {
    const auto p = rtp(96, at + 1400 >= early.size(), number++, 86400, 7, early.data() + at, std::min<size_t>(1400, early.size() - at));
    c.packet(u8(p), p.size(), false);
  }
  for (size_t i = 0; i < packs.size(); ++i) {
    const size_t count = (packs[i].size() + 1399) / 1400;
    for (size_t k = 0; k < count; ++k, ++number) {
      if ((i == 1 && k == 1) || (i == 2 && k + 1 == count) || (i == 4 && k == 0)) {
        lost = true;
        continue;
      }
      const auto part = packs[i].substr(k * 1400, 1400);
      const auto p = rtp(96, k + 1 == count, number, static_cast<uint32_t>(90000 + i * 3600), 7, part.data(), part.size());
      c.packet(u8(p), p.size(), std::exchange(lost, false));
    }
  }
  bytes->close();
  std::string out(packs[0].size() * 2, 0);
  out.resize(static_cast<size_t>(bytes->read(reinterpret_cast<uint8_t*>(out.data()), static_cast<int>(out.size()))));
  CHECK(out == packs[0] + packs[3] + packs[5]);
}

static void sipMessages() {
  using namespace gb;
  const std::string text = "MESSAGE sip:34020000002000000001@3402000000 SIP/2.0\r\nv: SIP/2.0/UDP 10.0.0.9:5060;rport;branch=z9hG4bK1\r\nf: \"Gate; <1>\" <sip:34020000001320000001@3402000000>;tag=77\r\nt: <sip:34020000002000000001@3402000000>\r\n"
                           "i: abc\r\nCSeq: 1\r\n MESSAGE\r\nContact: <sip:34020000001320000001@10.0.0.9:5060>;expires=60\r\nl: 5\r\n\r\nhellomore";
  const auto m = SipMessage::parse(text);
  CHECK(m && m->isRequest() && m->method == "MESSAGE" && m->body == "hello" && m->header("Call-ID") == "abc" && m->header("CSEQ") == "1 MESSAGE" && sipParameter(m->header("via"), "branch") == "z9hG4bK1");
  CHECK(sipUser(m->header("to")) == "34020000002000000001" && sipParameter(m->header("contact"), "expires") == "60" && sipParameter(m->header("contact"), "tag").empty());
  const auto a = SipMessage::parse(m->answer(200).write());
  CHECK(a && a->status == 200 && a->reason == "OK" && a->header("from") == m->header("from") && a->header("to").find(";tag=") != std::string::npos && a->header("via") == m->header("via"));
  for (const char* bad : {"", "\r\n\r\n", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", "SIP/2.0 99 X\r\nVia: a\r\nCall-ID: b\r\nCSeq: 1 A\r\nFrom: c\r\nTo: d\r\n\r\n", "REGISTER sip:a SIP/2.0\r\nVia: x\r\n\r\n"}) CHECK(!SipMessage::parse(bad));

  // An endpoint against a socket that loses messages
  vss::net::initSockets();
  std::atomic<int> handled{0};
  int port = 0;
  {
    vss::net::UdpSocket s;
    CHECK(s.bind("127.0.0.1", 0));
    port = s.localPort();
  }
  SipEndpoint own("127.0.0.1", port, [&](const SipMessage& r, const SipPeer&) -> std::optional<SipMessage> { return ++handled, r.answer(200); }, [](const std::string&) { return "127.0.0.1"; });
  CHECK(own.start());
  vss::net::UdpSocket other;
  CHECK(other.bind("127.0.0.1", 0));
  const SipPeer there{"127.0.0.1", other.localPort(), false, {}};
  const auto next = [&](int ms = 3000) -> std::optional<SipMessage> {
    char buf[8192];
    std::string ip;
    int from = 0;
    const int n = other.recvFrom(buf, sizeof(buf), &ip, &from, ms);
    return n > 0 ? SipMessage::parse({buf, static_cast<size_t>(n)}) : std::nullopt;
  };
  const auto say = [&](const std::string& t) { other.sendTo("127.0.0.1", port, t.data(), t.size()); };
  SipDialog d("sip:a@x", "sip:b@x", "sip:b@127.0.0.1");
  auto call = std::async(std::launch::async, [&] { return own.request(d.request("INVITE"), there, 5000); });
  const auto first = next(), second = next();
  CHECK(first && second && first->header("via") == second->header("via"));  // repeated
  const auto yes = first ? first->answer(200).write() : "";
  say(yes);
  const auto answer = call.get();
  CHECK(answer && answer->status == 200);
  if (answer) d.learn(*answer);
  own.acknowledge(d, there);
  auto ack = next();
  CHECK(ack && ack->method == "ACK" && ack->header("cseq") == "1 ACK" && ack->header("to").find(";tag=") != std::string::npos);
  say(yes);  // the confirmation was lost
  ack = next();
  CHECK(ack && ack->method == "ACK");

  // Accepted after we have given up: it must not go on without us.
  SipDialog late("sip:a@x", "sip:c@x", "sip:c@127.0.0.1");
  CHECK(!own.request(late.request("INVITE"), there, 300));
  const auto invite = next();
  if (invite) say(invite->answer(200).write());
  ack = next();
  const auto bye = next();
  CHECK(ack && ack->method == "ACK" && bye && bye->method == "BYE" && bye->header("call-id") == late.callId && bye->header("cseq") == "2 BYE");

  // The same request twice is handled once and answered twice, to where it came from.
  handled = 0;
  say(text);
  const auto one = next();
  say(text);
  const auto two = next();
  CHECK(one && two && one->write() == two->write() && handled == 1 && one->header("via").find(";rport=" + std::to_string(there.port)) != std::string::npos);
  say("garbage that is long enough to be looked at\r\n\r\n");
  own.stop();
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
  dash();
  onvifTexts();
  deviceModes();
  arrivalClock();
  halfPictures();
  gbTexts();
  gbSessions();
  gbPacks();
  sipMessages();
  webrtcMessages();
  webrtcPeers(true, false);
  webrtcPeers(false, false);
  webrtcPeers(true, true);
  tlsKeyUpdate(dir);
  for (int i = 2; i < argc; ++i) signatures(dir, argv[i]);
  std::error_code ec;
  fs::remove_all(dir, ec);
  std::cout << (failures ? "FAILED" : "ok") << std::endl;
  return failures ? 1 : 0;
}
