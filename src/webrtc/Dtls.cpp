#include "webrtc/Dtls.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <memory>
#include <stdexcept>

namespace relay::webrtc {
namespace {

constexpr int kMtu = 1200;

// "sha-256 AB:CD:..." of a certificate, with the hash that `like` has.
std::string fingerprintOf(X509* cert, const std::string& like) {
  const auto name = util::toLower(like.substr(0, like.find(' ')));
  const EVP_MD* md = name == "sha-256" ? EVP_sha256() : name == "sha-384" ? EVP_sha384() : name == "sha-512" ? EVP_sha512() : nullptr;
  unsigned char hash[EVP_MAX_MD_SIZE];
  unsigned size = 0;
  if (!md || !X509_digest(cert, md, hash, &size)) return {};
  std::string out = name + " ";
  for (unsigned i = 0; i < size; ++i) out += std::format("{}{:02X}", i ? ":" : "", hash[i]);
  return out;
}

std::string lastError() {
  std::string text = "handshake failed";
  while (const auto e = ERR_get_error()) {
    char buf[200];
    ERR_error_string_n(e, buf, sizeof(buf));
    text = buf;
  }
  return text;
}

}  // namespace

Dtls::Dtls(Send send) : send_(std::move(send)) {
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_EC_gen("P-256"), EVP_PKEY_free);
  std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
  X509_set_version(cert.get(), X509_VERSION_3);
  const auto serial = crypto::randomBytes(8);
  ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert.get()), *reinterpret_cast<const uint64_t*>(serial.data()) >> 1);
  X509_gmtime_adj(X509_getm_notBefore(cert.get()), -86400);
  X509_gmtime_adj(X509_getm_notAfter(cert.get()), 30 * 86400);
  X509_NAME* name = X509_get_subject_name(cert.get());
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("WebRTC"), -1, -1, 0);
  X509_set_issuer_name(cert.get(), name);
  X509_set_pubkey(cert.get(), key.get());
  ctx_ = SSL_CTX_new(DTLS_method());
  if (!key || !X509_sign(cert.get(), key.get(), EVP_sha256()) || !ctx_ || SSL_CTX_use_certificate(ctx_, cert.get()) != 1 || SSL_CTX_use_PrivateKey(ctx_, key.get()) != 1 ||
      SSL_CTX_set_tlsext_use_srtp(ctx_, "SRTP_AES128_CM_SHA1_80") != 0) {
    SSL_CTX_free(ctx_);
    throw std::runtime_error("cannot prepare a WebRTC connection: " + lastError());
  }
  SSL_CTX_set_min_proto_version(ctx_, DTLS1_2_VERSION);
  SSL_CTX_set_options(ctx_, SSL_OP_NO_QUERY_MTU | SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
  SSL_CTX_set_session_cache_mode(ctx_, SSL_SESS_CACHE_OFF);
  // Certificates are signed by themselves: only the fingerprint counts, checked in advance().
  SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, [](int, X509_STORE_CTX*) { return 1; });
  fingerprint_ = fingerprintOf(cert.get(), "sha-256");
}

Dtls::~Dtls() {
  SSL_free(ssl_);
  SSL_CTX_free(ctx_);
}

void Dtls::start(bool client, const std::string& peer) {
  if (started_) return;
  started_ = true;
  client_ = client;
  peer_ = peer;
  ssl_ = SSL_new(ctx_);
  in_ = BIO_new(BIO_s_dgram_mem());
  out_ = BIO_new(BIO_s_dgram_mem());
  SSL_set_bio(ssl_, in_, out_);
  SSL_set_mtu(ssl_, kMtu);
  if (client) SSL_set_connect_state(ssl_);
  else SSL_set_accept_state(ssl_);
  advance();
}

void Dtls::receive(const uint8_t* data, size_t size) {
  if (!started_ || closed_) return;
  BIO_write(in_, data, static_cast<int>(size));
  advance();
}

void Dtls::tick() {
  if (!started_ || connected_ || closed_) return;
  if (DTLSv1_handle_timeout(ssl_) < 0) return fail("the other side does not answer");
  flush();
}

void Dtls::close() {
  if (!connected_ || closed_) return;
  closed_ = true;
  SSL_shutdown(ssl_);
  flush();
}

void Dtls::fail(const std::string& why) {
  closed_ = true;
  error_ = "DTLS: " + why;
}

void Dtls::advance() {
  ERR_clear_error();
  if (!connected_) {
    const int rc = SSL_do_handshake(ssl_);
    flush();
    if (rc != 1) {
      const int e = SSL_get_error(ssl_, rc);
      if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) fail(lastError());
      return;
    }
    std::unique_ptr<X509, decltype(&X509_free)> cert(SSL_get1_peer_certificate(ssl_), X509_free);
    const auto actual = cert ? fingerprintOf(cert.get(), peer_) : "";
    if (actual.empty() || util::toLower(actual) != util::toLower(peer_)) return fail("the certificate is not the announced one");
    uint8_t k[60];
    if (!SSL_get_selected_srtp_profile(ssl_) || SSL_export_keying_material(ssl_, k, sizeof(k), "EXTRACTOR-dtls_srtp", 19, nullptr, 0, 0) != 1) return fail("no common SRTP encryption");
    const auto part = [&](size_t at, size_t n) { return std::string(reinterpret_cast<const char*>(k) + at, n); };
    const std::string ofClient = part(0, 16) + part(32, 14), ofServer = part(16, 16) + part(46, 14);
    OPENSSL_cleanse(k, sizeof(k));
    sendKey_ = client_ ? ofClient : ofServer;
    receiveKey_ = client_ ? ofServer : ofClient;
    connected_ = true;
  }
  // No data is exchanged over DTLS itself; reading handles repeated handshakes and the end.
  uint8_t buf[2048];
  while (SSL_read(ssl_, buf, sizeof(buf)) > 0) {
  }
  if (SSL_get_shutdown(ssl_) & SSL_RECEIVED_SHUTDOWN) closed_ = true;
  ERR_clear_error();
  flush();
}

void Dtls::flush() {
  uint8_t buf[4096];
  for (int n; (n = BIO_read(out_, buf, sizeof(buf))) > 0;) send_(buf, static_cast<size_t>(n));
}

std::string Dtls::cipher() const {
  return connected_ ? std::format("DTLS 1.2 {}, SRTP AES-128", SSL_get_cipher_name(ssl_)) : "";
}

}  // namespace relay::webrtc
