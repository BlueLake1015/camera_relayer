#include "security/Identity.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <stdexcept>

namespace relay {
namespace {

template <auto Fn>
struct Free {
  template <typename T>
  void operator()(T* p) const { Fn(p); }
};
using Key = std::unique_ptr<EVP_PKEY, Free<EVP_PKEY_free>>;
using Cert = std::unique_ptr<X509, Free<X509_free>>;
using Bio = std::unique_ptr<BIO, Free<BIO_free_all>>;

constexpr int kYears20 = 20 * 365;

std::string text(BIO* b) {
  char* p = nullptr;
  const long n = BIO_get_mem_data(b, &p);
  return std::string(p, static_cast<size_t>(n));
}
std::string pem(EVP_PKEY* k) {
  Bio b(BIO_new(BIO_s_mem()));
  PEM_write_bio_PrivateKey(b.get(), k, nullptr, nullptr, 0, nullptr, nullptr);
  return text(b.get());
}
std::string pem(X509* c) {
  Bio b(BIO_new(BIO_s_mem()));
  PEM_write_bio_X509(b.get(), c);
  return text(b.get());
}
Key readKey(const std::string& s) {
  Bio b(BIO_new_mem_buf(s.data(), static_cast<int>(s.size())));
  return Key(PEM_read_bio_PrivateKey(b.get(), nullptr, nullptr, nullptr));
}
Cert readCert(const std::string& s) {
  Bio b(BIO_new_mem_buf(s.data(), static_cast<int>(s.size())));
  return Cert(PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr));
}
Key newKey() {
  Key k(EVP_EC_gen("P-256"));
  if (!k) throw std::runtime_error("cannot generate a key");
  return k;
}
std::string serialOf(X509* c) {
  std::unique_ptr<BIGNUM, Free<BN_free>> n(ASN1_INTEGER_to_BN(X509_get0_serialNumber(c), nullptr));
  char* hex = BN_bn2hex(n.get());
  std::string s = util::toLower(hex ? hex : "");
  OPENSSL_free(hex);
  return s;
}

void extension(X509* cert, X509* issuer, int nid, const std::string& value) {
  X509V3_CTX ctx;
  X509V3_set_ctx_nodb(&ctx);
  X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
  std::unique_ptr<X509_EXTENSION, Free<X509_EXTENSION_free>> e(X509V3_EXT_conf_nid(nullptr, &ctx, nid, value.c_str()));
  if (!e || X509_add_ext(cert, e.get(), -1) != 1) throw std::runtime_error("bad certificate extension " + value);
}

struct Request {
  std::string commonName;
  int days = kYears20;
  bool ca = false, server = false;
  std::vector<std::string> names;
};

// Self-signed without an issuer.
Cert issue(const Request& r, EVP_PKEY* key, X509* issuerCert, EVP_PKEY* issuerKey) {
  Cert c(X509_new());
  X509_set_version(c.get(), 2);
  std::string serial = crypto::randomBytes(16);
  serial[0] = static_cast<char>((serial[0] & 0x7F) | 0x40);
  std::unique_ptr<BIGNUM, Free<BN_free>> n(BN_bin2bn(reinterpret_cast<const uint8_t*>(serial.data()), 16, nullptr));
  BN_to_ASN1_INTEGER(n.get(), X509_get_serialNumber(c.get()));
  X509_gmtime_adj(X509_getm_notBefore(c.get()), -300);  // clocks of receivers differ a little
  X509_time_adj_ex(X509_getm_notAfter(c.get()), r.days, 0, nullptr);
  X509_set_pubkey(c.get(), key);
  X509_NAME* name = X509_get_subject_name(c.get());
  const auto add = [&](const char* field, const std::string& v) {
    X509_NAME_add_entry_by_txt(name, field, MBSTRING_UTF8, reinterpret_cast<const uint8_t*>(v.data()), static_cast<int>(v.size()), -1, 0);
  };
  add("O", "Camera Relayer");
  add("CN", r.commonName.substr(0, 64));
  X509* parent = issuerCert ? issuerCert : c.get();
  X509_set_issuer_name(c.get(), X509_get_subject_name(parent));
  extension(c.get(), parent, NID_basic_constraints, r.ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
  extension(c.get(), parent, NID_key_usage, r.ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature");
  extension(c.get(), parent, NID_subject_key_identifier, "hash");
  extension(c.get(), parent, NID_authority_key_identifier, "keyid");
  if (r.server) {
    extension(c.get(), parent, NID_ext_key_usage, "serverAuth");
    std::string san;
    for (const auto& h : r.names) {
      const bool ip = h.find(':') != std::string::npos || h.find_first_not_of("0123456789.") == std::string::npos;
      san += (san.empty() ? "" : ",") + std::string(ip ? "IP:" : "DNS:") + h;
    }
    if (!san.empty()) extension(c.get(), parent, NID_subject_alt_name, san);
  }
  if (!X509_sign(c.get(), issuerKey ? issuerKey : key, EVP_sha256())) throw std::runtime_error("cannot sign a certificate");
  return c;
}

int64_t toMs(const ASN1_TIME* t) {
  std::unique_ptr<ASN1_TIME, Free<ASN1_STRING_free>> epoch(ASN1_TIME_set(nullptr, 0));
  int days = 0, secs = 0;
  ASN1_TIME_diff(&days, &secs, epoch.get(), t);
  return (int64_t{days} * 86400 + secs) * 1000;
}

}  // namespace

std::string findIssuer(const std::string& chain, const std::string& roots) {
  const auto all = [](const std::string& s) {
    std::vector<Cert> out;
    Bio b(BIO_new_mem_buf(s.data(), static_cast<int>(s.size())));
    while (X509* c = PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr)) out.emplace_back(c);
    ERR_clear_error();
    return out;
  };
  const auto certs = all(chain);
  if (certs.empty()) return {};
  for (const auto& r : all(roots))
    if (X509_check_issued(r.get(), certs.back().get()) == X509_V_OK && X509_verify(certs.back().get(), X509_get0_pubkey(r.get())) == 1)
      return pem(r.get());
  ERR_clear_error();
  return {};
}

json describeCertificate(const std::string& p) {
  Cert c = readCert(p);
  ERR_clear_error();
  if (!c) return nullptr;
  Bio b(BIO_new(BIO_s_mem()));
  X509_NAME_print_ex(b.get(), X509_get_subject_name(c.get()), 0, XN_FLAG_RFC2253 & ~ASN1_STRFLGS_ESC_MSB);
  uint8_t md[32];
  unsigned n = 0;
  X509_digest(c.get(), EVP_sha256(), md, &n);
  return {{"subject", text(b.get())},
          {"serial", serialOf(c.get())},
          {"not_before", toMs(X509_get0_notBefore(c.get()))},
          {"not_after", toMs(X509_get0_notAfter(c.get()))},
          {"sha256", crypto::hex({reinterpret_cast<char*>(md), n})}};
}

Identity::Identity(const Vault& vault, fs::path file, std::string relayName)
    : vault_(vault), file_(std::move(file)), name_(std::move(relayName)) {
  if (auto t = util::readFile(file_)) {
    const auto j = json::parse(*t, nullptr, false);
    const auto open = [&](const json& from, const char* field) {
      auto v = vault_.open(from.value(field, ""), field);
      if (!v) throw std::runtime_error("cannot decrypt " + file_.string() + ": wrong master key or damaged file");
      return *v;
    };
    if (!j.is_object()) throw std::runtime_error("damaged file " + file_.string());
    rootCert_ = j.at("root_cert");
    rootKey_ = open(j, "root_key");
    auto s = std::make_shared<SigningKey>();
    *s = {j.at("signing_serial"), open(j, "signing_key"), j.at("signing_chain"), j.at("signing_from")};
    signing_ = std::move(s);
    server_ = {j.at("server_cert"), open(j, "server_key")};
    serverFromMs_ = j.at("server_from");
    serverNames_ = j.at("server_names").get<std::vector<std::string>>();
    history_ = j.value("history", json::array());
    return;
  }
  Key k = newKey();
  Cert c = issue({"Camera Relayer Root " + name_, kYears20, true, false, {}}, k.get(), nullptr, nullptr);
  rootCert_ = pem(c.get());
  rootKey_ = pem(k.get());
  issueSigning(util::nowMs());
  issueServer(util::nowMs(), {"localhost", "127.0.0.1"});
  save();
}

void Identity::issueSigning(int64_t now) {
  if (signing_) {
    history_.insert(history_.begin(), json{{"serial", signing_->serial}, {"from", signing_->fromMs}, {"until", now}});
    if (history_.size() > 50) history_.erase(history_.end() - 1);
  }
  Key k = newKey();
  Cert root = readCert(rootCert_);
  // Valid as long as the root: verifiers check certificates against the time of the check, and
  // recordings must verify long after the rotation. The private key exists only until then.
  const int days = static_cast<int>((toMs(X509_get0_notAfter(root.get())) - now) / 86400000);
  Cert c = issue({"Camera Relayer Signing " + name_, std::max(1, days), false, false, {}}, k.get(), root.get(), readKey(rootKey_).get());
  auto s = std::make_shared<SigningKey>();
  *s = {serialOf(c.get()), pem(k.get()), pem(c.get()) + rootCert_, now};
  signing_ = std::move(s);
}

void Identity::issueServer(int64_t now, const std::vector<std::string>& names) {
  Key k = newKey();
  Cert root = readCert(rootCert_);
  Cert c = issue({names.empty() ? name_ : names.front(), 397, false, true, names}, k.get(), root.get(), readKey(rootKey_).get());
  server_ = {pem(c.get()) + rootCert_, pem(k.get())};
  serverFromMs_ = now;
  serverNames_ = names;
}

void Identity::save() const {
  const json j = {{"root_cert", rootCert_},
                  {"root_key", vault_.seal(rootKey_, "root_key")},
                  {"signing_serial", signing_->serial},
                  {"signing_key", vault_.seal(signing_->keyPem, "signing_key")},
                  {"signing_chain", signing_->chainPem},
                  {"signing_from", signing_->fromMs},
                  {"server_cert", server_.certPem},
                  {"server_key", vault_.seal(server_.keyPem, "server_key")},
                  {"server_from", serverFromMs_},
                  {"server_names", serverNames_},
                  {"history", history_}};
  if (!writePrivateFile(file_, j.dump(1))) LOGE("keys", "cannot write {}", file_.string());
}

SigningKeyPtr Identity::signingKey() const {
  std::lock_guard lock(mu_);
  return signing_;
}

std::string Identity::rootPem() const {
  std::lock_guard lock(mu_);
  return rootCert_;
}

ServerCert Identity::serverCert() const {
  std::lock_guard lock(mu_);
  return server_;
}

std::pair<bool, bool> Identity::tick(int64_t now, int signingHours, int serverDays, const std::vector<std::string>& names) {
  std::lock_guard lock(mu_);
  const bool signing = signingHours > 0 && now - signing_->fromMs >= signingHours * int64_t{3600000};
  const bool server = names != serverNames_ || now - serverFromMs_ >= std::clamp(serverDays, 1, 360) * int64_t{86400000};
  if (signing) issueSigning(now);
  if (server) issueServer(now, names);
  if (signing || server) save();
  return {signing, server};
}

void Identity::rotateSigning(int64_t now) {
  std::lock_guard lock(mu_);
  issueSigning(now);
  save();
}

bool Identity::importRoot(const std::string& certPem, const std::string& keyPem, std::string* err) {
  Cert c = readCert(certPem);
  Key k = readKey(keyPem);
  std::string why;
  if (!c) why = "no certificate in PEM format";
  else if (!k) why = "no unencrypted private key in PEM format";
  else if (X509_check_private_key(c.get(), k.get()) != 1) why = "the private key does not belong to the certificate";
  else if (X509_check_ca(c.get()) != 1) why = "the certificate is not a CA certificate";
  else if (X509_NAME_cmp(X509_get_subject_name(c.get()), X509_get_issuer_name(c.get())) != 0) why = "the certificate is not a root (self-signed) certificate";
  else if (X509_cmp_current_time(X509_get0_notAfter(c.get())) < 0) why = "the certificate has expired";
  ERR_clear_error();
  if (!why.empty()) {
    if (err) *err = why;
    return false;
  }
  std::lock_guard lock(mu_);
  rootCert_ = pem(c.get());
  rootKey_ = pem(k.get());
  issueSigning(util::nowMs());
  issueServer(util::nowMs(), serverNames_);
  save();
  return true;
}

json Identity::toJson() const {
  std::lock_guard lock(mu_);
  json signing = describeCertificate(signing_->chainPem), server = describeCertificate(server_.certPem);
  signing["from"] = signing_->fromMs;
  server["from"] = serverFromMs_;
  server["names"] = serverNames_;
  return {{"root", describeCertificate(rootCert_)}, {"signing", signing}, {"server", server}, {"history", history_}};
}

}  // namespace relay
