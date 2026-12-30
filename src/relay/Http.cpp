#include "relay/Http.h"

#include <httplib.h>

#include <mutex>

namespace relay {

static std::mutex trustMutex;
static std::string trustFile;

void HttpGet::setTrustFile(const std::string& path) {
  std::lock_guard lock(trustMutex);
  trustFile = path;
}

HttpGet::HttpGet(bool verify) : verify_(verify) {}
HttpGet::~HttpGet() = default;

HttpGet::Reply HttpGet::get(const std::string& url, const std::map<std::string, std::string>& headers) {
  const auto u = util::Url::parse(url);
  if (!u || (u->scheme != "http" && u->scheme != "https") || u->host.empty()) return {0, "", "not an HTTP address"};
  const std::string host = u->host.find(':') != std::string::npos ? "[" + u->host + "]" : u->host;
  const std::string origin = u->scheme + "://" + host + ":" + std::to_string(u->portOr(u->scheme == "https" ? 443 : 80));
  if (!client_ || origin != origin_) {
    client_ = std::make_unique<httplib::Client>(origin);
    client_->set_connection_timeout(5);
    client_->set_read_timeout(10);
    client_->set_keep_alive(true);
    client_->enable_server_certificate_verification(verify_);
    std::lock_guard lock(trustMutex);
    if (verify_ && !trustFile.empty()) client_->set_ca_cert_path(trustFile);
    origin_ = origin;
  }
  httplib::Headers h;
  for (const auto& [k, v] : headers) h.emplace(k, v);
  const auto r = client_->Get(u->pathAndQuery(), h);
  if (!r) {
    client_.reset();  // also picks up new roots
    const auto e = r.error();
    return {0, "", e == httplib::Error::SSLServerVerification || e == httplib::Error::SSLServerHostnameVerification
                       ? "the server certificate is not trusted" : httplib::to_string(e)};
  }
  return {r->status, r->body, r->status == 200 ? "" : "HTTP status " + std::to_string(r->status)};
}

std::string resolveUrl(const std::string& base, const std::string& ref) {
  if (ref.find("://") != std::string::npos) return ref;
  const auto host = base.find("://");
  if (host == std::string::npos) return ref;
  const auto path = base.find('/', host + 3);
  if (!ref.empty() && ref[0] == '/') return base.substr(0, path) + ref;
  const auto clean = base.substr(0, base.find('?'));
  return clean.substr(0, clean.rfind('/') + 1) + ref;
}

}  // namespace relay
