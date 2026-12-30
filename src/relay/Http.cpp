#include "relay/Http.h"

#include <httplib.h>

#include <mutex>

namespace relay {

static std::mutex trustMutex;
static std::string trusted;

void HttpClient::setTrustFile(const std::string& path) {
  std::lock_guard lock(trustMutex);
  trusted = path;
}

std::string HttpClient::trustFile() {
  std::lock_guard lock(trustMutex);
  return trusted;
}

HttpClient::HttpClient(bool verify, bool redirect) : verify_(verify), redirect_(redirect) {}
HttpClient::~HttpClient() = default;

HttpClient::Reply HttpClient::send(const std::string& method, const std::string& url, const std::string& body, const std::string& type, const Headers& headers) {
  const auto u = util::Url::parse(url);
  if (!u || (u->scheme != "http" && u->scheme != "https") || u->host.empty()) return {0, "", "not an HTTP address", url, "", ""};
  const std::string host = u->host.find(':') != std::string::npos ? "[" + u->host + "]" : u->host;
  const std::string origin = u->scheme + "://" + host + ":" + std::to_string(u->portOr(u->scheme == "https" ? 443 : 80));
  if (cancelled_) return {0, "", "cancelled", url, "", ""};
  if (!client_ || origin != origin_) {
    {
      std::lock_guard lock(mu_);
      client_ = std::make_shared<httplib::Client>(origin);
    }
    client_->set_connection_timeout(5);
    client_->set_read_timeout(10);
    client_->set_keep_alive(true);
    client_->set_tcp_nodelay(true);  // otherwise every small request waits 40 ms for an acknowledgement
    client_->set_follow_location(redirect_);
    client_->enable_server_certificate_verification(verify_);
    if (!u->user.empty()) client_->set_digest_auth(u->user, u->password);
    std::lock_guard lock(trustMutex);
    if (verify_ && !trusted.empty()) client_->set_ca_cert_path(trusted);
    origin_ = origin;
  }
  httplib::Request req;
  req.method = method;
  req.path = u->pathAndQuery();
  req.body = body;
  for (const auto& [k, v] : headers) req.set_header(k, v);
  if (!type.empty()) req.set_header("Content-Type", type);
  auto r = client_->send(req);
  if (r && r->status == 401 && !u->user.empty() && util::toLower(r->get_header_value("WWW-Authenticate")).rfind("basic", 0) == 0) {
    req.set_header("Authorization", "Basic " + crypto::base64(u->user + ":" + u->password));
    r = client_->send(req);
  }
  if (!r) {
    {
      std::lock_guard lock(mu_);
      client_.reset();  // also picks up new roots
    }
    const auto e = r.error();
    return {0, "", e == httplib::Error::SSLServerVerification || e == httplib::Error::SSLServerHostnameVerification
                       ? "the server certificate is not trusted" : httplib::to_string(e), url, "", ""};
  }
  std::string at = url;
  if (redirect_ && !r->location.empty()) at = resolveUrl(url, r->location);
  return {r->status, r->body, r->status >= 200 && r->status < 300 ? "" : "HTTP status " + std::to_string(r->status), at,
          r->get_header_value("Location"), r->get_header_value("Date")};
}

void HttpClient::cancel() {
  cancelled_ = true;
  std::shared_ptr<httplib::Client> c;
  {
    std::lock_guard lock(mu_);
    c = client_;
  }
  if (c) c->stop();
}

std::string resolveUrl(const std::string& base, const std::string& ref) {
  // An address in the query of a relative reference does not make it absolute.
  if (const auto s = ref.find("://"); s != std::string::npos && s < ref.find_first_of("/?#")) return ref;
  const auto host = base.find("://");
  if (host == std::string::npos) return ref;
  const auto path = base.find('/', host + 3);
  if (ref.rfind("//", 0) == 0) return base.substr(0, host + 1) + ref;
  if (!ref.empty() && ref[0] == '/') return base.substr(0, path) + ref;
  if (path == std::string::npos) return base + "/" + ref;
  const auto clean = base.substr(0, base.find('?'));
  return clean.substr(0, clean.rfind('/') + 1) + ref;
}

}  // namespace relay
