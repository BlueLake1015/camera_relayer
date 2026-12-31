#include "control/Soap.h"

#include "relay/Dash.h"

namespace relay::onvif {

void bad(const std::string& text) { throw std::invalid_argument(text); }

static std::string uuidOf(std::string r) {
  r[6] = static_cast<char>((r[6] & 0x0F) | 0x40);
  r[8] = static_cast<char>((r[8] & 0x3F) | 0x80);
  const std::string h = crypto::hex(r);
  return h.substr(0, 8) + "-" + h.substr(8, 4) + "-" + h.substr(12, 4) + "-" + h.substr(16, 4) + "-" + h.substr(20);
}
std::string uuid() { return uuidOf(crypto::randomBytes(16)); }
std::string endpoint(const std::string& id) { return "urn:uuid:" + uuidOf(crypto::unhex(id)); }

std::string deviceUrl(const std::string& text) {
  std::string device = util::trim(text);
  if (device.find("://") == device.npos) device = "http://" + device;
  const auto u = util::Url::parse(device);
  if (!u || u->host.empty() || u->scheme.rfind("http", 0) != 0) bad("Enter the address of the camera");
  return u->scheme + "://" + u->host + (u->port ? ":" + std::to_string(u->port) : "") + (u->path == "/" ? "/onvif/device_service" : u->pathAndQuery());
}

std::string sameHost(const std::string& reported, const std::string& reached) {
  const auto a = util::Url::parse(reported), b = util::Url::parse(reached);
  if (!a || !b || a->host == b->host) return reported;
  return b->scheme + "://" + b->host + (b->port ? ":" + std::to_string(b->port) : "") + a->pathAndQuery();
}

Node Soap::call(const std::string& url, const std::string& request, bool login, const Extra* extra, std::string* raw) {
  const auto u = util::Url::parse(url);
  if (!u) bad("Not an address: " + url);
  std::string header = login ? security() : "", spaces;
  if (extra) {
    header += "<wsa:Action s:mustUnderstand=\"1\">" + extra->action + "</wsa:Action><wsa:To s:mustUnderstand=\"1\">" + vss::xml::escape(url) + "</wsa:To><wsa:MessageID>urn:uuid:" + uuid() +
              "</wsa:MessageID><wsa:ReplyTo><wsa:Address>http://www.w3.org/2005/08/addressing/anonymous</wsa:Address></wsa:ReplyTo>" + extra->elements;
    spaces = " xmlns:wsa=\"http://www.w3.org/2005/08/addressing\"" + extra->namespaces;
  }
  // Some cameras want a digest login of HTTP in addition; HttpClient uses it if it is asked for.
  const auto r = http_.send("POST", login ? withLogin(url, user_, password_) : url,
                            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"" + spaces + "><s:Header>" + header +
                                "</s:Header><s:Body xmlns:tt=\"http://www.onvif.org/ver10/schema\">" + request + "</s:Body></s:Envelope>",
                            "application/soap+xml; charset=utf-8" + (extra ? "; action=\"" + extra->action + "\"" : std::string()));
  if (!r.status) throw Unreachable(u->host + " does not answer: " + r.error);
  if (r.body.size() > (4u << 20)) bad("The answer of " + u->host + " is too large");
  if (raw) *raw = r.body;
  const auto doc = vss::xml::parse(r.body);
  const Node* body = doc ? doc->find("Body") : nullptr;
  if (const Node* fault = body ? body->child("Fault") : nullptr) {
    auto reason = fault->path({"Reason", "Text"});
    if (reason.empty()) reason = fault->path({"faultstring"});
    const auto code = fault->path({"Subcode", "Value"});
    if (r.status == 401 || code.find("NotAuthorized") != code.npos || reason.find("uthori") != reason.npos) throw Refused();
    bad("The camera reports: " + (reason.empty() ? code : reason));
  }
  if (r.status == 401) throw Refused();
  if (r.ok() && body && body->children.empty()) return *body;  // an answer without content
  if (!r.ok() || !body) bad(u->host + " does not answer like an ONVIF camera (HTTP " + std::to_string(r.status) + ")");
  return body->children.front();
}

void Soap::readClock(const std::string& device) {
  try {
    const Node t = call(device, std::string("<GetSystemDateAndTime xmlns=\"") + kDevice + "\"/>", false);
    const Node* utc = t.find("UTCDateTime");
    if (!utc) return;
    const auto part = [&](const char* a, const char* b) { return std::atoi(utc->path({a, b}).c_str()); };
    const auto ms = isoDate(std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", part("Date", "Year"), part("Date", "Month"), part("Date", "Day"), part("Time", "Hour"), part("Time", "Minute"), part("Time", "Second")));
    if (ms && part("Date", "Year") > 1970) clockOffsetMs = *ms - util::nowMs();
  } catch (const Unreachable&) {
    throw;
  } catch (const std::invalid_argument&) {  // not every camera tells the time
  }
}

std::string Soap::withLogin(const std::string& url, const std::string& user, const std::string& password) {
  const auto at = url.find("://");
  if (user.empty() || at == url.npos) return url;
  const auto end = url.find_first_of("/?", at + 3);
  if (url.substr(0, end).find('@') != url.npos) return url;  // the camera has put it in already
  return url.substr(0, at + 3) + util::urlEncode(user) + ":" + util::urlEncode(password) + "@" + url.substr(at + 3);
}

std::string Soap::security() const {  // WS-Security, UsernameToken with a digest
  if (user_.empty()) return "";
  const std::string nonce = crypto::randomBytes(16);
  std::string created = util::isoTime(util::nowMs() + clockOffsetMs);
  created = created.substr(0, 19) + "Z";
  static const std::string oasis = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-";
  return "<w:Security s:mustUnderstand=\"1\" xmlns:w=\"" + oasis + "wssecurity-secext-1.0.xsd\" xmlns:u=\"" + oasis + "wssecurity-utility-1.0.xsd\"><w:UsernameToken><w:Username>" +
         vss::xml::escape(user_) + "</w:Username><w:Password Type=\"" + oasis + "username-token-profile-1.0#PasswordDigest\">" +
         crypto::base64(crypto::sha1(nonce + created + password_)) + "</w:Password><w:Nonce EncodingType=\"" + oasis + "soap-message-security-1.0#Base64Binary\">" +
         crypto::base64(nonce) + "</w:Nonce><u:Created>" + created + "</u:Created></w:UsernameToken></w:Security>";
}

}  // namespace relay::onvif
