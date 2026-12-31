#include "gb28181/Sip.h"

#include <algorithm>

namespace relay::gb {

static constexpr size_t kLargest = 256 * 1024;
static constexpr int64_t kKeptMs = 32000;  // 64 * T1
static constexpr const char* kProgram = "Camera Relayer";

// ---------------------------------------------------------------- SipMessage

static std::string fullName(const std::string& n) {
  static const std::map<std::string, std::string> names = {{"v", "via"}, {"f", "from"}, {"t", "to"}, {"i", "call-id"}, {"m", "contact"}, {"l", "content-length"}, {"c", "content-type"}, {"s", "subject"}, {"o", "event"}};
  const auto low = util::toLower(n);
  const auto it = names.find(low);
  return it == names.end() ? low : it->second;
}

std::optional<SipMessage> SipMessage::parse(std::string_view d) {
  const auto head = d.find("\r\n\r\n");
  if (head == d.npos || head > 32768) return std::nullopt;
  SipMessage m;
  size_t at = 0;
  for (bool first = true; at < head; first = false) {
    const auto end = std::min(d.find("\r\n", at), head);
    const auto line = d.substr(at, end - at);
    at = end + 2;
    if (first) {
      const auto a = line.find(' '), b = line.find(' ', a == line.npos ? a : a + 1);
      if (a == line.npos || a == 0) return std::nullopt;
      if (line.substr(0, a) == "SIP/2.0") {
        m.status = std::atoi(std::string(line.substr(a + 1, 3)).c_str());
        if (m.status < 100 || m.status > 699) return std::nullopt;
        if (b != line.npos) m.reason = util::plainText(line.substr(b + 1), 80);
      } else {
        if (b == line.npos || line.substr(b + 1) != "SIP/2.0") return std::nullopt;
        m.method = line.substr(0, a);
        m.uri = line.substr(a + 1, b - a - 1);
      }
    } else if (!line.empty() && (line[0] == ' ' || line[0] == '\t')) {
      if (!m.headers.empty()) m.headers.back().second += " " + util::trim(line);
    } else if (const auto colon = line.find(':'); colon != line.npos) {
      m.headers.emplace_back(util::trim(line.substr(0, colon)), util::trim(line.substr(colon + 1)));
      if (m.headers.size() > 100) return std::nullopt;
    }
  }
  m.body = d.substr(head + 4);
  if (const auto size = m.header("content-length"); !size.empty()) {
    const auto n = std::strtoul(size.c_str(), nullptr, 10);
    if (n < m.body.size()) m.body.resize(n);
  }
  if (m.header("via").empty() || m.header("call-id").empty() || m.header("cseq").empty() || m.header("from").empty() || m.header("to").empty()) return std::nullopt;
  return m;
}

std::string SipMessage::write() const {
  std::string out = isRequest() ? method + " " + uri + " SIP/2.0\r\n" : "SIP/2.0 " + std::to_string(status) + " " + reason + "\r\n";
  for (const auto& [n, v] : headers) out += n + ": " + v + "\r\n";
  return out + "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

std::string SipMessage::header(std::string_view name) const {
  const auto want = fullName(std::string(name));
  for (const auto& [n, v] : headers)
    if (fullName(n) == want) return v;
  return {};
}

void SipMessage::set(const std::string& name, std::string value) {
  for (auto& [n, v] : headers)
    if (fullName(n) == fullName(name)) {
      v = std::move(value);
      return;
    }
  headers.emplace_back(name, std::move(value));
}

SipMessage SipMessage::answer(int code) const {
  static const std::map<int, const char*> reasons = {{100, "Trying"}, {200, "OK"}, {400, "Bad Request"}, {401, "Unauthorized"}, {403, "Forbidden"}, {404, "Not Found"}, {405, "Method Not Allowed"},
                                                     {480, "Temporarily Unavailable"}, {481, "Call/Transaction Does Not Exist"}, {486, "Busy Here"}, {487, "Request Terminated"}, {488, "Not Acceptable Here"}, {500, "Server Internal Error"}, {503, "Service Unavailable"}};
  SipMessage a;
  a.status = code;
  const auto it = reasons.find(code);
  a.reason = it == reasons.end() ? "Error" : it->second;
  for (const auto& [n, v] : headers) {
    const auto full = fullName(n);
    if (full == "via" || full == "from" || full == "call-id" || full == "cseq") a.headers.emplace_back(n, v);
    if (full == "to") a.headers.emplace_back(n, code == 100 || v.find(";tag=") != v.npos ? v : v + ";tag=" + crypto::hex(crypto::randomBytes(6)));
  }
  a.headers.emplace_back("User-Agent", kProgram);
  return a;
}

// ---------------------------------------------------------------- addresses

std::string sipUri(const std::string& h) {
  const auto a = h.find('<'), b = h.find('>', a == h.npos ? 0 : a);
  if (a != h.npos && b != h.npos) return h.substr(a + 1, b - a - 1);
  return util::trim(h.substr(0, h.find(';')));
}

std::string sipUser(const std::string& h) {
  const auto uri = sipUri(h);
  const auto colon = uri.find(':'), at = uri.find('@');
  if (colon == uri.npos) return {};
  return uri.substr(colon + 1, (at == uri.npos ? uri.find_first_of(":;?", colon + 1) : at) - colon - 1);
}

std::string sipParameter(const std::string& h, const std::string& name) {
  const auto after = h.find('>');
  const auto rest = util::toLower(after == h.npos ? h : h.substr(after)), text = after == h.npos ? h : h.substr(after);
  for (size_t at = 0; (at = rest.find(";", at)) != rest.npos;) {
    ++at;
    const auto start = rest.find_first_not_of(' ', at);
    if (start == rest.npos || rest.compare(start, name.size(), name)) continue;
    const auto next = start + name.size();
    if (next < rest.size() && rest[next] == '=') return util::trim(text.substr(next + 1, rest.find_first_of("; ,", next + 1) - next - 1));
  }
  return {};
}

// ---------------------------------------------------------------- SipDialog

static std::string withTag(const std::string& uri) { return "<" + uri + ">;tag=" + crypto::hex(crypto::randomBytes(6)); }

SipDialog::SipDialog(const std::string& localUri, const std::string& remoteUri, std::string to)
    : callId(crypto::hex(crypto::randomBytes(12))), local(withTag(localUri)), remote("<" + remoteUri + ">"), target(std::move(to)) {}

SipDialog SipDialog::of(const SipMessage& request, const SipMessage& ours) {
  SipDialog d;
  d.callId = request.header("call-id");
  d.local = ours.header("to");
  d.remote = request.header("from");
  d.target = sipUri(request.header("contact"));
  if (d.target.empty()) d.target = sipUri(d.remote);
  return d;
}

SipMessage SipDialog::request(const std::string& method) {
  SipMessage m;
  m.method = method;
  m.uri = target;
  m.headers = {{"From", local}, {"To", remote}, {"Call-ID", callId}, {"CSeq", std::to_string(method == "ACK" ? sequence : ++sequence) + " " + method}, {"Max-Forwards", "70"}, {"User-Agent", kProgram}};
  return m;
}

void SipDialog::learn(const SipMessage& answer) { remote = answer.header("to"); }

// ---------------------------------------------------------------- SipEndpoint

SipEndpoint::SipEndpoint(std::string bind, int port, Handler handler, std::function<std::string(const std::string&)> address)
    : bind_(std::move(bind)), port_(port), handler_(std::move(handler)), address_(std::move(address)) {}

SipEndpoint::~SipEndpoint() { stop(); }

bool SipEndpoint::start() {
  if (!udp_.bind(bind_, port_) || !tcp_.start(bind_, port_, [this](const auto& s) { serve(s); }, "sip", 1000)) {
    udp_.close();
    return false;
  }
  listener_ = std::thread([this] { listen(); });
  worker_ = std::thread([this] { handle(); });
  return true;
}

void SipEndpoint::stop() {
  {
    std::lock_guard lock(mu_);
    if (stop_) return;
    stop_ = true;
    for (auto& [branch, p] : pending_)
      if (!std::exchange(p->done, true)) p->answer.set_value(std::nullopt);
    pending_.clear();
  }
  cv_.notify_all();
  tcp_.stop();
  if (listener_.joinable()) listener_.join();
  if (worker_.joinable()) worker_.join();
  udp_.close();
}

std::string SipEndpoint::contact(const std::string& user, const std::string& remote) const { return "<sip:" + user + "@" + address_(remote) + ":" + std::to_string(port_) + ">"; }

bool SipEndpoint::send(const std::string& text, const SipPeer& to) {
  if (!to.tcp) return udp_.sendTo(to.ip, to.port, text.data(), text.size());
  const auto s = to.connection.lock();
  return s && s->sendAll(text.data(), text.size());
}

bool SipEndpoint::connect(SipPeer& to, int timeoutMs) {
  auto s = std::make_shared<vss::net::TcpSocket>();
  if (!s->connect(to.ip, to.port, timeoutMs)) return false;
  to.connection = s;
  to.tcp = true;
  return tcp_.adopt(std::move(s));
}

void SipEndpoint::listen() {
  util::setThreadName("sip");
  std::vector<char> buf(65536);
  int64_t ticked = 0;
  while (!stop_) {
    SipPeer from;
    const int n = udp_.recvFrom(buf.data(), buf.size(), &from.ip, &from.port, 50);
    if (n > 20) received({buf.data(), static_cast<size_t>(n)}, from);  // less keeps the way through a router open
    if (n < 0) std::this_thread::sleep_for(std::chrono::milliseconds(20));
    if (const int64_t now = util::steadyMs(); now - ticked >= 50) {
      ticked = now;
      tick();
    }
  }
}

void SipEndpoint::serve(const std::shared_ptr<vss::net::TcpSocket>& s) {
  SipPeer from{s->peerIp(), s->peerPort(), true, s};
  std::string buffer;
  std::vector<char> buf(16384);
  s->setRecvTimeout(30000);
  s->setSendTimeout(5000);
  int64_t heard = util::steadyMs();
  while (!stop_) {
    const int n = s->recvSome(buf.data(), buf.size());
    if (n == -2) {
      if (util::steadyMs() - heard > 600000) return;
      continue;
    }
    if (n <= 0) return;
    heard = util::steadyMs();
    buffer.append(buf.data(), static_cast<size_t>(n));
    while (true) {
      buffer.erase(0, std::min(buffer.find_first_not_of("\r\n"), buffer.size()));  // empty lines keep the connection open
      const auto head = buffer.find("\r\n\r\n");
      if (head == buffer.npos) break;
      size_t size = 0;
      const auto low = util::toLower(buffer.substr(0, head));
      for (const char* name : {"\r\ncontent-length:", "\r\nl:"})
        if (const auto at = low.find(name); at != low.npos) size = std::strtoul(low.c_str() + at + std::char_traits<char>::length(name), nullptr, 10);
      if (size > kLargest) return;
      if (buffer.size() < head + 4 + size) break;
      received(std::string_view(buffer).substr(0, head + 4 + size), from);
      buffer.erase(0, head + 4 + size);
    }
    if (buffer.size() > kLargest + 32768) return;
  }
}

static std::string transaction(const SipMessage& m) {
  const auto cseq = m.header("cseq");
  return sipParameter(m.header("via"), "branch") + "|" + m.header("call-id") + "|" + cseq;
}

void SipEndpoint::received(std::string_view text, const SipPeer& from) {
  auto m = SipMessage::parse(text);
  if (!m) {
    LOGD("sip", "{}:{}: not SIP", from.ip, from.port);
    return;
  }
  LOGT("sip", "from {}:{}\n{}", from.ip, from.port, text);
  if (!m->isRequest()) return answered(*m, from);
  // Answers go back the way the request came, whatever address the sender believes to have.
  if (auto via = m->header("via"); !via.empty()) {
    const auto others = via.substr(std::min(via.find(','), via.size()));  // of those who passed it on
    via.resize(via.size() - others.size());
    const auto low = util::toLower(via);
    for (const std::string empty : {";rport=;", ";rport;", ";rport"}) {
      const auto at = low.find(empty);
      if (at == low.npos || (empty == ";rport" && at + empty.size() != low.size())) continue;
      via.replace(at, 6 + (empty == ";rport=;"), ";rport=" + std::to_string(from.port));
      break;
    }
    if (low.find(";received=") == low.npos) via += ";received=" + from.ip;
    m->set("Via", via + others);
  }
  const auto key = transaction(*m);
  std::string again;
  bool fresh = true;
  {
    std::lock_guard lock(mu_);
    if (m->method == "ACK") {
      repeats_.erase(m->header("call-id"));
    } else if (const auto it = answered_.find(key); it != answered_.end()) {
      fresh = false;
      again = it->second;
    } else {
      if (queue_.size() > 1000) return;  // more than can be handled
      answered_[key];
      answeredOrder_.emplace_back(util::steadyMs() + kKeptMs, key);
      if (answeredOrder_.size() > 20000) {
        answered_.erase(answeredOrder_.front().second);
        answeredOrder_.pop_front();
      }
    }
    if (fresh) queue_.emplace_back(*m, from);
  }
  if (!fresh) {
    if (!again.empty()) send(again, from);
    return;
  }
  if (m->method == "INVITE") send(m->answer(100).write(), from);
  cv_.notify_all();
}

void SipEndpoint::handle() {
  util::setThreadName("sip-work");
  while (true) {
    std::pair<SipMessage, SipPeer> next;
    {
      std::unique_lock lock(mu_);
      cv_.wait(lock, [&] { return stop_ || !queue_.empty(); });
      if (stop_) return;
      next = std::move(queue_.front());
      queue_.pop_front();
    }
    std::optional<SipMessage> a;
    try {
      a = handler_(next.first, next.second);
    } catch (const std::exception& e) {
      LOGW("sip", "{} from {}: {}", next.first.method, next.second.ip, e.what());
      a = next.first.answer(500);
    }
    if (a && next.first.method != "ACK") respond(next.first, std::move(*a), next.second);
  }
}

void SipEndpoint::respond(const SipMessage& request, SipMessage a, const SipPeer& to) {
  const auto text = a.write();
  {
    std::lock_guard lock(mu_);
    if (const auto it = answered_.find(transaction(request)); it != answered_.end()) it->second = text;
    if (request.method == "INVITE" && a.status < 300 && !to.tcp) repeats_[request.header("call-id")] = {text, to, util::steadyMs() + 500, util::steadyMs() + 10000, 500};
  }
  LOGT("sip", "to {}:{}\n{}", to.ip, to.port, text);
  send(text, to);
}

std::optional<SipMessage> SipEndpoint::request(SipMessage m, const SipPeer& to, int timeoutMs, const std::atomic<bool>* cancel) {
  const auto branch = "z9hG4bK" + crypto::hex(crypto::randomBytes(10));
  const auto via = std::string("SIP/2.0/") + (to.tcp ? "TCP " : "UDP ") + address_(to.ip) + ":" + std::to_string(port_) + ";rport;branch=" + branch;
  m.headers.insert(m.headers.begin(), {"Via", via});
  const auto text = m.write();
  auto p = std::make_shared<Pending>();
  auto answer = p->answer.get_future();
  {
    std::lock_guard lock(mu_);
    if (stop_) return std::nullopt;
    pending_[branch] = p;
  }
  LOGT("sip", "to {}:{}\n{}", to.ip, to.port, text);
  const int64_t begun = util::steadyMs();
  int64_t again = begun + 500, wait = 500;
  bool sent = send(text, to);
  while (sent) {
    const int64_t now = util::steadyMs(), hurry = hurryMs_;
    const int64_t end = hurry ? std::min(begun + timeoutMs, std::max(begun, hurry) + 700) : begun + timeoutMs;
    if (now >= end || (cancel && *cancel) || answer.wait_for(std::chrono::milliseconds(std::min<int64_t>(end - now, 100))) == std::future_status::ready) break;
    if (to.tcp || now < again || (m.method == "INVITE" && p->trying)) continue;
    sent = send(text, to);
    wait = m.method == "INVITE" ? wait * 2 : std::min<int64_t>(wait * 2, 4000);
    again = now + wait;
  }
  {
    std::lock_guard lock(mu_);
    pending_.erase(branch);
    if (!std::exchange(p->done, true)) p->answer.set_value(std::nullopt);
  }
  auto a = answer.get();
  const auto same = [&](const char* method) {  // belongs to the same transaction
    SipMessage x = m;
    x.method = method;
    x.set("CSeq", m.header("cseq").substr(0, m.header("cseq").find(' ')) + " " + method);
    x.body.clear();
    std::erase_if(x.headers, [](auto& h) { return h.first == "Content-Type" || h.first == "Subject" || h.first == "Contact"; });
    return x;
  };
  if (m.method == "INVITE") {
    if (!a && p->trying) send(same("CANCEL").write(), to);
    if (a && a->status >= 300) {
      auto ack = same("ACK");
      ack.set("To", a->header("to"));
      send(ack.write(), to);
    }
  }
  return a;
}

void SipEndpoint::acknowledge(SipDialog& d, const SipPeer& to) {
  auto m = d.request("ACK");
  const auto via = std::string("SIP/2.0/") + (to.tcp ? "TCP " : "UDP ") + address_(to.ip) + ":" + std::to_string(port_) + ";rport;branch=z9hG4bK" + crypto::hex(crypto::randomBytes(10));
  m.headers.insert(m.headers.begin(), {"Via", via});
  const auto text = m.write();
  {
    std::lock_guard lock(mu_);
    confirmed_[d.callId] = {util::steadyMs() + kKeptMs, text};
  }
  send(text, to);
}

void SipEndpoint::answered(const SipMessage& m, const SipPeer& from) {
  const auto branch = sipParameter(m.header("via"), "branch");
  std::string ack;
  {
    std::lock_guard lock(mu_);
    const auto it = pending_.find(branch);
    if (it != pending_.end()) {
      if (m.status < 200) {
        it->second->trying = true;
        return;
      }
      if (!std::exchange(it->second->done, true)) it->second->answer.set_value(m);
      return;
    }
    // Our confirmation of the call was lost.
    if (const auto c = confirmed_.find(m.header("call-id")); c != confirmed_.end() && m.status < 300 && m.header("cseq").find("INVITE") != std::string::npos) ack = c->second.second;
  }
  if (!ack.empty()) {
    send(ack, from);
  } else if (m.status >= 200 && m.status < 300 && m.header("cseq").find("INVITE") != std::string::npos) {
    // Accepted after we had given up: confirm and end it, or the camera sends to nobody.
    SipDialog d;
    d.callId = m.header("call-id");
    d.local = m.header("from");
    d.remote = m.header("to");
    d.target = sipUri(d.remote);
    d.sequence = std::atoi(m.header("cseq").c_str());
    acknowledge(d, from);
    auto bye = d.request("BYE");
    bye.headers.insert(bye.headers.begin(), {"Via", m.header("via").substr(0, m.header("via").find(";branch=")) + ";branch=z9hG4bK" + crypto::hex(crypto::randomBytes(10))});
    send(bye.write(), from);
  }
}

void SipEndpoint::tick() {
  const int64_t now = util::steadyMs();
  std::vector<std::pair<std::string, SipPeer>> due;
  {
    std::lock_guard lock(mu_);
    for (auto it = repeats_.begin(); it != repeats_.end();) {
      if (now >= it->second.endMs) {
        it = repeats_.erase(it);
        continue;
      }
      if (now >= it->second.nextMs) {
        due.emplace_back(it->second.text, it->second.to);
        it->second.waitMs = std::min(it->second.waitMs * 2, 4000);
        it->second.nextMs = now + it->second.waitMs;
      }
      ++it;
    }
    for (; !answeredOrder_.empty() && now > answeredOrder_.front().first; answeredOrder_.pop_front()) answered_.erase(answeredOrder_.front().second);
    std::erase_if(confirmed_, [&](auto& a) { return now > a.second.first; });
  }
  for (const auto& [text, to] : due) send(text, to);
}

}  // namespace relay::gb
