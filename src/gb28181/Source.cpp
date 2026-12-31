#include "gb28181/Source.h"

#include <algorithm>

namespace relay::gb {

using namespace vss::media;
using onvif::bad;

static constexpr int64_t kSilenceMs = 10000;

Source::Source(std::shared_ptr<Service> service, vss::hub::StreamHub& hub, const std::string& stream, const std::string& camera, Address address)
    : service_(std::move(service)), hub_(hub), stream_(stream), camera_(camera), address_(std::move(address)) {}

void Source::start() {
  thread_ = std::thread([this] { run(); });
}

void Source::stop() {
  stop_ = true;
  if (thread_.joinable()) thread_.join();
}

json Source::status() const {
  std::lock_guard lock(mu_);
  return {{"state", running_ ? "running" : "retrying"}, {"error", error_}, {"lost", lost_}};
}

void Source::run() {
  util::setThreadName("gb-source");
  while (!stop_) {
    int pause = 500;
    std::string error;
    const auto core = service_->core();
    if (!core) {
      error = "GB/T 28181 is switched off in the settings";
    } else if (const auto d = core->registrar.device(address_.device); !d || !d->online) {
      error = d ? "The device is not reachable" : "Waits for the camera to register";
    } else {
      pause = 4000;
      try {
        session(*core);
        if (stop_) return;
        if (core->stopped()) pause = 500;
        error = core->stopped() ? "GB/T 28181 starts again" : "The camera has ended the call";
      } catch (const std::invalid_argument& e) {
        error = e.what();
      }
    }
    {
      std::lock_guard lock(mu_);
      if (error != error_ && !stop_) LOGW("gb28181", "[{}] {}", camera_, error);
      error_ = error;
      running_ = false;
    }
    for (int t = 0; t < pause && !stop_; t += 100) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
}

static bool isAddress(const std::string& s) { return !s.empty() && s.find_first_not_of("0123456789.") == s.npos; }
static uint32_t number(const std::string& ssrc) { return static_cast<uint32_t>(std::strtoul(ssrc.c_str(), nullptr, 10)); }

void Source::session(Core& core) {
  auto& registrar = core.registrar;
  const auto device = registrar.device(address_.device);
  if (!device) return;
  MediaPort media(core.ports, core.bind);
  if (!media.open(address_.way)) bad("No free port for the video");
  const auto own = core.sip.address(device->peer.ip), ssrc = registrar.newSsrc();
  std::string sdp = "v=0\r\no=" + registrar.id() + " 0 0 IN IP4 " + own + "\r\ns=Play\r\nc=IN IP4 " + own + "\r\nt=0 0\r\nm=video " + std::to_string(media.port()) +
                    (address_.way == Way::Udp ? " RTP/AVP" : " TCP/RTP/AVP") + " 96 97 98 99\r\na=recvonly\r\na=rtpmap:96 PS/90000\r\na=rtpmap:97 MPEG4/90000\r\na=rtpmap:98 H264/90000\r\na=rtpmap:99 H265/90000\r\n";
  if (address_.way != Way::Udp) sdp += std::string("a=setup:") + (address_.way == Way::Listen ? "passive" : "active") + "\r\na=connection:new\r\n";
  // Manufacturers have names of their own for this. What a camera does not know, it ignores.
  if (address_.stream) sdp += "a=streamnumber:1\r\na=streamprofile:1\r\na=stream:1\r\n";
  sdp += "y=" + ssrc + "\r\n";

  SipMessage answer;
  const auto call = registrar.invite(address_.device, address_.channel, sdp, ssrc, &answer, &stop_);
  const std::shared_ptr<void> goodbye(nullptr, [&](void*) { registrar.hangUp(*call); });
  auto remote = Session::parse(answer.body, false);
  // Simple cameras only say yes. Then they send what they were asked for.
  if (!remote && util::trim(answer.body).empty() && address_.way != Way::Connect) remote = Session{};
  if (!remote) bad("The camera does not say what it sends");
  // Behind a router a camera only knows its inner address.
  std::vector<std::string> from = {device->peer.ip};
  if (isAddress(remote->address) && remote->address != device->peer.ip) from.push_back(remote->address);
  media.remote(from, remote->port);

  vss::ingest::SourceConfig c;
  c.stream = stream_;
  c.takeover = true;
  c.protocol = "gb28181";
  c.remote = device->peer.ip;
  c.id = camera_;
  c.reconnect = false;
  c.realtime = 0;
  c.options["analyzeduration"] = 1500000;
  std::shared_ptr<ByteQueue> bytes;
  std::shared_ptr<PacketQueue> packets;
  if (remote->codec == "PS" || remote->codec == "MP2P") {
    bytes = std::make_shared<ByteQueue>();
    c.format = "mpeg";
  } else {  // some send the video as it is
    packets = c.datagrams = std::make_shared<PacketQueue>();
    c.sdp = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=GB28181\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=video 0 RTP/AVP " + std::to_string(remote->payload) + "\r\na=rtpmap:" + std::to_string(remote->payload) + " " + remote->codec + "/90000\r\n";
  }
  vss::ingest::FFmpegSource source(hub_, c, bytes);
  auto collector = bytes ? std::make_shared<PackCollector>(bytes) : nullptr;
  media.receive([collector, packets](const uint8_t* d, size_t n, bool lost) {
    if (collector) collector->packet(d, n, lost);
    else packets->push(d, n);
  });
  LOGI("gb28181", "[{}] {} sends {} over {}, SSRC {}", camera_, address_.channel, remote->codec, address_.way == Way::Udp ? "UDP" : "TCP", number(ssrc));

  const int64_t begun = util::steadyMs();
  bool started = false;
  while (!stop_ && !core.stopped() && !call->ended) {
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    const int64_t heard = media.heardMs(), now = util::steadyMs();
    if (heard && !started) {  // FFmpeg waits for the first pack
      started = source.start();
      if (!started) bad("The stream is in use");
    }
    std::lock_guard lock(mu_);
    lost_ = media.lost();
    if (started && source.state() == vss::ingest::FFmpegSource::State::Running) running_ = true, error_.clear();
    if (now - (heard ? heard : begun) > kSilenceMs + (heard ? 0 : 5000)) {
      if (bytes) bytes->close();
      bad(heard ? "The video of the camera has stopped" : "The camera has accepted the call but sends no video. Is the way to the video ports open?");
    }
    if (started && (source.state() == vss::ingest::FFmpegSource::State::Stopped || source.state() == vss::ingest::FFmpegSource::State::Failed)) {
      if (bytes) bytes->close();
      const auto why = source.lastError();
      bad(why.empty() ? "The video cannot be read" : "The video cannot be read: " + why);
    }
  }
  if (bytes) bytes->close();
  if (packets) packets->close();
}

// ---------------------------------------------------------------- Control

namespace {

// Sound to a camera, over the call that it has made for it.
class Speaker : public VoiceOutput {
 public:
  Speaker(std::shared_ptr<Core> core, std::shared_ptr<Call> call, std::unique_ptr<MediaPort> media, uint32_t ssrc) : core_(std::move(core)), call_(std::move(call)), media_(std::move(media)), ssrc_(ssrc) {}
  ~Speaker() override {
    stop_ = true;
    core_->registrar.hangUp(*call_);
  }
  Format format() const override { return {}; }  // G.711 A-law
  bool start(const StreamInfo&, std::string* err) override {
    if (media_->connect(stop_, 5000)) return true;
    *err = "the camera does not fetch the sound";
    return false;
  }
  bool write(const Packet& p) override {
    if (call_->ended || core_->stopped()) return false;
    const auto n = static_cast<size_t>(p.size());
    const auto packet = rtp(8, first_, sequence_++, time_, ssrc_, reinterpret_cast<const char*>(p.av()->data), n);
    time_ += static_cast<uint32_t>(n);
    first_ = false;
    return media_->send(reinterpret_cast<const uint8_t*>(packet.data()), packet.size());
  }

 private:
  const std::shared_ptr<Core> core_;
  const std::shared_ptr<Call> call_;
  const std::unique_ptr<MediaPort> media_;
  const uint32_t ssrc_;
  uint16_t sequence_ = 0;
  uint32_t time_ = 0;
  bool first_ = true;
  std::atomic<bool> stop_{false};
};

}  // namespace

Control::Control(std::shared_ptr<Service> service, Address address, bool events, bool talk) : service_(std::move(service)), address_(std::move(address)), events_(events), talk_(talk) {}

std::shared_ptr<Core> Control::core() const {
  auto c = service_->core();
  if (!c) bad("GB/T 28181 is switched off in the settings");
  return c;
}

void Control::start() {
  PlainControl::start();
  look_ = std::thread([this] { look(); });
}

void Control::stop() {
  PlainControl::stop();
  if (look_.joinable()) look_.join();
}

void Control::look() {
  util::setThreadName("control");
  std::shared_ptr<Core> heard;
  int listener = 0;
  int64_t since = 0;
  while (!stop_) {
    const auto c = service_->core();
    if (heard && heard != c) heard->registrar.unlisten(listener), heard.reset();
    if (c && !heard && events_) {
      listener = c->registrar.listen(address_.device, address_.channel, [this](const CameraEvent& e) { report(e); });
      heard = c;
    }
    const auto d = c ? c->registrar.device(address_.device) : std::nullopt;
    const bool online = d && d->online;
    if (!online && since) {
      since = 0;
      set("ptz", nullptr);
      set("talk", false);
      set("events", false);
      set("state", "connecting");
    } else if (online && since != d->sinceMs && !d->channels.empty()) {
      since = d->sinceMs;
      const auto ch = std::find_if(d->channels.begin(), d->channels.end(), [&](auto& x) { return x.id == address_.channel; });
      set("talk", talk_);
      set("events", events_);
      set("state", "ready");
      if (ch == d->channels.end() || ch->movable()) loadPresets(*c);
    }
    for (int i = 0; i < 5 && !stop_; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  if (heard) heard->registrar.unlisten(listener);
}

void Control::loadPresets(Core& c) {
  std::map<int, std::string> names;
  try {
    for (const auto& [n, name] : c.registrar.presets(address_.device, address_.channel)) names[n] = name;
  } catch (const std::invalid_argument&) {  // not every camera knows this question
  }
  json list = json::array();
  for (const auto& [n, name] : names) list.push_back({{"token", std::to_string(n)}, {"name", name.empty() ? "Position " + std::to_string(n) : name}});
  {
    std::lock_guard lock(mu_);
    names_ = std::move(names);
  }
  set("ptz", {{"pan_tilt", true}, {"zoom", true}, {"home", false}, {"save", true}, {"presets", list}});
}

void Control::drive(double x, double y, double zoom) { core()->registrar.control(address_.device, address_.channel, element("PTZCmd", moveCode(x, y, zoom))); }

void Control::position(const std::string& action, const std::string& preset, const std::string&) {
  int n = std::atoi(preset.c_str());
  if (action == "save" && !n) {  // the first free number. The camera gives it a name
    std::lock_guard lock(mu_);
    for (n = 1; names_.count(n); ++n) {
    }
  }
  if (n < 1 || n > 255) bad("Choose a position");
  const auto c = core();
  c->registrar.control(address_.device, address_.channel, element("PTZCmd", presetCode(action, n)));
  if (action != "goto") loadPresets(*c);
}

std::unique_ptr<VoiceOutput> Control::voice(std::string* err) {
  if (!talk_) return PlainControl::voice(err);
  try {
    auto c = core();
    const auto [invite, from] = c->registrar.broadcast(address_.device, address_.channel);
    const auto remote = Session::parse(invite.body, true);
    const auto refuse = [&, &invite = invite, &from = from](const std::string& why) {
      c->sip.respond(invite, invite.answer(488), from);
      bad(why);
    };
    if (!remote || remote->codec != "PCMA") refuse("the camera wants its sound in a format that is not supported");
    const auto way = !remote->tcp() ? Way::Udp : remote->setup == "active" ? Way::Listen : Way::Connect;
    auto media = std::make_unique<MediaPort>(c->ports, c->bind);
    if (!media->open(way)) refuse("no free port for the sound");
    using vss::net::HostScope;
    const bool behindRouter = !isAddress(remote->address) || (vss::net::hostScope(remote->address) == HostScope::Private && vss::net::hostScope(from.ip) == HostScope::Public);
    media->remote({behindRouter ? from.ip : remote->address, from.ip}, remote->port);
    const auto own = c->sip.address(from.ip), ssrc = remote->ssrc.empty() ? c->registrar.newSsrc() : remote->ssrc;
    std::string sdp = "v=0\r\no=" + c->registrar.id() + " 0 0 IN IP4 " + own + "\r\ns=Play\r\nc=IN IP4 " + own + "\r\nt=0 0\r\nm=audio " + std::to_string(media->port()) + (way == Way::Udp ? " RTP/AVP" : " TCP/RTP/AVP") +
                      " 8\r\na=sendonly\r\na=rtpmap:8 PCMA/8000\r\n";
    if (way != Way::Udp) sdp += std::string("a=setup:") + (way == Way::Listen ? "passive" : "active") + "\r\na=connection:new\r\n";
    sdp += "y=" + ssrc + "\r\nf=v/////a/1/8/1\r\n";
    auto call = c->registrar.accept(invite, from, sdp, address_.device);
    return std::make_unique<Speaker>(c, std::move(call), std::move(media), number(ssrc));
  } catch (const std::invalid_argument& e) {
    *err = e.what();
    return nullptr;
  }
}

}  // namespace relay::gb
