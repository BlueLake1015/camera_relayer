#include "onvif/Services.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <set>
#include <thread>

#include "onvif/Announcer.h"
#include "relay/Dash.h"
#include "relay/Relay.h"

namespace relay::onvif {
namespace {

using std::format;
using vss::media::StreamInfo;

[[noreturn]] void wrong(const char* detail, const std::string& text) { throw Fault{true, "InvalidArgVal", detail, text}; }
[[noreturn]] void impossible(const char* code, const std::string& text) { throw Fault{false, code, "", text}; }

// ---------------------------------------------------------------- addresses

std::string hostOnly(const std::string& host) {
  const auto colon = host.rfind(':');
  return colon == host.npos || host.find(']', colon) != host.npos ? host : host.substr(0, colon);
}

std::string base(const Call& c) { return (c.request.tls ? "https://" : "http://") + c.request.host + "/onvif/" + (c.only.empty() ? "" : "camera/" + c.only + "/"); }
std::string address(const Call& c, const std::string& service) { return base(c) + service + "_service"; }

int port(const Call& c, const char* name) { return c.relay.settings().server().ports.at(name); }

// HTTP address below `path` for a camera: encrypted if the camera is, or if the client is here that way.
std::string webAddress(const Call& c, const Camera& cam, const std::string& path) {
  if (c.request.tls || !cam.encrypt) return (c.request.tls ? "https://" : "http://") + c.request.host + path;
  const int https = port(c, "https");
  if (!https) impossible("Action", "This camera is encrypted, but HTTPS is switched off on this relay");
  return "https://" + hostOnly(c.request.host) + ":" + std::to_string(https) + path;
}

std::string streamAddress(const Call& c, const Camera& cam, const std::string& protocol) {
  const auto p = util::toLower(protocol);
  if (p.find("multicast") != p.npos) wrong("InvalidMulticastSettings", "This device has no multicast");
  static const std::set<std::string> known = {"", "udp", "tcp", "rtsp", "http", "rtspunicast", "rtspsunicast", "rtspoverhttp"};
  if (!known.count(p)) wrong("InvalidStreamSetup", "Unknown protocol " + protocol);
  const char* name = cam.encrypt ? "rtsps" : "rtsp";
  const int number = port(c, name);
  if (!number) impossible("Action", std::string(cam.encrypt ? "This camera is encrypted, but RTSPS" : "RTSP") + " is switched off on this relay");
  if (p == "http" || p == "rtspoverhttp") return webAddress(c, cam, "/live/" + cam.id);
  return std::string(name) + "://" + hostOnly(c.request.host) + ":" + std::to_string(number) + "/live/" + cam.id;
}

// ---------------------------------------------------------------- cameras

std::vector<Camera> cameras(const Call& c) {
  std::vector<Camera> out;
  for (auto& cam : c.relay.settings().cameras())
    if (cam.enabled && cam.outputs.at("rtsp") && (c.only.empty() || cam.id == c.only) && c.token.allows(cam.id, util::nowMs())) out.push_back(std::move(cam));
  return out;
}

Camera camera(const Call& c, const std::string& token, const char* detail = "NoProfile") {
  for (auto& cam : cameras(c))
    if (cam.id == token) return cam;
  wrong(detail, "There is nothing with the token " + token);
}
Camera cameraIn(const Call& c, const char* name, const char* detail = "NoProfile") { return camera(c, c.in.path({name}), detail); }

// The configurations that are asked for: one, those of a profile, or all
std::vector<Camera> chosen(const Call& c) {
  for (const auto& [name, detail] : {std::pair{"ConfigurationToken", "NoConfig"}, {"ProfileToken", "NoProfile"}})
    if (const auto t = c.in.path({name}); !t.empty()) return {camera(c, t, detail)};
  return cameras(c);
}

struct Facts {
  std::string codec = "H264", profile = "Main";
  int width = 1920, height = 1080, fps = 25, kbps = 4096;
  std::string audio;  // MIME name as in Media2, "" for none
  int rate = 8000, channels = 1, audioKbps = 64;
};

// What comes out of the relay. If a camera has not sent anything yet, the usual.
Facts factsOf(const Call& c, const Camera& cam) {
  Facts f;
  const auto stream = c.relay.output(cam.id);
  const auto info = stream ? stream->info() : nullptr;
  if (!info) return f;
  const auto now = stream->toJson();
  if (const int v = info->firstVideo(); v >= 0) {
    const auto& t = info->tracks[static_cast<size_t>(v)];
    const bool hevc = t.par->codec_id == AV_CODEC_ID_HEVC;
    const int p = t.par->profile & 0xFF;
    f.codec = hevc ? "H265" : "H264";
    f.profile = hevc ? (p == 2 ? "Main10" : "Main") : p == 66 ? "Baseline" : p == 77 ? "Main" : p == 88 ? "Extended" : "High";
    if (t.par->width > 0) f.width = t.par->width, f.height = t.par->height;
    // The rate that the stream declares does not waver, but some cameras declare nonsense.
    const double measured = now.value("fps", 0.0), declared = t.frameRate.num > 0 && t.frameRate.den > 0 ? av_q2d(t.frameRate) : 0;
    const double fps = declared >= 1 && declared <= 240 && (measured < 1 || std::abs(declared - measured) < declared / 4) ? declared : measured;
    if (fps >= 1) f.fps = std::clamp(static_cast<int>(std::lround(fps)), 1, 240);
    if (const int k = now.value("bitrate_kbps", 0); k > 0) f.kbps = (k / 512 + 1) * 512;  // round, so that it does not change all the time
  }
  if (const int a = info->firstAudio(); a >= 0) {
    const auto& p = *info->tracks[static_cast<size_t>(a)].par;
    f.audio = p.codec_id == AV_CODEC_ID_AAC ? "MP4A-LATM" : p.codec_id == AV_CODEC_ID_PCM_ALAW ? "PCMA" : p.codec_id == AV_CODEC_ID_PCM_MULAW ? "PCMU" : p.codec_id == AV_CODEC_ID_ADPCM_G726 ? "G726" : p.codec_id == AV_CODEC_ID_OPUS ? "OPUS" : "";
    f.rate = p.sample_rate, f.channels = std::max(1, p.ch_layout.nb_channels);
    if (p.bit_rate > 0) f.audioKbps = static_cast<int>(p.bit_rate / 1000);
  }
  return f;
}
// The older media service only knows these.
std::string oldAudio(const Facts& f) { return f.audio == "MP4A-LATM" ? "AAC" : f.audio == "PCMA" || f.audio == "PCMU" ? "G711" : f.audio == "G726" ? "G726" : ""; }

json status(const Call& c, const Camera& cam) {
  const auto control = c.relay.control(cam.id);
  return control ? control->status() : json{{"ptz", nullptr}, {"talk", false}, {"events", false}};
}
// Only what the token allows is shown: a program would offer the controls otherwise.
json ptzOf(const Call& c, const Camera& cam) { return c.token.control ? status(c, cam).value("ptz", json()) : json(); }
bool speaks(const Call& c, const Camera& cam) { return c.token.control && status(c, cam).value("talk", false); }

// ---------------------------------------------------------------- pieces that several operations have

std::string entity(const Camera& cam) { return textElement("tt:Name", cam.name.substr(0, 64)) + "<tt:UseCount>1</tt:UseCount>"; }
std::string token(const Camera& cam) { return " token=\"" + cam.id + "\""; }
std::string open(const std::string& name, const Camera& cam, const std::string& more = "") { return "<" + name + token(cam) + more + ">"; }
std::string close(const std::string& name) { return "</" + name + ">"; }
std::string size(const char* name, int w, int h) { return format("<tt:{}><tt:Width>{}</tt:Width><tt:Height>{}</tt:Height></tt:{}>", name, w, h, name); }
std::string range(const std::string& name, const std::string& min, const std::string& max) { return element(name, element("tt:Min", min) + element("tt:Max", max)); }
std::string range(const std::string& name, int min, int max) { return range(name, std::to_string(min), std::to_string(max)); }
constexpr const char* kNoMulticast = "<tt:Multicast><tt:Address><tt:Type>IPv4</tt:Type><tt:IPv4Address>0.0.0.0</tt:IPv4Address></tt:Address><tt:Port>0</tt:Port><tt:TTL>0</tt:TTL><tt:AutoStart>false</tt:AutoStart></tt:Multicast>";

std::string videoSourceConfiguration(const std::string& name, const Camera& cam, const Facts& f) {
  return open(name, cam) + entity(cam) + textElement("tt:SourceToken", cam.id) + format("<tt:Bounds x=\"0\" y=\"0\" width=\"{}\" height=\"{}\"/>", f.width, f.height) + close(name);
}
std::string videoEncoder(const std::string& name, const Camera& cam, const Facts& f, bool second) {
  if (second)
    return open(name, cam, format(" GovLength=\"{}\" Profile=\"{}\" Signed=\"{}\"", f.fps, f.profile, cam.sign == "relay")) + entity(cam) + textElement("tt:Encoding", f.codec) + size("Resolution", f.width, f.height) +
           format("<tt:RateControl ConstantBitRate=\"false\"><tt:FrameRateLimit>{}</tt:FrameRateLimit><tt:BitrateLimit>{}</tt:BitrateLimit></tt:RateControl><tt:Quality>5</tt:Quality>", f.fps, f.kbps) + close(name);
  if (f.codec != "H264") return "";  // the older service has no name for it
  return open(name, cam) + entity(cam) + "<tt:Encoding>H264</tt:Encoding>" + size("Resolution", f.width, f.height) +
         format("<tt:Quality>5</tt:Quality><tt:RateControl><tt:FrameRateLimit>{}</tt:FrameRateLimit><tt:EncodingInterval>1</tt:EncodingInterval><tt:BitrateLimit>{}</tt:BitrateLimit></tt:RateControl>"
                "<tt:H264><tt:GovLength>{}</tt:GovLength><tt:H264Profile>{}</tt:H264Profile></tt:H264>{}<tt:SessionTimeout>PT60S</tt:SessionTimeout>", f.fps, f.kbps, f.fps, f.profile, kNoMulticast) + close(name);
}
std::string audioSourceConfiguration(const std::string& name, const Camera& cam) { return open(name, cam) + entity(cam) + textElement("tt:SourceToken", cam.id) + close(name); }
std::string audioEncoder(const std::string& name, const Camera& cam, const Facts& f, bool second) {
  const auto codec = second ? f.audio : oldAudio(f);
  if (codec.empty()) return "";
  const auto rate = std::to_string(std::max(1, f.rate / 1000)), bits = std::to_string(f.audioKbps);
  return open(name, cam) + entity(cam) + textElement("tt:Encoding", codec) +
         (second ? element("tt:Bitrate", bits) + element("tt:SampleRate", rate) : element("tt:Bitrate", bits) + element("tt:SampleRate", rate) + kNoMulticast + "<tt:SessionTimeout>PT60S</tt:SessionTimeout>") + close(name);
}
constexpr const char* kPanTiltSpace = "http://www.onvif.org/ver10/tptz/PanTiltSpaces/VelocityGenericSpace";
constexpr const char* kZoomSpace = "http://www.onvif.org/ver10/tptz/ZoomSpaces/VelocityGenericSpace";
constexpr int kMoveSeconds = 10;  // if a program does not say how long
std::string ptzConfiguration(const std::string& name, const Camera& cam, const json& can) {
  return open(name, cam) + entity(cam) + textElement("tt:NodeToken", cam.id) + (can.value("pan_tilt", false) ? element("tt:DefaultContinuousPanTiltVelocitySpace", kPanTiltSpace) : "") +
         (can.value("zoom", false) ? element("tt:DefaultContinuousZoomVelocitySpace", kZoomSpace) : "") + format("<tt:DefaultPTZTimeout>PT{}S</tt:DefaultPTZTimeout>", kMoveSeconds) + close(name);
}
std::string ptzSpaces(const std::string& name, const json& can) {
  std::string out;
  if (can.value("pan_tilt", false)) out += element("tt:ContinuousPanTiltVelocitySpace", element("tt:URI", kPanTiltSpace) + range("tt:XRange", -1, 1) + range("tt:YRange", -1, 1));
  if (can.value("zoom", false)) out += element("tt:ContinuousZoomVelocitySpace", element("tt:URI", kZoomSpace) + range("tt:XRange", -1, 1));
  return element(name, out);
}
std::string audioOutputConfiguration(const std::string& name, const Camera& cam) { return open(name, cam) + entity(cam) + textElement("tt:OutputToken", cam.id) + "<tt:SendPrimacy>www.onvif.org/ver20/HalfDuplex/Server</tt:SendPrimacy><tt:OutputLevel>50</tt:OutputLevel>" + close(name); }
std::string audioDecoderConfiguration(const std::string& name, const Camera& cam) { return open(name, cam) + entity(cam) + close(name); }

// ---------------------------------------------------------------- device

std::string deviceCapabilities() {
  return "<tds:Network IPFilter=\"false\" ZeroConfiguration=\"false\" IPVersion6=\"false\" DynDNS=\"false\" HostnameFromDHCP=\"false\" NTP=\"0\"/>"
         "<tds:Security TLS1.0=\"false\" TLS1.1=\"false\" TLS1.2=\"true\" OnboardKeyGeneration=\"false\" AccessPolicyConfig=\"false\" DefaultAccessPolicy=\"false\" Dot1X=\"false\" RemoteUserHandling=\"false\" X.509Token=\"false\" "
         "SAMLToken=\"false\" KerberosToken=\"false\" UsernameToken=\"true\" HttpDigest=\"true\" RELToken=\"false\" HashingAlgorithms=\"MD5\"/>"
         "<tds:System DiscoveryResolve=\"false\" DiscoveryBye=\"true\" RemoteDiscovery=\"false\" SystemBackup=\"false\" SystemLogging=\"false\" FirmwareUpgrade=\"false\" NetworkConfigNotSupported=\"true\" UserConfigNotSupported=\"true\" HardwareType=\"Encoder\"/>";
}
std::string mediaCapabilities() { return "<trt:ProfileCapabilities MaximumNumberOfProfiles=\"1\"/><trt:StreamingCapabilities RTPMulticast=\"false\" RTP_TCP=\"false\" RTP_RTSP_TCP=\"true\" NonAggregateControl=\"false\" NoRTSPStreaming=\"false\"/>"; }
std::string media2Capabilities() {
  return "<tr2:ProfileCapabilities MaximumNumberOfProfiles=\"1\" ConfigurationsSupported=\"VideoSource VideoEncoder AudioSource AudioEncoder AudioOutput AudioDecoder PTZ\"/>"
         "<tr2:StreamingCapabilities RTSPStreaming=\"true\" RTPMulticast=\"false\" RTP_RTSP_TCP=\"true\" NonAggregateControl=\"false\"/>";
}
constexpr const char* kSnapshot = " SnapshotUri=\"true\" Rotation=\"false\" VideoSourceMode=\"false\" OSD=\"false\"";
const std::string kEventCapabilities = format(" WSSubscriptionPolicySupport=\"false\" WSPausableSubscriptionManagerInterfaceSupport=\"false\" MaxNotificationProducers=\"0\" MaxPullPoints=\"{}\" PersistentNotificationStorage=\"false\"", Events::kMost);
constexpr const char* kPtzCapabilities = " EFlip=\"false\" Reverse=\"false\" GetCompatibleConfigurations=\"true\" MoveStatus=\"false\" StatusPosition=\"false\"";

struct Description {
  const char *path, *prefix, *space;
  std::string attributes, content;
};
const std::vector<Description>& services() {
  static const std::vector<Description> list = {
      {"device", "tds", kDevice, "", deviceCapabilities()},
      {"media", "trt", kMedia1, kSnapshot, mediaCapabilities()},
      {"media2", "tr2", kMedia2, kSnapshot, media2Capabilities()},
      {"events", "tev", kEvents, kEventCapabilities, ""},
      {"ptz", "tptz", kPtz, kPtzCapabilities, ""},
  };
  return list;
}
const Description& describe(const std::string& service) {
  for (const auto& s : services())
    if (service == s.path) return s;
  return services().front();
}

std::string serviceCapabilities(Call& c) {
  const auto& s = describe(c.service);
  const std::string name = std::string(s.prefix) + ":Capabilities";
  return "<" + name + s.attributes + ">" + s.content + "</" + name + ">";
}

std::string getServices(Call& c) {
  const bool with = util::toLower(c.in.path({"IncludeCapability"})) == "true";
  std::string out;
  for (const auto& s : services()) {
    const std::string name = std::string(s.prefix) + ":Capabilities";
    out += element("tds:Service", element("tds:Namespace", s.space) + textElement("tds:XAddr", address(c, s.path)) + (with ? element("tds:Capabilities", "<" + name + s.attributes + ">" + s.content + "</" + name + ">") : "") +
                                      "<tds:Version><tt:Major>19</tt:Major><tt:Minor>12</tt:Minor></tds:Version>");
  }
  return out;
}

std::string getCapabilities(Call& c) {
  std::set<std::string> want;
  for (const auto& n : c.in.children)
    if (n.name == "Category") want.insert(n.text);
  const auto wanted = [&](const char* name) { return want.empty() || want.count("All") || want.count(name); };
  const auto at = [&](const char* service) { return textElement("tt:XAddr", address(c, service)); };
  std::string out;
  if (wanted("Device"))
    out += element("tt:Device", at("device") + "<tt:Network><tt:IPFilter>false</tt:IPFilter><tt:ZeroConfiguration>false</tt:ZeroConfiguration><tt:IPVersion6>false</tt:IPVersion6><tt:DynDNS>false</tt:DynDNS></tt:Network>"
                                "<tt:System><tt:DiscoveryResolve>false</tt:DiscoveryResolve><tt:DiscoveryBye>true</tt:DiscoveryBye><tt:RemoteDiscovery>false</tt:RemoteDiscovery><tt:SystemBackup>false</tt:SystemBackup>"
                                "<tt:SystemLogging>false</tt:SystemLogging><tt:FirmwareUpgrade>false</tt:FirmwareUpgrade><tt:SupportedVersions><tt:Major>19</tt:Major><tt:Minor>12</tt:Minor></tt:SupportedVersions></tt:System>"
                                "<tt:IO><tt:InputConnectors>0</tt:InputConnectors><tt:RelayOutputs>0</tt:RelayOutputs></tt:IO>"
                                "<tt:Security><tt:TLS1.1>false</tt:TLS1.1><tt:TLS1.2>true</tt:TLS1.2><tt:OnboardKeyGeneration>false</tt:OnboardKeyGeneration><tt:AccessPolicyConfig>false</tt:AccessPolicyConfig>"
                                "<tt:X.509Token>false</tt:X.509Token><tt:SAMLToken>false</tt:SAMLToken><tt:KerberosToken>false</tt:KerberosToken><tt:RELToken>false</tt:RELToken></tt:Security>");
  if (wanted("Events"))
    out += element("tt:Events", at("events") + "<tt:WSSubscriptionPolicySupport>false</tt:WSSubscriptionPolicySupport><tt:WSPullPointSupport>true</tt:WSPullPointSupport>"
                                "<tt:WSPausableSubscriptionManagerInterfaceSupport>false</tt:WSPausableSubscriptionManagerInterfaceSupport>");
  if (wanted("Media"))
    out += element("tt:Media", at("media") + "<tt:StreamingCapabilities><tt:RTPMulticast>false</tt:RTPMulticast><tt:RTP_TCP>false</tt:RTP_TCP><tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP></tt:StreamingCapabilities>"
                               "<tt:Extension><tt:ProfileCapabilities><tt:MaximumNumberOfProfiles>1</tt:MaximumNumberOfProfiles></tt:ProfileCapabilities></tt:Extension>");
  if (wanted("PTZ")) out += element("tt:PTZ", at("ptz"));
  if (out.empty()) impossible("ActionNotSupported", "This device has no such service");
  return element("tds:Capabilities", out);
}

std::string deviceInformation(Call& c) {
  const auto id = deviceId(c.relay.settings().server().id, c.only, c.token);
  return "<tds:Manufacturer>Camera Relayer</tds:Manufacturer>" + textElement("tds:Model", c.only.empty() ? "Camera Relayer" : "Camera Relayer " + camera(c, c.only).name) + element("tds:FirmwareVersion", kVersion) +
         element("tds:SerialNumber", id.substr(0, 16)) + "<tds:HardwareId>camera-relayer</tds:HardwareId>";
}

std::string dateAndTime(Call&) {
  int y, mo, d, h, mi, s;
  std::sscanf(util::isoTime(util::nowMs()).c_str(), "%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &s);
  const auto time = format("<tt:Time><tt:Hour>{}</tt:Hour><tt:Minute>{}</tt:Minute><tt:Second>{}</tt:Second></tt:Time><tt:Date><tt:Year>{}</tt:Year><tt:Month>{}</tt:Month><tt:Day>{}</tt:Day></tt:Date>", h, mi, s, y, mo, d);
  return "<tds:SystemDateAndTime><tt:DateTimeType>NTP</tt:DateTimeType><tt:DaylightSavings>false</tt:DaylightSavings><tt:TimeZone><tt:TZ>UTC0</tt:TZ></tt:TimeZone>" + element("tt:UTCDateTime", time) + element("tt:LocalDateTime", time) + "</tds:SystemDateAndTime>";
}

std::string getScopes(Call& c) {
  std::string out;
  const auto name = c.only.empty() ? c.relay.settings().server().name : camera(c, c.only).name;
  for (const auto& s : Announcer::scopes(name)) out += element("tds:Scopes", "<tt:ScopeDef>Fixed</tt:ScopeDef>" + textElement("tt:ScopeItem", s));
  return out;
}

std::string networkInterfaces(Call& c) {
  // Programs tell devices apart by this address. It is one of those that nobody assigns (02:...).
  const auto id = deviceId(c.relay.settings().server().id, c.only, c.token);
  std::string mac = "02";
  for (size_t i = 0; i < 10; i += 2) mac += ":" + id.substr(16 + i, 2);
  return "<tds:NetworkInterfaces token=\"eth0\"><tt:Enabled>true</tt:Enabled><tt:Info><tt:Name>eth0</tt:Name>" + element("tt:HwAddress", mac) + "<tt:MTU>1500</tt:MTU></tt:Info>" +
         "<tt:IPv4><tt:Enabled>true</tt:Enabled><tt:Config><tt:Manual>" + textElement("tt:Address", c.request.local) + "<tt:PrefixLength>24</tt:PrefixLength></tt:Manual><tt:DHCP>false</tt:DHCP></tt:Config></tt:IPv4></tds:NetworkInterfaces>";
}

std::string networkProtocols(Call& c) {
  std::string out;
  for (const auto& [name, key] : {std::pair{"HTTP", "onvif"}, {"HTTPS", "https"}, {"RTSP", "rtsp"}})
    if (const int p = port(c, key)) out += format("<tds:NetworkProtocols><tt:Name>{}</tt:Name><tt:Enabled>true</tt:Enabled><tt:Port>{}</tt:Port></tds:NetworkProtocols>", name, p);
  return out;
}

// ---------------------------------------------------------------- media, both versions

template <bool Second>
struct Media {
  static std::string x(const char* name) { return std::string(Second ? "tr2:" : "trt:") + name; }

  static std::string profile(const Call& c, const Camera& cam, const std::string& name) {
    const auto f = factsOf(c, cam);
    const auto can = ptzOf(c, cam);
    std::set<std::string> want;
    if (Second)
      for (const auto& n : c.in.children)
        if (n.name == "Type") want.insert(n.text);
    const auto part = [&](const char* type, const std::string& text) { return !Second || want.count("All") || want.count(type) ? text : ""; };
    const auto e = [&](const char* first, const char* second) { return Second ? std::string("tr2:") + second : std::string("tt:") + first; };
    const bool audio = !(Second ? f.audio : oldAudio(f)).empty();
    std::string out = part("VideoSource", videoSourceConfiguration(e("VideoSourceConfiguration", "VideoSource"), cam, f));
    if (audio) out += part("AudioSource", audioSourceConfiguration(e("AudioSourceConfiguration", "AudioSource"), cam));
    out += part("VideoEncoder", videoEncoder(e("VideoEncoderConfiguration", "VideoEncoder"), cam, f, Second));
    if (audio) out += part("AudioEncoder", audioEncoder(e("AudioEncoderConfiguration", "AudioEncoder"), cam, f, Second));
    if (can.is_object()) out += part("PTZ", ptzConfiguration(e("PTZConfiguration", "PTZ"), cam, can));
    if (speaks(c, cam)) {
      const auto both = part("AudioOutput", audioOutputConfiguration(e("AudioOutputConfiguration", "AudioOutput"), cam)) + part("AudioDecoder", audioDecoderConfiguration(e("AudioDecoderConfiguration", "AudioDecoder"), cam));
      out += Second ? both : element("tt:Extension", both);
    }
    return open(name, cam, " fixed=\"true\"") + textElement(Second ? "tr2:Name" : "tt:Name", cam.name.substr(0, 64)) + (!Second ? out : out.empty() ? "" : element("tr2:Configurations", out)) + close(name);
  }
  static std::string profiles(Call& c) {
    std::string out;
    const auto one = Second ? c.in.path({"Token"}) : std::string();
    for (const auto& cam : one.empty() ? cameras(c) : std::vector{camera(c, one)}) out += profile(c, cam, x("Profiles"));
    return out;
  }
  static std::string oneProfile(Call& c) { return profile(c, cameraIn(c, "ProfileToken"), x("Profile")); }

  // ---- sources
  static std::string videoSources(Call& c) {
    std::string out;
    for (const auto& cam : cameras(c)) {
      const auto f = factsOf(c, cam);
      out += open(x("VideoSources"), cam) + format("<tt:Framerate>{}</tt:Framerate>", f.fps) + size("Resolution", f.width, f.height) + close(x("VideoSources"));
    }
    return out;
  }
  static std::string audioSources(Call& c) {
    std::string out;
    for (const auto& cam : cameras(c))
      if (const auto f = factsOf(c, cam); !f.audio.empty()) out += open(x("AudioSources"), cam) + format("<tt:Channels>{}</tt:Channels>", f.channels) + close(x("AudioSources"));
    return out;
  }
  static std::string audioOutputs(Call& c) {
    std::string out;
    for (const auto& cam : cameras(c))
      if (speaks(c, cam)) out += "<" + x("AudioOutputs") + token(cam) + "/>";
    return out;
  }

  // ---- configurations: a list, or for the older service also a single one
  using Piece = std::string (*)(const Call&, const Camera&, const std::string&);
  template <Piece piece>
  static std::string list(Call& c) {
    std::string out;
    for (const auto& cam : chosen(c)) out += piece(c, cam, x("Configurations"));
    return out;
  }
  template <Piece piece>
  static std::string single(Call& c) {
    const auto out = piece(c, cameraIn(c, "ConfigurationToken", "NoConfig"), x("Configuration"));
    if (out.empty()) wrong("NoConfig", "There is no such configuration");
    return out;
  }
  static std::string videoSourcePiece(const Call& c, const Camera& cam, const std::string& name) { return videoSourceConfiguration(name, cam, factsOf(c, cam)); }
  static std::string videoEncoderPiece(const Call& c, const Camera& cam, const std::string& name) { return videoEncoder(name, cam, factsOf(c, cam), Second); }
  static std::string audioSourcePiece(const Call& c, const Camera& cam, const std::string& name) { return factsOf(c, cam).audio.empty() ? "" : audioSourceConfiguration(name, cam); }
  static std::string audioEncoderPiece(const Call& c, const Camera& cam, const std::string& name) { return audioEncoder(name, cam, factsOf(c, cam), Second); }
  static std::string audioOutputPiece(const Call& c, const Camera& cam, const std::string& name) { return speaks(c, cam) ? audioOutputConfiguration(name, cam) : ""; }
  static std::string audioDecoderPiece(const Call& c, const Camera& cam, const std::string& name) { return speaks(c, cam) ? audioDecoderConfiguration(name, cam) : ""; }

  // ---- options: exactly what the camera does now, because the relay does not change that
  static std::string videoSourceOptions(Call& c) {
    int w = 1, h = 1;
    std::string tokens;
    for (const auto& cam : chosen(c)) {
      const auto f = factsOf(c, cam);
      w = std::max(w, f.width), h = std::max(h, f.height);
      tokens += textElement("tt:VideoSourceTokensAvailable", cam.id);
    }
    if (tokens.empty()) wrong("NoConfig", "There is no camera");
    return "<" + x("Options") + " MaximumNumberOfProfiles=\"1\">" + element("tt:BoundsRange", range("tt:XRange", 0, 0) + range("tt:YRange", 0, 0) + range("tt:WidthRange", w, w) + range("tt:HeightRange", h, h)) + tokens + close(x("Options"));
  }
  struct Sum {
    std::set<std::pair<int, int>, std::greater<>> sizes;
    std::set<int> fps;
    std::set<std::string> profiles;
    int least = 1 << 30, most = 0;
    void add(const Facts& f) { sizes.insert({f.width, f.height}), fps.insert(f.fps), profiles.insert(f.profile), least = std::min(least, f.kbps), most = std::max(most, f.kbps); }
    std::string resolutions() const {
      std::string out;
      for (const auto& [w, h] : sizes) out += size("ResolutionsAvailable", w, h);
      return out;
    }
  };
  static std::string videoEncoderOptions(Call& c) {
    std::map<std::string, Sum> all;
    for (const auto& cam : chosen(c)) {
      const auto f = factsOf(c, cam);
      all[f.codec].add(f);
    }
    if (!Second) {
      std::string out = range("tt:QualityRange", 5, 5);
      if (const auto it = all.find("H264"); it != all.end()) {
        const auto& s = it->second;
        out += "<tt:H264>" + s.resolutions() + range("tt:GovLengthRange", *s.fps.begin(), *s.fps.rbegin()) + range("tt:FrameRateRange", *s.fps.begin(), *s.fps.rbegin()) + range("tt:EncodingIntervalRange", 1, 1);
        for (const auto& p : s.profiles) out += element("tt:H264ProfilesSupported", p);
        out += "</tt:H264>";
      }
      return element("trt:Options", out);
    }
    std::string out;
    for (const auto& [codec, s] : all) {
      std::string rates, profiles;
      for (const int f : s.fps) rates += (rates.empty() ? "" : " ") + std::to_string(f);
      for (const auto& p : s.profiles) profiles += (profiles.empty() ? "" : " ") + p;
      out += format("<tr2:Options GovLengthRange=\"{} {}\" FrameRatesSupported=\"{}\" ProfilesSupported=\"{}\" ConstantBitRateSupported=\"false\" SigningSupported=\"true\">", *s.fps.begin(), *s.fps.rbegin(), rates, profiles) +
             textElement("tt:Encoding", codec) + range("tt:QualityRange", 5, 5) + s.resolutions() + range("tt:BitrateRange", s.least, s.most) + "</tr2:Options>";
    }
    return out;
  }
  static std::string audioSourceOptions(Call& c) {
    std::string out;
    for (const auto& cam : chosen(c))
      if (!factsOf(c, cam).audio.empty()) out += textElement("tt:InputTokensAvailable", cam.id);
    if (out.empty()) wrong("NoConfig", "There is no sound");
    return element(x("Options"), out);
  }
  static std::string audioEncoderOptions(Call& c) {
    std::string out;
    for (const auto& cam : chosen(c)) {
      const auto f = factsOf(c, cam);
      const auto codec = Second ? f.audio : oldAudio(f);
      if (codec.empty()) continue;
      out += element(Second ? "tr2:Options" : "tt:Options", textElement("tt:Encoding", codec) + element("tt:BitrateList", element("tt:Items", std::to_string(f.audioKbps))) + element("tt:SampleRateList", element("tt:Items", std::to_string(std::max(1, f.rate / 1000)))));
    }
    if (Second && out.empty()) wrong("NoConfig", "There is no sound");
    return Second ? out : element("trt:Options", out);
  }
  static std::string audioOutputOptions(Call& c) {
    std::string out;
    for (const auto& cam : chosen(c))
      if (speaks(c, cam)) out += textElement("tt:OutputTokensAvailable", cam.id);
    if (out.empty()) wrong("NoConfig", "There is no loudspeaker");
    return element(x("Options"), out + "<tt:SendPrimacyOptions>www.onvif.org/ver20/HalfDuplex/Server</tt:SendPrimacyOptions>" + range("tt:OutputLevelRange", 50, 50));
  }
  static std::string audioDecoderOptions(Call&) {
    const char* lists = "<tt:Bitrate><tt:Items>64</tt:Items></tt:Bitrate><tt:SampleRateRange><tt:Items>8</tt:Items></tt:SampleRateRange>";
    if (!Second) return element("trt:Options", element("tt:G711DecOptions", lists));
    return element("tr2:Options", "<tt:Encoding>PCMU</tt:Encoding><tt:BitrateList><tt:Items>64</tt:Items></tt:BitrateList><tt:SampleRateList><tt:Items>8</tt:Items></tt:SampleRateList>");
  }

  // Programs often write back what they have read, or set the frame rate they would like to have.
  static std::string setVideoEncoder(Call& c) {
    const Node* n = c.in.child("Configuration");
    if (!n) wrong("ConfigModify", "The configuration is missing");
    const auto f = factsOf(c, camera(c, n->attr("token"), "NoConfig"));
    if (n->path({"Encoding"}) != f.codec || n->path({"Resolution", "Width"}) != std::to_string(f.width) || n->path({"Resolution", "Height"}) != std::to_string(f.height))
      wrong("ConfigModify", "The relay passes the video on as the camera sends it. Change codec and resolution in the camera");
    return "";
  }

  // ---- streams
  static std::string streamUri(Call& c) {
    const auto cam = cameraIn(c, "ProfileToken");
    if (Second) return textElement("tr2:Uri", streamAddress(c, cam, c.in.path({"Protocol"})));
    if (util::toLower(c.in.path({"StreamSetup", "Stream"})).find("multicast") != std::string::npos) wrong("InvalidStreamSetup", "This device has no multicast");
    return mediaUri(streamAddress(c, cam, c.in.path({"StreamSetup", "Transport", "Protocol"})));
  }
  static std::string snapshotUri(Call& c) {
    const auto cam = cameraIn(c, "ProfileToken");
    const auto at = webAddress(c, cam, "/onvif/snapshot/" + cam.id + ".jpg");
    return Second ? textElement("tr2:Uri", at) : mediaUri(at);
  }
  static std::string mediaUri(const std::string& at) { return element("trt:MediaUri", textElement("tt:Uri", at) + "<tt:InvalidAfterConnect>false</tt:InvalidAfterConnect><tt:InvalidAfterReboot>false</tt:InvalidAfterReboot><tt:Timeout>PT0S</tt:Timeout>"); }
  static std::string synchronize(Call& c) { return cameraIn(c, "ProfileToken"), ""; }  // every new connection begins with a keyframe
  static std::string instances(Call& c) {
    const auto f = factsOf(c, chosen(c).at(0));
    if (Second) return "<tr2:Info><tr2:Codec>" + element("tr2:Encoding", f.codec) + "<tr2:Number>1</tr2:Number></tr2:Codec><tr2:Total>1</tr2:Total></tr2:Info>";
    return std::string("<trt:TotalNumber>1</trt:TotalNumber>") + (f.codec == "H264" ? "<trt:H264>1</trt:H264>" : "");
  }
};
using Old = Media<false>;
using New = Media<true>;

// ---------------------------------------------------------------- moving

std::pair<Camera, json> movable(const Call& c, const std::string& token, const char* detail) {
  auto cam = camera(c, token, detail);
  if (!c.token.control) throw Fault{true, "OperationProhibited", "", "This access token does not allow control"};
  auto can = ptzOf(c, cam);
  if (!can.is_object()) impossible("PTZNotSupported", "This camera cannot be moved");
  return {std::move(cam), std::move(can)};
}

void command(const Call& c, const Camera& cam, const json& order) {
  try {
    const auto control = c.relay.control(cam.id);
    if (!control) bad("The camera is switched off");
    control->command(order);
  } catch (const std::invalid_argument& e) {
    impossible("Action", e.what());
  }
}

std::string ptzNodePart(const Call& c, const Camera& cam, const char* name) {
  const auto can = ptzOf(c, cam);
  if (!can.is_object()) return "";
  return open(name, cam) + textElement("tt:Name", cam.name.substr(0, 64)) + ptzSpaces("tt:SupportedPTZSpaces", can) +
         format("<tt:MaximumNumberOfPresets>{}</tt:MaximumNumberOfPresets><tt:HomeSupported>{}</tt:HomeSupported>", can.value("save", false) ? 100 : 0, can.value("home", false)) + close(name);
}
std::string ptzNodes(Call& c) {
  std::string out;
  for (const auto& cam : cameras(c)) out += ptzNodePart(c, cam, "tptz:PTZNode");
  return out;
}
std::string ptzNode(Call& c) { return ptzNodePart(c, movable(c, c.in.path({"NodeToken"}), "NoEntity").first, "tptz:PTZNode"); }
std::string ptzConfigurations(Call& c) {
  std::string out;
  for (const auto& cam : chosen(c))
    if (const auto can = ptzOf(c, cam); can.is_object()) out += ptzConfiguration("tptz:PTZConfiguration", cam, can);
  return out;
}
std::string ptzOneConfiguration(Call& c) {
  const auto [cam, can] = movable(c, c.in.path({"PTZConfigurationToken"}), "NoConfig");
  return ptzConfiguration("tptz:PTZConfiguration", cam, can);
}
std::string ptzOptions(Call& c) { return element("tptz:PTZConfigurationOptions", ptzSpaces("tt:Spaces", movable(c, c.in.path({"ConfigurationToken"}), "NoConfig").second) + range("tt:PTZTimeout", "PT1S", "PT60S")); }
std::string ptzStatus(Call& c) { return movable(c, c.in.path({"ProfileToken"}), "NoProfile"), element("tptz:PTZStatus", element("tt:UtcTime", util::isoTime(util::nowMs()))); }

std::string continuousMove(Call& c) {
  const auto cam = movable(c, c.in.path({"ProfileToken"}), "NoProfile").first;
  const Node* v = c.in.find("Velocity");
  const auto speed = [&](const char* element, const char* axis) {
    const Node* n = v ? v->find(element) : nullptr;
    const double x = n ? std::strtod(n->attr(axis).c_str(), nullptr) : 0;
    return std::isfinite(x) ? x : 0;
  };
  const auto time = isoDuration(c.in.path({"Timeout"}));
  command(c, cam, {{"action", "move"}, {"x", speed("PanTilt", "x")}, {"y", speed("PanTilt", "y")}, {"zoom", speed("Zoom", "x")}, {"seconds", std::clamp(time.value_or(kMoveSeconds), 0.1, 60.0)}});
  return "";
}
enum class Order { Stop, Home, Goto, Delete };
template <Order what>
std::string simpleMove(Call& c) {
  json order = {{"action", what == Order::Stop ? "stop" : what == Order::Home ? "home" : what == Order::Goto ? "goto" : "delete"}};
  const auto cam = movable(c, c.in.path({"ProfileToken"}), "NoProfile").first;
  if (const auto p = c.in.path({"PresetToken"}); !p.empty()) order["preset"] = p;
  command(c, cam, order);
  return "";
}

std::string presets(Call& c) {
  std::string out;
  for (const auto& p : movable(c, c.in.path({"ProfileToken"}), "NoProfile").second.value("presets", json::array()))
    out += "<tptz:Preset token=\"" + escaped(p.value("token", "")) + "\">" + textElement("tt:Name", p.value("name", "")) + "</tptz:Preset>";
  return out;
}
std::string setPreset(Call& c) {
  const auto cam = movable(c, c.in.path({"ProfileToken"}), "NoProfile").first;
  const auto preset = c.in.path({"PresetToken"});
  auto name = util::trim(c.in.path({"PresetName"}));
  const auto now = [&] { return ptzOf(c, cam).value("presets", json::array()); };
  std::set<std::string> before;
  for (const auto& p : now()) {
    before.insert(p.value("token", ""));
    if (name.empty() && !preset.empty() && p.value("token", "") == preset) name = p.value("name", "");
  }
  if (name.empty()) name = "Position " + std::to_string(before.size() + 1);
  json order = {{"action", "save"}, {"name", name.substr(0, 64)}};
  if (!preset.empty()) order["preset"] = preset;
  command(c, cam, order);
  auto token = preset;
  // The relay behind another one tells about the new position a little later.
  for (int i = 0; i < 40 && token.empty(); ++i) {
    for (const auto& p : now())
      if (!before.count(p.value("token", ""))) token = p.value("token", "");
    if (token.empty()) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  if (token.empty())  // some cameras overwrite the position with the same name
    for (const auto& p : now())
      if (p.value("name", "") == name) token = p.value("token", "");
  return textElement("tptz:PresetToken", token);
}

// ---------------------------------------------------------------- events

std::string times(const char* prefix, Events::Until u) {
  return element(std::string(prefix) + ":CurrentTime", util::isoTime(u.now)) + element(std::string(prefix) + ":TerminationTime", util::isoTime(u.end));
}
int64_t lifeOf(const std::string& text) {
  double seconds = 60;
  if (const auto d = isoDuration(text)) seconds = *d;
  else if (const auto at = isoDate(text)) seconds = static_cast<double>(*at - util::nowMs()) / 1000;
  else if (!text.empty()) wrong("InvalidTerminationTime", "This is neither a time nor a duration: " + text);
  return static_cast<int64_t>(std::clamp(seconds, 10.0, 24 * 3600.0) * 1000);
}

std::string eventProperties(Call&) {
  return "<tev:TopicNamespaceLocation>http://www.onvif.org/onvif/ver10/topics/topicns.xml</tev:TopicNamespaceLocation><wsnt:FixedTopicSet>true</wsnt:FixedTopicSet>" + topicSet() +
         "<wsnt:TopicExpressionDialect>http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet</wsnt:TopicExpressionDialect><wsnt:TopicExpressionDialect>http://docs.oasis-open.org/wsn/t-1/TopicExpression/Concrete</wsnt:TopicExpressionDialect>"
         "<tev:MessageContentFilterDialect>http://www.onvif.org/ver10/tev/messageContentFilter/ItemFilter</tev:MessageContentFilterDialect>"
         "<tev:MessageContentSchemaLocation>http://www.onvif.org/onvif/ver10/schema/onvif.xsd</tev:MessageContentSchemaLocation>";
}
std::string createPullPoint(Call& c) {
  Events::Filter filter;
  if (const Node* f = c.in.child("Filter"))
    for (const auto& n : f->children) {
      if (util::trim(n.text).empty()) continue;
      if (n.name == "TopicExpression") filter.topics.push_back(n.text);
      if (n.name == "MessageContent") filter.contents.push_back(n.text);
    }
  Events::Until until;
  const auto id = c.events.subscribe(c.token, c.only, std::move(filter), lifeOf(c.in.path({"InitialTerminationTime"})), &until);
  return element("tev:SubscriptionReference", textElement("wsa:Address", base(c) + "subscription/" + id)) + times("wsnt", until);
}
std::string pullMessages(Call& c) {
  static std::atomic<int> waiting{0};
  Events::Until until;
  const double seconds = std::clamp(isoDuration(c.in.path({"Timeout"})).value_or(5), 0.0, 60.0);
  const int limit = std::clamp(std::atoi(c.in.path({"MessageLimit"}).c_str()), 1, 500);
  struct Count {
    Count() { ++waiting; }
    ~Count() { --waiting; }
  } count;
  const auto list = c.events.pull(c.subscription, c.token, static_cast<int>((waiting > Events::kMost ? std::min(seconds, 1.0) : seconds) * 1000), static_cast<size_t>(limit), &until);
  std::string out = times("tev", until);
  for (const auto& n : list) out += n.xml();
  return out;
}
std::string renew(Call& c) {
  const auto u = c.events.renew(c.subscription, c.token, lifeOf(c.in.path({"TerminationTime"})));
  return element("wsnt:TerminationTime", util::isoTime(u.end)) + element("wsnt:CurrentTime", util::isoTime(u.now));
}
std::string unsubscribe(Call& c) { return c.events.unsubscribe(c.subscription, c.token), ""; }
std::string repeatStates(Call& c) { return c.events.repeat(c.subscription, c.token), ""; }

std::string nothing(Call&) { return ""; }

// ---------------------------------------------------------------- all of them

const std::vector<Operation>& operations() {
  static const std::vector<Operation> list = {
      {"device", "GetSystemDateAndTime", true, dateAndTime},
      {"device", "GetServices", true, getServices},
      {"device", "GetServiceCapabilities", true, serviceCapabilities},
      {"device", "GetCapabilities", true, getCapabilities},
      {"device", "GetHostname", true, [](Call&) { return "<tds:HostnameInformation><tt:FromDHCP>false</tt:FromDHCP>" + textElement("tt:Name", util::hostname()) + "</tds:HostnameInformation>"; }},
      {"device", "GetEndpointReference", true, [](Call& c) { return element("tds:GUID", endpoint(deviceId(c.relay.settings().server().id, c.only, {}))); }},
      {"device", "GetWsdlUrl", true, [](Call&) { return element("tds:WsdlUrl", "http://www.onvif.org/onvif/ver10/device/wsdl/devicemgmt.wsdl"); }},
      {"device", "GetDeviceInformation", false, deviceInformation},
      {"device", "GetScopes", false, getScopes},
      {"device", "GetNetworkInterfaces", false, networkInterfaces},
      {"device", "GetNetworkProtocols", false, networkProtocols},
      {"device", "GetDNS", false, [](Call&) { return std::string("<tds:DNSInformation><tt:FromDHCP>false</tt:FromDHCP></tds:DNSInformation>"); }},
      {"device", "GetNTP", false, [](Call&) { return std::string("<tds:NTPInformation><tt:FromDHCP>false</tt:FromDHCP></tds:NTPInformation>"); }},
      {"device", "GetNetworkDefaultGateway", false, [](Call&) { return std::string("<tds:NetworkGateway/>"); }},
      {"device", "GetDiscoveryMode", false, [](Call& c) { return element("tds:DiscoveryMode", c.relay.settings().server().discovery ? "Discoverable" : "NonDiscoverable"); }},
      {"device", "GetUsers", false, [](Call& c) { return element("tds:User", textElement("tt:Username", c.token.name) + element("tt:UserLevel", c.token.control ? "Operator" : "User")); }},
      {"device", "GetRelayOutputs", false, nothing},

      {"media", "GetServiceCapabilities", true, serviceCapabilities},
      {"media", "GetProfiles", false, Old::profiles},
      {"media", "GetProfile", false, Old::oneProfile},
      {"media", "GetVideoSources", false, Old::videoSources},
      {"media", "GetAudioSources", false, Old::audioSources},
      {"media", "GetAudioOutputs", false, Old::audioOutputs},
      {"media", "GetVideoSourceConfigurations", false, Old::list<Old::videoSourcePiece>},
      {"media", "GetVideoSourceConfiguration", false, Old::single<Old::videoSourcePiece>},
      {"media", "GetCompatibleVideoSourceConfigurations", false, Old::list<Old::videoSourcePiece>},
      {"media", "GetVideoSourceConfigurationOptions", false, Old::videoSourceOptions},
      {"media", "GetVideoEncoderConfigurations", false, Old::list<Old::videoEncoderPiece>},
      {"media", "GetVideoEncoderConfiguration", false, Old::single<Old::videoEncoderPiece>},
      {"media", "GetCompatibleVideoEncoderConfigurations", false, Old::list<Old::videoEncoderPiece>},
      {"media", "GetVideoEncoderConfigurationOptions", false, Old::videoEncoderOptions},
      {"media", "SetVideoEncoderConfiguration", false, Old::setVideoEncoder},
      {"media", "GetAudioSourceConfigurations", false, Old::list<Old::audioSourcePiece>},
      {"media", "GetAudioSourceConfiguration", false, Old::single<Old::audioSourcePiece>},
      {"media", "GetCompatibleAudioSourceConfigurations", false, Old::list<Old::audioSourcePiece>},
      {"media", "GetAudioSourceConfigurationOptions", false, Old::audioSourceOptions},
      {"media", "GetAudioEncoderConfigurations", false, Old::list<Old::audioEncoderPiece>},
      {"media", "GetAudioEncoderConfiguration", false, Old::single<Old::audioEncoderPiece>},
      {"media", "GetCompatibleAudioEncoderConfigurations", false, Old::list<Old::audioEncoderPiece>},
      {"media", "GetAudioEncoderConfigurationOptions", false, Old::audioEncoderOptions},
      {"media", "GetAudioOutputConfigurations", false, Old::list<Old::audioOutputPiece>},
      {"media", "GetAudioOutputConfiguration", false, Old::single<Old::audioOutputPiece>},
      {"media", "GetCompatibleAudioOutputConfigurations", false, Old::list<Old::audioOutputPiece>},
      {"media", "GetAudioOutputConfigurationOptions", false, Old::audioOutputOptions},
      {"media", "GetAudioDecoderConfigurations", false, Old::list<Old::audioDecoderPiece>},
      {"media", "GetAudioDecoderConfiguration", false, Old::single<Old::audioDecoderPiece>},
      {"media", "GetCompatibleAudioDecoderConfigurations", false, Old::list<Old::audioDecoderPiece>},
      {"media", "GetAudioDecoderConfigurationOptions", false, Old::audioDecoderOptions},
      {"media", "GetMetadataConfigurations", false, nothing},
      {"media", "GetCompatibleMetadataConfigurations", false, nothing},
      {"media", "GetVideoAnalyticsConfigurations", false, nothing},
      {"media", "GetCompatibleVideoAnalyticsConfigurations", false, nothing},
      {"media", "GetGuaranteedNumberOfVideoEncoderInstances", false, Old::instances},
      {"media", "GetStreamUri", false, Old::streamUri},
      {"media", "GetSnapshotUri", false, Old::snapshotUri},
      {"media", "SetSynchronizationPoint", false, Old::synchronize},

      {"media2", "GetServiceCapabilities", true, serviceCapabilities},
      {"media2", "GetProfiles", false, New::profiles},
      {"media2", "GetVideoSourceConfigurations", false, New::list<New::videoSourcePiece>},
      {"media2", "GetVideoSourceConfigurationOptions", false, New::videoSourceOptions},
      {"media2", "GetVideoEncoderConfigurations", false, New::list<New::videoEncoderPiece>},
      {"media2", "GetVideoEncoderConfigurationOptions", false, New::videoEncoderOptions},
      {"media2", "SetVideoEncoderConfiguration", false, New::setVideoEncoder},
      {"media2", "GetVideoEncoderInstances", false, New::instances},
      {"media2", "GetAudioSourceConfigurations", false, New::list<New::audioSourcePiece>},
      {"media2", "GetAudioSourceConfigurationOptions", false, New::audioSourceOptions},
      {"media2", "GetAudioEncoderConfigurations", false, New::list<New::audioEncoderPiece>},
      {"media2", "GetAudioEncoderConfigurationOptions", false, New::audioEncoderOptions},
      {"media2", "GetAudioOutputConfigurations", false, New::list<New::audioOutputPiece>},
      {"media2", "GetAudioOutputConfigurationOptions", false, New::audioOutputOptions},
      {"media2", "GetAudioDecoderConfigurations", false, New::list<New::audioDecoderPiece>},
      {"media2", "GetAudioDecoderConfigurationOptions", false, New::audioDecoderOptions},
      {"media2", "GetMetadataConfigurations", false, nothing},
      {"media2", "GetAnalyticsConfigurations", false, nothing},
      {"media2", "GetStreamUri", false, New::streamUri},
      {"media2", "GetSnapshotUri", false, New::snapshotUri},
      {"media2", "SetSynchronizationPoint", false, New::synchronize},

      {"ptz", "GetServiceCapabilities", true, serviceCapabilities},
      {"ptz", "GetNodes", false, ptzNodes},
      {"ptz", "GetNode", false, ptzNode},
      {"ptz", "GetConfigurations", false, ptzConfigurations},
      {"ptz", "GetCompatibleConfigurations", false, ptzConfigurations},
      {"ptz", "GetConfiguration", false, ptzOneConfiguration},
      {"ptz", "GetConfigurationOptions", false, ptzOptions},
      {"ptz", "GetStatus", false, ptzStatus},
      {"ptz", "ContinuousMove", false, continuousMove},
      {"ptz", "Stop", false, simpleMove<Order::Stop>},
      {"ptz", "GotoHomePosition", false, simpleMove<Order::Home>},
      {"ptz", "GetPresets", false, presets},
      {"ptz", "GotoPreset", false, simpleMove<Order::Goto>},
      {"ptz", "SetPreset", false, setPreset},
      {"ptz", "RemovePreset", false, simpleMove<Order::Delete>},

      {"events", "GetServiceCapabilities", true, serviceCapabilities},
      {"events", "GetEventProperties", false, eventProperties},
      {"events", "CreatePullPointSubscription", false, createPullPoint},
      {"subscription", "PullMessages", false, pullMessages},
      {"subscription", "Renew", false, renew},
      {"subscription", "Unsubscribe", false, unsubscribe},
      {"subscription", "SetSynchronizationPoint", false, repeatStates},
  };
  return list;
}

}  // namespace

const Operation* findOperation(const std::string& service, const std::string& name) {
  const Operation* any = nullptr;
  for (const auto& o : operations())
    if (name == o.name) {
      if (service == o.service) return &o;
      if (!any && std::string_view(o.service) != "subscription") any = &o;  // some programs send everything to one address
    }
  return any;
}

const char* prefixOf(const Operation& o) {
  const std::string_view name = o.name, service = o.service;
  if (service == "subscription") return name == "Renew" || name == "Unsubscribe" ? "wsnt" : "tev";
  return describe(o.service).prefix;
}

std::string deviceId(const std::string& relayId, const std::string& only, const AccessToken& token) {
  if (!only.empty()) return crypto::hex(crypto::sha256(relayId + "/camera/" + only)).substr(0, 32);
  if (!token.cameras.empty()) return crypto::hex(crypto::sha256(relayId + "/token/" + token.id)).substr(0, 32);
  return relayId;
}

}  // namespace relay::onvif
