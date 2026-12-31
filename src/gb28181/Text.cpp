#include "gb28181/Text.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <ctime>
#include <map>

#ifdef _WIN32
#include <windows.h>
#else
#include <iconv.h>
#endif

namespace relay::gb {

// ---------------------------------------------------------------- character sets

static bool isUtf8(std::string_view s) {
  for (size_t n; !s.empty(); s.remove_prefix(n))
    if (!(n = util::utf8Length(s))) return false;
  return true;
}

static std::string convert(const std::string& s, bool toGb) {
#ifdef _WIN32
  const UINT from = toGb ? CP_UTF8 : 54936, to = toGb ? 54936 : CP_UTF8;
  std::wstring w(s.size() + 1, 0);
  w.resize(static_cast<size_t>(std::max(0, MultiByteToWideChar(from, 0, s.data(), static_cast<int>(s.size()), w.data(), static_cast<int>(w.size())))));
  std::string out(w.size() * 4 + 1, 0);
  out.resize(static_cast<size_t>(std::max(0, WideCharToMultiByte(to, 0, w.data(), static_cast<int>(w.size()), out.data(), static_cast<int>(out.size()), nullptr, nullptr))));
  return out;
#else
  const iconv_t c = toGb ? iconv_open("GB18030", "UTF-8") : iconv_open("UTF-8", "GB18030");
  std::string out(s.size() * 4 + 4, 0);
  char *in = const_cast<char*>(s.data()), *to = out.data();
  size_t left = s.size(), room = out.size();
  while (c != reinterpret_cast<iconv_t>(-1) && left && iconv(c, &in, &left, &to, &room) == static_cast<size_t>(-1) && left && room) {
    *to++ = '?', --room;  // a character that is not possible
    ++in, --left;
  }
  if (c == reinterpret_cast<iconv_t>(-1)) {  // a system without this character set
    for (char ch : s) *to++ = static_cast<uint8_t>(ch) < 0x80 ? ch : '?';
  } else {
    iconv_close(c);
  }
  out.resize(static_cast<size_t>(to - out.data()));
  return out;
#endif
}

std::string toUtf8(const std::string& s) { return isUtf8(s) ? s : convert(s, false); }
std::string fromUtf8(const std::string& s) { return std::all_of(s.begin(), s.end(), [](char c) { return static_cast<uint8_t>(c) < 0x80; }) ? s : convert(s, true); }

// ---------------------------------------------------------------- XML

std::optional<vss::xml::Node> readXml(const std::string& body) { return body.empty() ? std::nullopt : vss::xml::parse(toUtf8(body), nullptr, 16); }

std::string element(const std::string& name, const std::string& value) { return "<" + name + ">" + vss::xml::escape(value) + "</" + name + ">\r\n"; }

std::string writeXml(const std::string& kind, const std::string& command, int number, const std::string& id, const std::string& inner) {
  return "<?xml version=\"1.0\" encoding=\"GB2312\"?>\r\n<" + kind + ">\r\n" + element("CmdType", command) + element("SN", std::to_string(number)) + element("DeviceID", id) + fromUtf8(inner) + "</" + kind + ">\r\n";
}

int nextNumber() {
  static std::atomic<int> n{static_cast<int>(util::nowMs() / 1000 % 100000)};
  return ++n % 1000000000 + 1;
}

// ---------------------------------------------------------------- moving

static std::string withSum(int command, int a, int b, int c) {
  uint8_t d[8] = {0xA5, 0x0F, 0x01, static_cast<uint8_t>(command), static_cast<uint8_t>(a), static_cast<uint8_t>(b), static_cast<uint8_t>(c << 4), 0};
  for (int i = 0; i < 7; ++i) d[7] = static_cast<uint8_t>(d[7] + d[i]);
  auto s = crypto::hex({reinterpret_cast<const char*>(d), 8});
  std::transform(s.begin(), s.end(), s.begin(), [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
  return s;
}

std::string moveCode(double x, double y, double zoom) {
  const auto speed = [](double v, int most) { return v == 0 ? 0 : std::clamp(static_cast<int>(std::lround(std::abs(v) * most)), 1, most); };
  const int command = (x > 0 ? 0x01 : x < 0 ? 0x02 : 0) | (y < 0 ? 0x04 : y > 0 ? 0x08 : 0) | (zoom > 0 ? 0x10 : zoom < 0 ? 0x20 : 0);
  return withSum(command, speed(x, 255), speed(y, 255), speed(zoom, 15));
}

std::string presetCode(const std::string& action, int number) { return withSum(action == "save" ? 0x81 : action == "goto" ? 0x82 : 0x83, 0, number, 0); }

std::optional<PtzOrder> readPtz(const std::string& code) {
  const auto d = code.size() == 16 && code.find_first_not_of("0123456789abcdefABCDEF") == code.npos ? crypto::unhex(code) : "";
  if (d.size() != 8 || static_cast<uint8_t>(d[0]) != 0xA5) return std::nullopt;
  const auto at = [&](int i) { return static_cast<uint8_t>(d[static_cast<size_t>(i)]); };
  uint8_t sum = 0;
  for (int i = 0; i < 7; ++i) sum = static_cast<uint8_t>(sum + at(i));
  if (sum != at(7)) return std::nullopt;
  PtzOrder o;
  const int c = at(3);
  if (c >= 0x81 && c <= 0x83) {
    o.kind = c == 0x81 ? PtzOrder::Kind::Save : c == 0x82 ? PtzOrder::Kind::Goto : PtzOrder::Kind::Delete;
    o.preset = at(5);
  } else if (c < 0x40) {
    o.kind = PtzOrder::Kind::Move;
    // Some platforms leave the speed out.
    const auto speed = [](int v, double most) { return v ? v / most : 0.5; };
    if (c & 0x03) o.x = (c & 0x01 ? 1 : -1) * speed(at(4), 255);
    if (c & 0x0C) o.y = (c & 0x08 ? 1 : -1) * speed(at(5), 255);
    if (c & 0x30) o.zoom = (c & 0x10 ? 1 : -1) * speed(at(6) >> 4, 15);
  }
  return o;
}

// ---------------------------------------------------------------- alarms

namespace {
struct Alarm {
  int method, type;
  const char *kind, *text;
};
// The first one of a kind is used for sending.
constexpr Alarm kAlarms[] = {
    {5, 2, "motion", "Motion"},        {5, 5, "line", "Line crossed"},          {5, 6, "area", "Object in the area"}, {2, 2, "tamper", "Tampering"},
    {5, 11, "tamper", "Picture disturbed"}, {5, 13, "tamper", "Picture covered"}, {2, 1, "video", "No video signal"},  {2, 3, "storage", "Storage problem"},
    {6, 1, "storage", "Storage problem"}, {6, 2, "failure", "Failure"},          {2, 4, "failure", "Too hot"},          {2, 5, "failure", "Too cold"},
    {5, 1, "other", "Alarm by hand"},  {5, 3, "other", "Object left behind"},   {5, 4, "other", "Object removed"},     {5, 7, "other", "Wrong direction"},
    {5, 8, "other", "Loitering"},      {5, 9, "other", "Traffic"},              {5, 10, "other", "Crowd"},             {5, 12, "other", "Fast movement"},
    {2, 0, "input", "Alarm input"},    {6, 0, "failure", "Failure"},
};
}  // namespace

CameraEvent eventOf(const vss::xml::Node& a) {
  const int method = std::atoi(a.path({"AlarmMethod"}).c_str()), type = std::atoi(a.path({"AlarmType"}).c_str());
  CameraEvent e;
  e.ms = util::nowMs();
  e.kind = "other";
  e.text = "Alarm";
  for (const auto& k : kAlarms)
    if (k.method == method && k.type == type) e.kind = k.kind, e.text = k.text;
  if (const auto more = util::plainText(a.path({"AlarmDescription"})); !more.empty()) e.text += ": " + more;
  e.topic = std::format("GB28181/{}/{}", method, type);
  return e;
}

std::pair<int, int> alarmOf(const CameraEvent& e) {
  for (const auto& k : kAlarms)
    if (e.kind == k.kind && e.kind != "other") return {k.method, k.type};
  return {7, 0};
}

std::string localTime(int64_t ms) {
  const auto t = static_cast<std::time_t>(ms / 1000);
  std::tm tm{};
#ifdef _WIN32
  localtime_s(&tm, &t);
#else
  localtime_r(&t, &tm);
#endif
  char buf[32];
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tm);
  return buf;
}

bool isCamera(const std::string& id) {
  if (id.size() != 20) return false;
  const int type = std::atoi(id.substr(10, 3).c_str());
  // Alarm inputs and outputs, sound, groups and servers have no pictures.
  return !(type >= 134 && type <= 137) && !(type >= 200 && type <= 216);
}

}  // namespace relay::gb
