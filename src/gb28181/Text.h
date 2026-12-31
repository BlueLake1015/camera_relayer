#pragma once
// The messages of GB/T 28181 (MANSCDP): XML in a Chinese character set, and codes for moving.
#include <optional>

#include "Common.h"
#include "control/Control.h"
#include "core/Xml.h"

namespace relay::gb {

inline constexpr const char* kXmlType = "Application/MANSCDP+xml";
inline constexpr const char* kSdpType = "Application/SDP";

// Character sets: GB18030 contains GB2312 and GBK. Text that is UTF-8 already stays as it is.
std::string toUtf8(const std::string& text);
std::string fromUtf8(const std::string& text);

std::optional<vss::xml::Node> readXml(const std::string& body);
// <kind><CmdType>command</CmdType><SN>..</SN><DeviceID>id</DeviceID>inner</kind>. `inner` is XML in UTF-8.
std::string writeXml(const std::string& kind, const std::string& command, int number, const std::string& id, const std::string& inner = "");
std::string element(const std::string& name, const std::string& value);  // escaped
int nextNumber();  // SN

// PTZCmd, 8 bytes in hex
std::string moveCode(double x, double y, double zoom);  // speeds from -1 to 1; all 0: stop
std::string presetCode(const std::string& action, int number);  // goto, save, delete
struct PtzOrder {
  enum class Kind { Move, Goto, Save, Delete, Other } kind = Kind::Other;
  double x = 0, y = 0, zoom = 0;
  int preset = 0;
};
std::optional<PtzOrder> readPtz(const std::string& code);

// Alarms: method and type of the standard, and the events of this program
CameraEvent eventOf(const vss::xml::Node& alarm);
std::pair<int, int> alarmOf(const CameraEvent& e);  // method, type or 0
std::string localTime(int64_t ms);                  // 2026-01-31T12:00:00

// Digits 11 to 13 of an id say what it is. Everything that can have pictures.
bool isCamera(const std::string& id);

}  // namespace relay::gb
