#pragma once
// Events in the form of ONVIF: from what a camera reports to standard topics, and the filters that
// clients use to choose among them.
#include <vector>

#include "control/Control.h"
#include "onvif/Message.h"

namespace relay::onvif {

using Items = std::vector<std::pair<std::string, std::string>>;  // name, value

struct Topic {
  const char* kind;    // CameraEvent::kind
  const char* path;    // without the prefix tns1:
  const char* source;  // items, separated by spaces
  const char* data;    // item, its type is boolean if it is a state
  bool state;          // has a beginning and an end
  bool each;           // one state for every source of a camera, such as an input
};
const std::vector<Topic>& topics();

struct Notice {
  std::string camera, topic, operation;  // operation: Initialized, Changed, "" if it is no state
  int64_t ms = 0;
  Items source, data;
  std::string xml() const;  // wsnt:NotificationMessage
};
Notice notice(const Topic& t, const std::string& camera, const std::string& where, bool on, const std::string& operation, int64_t ms);

// TopicSet of GetEventProperties
std::string topicSet();

// Concrete topic expression: paths with |, * and //. as in "tns1:VideoSource/MotionAlarm|tns1:Device//."
bool topicMatches(const std::string& expression, const std::string& topic);
// XPath as ONVIF allows it for messages, for example
// boolean(//tt:SimpleItem[@Name="Source" and @Value="gate"]) with and, or, not. Nothing if it is something else.
std::optional<bool> contentMatches(const std::string& expression, const Items& items);

}  // namespace relay::onvif
