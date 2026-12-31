#pragma once
// Calls to the ONVIF services of one camera.
#include <atomic>
#include <stdexcept>

#include "core/Xml.h"
#include "relay/Http.h"

namespace relay::onvif {

using vss::xml::Node;

inline constexpr const char* kDevice = "http://www.onvif.org/ver10/device/wsdl";
inline constexpr const char* kMedia1 = "http://www.onvif.org/ver10/media/wsdl";
inline constexpr const char* kMedia2 = "http://www.onvif.org/ver20/media/wsdl";
inline constexpr const char* kPtz = "http://www.onvif.org/ver20/ptz/wsdl";
inline constexpr const char* kEvents = "http://www.onvif.org/ver10/events/wsdl";

// All errors are std::invalid_argument with a text for the user.
struct Refused : std::invalid_argument {
  Refused() : std::invalid_argument("The camera refuses the user name or password") {}
};
struct Unreachable : std::invalid_argument {
  using std::invalid_argument::invalid_argument;
};
[[noreturn]] void bad(const std::string& text);

class Soap {
 public:
  Soap(std::string user, std::string password, bool verifyTls) : user_(std::move(user)), password_(std::move(password)), http_(verifyTls) {}
  std::atomic<int64_t> clockOffsetMs{0};  // clock of the camera minus ours: it only accepts requests of "now"

  // For subscriptions: WS-Addressing with the action, and elements that the camera wants back.
  struct Extra {
    std::string action, elements, namespaces;
  };
  // The element in the body of the answer. `raw` gets the whole answer.
  Node call(const std::string& url, const std::string& request, bool login = true, const Extra* extra = nullptr, std::string* raw = nullptr);
  // <name xmlns="ns">content</name>
  Node call(const std::string& url, const char* ns, const std::string& name, const std::string& content = "") {
    return call(url, "<" + name + " xmlns=\"" + ns + "\">" + content + "</" + name + ">");
  }
  void readClock(const std::string& device);  // sets clockOffsetMs. Throws only Unreachable
  void cancel() { http_.cancel(); }           // ends a call in another thread, and all later ones

  static std::string withLogin(const std::string& url, const std::string& user, const std::string& password);

 private:
  std::string security() const;
  const std::string user_, password_;
  HttpClient http_;
};

// Address of the device service for what a user enters: a host is enough.
std::string deviceUrl(const std::string& text);
// Behind a router with port forwarding, cameras report their inner address: keep the one that works.
std::string sameHost(const std::string& reported, const std::string& reached);
std::string uuid();
std::string endpoint(const std::string& id);  // how a device with this id (32 hex digits) is known in discovery

}  // namespace relay::onvif
