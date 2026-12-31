#pragma once
// Requests and answers of the ONVIF server, without the HTTP library.
#include <optional>

#include "core/Xml.h"
#include "relay/Settings.h"

namespace relay::onvif {

using vss::xml::Node;

struct Request {
  std::string method, path, body;
  std::string authorization;  // header
  std::string token;          // access token in the address
  std::string host;           // the relay as the client calls it, with the port
  std::string local, remote;  // addresses of the connection
  bool tls = false;
};

struct Answer {
  int status = 200;
  std::string type = "application/soap+xml; charset=utf-8", body;
  std::string challenge;  // header WWW-Authenticate
};

// An error as ONVIF describes it, for example {true, "InvalidArgVal", "NoProfile", "..."}
struct Fault {
  bool sender = true;  // the request is wrong, otherwise the relay cannot do it
  std::string code, detail, text;
};

// Text for an element or attribute. What came from a camera or a user may contain anything.
std::string escaped(const std::string& text);
inline std::string element(const std::string& name, const std::string& content) { return "<" + name + ">" + content + "</" + name + ">"; }
inline std::string textElement(const std::string& name, const std::string& text) { return element(name, escaped(text)); }

}  // namespace relay::onvif
