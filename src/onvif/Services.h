#pragma once
// The operations of the services device, media, media2, ptz and events. All cameras have one
// profile. Its token, and that of everything that belongs to it, is the id of the camera.
#include "onvif/Events.h"
#include "onvif/Message.h"

namespace relay::onvif {

struct Call {
  Relay& relay;
  Events& events;
  const Request& request;
  const Node& in;  // the operation
  std::string service;       // last part of the address
  std::string only;          // camera, "" for all
  std::string subscription;  // id
  AccessToken token;         // empty for operations without a login
};

struct Operation {
  const char *service, *name;
  bool open;  // without a login
  std::string (*run)(Call&);  // content of the answer. Throws Fault
};

// Null if no service has it. `service` decides if several do.
const Operation* findOperation(const std::string& service, const std::string& name);
// Prefix of the name space of a service, as declared in every answer
const char* prefixOf(const Operation& operation);

// Who a device is: a number of hex digits that only depends on `call.only` and, if the token is limited
// to certain cameras, on the token. Two such devices are not the same for a program.
std::string deviceId(const std::string& relayId, const std::string& only, const AccessToken& token);

}  // namespace relay::onvif
