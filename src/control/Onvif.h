#pragma once
// Finds ONVIF cameras in the local network and asks them for the addresses of their streams
// (Profiles S and T). Adapted from the MSP server.
#include <vector>

#include "Common.h"

namespace relay::onvif {

// WS-Discovery from the given local addresses, at the same time. Blocks for `timeoutMs`.
// [{"id","address","url","name","hardware","location"}], sorted by address
json discover(const std::vector<std::string>& from, int timeoutMs);

// `device`: address of the device service, or a host with or without port.
// {"url","device":{"manufacturer","model","firmware","serial"},
//  "profiles":[{"token","name","codec","width","height","fps","kbps","audio","ptz","url"}]}
// The addresses contain user and password. Throws std::invalid_argument with a text for the user.
json probe(const std::string& device, const std::string& user, const std::string& password, bool verifyTls);

}  // namespace relay::onvif
