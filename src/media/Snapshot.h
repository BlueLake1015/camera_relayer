#pragma once
#include "Common.h"
#include "hub/StreamHub.h"

namespace relay {

// The latest keyframe of a stream as JPEG. Waits up to `waitMs` for one. "" and `err` if there is none.
std::string snapshot(vss::hub::Stream& stream, int waitMs, std::string* err);

}  // namespace relay
