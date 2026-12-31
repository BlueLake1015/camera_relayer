#pragma once
#include <filesystem>
#include <memory>
#include <string>

#include "core/Crypto.h"
#include "core/Json.h"
#include "core/Log.h"
#include "core/Util.h"

namespace relay {
using vss::jget;
using vss::json;
namespace fs = std::filesystem;
namespace crypto = vss::crypto;
namespace util = vss::util;
extern const char* const kVersion;  // from CMakeLists.txt
}  // namespace relay
