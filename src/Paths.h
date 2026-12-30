#pragma once
#include <filesystem>

namespace relay {
std::filesystem::path programDir();
// Data folder without --data. The Qt interface looks there for the relay of this computer.
std::filesystem::path defaultDataDir();
inline constexpr const char* kFirstPasswordFile = "first-password.txt";
}  // namespace relay
