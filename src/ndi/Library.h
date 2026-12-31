#pragma once
// NDI(R) is a registered trademark of Vizrt NDI AB, https://ndi.video. Its library is not part of
// this program: it is loaded if it is installed.
#include "Common.h"
#include "ndi/Processing.NDI.Lib.h"

namespace relay::ndi {

// Null, and why in `err`, if it is not installed. Looks again later.
const NDIlib_v5* library(std::string* err = nullptr);
std::string version();  // "" without the library

// Sources in the network of this computer: [{"name","address"}]. Takes about two seconds. `hosts`:
// also asks these, separated by commas. Throws std::invalid_argument without the library.
json find(const std::string& hosts);

}  // namespace relay::ndi
