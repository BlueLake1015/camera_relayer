#pragma once
#include <string>

namespace relay {
struct VerifyOptions {
  std::string input, rootFile;
  bool insecure = false, quiet = false;
  int seconds = 0;
};
// Checks the signatures of a file or stream and prints the result for every GOP.
// 0: everything valid, 1: changed, unsigned or untrusted video, 2: cannot read the input.
int verifyInput(const VerifyOptions& options);
}  // namespace relay
