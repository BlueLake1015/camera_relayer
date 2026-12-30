#pragma once
// Encrypts private keys, passphrases and access tokens in the files of the data folder
// (AES-256-GCM). The master key is in its own file, readable only by the owner, or in the
// environment variable RELAY_MASTER_KEY (64 hex digits).
#include <optional>
#include <string_view>

#include "Common.h"

namespace relay {

class Vault {
 public:
  explicit Vault(const fs::path& keyFile);  // creates the file if needed; throws std::runtime_error
  // `label` says what the value is for: a sealed value cannot be used in another place.
  std::string seal(std::string_view plain, std::string_view label) const;
  std::optional<std::string> open(std::string_view sealed, std::string_view label) const;
  static bool sealed(std::string_view text);

 private:
  std::string key_;
};

// HKDF-Expand (RFC 5869, SHA-256): independent keys for different purposes from one random secret.
std::string deriveKey(std::string_view secret, std::string_view purpose, size_t length);

// Writes a file only the owner can read.
bool writePrivateFile(const fs::path& path, std::string_view data);

}  // namespace relay
