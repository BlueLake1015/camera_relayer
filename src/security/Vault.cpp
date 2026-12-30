#include "security/Vault.h"

#include <cstdlib>
#include <stdexcept>

namespace relay {

static constexpr std::string_view kPrefix = "sealed:1:";

Vault::Vault(const fs::path& keyFile) {
  if (const char* env = std::getenv("RELAY_MASTER_KEY"); env && *env) {
    key_ = crypto::unhex(env);
    if (key_.size() != 32) throw std::runtime_error("RELAY_MASTER_KEY must have 64 hex digits");
    return;
  }
  if (auto text = util::readFile(keyFile)) {
    key_ = crypto::unhex(util::trim(*text));
    if (key_.size() != 32) throw std::runtime_error("damaged master key file " + keyFile.string());
    return;
  }
  std::error_code ec;
  if (fs::exists(keyFile, ec)) throw std::runtime_error("cannot read the master key file " + keyFile.string());
  key_ = crypto::randomBytes(32);
  if (!writePrivateFile(keyFile, crypto::hex(key_) + "\n"))
    throw std::runtime_error("cannot write the master key file " + keyFile.string());
}

std::string Vault::seal(std::string_view plain, std::string_view label) const {
  auto out = crypto::aesGcmEncrypt(key_, plain, label);
  if (!out) throw std::runtime_error("encryption failed");
  return std::string(kPrefix) + crypto::base64(*out);
}

bool Vault::sealed(std::string_view text) { return text.substr(0, kPrefix.size()) == kPrefix; }

std::optional<std::string> Vault::open(std::string_view text, std::string_view label) const {
  if (!sealed(text)) return std::nullopt;
  auto raw = crypto::base64Decode(text.substr(kPrefix.size()));
  return raw ? crypto::aesGcmDecrypt(key_, *raw, label) : std::nullopt;
}

std::string deriveKey(std::string_view secret, std::string_view purpose, size_t length) {
  std::string out, block;
  for (char i = 1; out.size() < length; ++i) {
    block = crypto::hmacSha256(secret, block + std::string(purpose) + i);
    out += block;
  }
  return out.substr(0, length);
}

bool writePrivateFile(const fs::path& path, std::string_view data) {
  std::error_code ec;
  fs::create_directories(path.parent_path(), ec);
  // The process runs with umask 077 on Linux, so the file is never readable by others. On
  // Windows it inherits the access rights of the data folder, which main() restricts.
  return util::writeFile(path, data);
}

}  // namespace relay
