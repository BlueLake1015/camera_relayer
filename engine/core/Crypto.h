#pragma once
// Thin wrappers over OpenSSL used for tokens, password hashing, CDN URL signing
// and API request signing (Akamai EdgeGrid, AWS SigV4, Cloudflare HMAC, ...).
#include <optional>
#include <string>
#include <string_view>

namespace vss::crypto {

std::string randomBytes(size_t n);
std::string randomToken(size_t bytes = 24);  // base64url, no padding

std::string md5(std::string_view data);       // raw digest
std::string sha1(std::string_view data);      // raw digest
std::string sha256(std::string_view data);    // raw digest
std::string sm3(std::string_view data);       // raw digest, GB/T 32905
std::string hmacSha1(std::string_view key, std::string_view data);
std::string hmacSha256(std::string_view key, std::string_view data);

std::string hex(std::string_view raw);
std::string unhex(std::string_view hex);
std::string base64(std::string_view raw);
std::string base64Url(std::string_view raw, bool pad = false);
std::optional<std::string> base64Decode(std::string_view in);  // accepts std + url alphabet

bool constantTimeEquals(std::string_view a, std::string_view b);

std::string pbkdf2Sha256(std::string_view password, std::string_view salt, int iterations,
                         size_t length);
// Stored format: pbkdf2-sha256$<iterations>$<salt b64>$<hash b64>
std::string hashPassword(std::string_view password);
bool verifyPassword(std::string_view password, std::string_view stored);

// RSA-SHA1 signature with a PEM private key (CloudFront signed URLs).
std::optional<std::string> rsaSha1Sign(std::string_view pemPrivateKey, std::string_view data);

// Ed25519 with raw keys. The 32-byte seed is the private key. Empty result or false on a bad key.
std::string ed25519PublicKey(std::string_view seed);
std::string ed25519Sign(std::string_view seed, std::string_view data);
bool ed25519Verify(std::string_view publicKey, std::string_view data, std::string_view signature);

// AES-256-GCM authenticated encryption (keys at rest). `key` must be 32 bytes. The result is
// nonce (12 bytes) | ciphertext | tag (16 bytes); `aad` is authenticated but not encrypted.
std::optional<std::string> aesGcmEncrypt(std::string_view key, std::string_view plain, std::string_view aad = {});
// Returns std::nullopt for a wrong key, tampered data or wrong aad.
std::optional<std::string> aesGcmDecrypt(std::string_view key, std::string_view sealed, std::string_view aad = {});

}  // namespace vss::crypto
