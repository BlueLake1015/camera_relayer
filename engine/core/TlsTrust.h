#pragma once
// Trusted CA certificates for OUTGOING TLS connections: FFmpeg (https/rtmps/tls pulls, VoD
// imports, HTTPS pushes) and cpp-httplib (webhooks, edge -> origin, cluster sync).
//
// FFmpeg >= 9 verifies peer certificates by default (tls_verify=1). With no ca_file it falls
// back to OpenSSL's default verify locations, which for the bundled OpenSSL point into the
// build tree (no certificates). FFmpeg's HLS/DASH demuxers also do not forward ca_file to the
// segment/key requests they open, so a per-request option is not enough. Instead, OpenSSL's
// default certificate file is set process-wide through SSL_CERT_FILE.
#include <filesystem>
#include <string>

namespace vss::tls {

struct TrustStore {
  std::string caFile;  // CA bundle OpenSSL uses by default ("" = none found)
  std::string source;  // "config" | "environment" | "system" | "windows-store" | ""
};

// Selects the CA bundle, in this order:
//   1. `configured` (server.ca_file) when non-empty,
//   2. SSL_CERT_FILE / SSL_CERT_DIR already present in the environment (left untouched),
//   3. the first well-known system bundle that exists (Debian/Ubuntu, RHEL/Fedora, SUSE,
//      Alpine, BSD/macOS),
//   4. on Windows: the "ROOT" system certificate store exported as PEM to `exportFile`.
// and exports it as SSL_CERT_FILE. Call once at startup, before threads open TLS connections.
TrustStore configureTrustStore(const std::string& configured, const std::filesystem::path& exportFile);

// Writes the certificates of the Windows "ROOT" store as PEM to `file`; returns how many were
// written (0 on failure or on other platforms).
int exportWindowsRootStore(const std::filesystem::path& file);

}  // namespace vss::tls
