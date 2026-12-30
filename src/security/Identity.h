#pragma once
// Certificates of this relay:
//   root CA (20 years) ─┬─ signing certificate: signs the video, replaced at every rotation
//                       └─ server certificate: HTTPS, RTSPS and RTMPS
// Receivers only need the root certificate. Signatures carry the signing certificate, so its
// rotation needs nothing from them.
#include <mutex>
#include <vector>

#include "security/Vault.h"

namespace relay {

struct SigningKey {
  std::string serial;     // hex
  std::string keyPem;
  std::string chainPem;   // signing certificate, then the root
  int64_t fromMs = 0;
};
using SigningKeyPtr = std::shared_ptr<const SigningKey>;

struct ServerCert {
  std::string certPem, keyPem;
};

class Identity {
 public:
  Identity(const Vault& vault, fs::path file, std::string relayName);  // throws std::runtime_error

  SigningKeyPtr signingKey() const;
  std::string rootPem() const;
  ServerCert serverCert() const;

  // Replaces keys that are due. `names` are the host names and addresses of the server
  // certificate; a change of them renews it. Returns {signing changed, server changed}.
  std::pair<bool, bool> tick(int64_t nowMs, int signingHours, int serverDays, const std::vector<std::string>& names);
  void rotateSigning(int64_t nowMs);
  // Uses a root of your own (PEM certificate and private key) and issues new certificates.
  bool importRoot(const std::string& certPem, const std::string& keyPem, std::string* err);
  json toJson() const;  // no private keys

 private:
  void issueSigning(int64_t nowMs);
  void issueServer(int64_t nowMs, const std::vector<std::string>& names);
  void save() const;

  const Vault& vault_;
  fs::path file_;
  std::string name_;
  mutable std::mutex mu_;
  std::string rootCert_, rootKey_;
  SigningKeyPtr signing_;
  ServerCert server_;
  int64_t serverFromMs_ = 0;
  std::vector<std::string> serverNames_;
  json history_ = json::array();  // former signing certificates: serial, from, until
};

// The certificate among `roots` (PEM, any number) that issued the last one of `chain`, or "".
std::string findIssuer(const std::string& chain, const std::string& roots);

// {"subject","serial","not_before","not_after","sha256"} of the first certificate.
json describeCertificate(const std::string& pem);

}  // namespace relay
