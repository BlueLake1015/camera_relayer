#pragma once
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vss::util {

int64_t nowMs();     // wall clock, ms since epoch
int64_t steadyMs();  // monotonic clock, ms
std::string isoTime(int64_t epochMs);  // 2026-01-31T12:00:00.000Z
std::string httpDate(int64_t epochMs); // RFC 7231 IMF-fixdate
std::string uuid();                    // RFC 4122 v4

std::string toLower(std::string s);
std::string trim(std::string_view s);
std::vector<std::string> split(std::string_view s, char sep, bool skipEmpty = true);
std::string join(const std::vector<std::string>& v, std::string_view sep);
std::string replaceAll(std::string s, std::string_view from, std::string_view to);

// Text from outside for people and JSON: valid UTF-8 without control characters, at most `most` bytes.
std::string plainText(std::string_view s, size_t most = 100);
size_t utf8Length(std::string_view s);  // bytes of the character at the start, 0 if it is not valid

std::string urlEncode(std::string_view s, bool keepSlash = false);
std::string urlDecode(std::string_view s);
std::map<std::string, std::string> parseQuery(std::string_view q);
std::string buildQuery(const std::map<std::string, std::string>& q);

bool secureServiceUrl(const std::string& url);

struct Url {
  std::string scheme, user, password, host;
  int port = 0;
  std::string path = "/";
  std::string query;
  static std::optional<Url> parse(const std::string& url);
  int portOr(int def) const { return port > 0 ? port : def; }
  std::string pathAndQuery() const { return query.empty() ? path : path + "?" + query; }
};

// Stream names are "app/stream" style: segments of [A-Za-z0-9_.-], separated by '/'.
// Returns the matched IPv4 prefix length, or -1 on invalid input or mismatch.
int subnetMatch(std::string_view network,std::string_view ip);
bool isValidStreamName(std::string_view name);
std::string normalizeStreamName(std::string_view name);  // trims '/', strips query
// A request path with exactly one spelling on disk: no empty, "." or ".." segments, backslashes,
// control characters or (Windows) trailing dots, spaces and stream suffixes. Access rules compare
// the path as text, so anything else must be refused before they run.
bool isCanonicalPath(std::string_view path);

std::optional<std::string> readFile(const std::filesystem::path& p);
bool writeFile(const std::filesystem::path& p, std::string_view data);  // atomic (tmp + rename)
// Joins `rel` under `root`, returns empty path if the result escapes root.
std::filesystem::path safeJoin(const std::filesystem::path& root, std::string_view rel);
std::string mimeType(std::string_view path);

void setThreadName(const char* name);
std::string hostname();

}  // namespace vss::util
