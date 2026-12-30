#pragma once
// Small, namespace-agnostic XML reader for SOAP replies (ONVIF). Element and attribute names are
// stored without their prefix; only the predefined and numeric character entities are decoded
// (no DTDs: a document with an internal DOCTYPE subset is rejected).
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vss::xml {

struct Node {
  std::string name;  // local name ("Envelope" for <s:Envelope>)
  std::string text;  // text directly inside the element (entities decoded, trimmed)
  std::map<std::string, std::string> attrs;  // local names
  std::vector<Node> children;

  const Node* child(std::string_view localName) const;  // first direct child
  const Node* find(std::string_view localName) const;   // first descendant, depth first (self excluded)
  std::vector<const Node*> findAll(std::string_view localName) const;
  // text of the first descendant on a path of local names, e.g. path({"Resolution", "Width"})
  std::string path(std::initializer_list<std::string_view> names) const;
  std::string attr(std::string_view localName) const;
};

// nullopt + err on malformed input; maxDepth guards against pathological nesting.
std::optional<Node> parse(std::string_view doc, std::string* err = nullptr, int maxDepth = 64);

// Escapes &, <, >, " and ' for element text and attribute values.
std::string escape(std::string_view s);

}  // namespace vss::xml
