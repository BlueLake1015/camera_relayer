#include "core/Xml.h"

#include <cctype>
#include <cstdlib>

namespace vss::xml {

const Node* Node::child(std::string_view n) const {
  for (const auto& c : children)
    if (c.name == n) return &c;
  return nullptr;
}

const Node* Node::find(std::string_view n) const {
  for (const auto& c : children) {
    if (c.name == n) return &c;
    if (const Node* d = c.find(n)) return d;
  }
  return nullptr;
}

std::vector<const Node*> Node::findAll(std::string_view n) const {
  std::vector<const Node*> out;
  for (const auto& c : children) {
    if (c.name == n) out.push_back(&c);
    auto sub = c.findAll(n);
    out.insert(out.end(), sub.begin(), sub.end());
  }
  return out;
}

std::string Node::path(std::initializer_list<std::string_view> names) const {
  const Node* cur = this;
  for (auto n : names) {
    cur = cur->find(n);
    if (!cur) return {};
  }
  return cur->text;
}

std::string Node::attr(std::string_view n) const {
  auto it = attrs.find(std::string(n));
  return it == attrs.end() ? std::string() : it->second;
}

namespace {

std::string localName(std::string_view qn) {
  auto c = qn.find(':');
  return std::string(c == std::string_view::npos ? qn : qn.substr(c + 1));
}

void appendUtf8(std::string& out, unsigned long cp) {
  if (cp < 0x80) {
    out += static_cast<char>(cp);
  } else if (cp < 0x800) {
    out += static_cast<char>(0xC0 | (cp >> 6));
    out += static_cast<char>(0x80 | (cp & 0x3F));
  } else if (cp < 0x10000) {
    out += static_cast<char>(0xE0 | (cp >> 12));
    out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
    out += static_cast<char>(0x80 | (cp & 0x3F));
  } else if (cp < 0x110000) {
    out += static_cast<char>(0xF0 | (cp >> 18));
    out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
    out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
    out += static_cast<char>(0x80 | (cp & 0x3F));
  }
}

std::string decode(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] != '&') {
      out += s[i];
      continue;
    }
    auto semi = s.find(';', i);
    if (semi == std::string_view::npos || semi - i > 12) {
      out += '&';
      continue;
    }
    std::string_view e = s.substr(i + 1, semi - i - 1);
    if (e == "lt") out += '<';
    else if (e == "gt") out += '>';
    else if (e == "amp") out += '&';
    else if (e == "quot") out += '"';
    else if (e == "apos") out += '\'';
    else if (!e.empty() && e[0] == '#') {
      std::string num(e.substr(1));
      unsigned long cp = (!num.empty() && (num[0] == 'x' || num[0] == 'X')) ? std::strtoul(num.c_str() + 1, nullptr, 16)
                                                                           : std::strtoul(num.c_str(), nullptr, 10);
      appendUtf8(out, cp);
    } else {
      out.append(s.substr(i, semi - i + 1));  // unknown entity: kept verbatim
    }
    i = semi;
  }
  return out;
}

std::string trim(std::string s) {
  size_t b = 0, e = s.size();
  while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
  while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
  return s.substr(b, e - b);
}

}  // namespace

std::optional<Node> parse(std::string_view d, std::string* err, int maxDepth) {
  auto fail = [&](const std::string& m) -> std::optional<Node> {
    if (err) *err = m;
    return std::nullopt;
  };
  size_t i = 0;
  if (d.size() >= 3 && static_cast<unsigned char>(d[0]) == 0xEF && static_cast<unsigned char>(d[1]) == 0xBB &&
      static_cast<unsigned char>(d[2]) == 0xBF)
    i = 3;
  Node root;  // synthetic: its single child is the document element
  std::vector<Node*> stack{&root};
  std::vector<std::string> rawText{""};
  while (i < d.size()) {
    if (d[i] != '<') {
      auto lt = d.find('<', i);
      if (lt == std::string_view::npos) lt = d.size();
      rawText.back().append(d.substr(i, lt - i));
      i = lt;
      continue;
    }
    if (d.compare(i, 4, "<!--") == 0) {
      auto e = d.find("-->", i + 4);
      if (e == std::string_view::npos) return fail("unterminated comment");
      i = e + 3;
    } else if (d.compare(i, 9, "<![CDATA[") == 0) {
      auto e = d.find("]]>", i + 9);
      if (e == std::string_view::npos) return fail("unterminated CDATA");
      // CDATA is literal: protect it from entity decoding by decoding the surrounding text now
      rawText.back() = decode(rawText.back());
      stack.back()->text += rawText.back();
      rawText.back().clear();
      stack.back()->text.append(d.substr(i + 9, e - i - 9));
      i = e + 3;
    } else if (d.compare(i, 2, "<?") == 0) {
      auto e = d.find("?>", i + 2);
      if (e == std::string_view::npos) return fail("unterminated processing instruction");
      i = e + 2;
    } else if (d.compare(i, 2, "<!") == 0) {  // DOCTYPE without an internal subset
      auto e = d.find('>', i + 2);
      if (e == std::string_view::npos) return fail("unterminated declaration");
      if (d.substr(i, e - i).find('[') != std::string_view::npos) return fail("DTDs are not supported");
      i = e + 1;
    } else if (d.compare(i, 2, "</") == 0) {
      auto e = d.find('>', i + 2);
      if (e == std::string_view::npos) return fail("unterminated end tag");
      std::string name = localName(trim(std::string(d.substr(i + 2, e - i - 2))));
      if (stack.size() < 2 || stack.back()->name != name) return fail("mismatched end tag </" + name + ">");
      stack.back()->text = trim(stack.back()->text + decode(rawText.back()));
      rawText.pop_back();
      stack.pop_back();
      i = e + 1;
    } else {  // start tag
      size_t j = i + 1;
      while (j < d.size() && !std::isspace(static_cast<unsigned char>(d[j])) && d[j] != '>' && d[j] != '/') ++j;
      Node n;
      n.name = localName(d.substr(i + 1, j - i - 1));
      if (n.name.empty()) return fail("empty element name");
      bool selfClose = false;
      for (;;) {  // attributes
        while (j < d.size() && std::isspace(static_cast<unsigned char>(d[j]))) ++j;
        if (j >= d.size()) return fail("unterminated start tag");
        if (d[j] == '>') {
          ++j;
          break;
        }
        if (d[j] == '/' && j + 1 < d.size() && d[j + 1] == '>') {
          selfClose = true;
          j += 2;
          break;
        }
        size_t k = j;
        while (k < d.size() && d[k] != '=' && !std::isspace(static_cast<unsigned char>(d[k])) && d[k] != '>') ++k;
        std::string an = localName(d.substr(j, k - j));
        while (k < d.size() && std::isspace(static_cast<unsigned char>(d[k]))) ++k;
        if (k >= d.size() || d[k] != '=') return fail("attribute without value in <" + n.name + ">");
        ++k;
        while (k < d.size() && std::isspace(static_cast<unsigned char>(d[k]))) ++k;
        if (k >= d.size() || (d[k] != '"' && d[k] != '\'')) return fail("unquoted attribute in <" + n.name + ">");
        const char q = d[k];
        auto e = d.find(q, k + 1);
        if (e == std::string_view::npos) return fail("unterminated attribute value");
        if (an != "xmlns") n.attrs[an] = decode(d.substr(k + 1, e - k - 1));
        j = e + 1;
      }
      stack.back()->text += decode(rawText.back());
      rawText.back().clear();
      stack.back()->children.push_back(std::move(n));
      if (!selfClose) {
        if (static_cast<int>(stack.size()) > maxDepth) return fail("document nested too deeply");
        stack.push_back(&stack.back()->children.back());
        rawText.emplace_back();
      }
      i = j;
    }
  }
  if (stack.size() != 1) return fail("unterminated element <" + stack.back()->name + ">");
  if (root.children.size() != 1) return fail(root.children.empty() ? "no document element" : "several document elements");
  return std::move(root.children.front());
}

std::string escape(std::string_view s) {
  std::string o;
  o.reserve(s.size());
  for (char c : s) {
    switch (c) {
      case '&': o += "&amp;"; break;
      case '<': o += "&lt;"; break;
      case '>': o += "&gt;"; break;
      case '"': o += "&quot;"; break;
      case '\'': o += "&apos;"; break;
      default: o += c;
    }
  }
  return o;
}

}  // namespace vss::xml
