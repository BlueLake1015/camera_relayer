#include "rtmp/Amf0.h"

#include <cstring>
#include <sstream>

namespace vss::rtmp::amf {

Value Value::number(double v) {
  Value x;
  x.type = Type::Number;
  x.num = v;
  return x;
}
Value Value::boolean(bool v) {
  Value x;
  x.type = Type::Boolean;
  x.b = v;
  return x;
}
Value Value::string(std::string v) {
  Value x;
  x.type = v.size() > 0xFFFF ? Type::LongString : Type::String;
  x.str = std::move(v);
  return x;
}
Value Value::null() { return Value{}; }
Value Value::undefined() {
  Value x;
  x.type = Type::Undefined;
  return x;
}
Value Value::object(std::vector<std::pair<std::string, Value>> props) {
  Value x;
  x.type = Type::Object;
  for (auto& [k, v] : props) x.set(k, std::move(v));
  return x;
}
Value Value::ecmaArray(std::vector<std::pair<std::string, Value>> props) {
  Value x = object(std::move(props));
  x.type = Type::EcmaArray;
  return x;
}

Value& Value::set(const std::string& key, Value v) {
  for (size_t i = 0; i < keys.size(); ++i)
    if (keys[i] == key) return vals[i] = std::move(v);
  keys.push_back(key);
  vals.push_back(std::move(v));
  return vals.back();
}

const Value* Value::get(const std::string& key) const {
  for (size_t i = 0; i < keys.size() && i < vals.size(); ++i)
    if (keys[i] == key) return &vals[i];
  return nullptr;
}

std::string Value::getString(const std::string& key, const std::string& def) const {
  const Value* v = get(key);
  return v && v->isString() ? v->str : def;
}

double Value::getNumber(const std::string& key, double def) const {
  const Value* v = get(key);
  return v && v->isNumber() ? v->num : def;
}

std::string Value::toString() const {
  std::ostringstream o;
  switch (type) {
    case Type::Number: o << num; break;
    case Type::Boolean: o << (b ? "true" : "false"); break;
    case Type::String:
    case Type::LongString: o << '"' << str << '"'; break;
    case Type::Null: o << "null"; break;
    case Type::Undefined: o << "undefined"; break;
    case Type::Date: o << "date(" << num << ")"; break;
    case Type::StrictArray:
      o << '[';
      for (size_t i = 0; i < vals.size(); ++i) o << (i ? "," : "") << vals[i].toString();
      o << ']';
      break;
    default:
      o << '{';
      for (size_t i = 0; i < keys.size() && i < vals.size(); ++i)
        o << (i ? "," : "") << keys[i] << ':' << vals[i].toString();
      o << '}';
  }
  return o.str();
}

// ---------------------------------------------------------------- Writer

void Writer::putU16(uint16_t v) {
  putU8(static_cast<uint8_t>(v >> 8));
  putU8(static_cast<uint8_t>(v));
}
void Writer::putU32(uint32_t v) {
  putU16(static_cast<uint16_t>(v >> 16));
  putU16(static_cast<uint16_t>(v));
}
void Writer::putDouble(double d) {
  uint64_t u;
  std::memcpy(&u, &d, 8);
  for (int i = 7; i >= 0; --i) putU8(static_cast<uint8_t>(u >> (i * 8)));
}
void Writer::putUtf8(const std::string& s) {
  size_t n = s.size() > 0xFFFF ? 0xFFFF : s.size();
  putU16(static_cast<uint16_t>(n));
  buf_.append(s.data(), n);
}
void Writer::putProps(const Value& v) {
  for (size_t i = 0; i < v.keys.size() && i < v.vals.size(); ++i) {
    putUtf8(v.keys[i]);
    write(v.vals[i]);
  }
  putU16(0);
  putU8(static_cast<uint8_t>(Type::ObjectEnd));
}

void Writer::write(const Value& v) {
  switch (v.type) {
    case Type::Number:
      putU8(0x00);
      putDouble(v.num);
      break;
    case Type::Boolean:
      putU8(0x01);
      putU8(v.b ? 1 : 0);
      break;
    case Type::String:
    case Type::LongString:
      if (v.str.size() > 0xFFFF) {
        putU8(0x0C);
        putU32(static_cast<uint32_t>(v.str.size()));
        buf_ += v.str;
      } else {
        putU8(0x02);
        putUtf8(v.str);
      }
      break;
    case Type::Object:
      putU8(0x03);
      putProps(v);
      break;
    case Type::EcmaArray:
      putU8(0x08);
      putU32(static_cast<uint32_t>(v.keys.size()));
      putProps(v);
      break;
    case Type::StrictArray:
      putU8(0x0A);
      putU32(static_cast<uint32_t>(v.vals.size()));
      for (auto& x : v.vals) write(x);
      break;
    case Type::Date:
      putU8(0x0B);
      putDouble(v.num);
      putU16(0);
      break;
    case Type::Undefined:
      putU8(0x06);
      break;
    case Type::Null:
    default:
      putU8(0x05);
      break;
  }
}

// ---------------------------------------------------------------- Reader

bool Reader::readUtf8(std::string& s) {
  if (!need(2)) return false;
  size_t len = (static_cast<size_t>(p_[pos_]) << 8) | p_[pos_ + 1];
  pos_ += 2;
  if (!need(len)) return false;
  s.assign(reinterpret_cast<const char*>(p_ + pos_), len);
  pos_ += len;
  return true;
}

bool Reader::readProps(Value& out, int depth) {
  for (;;) {
    std::string key;
    if (!readUtf8(key)) return false;
    if (!need(1)) return false;
    if (key.empty() && p_[pos_] == static_cast<uint8_t>(Type::ObjectEnd)) {
      ++pos_;
      return true;
    }
    Value v;
    if (!read(v, depth + 1)) return false;
    out.keys.push_back(std::move(key));
    out.vals.push_back(std::move(v));
  }
}

bool Reader::read(Value& out, int depth) {
  if (depth > 32 || !need(1)) return false;
  uint8_t marker = p_[pos_++];
  out = Value{};
  switch (marker) {
    case 0x00: {  // number
      if (!need(8)) return false;
      uint64_t u = 0;
      for (int i = 0; i < 8; ++i) u = (u << 8) | p_[pos_ + static_cast<size_t>(i)];
      pos_ += 8;
      out.type = Type::Number;
      std::memcpy(&out.num, &u, 8);
      return true;
    }
    case 0x01:
      if (!need(1)) return false;
      out.type = Type::Boolean;
      out.b = p_[pos_++] != 0;
      return true;
    case 0x02:
      out.type = Type::String;
      return readUtf8(out.str);
    case 0x03:
      out.type = Type::Object;
      return readProps(out, depth);
    case 0x05:
      out.type = Type::Null;
      return true;
    case 0x06:
      out.type = Type::Undefined;
      return true;
    case 0x08:
      if (!need(4)) return false;
      pos_ += 4;  // advisory count; properties are terminated by ObjectEnd
      out.type = Type::EcmaArray;
      return readProps(out, depth);
    case 0x0A: {
      if (!need(4)) return false;
      uint32_t n = (uint32_t(p_[pos_]) << 24) | (uint32_t(p_[pos_ + 1]) << 16) |
                   (uint32_t(p_[pos_ + 2]) << 8) | p_[pos_ + 3];
      pos_ += 4;
      out.type = Type::StrictArray;
      for (uint32_t i = 0; i < n; ++i) {
        Value v;
        if (!read(v, depth + 1)) return false;
        out.vals.push_back(std::move(v));
      }
      return true;
    }
    case 0x0B: {
      if (!need(10)) return false;
      uint64_t u = 0;
      for (int i = 0; i < 8; ++i) u = (u << 8) | p_[pos_ + static_cast<size_t>(i)];
      pos_ += 10;  // double + int16 timezone
      out.type = Type::Date;
      std::memcpy(&out.num, &u, 8);
      return true;
    }
    case 0x0C: {
      if (!need(4)) return false;
      size_t n = (size_t(p_[pos_]) << 24) | (size_t(p_[pos_ + 1]) << 16) |
                 (size_t(p_[pos_ + 2]) << 8) | p_[pos_ + 3];
      pos_ += 4;
      if (!need(n)) return false;
      out.type = Type::LongString;
      out.str.assign(reinterpret_cast<const char*>(p_ + pos_), n);
      pos_ += n;
      return true;
    }
    case 0x0D:  // unsupported
      out.type = Type::Undefined;
      return true;
    default:
      return false;
  }
}

std::vector<Value> decodeAll(const uint8_t* data, size_t len) {
  std::vector<Value> out;
  Reader r(data, len);
  while (!r.eof()) {
    Value v;
    if (!r.read(v)) break;
    out.push_back(std::move(v));
  }
  return out;
}

}  // namespace vss::rtmp::amf
