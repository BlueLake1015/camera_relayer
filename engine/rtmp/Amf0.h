#pragma once
// AMF0 (Action Message Format) value model, encoder and decoder used by RTMP
// command / data messages.
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace vss::rtmp::amf {

enum class Type : uint8_t {
  Number = 0x00,
  Boolean = 0x01,
  String = 0x02,
  Object = 0x03,
  Null = 0x05,
  Undefined = 0x06,
  EcmaArray = 0x08,
  ObjectEnd = 0x09,
  StrictArray = 0x0A,
  Date = 0x0B,
  LongString = 0x0C,
};

struct Value {
  Type type = Type::Null;
  double num = 0;      // Number, Date
  bool b = false;      // Boolean
  std::string str;     // String, LongString
  std::vector<std::string> keys;  // Object / EcmaArray property names
  std::vector<Value> vals;        // Object / EcmaArray values, StrictArray items

  static Value number(double v);
  static Value boolean(bool v);
  static Value string(std::string v);
  static Value null();
  static Value undefined();
  static Value object(std::vector<std::pair<std::string, Value>> props = {});
  static Value ecmaArray(std::vector<std::pair<std::string, Value>> props = {});

  bool isNumber() const { return type == Type::Number; }
  bool isString() const { return type == Type::String || type == Type::LongString; }
  bool isObject() const { return type == Type::Object || type == Type::EcmaArray; }

  Value& set(const std::string& key, Value v);           // object/ecma property
  const Value* get(const std::string& key) const;        // nullptr if missing
  std::string getString(const std::string& key, const std::string& def = {}) const;
  double getNumber(const std::string& key, double def = 0) const;
  std::string toString() const;  // debug representation
};

// Serializes values back-to-back (an RTMP command is a sequence of AMF0 values).
class Writer {
 public:
  void write(const Value& v);
  void writeString(const std::string& s) { write(Value::string(s)); }
  void writeNumber(double d) { write(Value::number(d)); }
  void writeNull() { write(Value::null()); }
  const std::string& data() const { return buf_; }
  std::string take() { return std::move(buf_); }

 private:
  void putU8(uint8_t v) { buf_.push_back(static_cast<char>(v)); }
  void putU16(uint16_t v);
  void putU32(uint32_t v);
  void putDouble(double d);
  void putUtf8(const std::string& s);  // 16-bit length prefix
  void putProps(const Value& v);
  std::string buf_;
};

class Reader {
 public:
  Reader(const uint8_t* data, size_t len) : p_(data), n_(len) {}
  bool read(Value& out, int depth = 0);
  bool eof() const { return pos_ >= n_; }
  size_t position() const { return pos_; }

 private:
  bool need(size_t k) const { return pos_ + k <= n_; }
  bool readUtf8(std::string& s);
  bool readProps(Value& out, int depth);
  const uint8_t* p_;
  size_t n_;
  size_t pos_ = 0;
};

// Decode every value in a buffer (stops at the first malformed value).
std::vector<Value> decodeAll(const uint8_t* data, size_t len);

}  // namespace vss::rtmp::amf
