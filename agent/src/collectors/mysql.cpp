/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * MySQL change monitor, see mysql.hpp. Wire formats follow the MySQL
 * client/server protocol and the binary log event layout of MySQL 8.
 */

#include "collectors/mysql.hpp"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <ctime>

#include "core/load.hpp"
#include "core/log.hpp"
#include "core/privops.hpp"

namespace eclipse::collectors::mysql {

using nlohmann::json;

namespace {

constexpr std::size_t kMaxEvent = 32u << 20;
constexpr std::size_t kKeepRows = 200;
constexpr std::size_t kMaxStored = 4100;
constexpr std::uint32_t kDefaultServerId = 0x45434c49;

constexpr std::uint32_t kLongPassword = 0x1;
constexpr std::uint32_t kLongFlag = 0x4;
constexpr std::uint32_t kProtocol41 = 0x200;
constexpr std::uint32_t kTransactions = 0x2000;
constexpr std::uint32_t kSecureConnection = 0x8000;
constexpr std::uint32_t kPluginAuth = 0x80000;
constexpr std::uint32_t kConnectAttrs = 0x100000;
constexpr std::uint32_t kPluginAuthLenenc = 0x200000;

const char* kNative = "mysql_native_password";
const char* kSha2 = "caching_sha2_password";

std::string digest(const EVP_MD* md, std::string_view a, std::string_view b = {}) {
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (ctx == nullptr) return {};
  EVP_DigestInit_ex(ctx, md, nullptr);
  EVP_DigestUpdate(ctx, a.data(), a.size());
  if (!b.empty()) EVP_DigestUpdate(ctx, b.data(), b.size());
  EVP_DigestFinal_ex(ctx, out, &len);
  EVP_MD_CTX_free(ctx);
  return std::string(reinterpret_cast<char*>(out), len);
}

void put_le(std::string& s, std::uint64_t v, int n) {
  for (int i = 0; i < n; ++i) s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

void put_lenenc(std::string& s, std::uint64_t v) {
  if (v < 0xfb) {
    s.push_back(static_cast<char>(v));
  } else if (v <= 0xffff) {
    s.push_back(static_cast<char>(0xfc));
    put_le(s, v, 2);
  } else if (v <= 0xffffff) {
    s.push_back(static_cast<char>(0xfd));
    put_le(s, v, 3);
  } else {
    s.push_back(static_cast<char>(0xfe));
    put_le(s, v, 8);
  }
}

void put_lenenc_str(std::string& s, std::string_view v) {
  put_lenenc(s, v.size());
  s.append(v);
}

std::string error_text(std::string_view p, std::uint16_t* code = nullptr) {
  db::Reader r(p);
  r.u8();
  auto c = static_cast<std::uint16_t>(r.le(2));
  if (code != nullptr) *code = c;
  if (!r.s.empty() && r.s[0] == '#') r.take(6);
  return "error " + std::to_string(c) + ": " + printable(r.s, 300);
}

std::string hex(std::string_view v) {
  static const char* d = "0123456789abcdef";
  std::string out = "0x";
  out.reserve(2 + 2 * v.size());
  for (unsigned char c : v) {
    out.push_back(d[c >> 4]);
    out.push_back(d[c & 15]);
  }
  return out;
}

/* Valid UTF-8 without control bytes other than tab and newlines. */
bool looks_text(std::string_view v) {
  std::size_t i = 0;
  while (i < v.size()) {
    auto c = static_cast<unsigned char>(v[i]);
    if (c < 0x80) {
      if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') return false;
      if (c == 0x7f) return false;
      ++i;
      continue;
    }
    int n = (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2 : (c & 0xF8) == 0xF0 ? 3 : -1;
    if (n < 0 || i + static_cast<std::size_t>(n) >= v.size()) return false;
    for (int k = 1; k <= n; ++k) {
      if ((static_cast<unsigned char>(v[i + k]) & 0xC0) != 0x80) return false;
    }
    i += static_cast<std::size_t>(n) + 1;
  }
  return true;
}

std::string text_or_hex(std::string_view v, const Column& c) {
  if (c.binary || (!c.charset_known && !looks_text(v))) return hex(v);
  return std::string(v);
}

/* Keeps a long value comparable without keeping all of it: the cut text
   plus its length and a hash, past the point an event ever shows. */
void clip(std::string& s) {
  if (s.size() <= kMaxStored) return;
  std::uint64_t h = 1469598103934665603ull;
  for (unsigned char c : s) {
    h ^= c;
    h *= 1099511628211ull;
  }
  char tail[48];
  (void)std::snprintf(tail, sizeof tail, "\x01%zu:%016llx", s.size(), static_cast<unsigned long long>(h));
  s.resize(kMaxStored);
  s += tail;
}

template <typename T>
std::string num(T v) {
  char buf[64];
  auto r = std::to_chars(buf, buf + sizeof buf, v);
  return std::string(buf, r.ptr);
}

std::string two(unsigned v) {
  char b[8];
  (void)std::snprintf(b, sizeof b, "%02u", v % 100);
  return b;
}

std::string frac_text(std::uint32_t micro, int fsp) {
  if (fsp <= 0) return "";
  char b[8];
  (void)std::snprintf(b, sizeof b, "%06u", micro % 1000000);
  return "." + std::string(b, static_cast<std::size_t>(std::min(fsp, 6)));
}

std::uint32_t read_frac(db::Reader& r, int fsp) {
  switch ((fsp + 1) / 2) {
    case 1:
      return static_cast<std::uint32_t>(r.be(1) * 10000);
    case 2:
      return static_cast<std::uint32_t>(r.be(2) * 100);
    case 3:
      return static_cast<std::uint32_t>(r.be(3));
    default:
      return 0;
  }
}

std::string utc_text(std::int64_t secs) {
  std::time_t t = static_cast<std::time_t>(secs);
  std::tm tm{};
  gmtime_r(&t, &tm);
  char b[80];
  (void)std::snprintf(b, sizeof b, "%04d-%02d-%02d %02d:%02d:%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour,
                tm.tm_min, tm.tm_sec);
  return b;
}

bool is_numeric(std::uint8_t t) {
  switch (t) {
    case kTiny:
    case kShort:
    case kInt24:
    case kLong:
    case kLongLong:
    case kNewDecimal:
    case kFloat:
    case kDouble:
      return true;
    default:
      return false;
  }
}

bool is_character(std::uint8_t t) {
  switch (t) {
    case kString:
    case kVarString:
    case kVarchar:
    case kBlob:
    case kTinyBlob:
    case kMediumBlob:
    case kLongBlob:
      return true;
    default:
      return false;
  }
}

std::uint8_t real_type(const Column& c) {
  std::uint8_t t = c.type;
  std::uint32_t len = 0;
  if (t == kString) string_type(c, t, len);
  return t;
}

/* ---- binary JSON ---- */

bool read_varlen(db::Reader& r, std::uint64_t& n) {
  n = 0;
  for (int i = 0; i < 5; ++i) {
    auto b = r.u8();
    if (r.bad) return false;
    n |= static_cast<std::uint64_t>(b & 0x7f) << (7 * i);
    if ((b & 0x80) == 0) return true;
  }
  return false;
}

bool jvalue(std::uint8_t t, std::string_view v, int depth, json& out);

bool jcontainer(std::string_view v, bool large, bool object, int depth, json& out) {
  db::Reader r(v);
  const std::size_t w = large ? 4 : 2;
  auto count = r.le(w);
  auto size = r.le(w);
  if (r.bad || size > v.size() || count > size) return false;
  std::vector<std::string_view> keys;
  if (object) {
    for (std::uint64_t i = 0; i < count; ++i) {
      auto off = r.le(w);
      auto len = r.le(2);
      if (r.bad || off + len > v.size()) return false;
      keys.push_back(v.substr(off, len));
    }
  }
  out = object ? json::object() : json::array();
  for (std::uint64_t i = 0; i < count; ++i) {
    auto t = r.u8();
    const bool inl = t == 0x04 || t == 0x05 || t == 0x06 || (large && (t == 0x07 || t == 0x08));
    json item;
    if (inl) {
      auto raw = r.take(w);
      if (r.bad || !jvalue(t, raw, depth + 1, item)) return false;
    } else {
      auto off = r.le(w);
      if (r.bad || off >= v.size() || !jvalue(t, v.substr(off), depth + 1, item)) return false;
    }
    if (object) {
      out[std::string(keys[i])] = std::move(item);
    } else {
      out.push_back(std::move(item));
    }
  }
  return !r.bad;
}

bool jvalue(std::uint8_t t, std::string_view v, int depth, json& out) {
  if (depth > 100) return false;
  db::Reader r(v);
  switch (t) {
    case 0x00:
    case 0x01:
      return jcontainer(v, t == 0x01, true, depth, out);
    case 0x02:
    case 0x03:
      return jcontainer(v, t == 0x03, false, depth, out);
    case 0x04: {
      auto l = r.u8();
      out = l == 1 ? json(true) : l == 2 ? json(false) : json(nullptr);
      break;
    }
    case 0x05:
      out = static_cast<std::int16_t>(r.le(2));
      break;
    case 0x06:
      out = static_cast<std::uint16_t>(r.le(2));
      break;
    case 0x07:
      out = static_cast<std::int32_t>(r.le(4));
      break;
    case 0x08:
      out = static_cast<std::uint32_t>(r.le(4));
      break;
    case 0x09:
      out = static_cast<std::int64_t>(r.le(8));
      break;
    case 0x0a:
      out = static_cast<std::uint64_t>(r.le(8));
      break;
    case 0x0b: {
      auto bits = r.le(8);
      double d;
      std::memcpy(&d, &bits, sizeof d);
      out = d;
      break;
    }
    case 0x0c: {
      std::uint64_t n = 0;
      if (!read_varlen(r, n)) return false;
      out = std::string(r.take(static_cast<std::size_t>(n)));
      break;
    }
    case 0x0f: {
      auto ft = r.u8();
      std::uint64_t n = 0;
      if (!read_varlen(r, n)) return false;
      auto data = r.take(static_cast<std::size_t>(n));
      if (r.bad) return false;
      if (ft == kNewDecimal && data.size() >= 2) {
        db::Reader d(data);
        int p = d.u8(), s = d.u8();
        std::string text;
        if (decode_decimal(d, p, s, text)) {
          out = text;
          break;
        }
      }
      out = hex(data);
      break;
    }
    default:
      return false;
  }
  return !r.bad;
}

}

std::string native_scramble(std::string_view password, std::string_view nonce) {
  if (password.empty()) return {};
  auto s1 = digest(EVP_sha1(), password);
  auto s2 = digest(EVP_sha1(), s1);
  auto s3 = digest(EVP_sha1(), nonce.substr(0, 20), s2);
  for (std::size_t i = 0; i < s1.size() && i < s3.size(); ++i) s1[i] = static_cast<char>(s1[i] ^ s3[i]);
  return s1;
}

std::string sha2_scramble(std::string_view password, std::string_view nonce) {
  if (password.empty()) return {};
  auto m1 = digest(EVP_sha256(), password);
  auto m2 = digest(EVP_sha256(), m1);
  auto m3 = digest(EVP_sha256(), m2, nonce.substr(0, 20));
  for (std::size_t i = 0; i < m1.size() && i < m3.size(); ++i) m1[i] = static_cast<char>(m1[i] ^ m3[i]);
  return m1;
}

void string_type(const Column& c, std::uint8_t& type, std::uint32_t& length) {
  type = c.type;
  length = 0;
  if (c.type == kEnum || c.type == kSet) {
    length = c.m1;
    return;
  }
  if (c.type != kString) return;
  const std::uint8_t b0 = c.m0, b1 = c.m1;
  if (b0 == 0) {
    length = b1;
  } else if ((b0 & 0x30) != 0x30) {
    length = b1 | (static_cast<std::uint32_t>((b0 & 0x30) ^ 0x30) << 4);
    type = static_cast<std::uint8_t>(b0 | 0x30);
  } else {
    type = b0;
    length = b1;
  }
}

bool parse_table_map(std::string_view body, std::size_t post_len, TableMap& out) {
  out = TableMap{};
  db::Reader r(body);
  const std::size_t idw = post_len == 6 ? 4 : 6;
  out.id = r.le(idw);
  r.le(2);
  if (post_len > idw + 2) r.take(post_len - idw - 2);
  auto dlen = r.u8();
  out.db = std::string(r.take(dlen));
  r.u8();
  auto tlen = r.u8();
  out.table = std::string(r.take(tlen));
  r.u8();
  auto n = r.lenenc();
  if (r.bad || n == 0 || n > 4096) return false;
  auto types = r.take(static_cast<std::size_t>(n));
  auto meta = r.take(static_cast<std::size_t>(r.lenenc()));
  r.take(static_cast<std::size_t>((n + 7) / 8));
  if (r.bad) return false;

  out.cols.resize(static_cast<std::size_t>(n));
  db::Reader m(meta);
  for (std::size_t i = 0; i < out.cols.size(); ++i) {
    auto& c = out.cols[i];
    c.type = static_cast<std::uint8_t>(types[i]);
    c.name = "@" + std::to_string(i + 1);
    switch (c.type) {
      case kFloat:
      case kDouble:
      case kBlob:
      case kTinyBlob:
      case kMediumBlob:
      case kLongBlob:
      case kGeometry:
      case kJson:
      case kVector:
      case kTimestamp2:
      case kDatetime2:
      case kTime2:
        c.m0 = m.u8();
        break;
      case kVarchar:
      case kVarString:
      case kBit:
      case kNewDecimal:
      case kString:
      case kEnum:
      case kSet:
        c.m0 = m.u8();
        c.m1 = m.u8();
        break;
      default:
        break;
    }
  }
  if (m.bad) return false;

  std::vector<std::size_t> chars, enums, sets;
  for (std::size_t i = 0; i < out.cols.size(); ++i) {
    auto t = real_type(out.cols[i]);
    if (is_character(t)) chars.push_back(i);
    if (t == kEnum) enums.push_back(i);
    if (t == kSet) sets.push_back(i);
  }

  /* Optional metadata (MySQL 8): type, length, value. */
  while (!r.empty() && !r.bad) {
    auto t = r.u8();
    auto v = r.take(static_cast<std::size_t>(r.lenenc()));
    if (r.bad) break;
    db::Reader x(v);
    switch (t) {
      case 1: { /* signedness, numeric columns, most significant bit first */
        std::size_t k = 0;
        for (auto& c : out.cols) {
          if (!is_numeric(c.type)) continue;
          if (k / 8 < v.size()) c.is_unsigned = ((static_cast<unsigned char>(v[k / 8]) >> (7 - k % 8)) & 1) != 0;
          ++k;
        }
        break;
      }
      case 2: { /* default charset, then exceptions */
        auto def = x.lenenc();
        for (auto i : chars) {
          out.cols[i].binary = def == 63;
          out.cols[i].charset_known = true;
        }
        while (!x.empty() && !x.bad) {
          auto idx = x.lenenc();
          auto coll = x.lenenc();
          if (!x.bad && idx < chars.size()) out.cols[chars[idx]].binary = coll == 63;
        }
        break;
      }
      case 3: { /* charset per character column */
        for (auto i : chars) {
          auto coll = x.lenenc();
          if (x.bad) break;
          out.cols[i].binary = coll == 63;
          out.cols[i].charset_known = true;
        }
        break;
      }
      case 4: { /* column names */
        std::vector<std::string> names;
        while (!x.empty() && !x.bad) names.emplace_back(x.lenenc_str());
        if (!x.bad && names.size() == out.cols.size()) {
          for (std::size_t i = 0; i < names.size(); ++i) out.cols[i].name = names[i];
          out.names_known = true;
        }
        break;
      }
      case 5:
      case 6: { /* SET and ENUM value names */
        const auto& list = t == 5 ? sets : enums;
        for (auto i : list) {
          auto cnt = x.lenenc();
          if (x.bad || cnt > 65535) break;
          std::vector<std::string> vals;
          for (std::uint64_t k = 0; k < cnt && !x.bad; ++k) vals.emplace_back(x.lenenc_str());
          if (!x.bad) out.cols[i].enum_values = std::move(vals);
        }
        break;
      }
      case 8: { /* primary key columns */
        while (!x.empty() && !x.bad) {
          auto idx = x.lenenc();
          if (!x.bad && idx < out.cols.size()) out.cols[idx].key = true;
        }
        out.key_known = true;
        break;
      }
      case 9: { /* primary key columns with prefix lengths */
        while (!x.empty() && !x.bad) {
          auto idx = x.lenenc();
          x.lenenc();
          if (!x.bad && idx < out.cols.size()) out.cols[idx].key = true;
        }
        out.key_known = true;
        break;
      }
      default:
        break;
    }
  }
  return true;
}

bool decode_decimal(db::Reader& r, int precision, int scale, std::string& out) {
  static const int dig2bytes[10] = {0, 1, 1, 2, 2, 3, 3, 4, 4, 4};
  if (precision <= 0 || precision > 65 || scale < 0 || scale > precision) return false;
  const int intg = precision - scale;
  const int intg0 = intg / 9, intg0x = intg % 9, frac0 = scale / 9, frac0x = scale % 9;
  const std::size_t size = 4 * static_cast<std::size_t>(intg0 + frac0) +
                           static_cast<std::size_t>(dig2bytes[intg0x] + dig2bytes[frac0x]);
  auto raw = r.take(size);
  if (r.bad || raw.empty()) return false;
  std::string b(raw);
  const bool neg = (static_cast<unsigned char>(b[0]) & 0x80) == 0;
  b[0] = static_cast<char>(b[0] ^ 0x80);
  if (neg) {
    for (auto& ch : b) ch = static_cast<char>(~ch);
  }
  std::size_t pos = 0;
  auto rd = [&](int n) {
    std::uint32_t v = 0;
    for (int i = 0; i < n; ++i) v = (v << 8) | static_cast<unsigned char>(b[pos++]);
    return v;
  };
  auto pad = [](std::uint32_t v, int width) {
    char buf[16];
    (void)std::snprintf(buf, sizeof buf, "%0*u", width, v);
    return std::string(buf);
  };
  std::string ip, fp;
  if (intg0x > 0) ip += pad(rd(dig2bytes[intg0x]), intg0x);
  for (int i = 0; i < intg0; ++i) ip += pad(rd(4), 9);
  for (int i = 0; i < frac0; ++i) fp += pad(rd(4), 9);
  if (frac0x > 0) fp += pad(rd(dig2bytes[frac0x]), frac0x);
  auto nz = ip.find_first_not_of('0');
  ip = nz == std::string::npos ? "0" : ip.substr(nz);
  out = (neg ? "-" : "") + ip + (scale > 0 ? "." + fp : "");
  return true;
}

bool decode_json(std::string_view data, std::string& out) {
  if (data.empty()) {
    out = "null";
    return true;
  }
  json j;
  if (!jvalue(static_cast<std::uint8_t>(data[0]), data.substr(1), 0, j)) return false;
  out = j.dump(-1, ' ', false, json::error_handler_t::replace);
  return true;
}

bool decode_value(db::Reader& r, const Column& c, std::string& out) {
  std::uint8_t type = c.type;
  std::uint32_t slen = 0;
  if (type == kString || type == kEnum || type == kSet) string_type(c, type, slen);
  out.clear();
  switch (type) {
    case kTiny: {
      auto v = r.le(1);
      out = c.is_unsigned ? num(v) : num(static_cast<std::int8_t>(v));
      break;
    }
    case kShort: {
      auto v = r.le(2);
      out = c.is_unsigned ? num(v) : num(static_cast<std::int16_t>(v));
      break;
    }
    case kInt24: {
      auto v = r.le(3);
      if (c.is_unsigned) {
        out = num(v);
      } else {
        std::int32_t s = static_cast<std::int32_t>(v);
        if ((v & 0x800000) != 0) s = static_cast<std::int32_t>(v | 0xff000000u);
        out = num(s);
      }
      break;
    }
    case kLong: {
      auto v = r.le(4);
      out = c.is_unsigned ? num(v) : num(static_cast<std::int32_t>(v));
      break;
    }
    case kLongLong: {
      auto v = r.le(8);
      out = c.is_unsigned ? num(v) : num(static_cast<std::int64_t>(v));
      break;
    }
    case kYear: {
      auto v = r.le(1);
      out = v == 0 ? "0000" : num(1900 + v);
      break;
    }
    case kFloat: {
      auto bits = static_cast<std::uint32_t>(r.le(4));
      float f;
      std::memcpy(&f, &bits, sizeof f);
      out = num(f);
      break;
    }
    case kDouble: {
      auto bits = r.le(8);
      double d;
      std::memcpy(&d, &bits, sizeof d);
      out = num(d);
      break;
    }
    case kNewDecimal:
      if (!decode_decimal(r, c.m0, c.m1, out)) return false;
      break;
    case kDate:
    case kNewDate: {
      auto v = static_cast<std::uint32_t>(r.le(3));
      char b[16];
      (void)std::snprintf(b, sizeof b, "%04u-%02u-%02u", v >> 9, (v >> 5) & 15, v & 31);
      out = b;
      break;
    }
    case kTime: {
      auto v = static_cast<std::uint32_t>(r.le(3));
      out = two(v / 10000) + ":" + two(v / 100) + ":" + two(v);
      break;
    }
    case kDatetime: {
      auto v = r.le(8);
      auto d = static_cast<std::uint32_t>(v / 1000000), t = static_cast<std::uint32_t>(v % 1000000);
      char b[32];
      (void)std::snprintf(b, sizeof b, "%04u-%02u-%02u %02u:%02u:%02u", d / 10000, (d / 100) % 100, d % 100, t / 10000,
                    (t / 100) % 100, t % 100);
      out = b;
      break;
    }
    case kTimestamp:
      out = utc_text(static_cast<std::int64_t>(r.le(4)));
      break;
    case kTimestamp2: {
      auto secs = static_cast<std::int64_t>(r.be(4));
      auto micro = read_frac(r, c.m0);
      out = utc_text(secs) + frac_text(micro, c.m0);
      break;
    }
    case kDatetime2: {
      auto v = static_cast<std::int64_t>(r.be(5)) - 0x8000000000LL;
      auto micro = read_frac(r, c.m0);
      if (v < 0) v = -v;
      const std::int64_t ymd = v >> 17, hms = v % (1 << 17), ym = ymd >> 5;
      char b[40];
      (void)std::snprintf(b, sizeof b, "%04lld-%02lld-%02lld %02lld:%02lld:%02lld", static_cast<long long>(ym / 13),
                    static_cast<long long>(ym % 13), static_cast<long long>(ymd % 32), static_cast<long long>(hms >> 12),
                    static_cast<long long>((hms >> 6) % 64), static_cast<long long>(hms % 64));
      out = std::string(b) + frac_text(micro, c.m0);
      break;
    }
    case kTime2: {
      const int nb = (c.m0 + 1) / 2;
      std::int64_t packed = 0;
      if (nb == 3) {
        packed = static_cast<std::int64_t>(r.be(6)) - 0x800000000000LL;
      } else {
        std::int64_t ip = static_cast<std::int64_t>(r.be(3)) - 0x800000;
        std::int64_t frac = 0;
        if (nb == 1) {
          frac = static_cast<std::int64_t>(r.be(1));
          if (ip < 0 && frac != 0) {
            ++ip;
            frac -= 0x100;
          }
          frac *= 10000;
        } else if (nb == 2) {
          frac = static_cast<std::int64_t>(r.be(2));
          if (ip < 0 && frac != 0) {
            ++ip;
            frac -= 0x10000;
          }
          frac *= 100;
        }
        packed = ip * (1LL << 24) + frac;
      }
      const bool neg = packed < 0;
      if (neg) packed = -packed;
      const std::int64_t ip = packed >> 24;
      const auto micro = static_cast<std::uint32_t>(packed & 0xffffff);
      char b[32];
      (void)std::snprintf(b, sizeof b, "%s%02lld:%02lld:%02lld", neg ? "-" : "", static_cast<long long>((ip >> 12) & 0x3ff),
                    static_cast<long long>((ip >> 6) & 63), static_cast<long long>(ip & 63));
      out = std::string(b) + frac_text(micro, c.m0);
      break;
    }
    case kVarchar:
    case kVarString: {
      const std::uint32_t maxlen = c.m0 | (static_cast<std::uint32_t>(c.m1) << 8);
      auto n = r.le(maxlen < 256 ? 1 : 2);
      out = text_or_hex(r.take(static_cast<std::size_t>(n)), c);
      break;
    }
    case kString: {
      auto n = r.le(slen < 256 ? 1 : 2);
      out = text_or_hex(r.take(static_cast<std::size_t>(n)), c);
      break;
    }
    case kEnum: {
      auto v = r.le(slen == 2 ? 2 : 1);
      if (v == 0) {
        out = "";
      } else if (v <= c.enum_values.size()) {
        out = c.enum_values[static_cast<std::size_t>(v - 1)];
      } else {
        out = num(v);
      }
      break;
    }
    case kSet: {
      const std::size_t n = std::clamp<std::uint32_t>(slen, 1, 8);
      auto v = r.le(n);
      if (c.enum_values.empty()) {
        out = num(v);
      } else {
        for (std::size_t i = 0; i < 64 && i < c.enum_values.size(); ++i) {
          if (((v >> i) & 1) == 0) continue;
          if (!out.empty()) out += ",";
          out += c.enum_values[i];
        }
      }
      break;
    }
    case kBit: {
      /* m0 is the bit count past the whole bytes (0..7); anything larger
         would shift past the 64-bit value below. */
      const std::size_t nbytes = c.m1 + (c.m0 != 0 ? 1 : 0);
      if (c.m0 > 7 || nbytes > 8) return false;
      auto v = r.be(nbytes);
      const std::size_t bits = static_cast<std::size_t>(c.m1) * 8 + c.m0;
      out = "b'";
      for (std::size_t i = bits; i-- > 0;) out.push_back(((v >> i) & 1) != 0 ? '1' : '0');
      out += "'";
      break;
    }
    case kBlob:
    case kTinyBlob:
    case kMediumBlob:
    case kLongBlob:
    case kGeometry:
    case kJson:
    case kVector: {
      if (c.m0 < 1 || c.m0 > 4) return false;
      auto n = r.le(c.m0);
      auto data = r.take(static_cast<std::size_t>(n));
      if (r.bad) return false;
      if (type == kJson) {
        if (!decode_json(data, out)) out = hex(data);
      } else if (type == kGeometry || type == kVector) {
        out = hex(data);
      } else {
        out = text_or_hex(data, c);
      }
      break;
    }
    case kNull:
      break;
    default:
      return false;
  }
  return !r.bad;
}

bool parse_rows(std::string_view body, std::uint8_t type, std::size_t post_len, const TableMap& tm, std::size_t keep,
                RowsEvent& out, std::string& err) {
  out = RowsEvent{};
  db::Reader r(body);
  const bool v2 = type >= 30 && type <= 32;
  const std::size_t idw = post_len == 6 ? 4 : 6;
  out.table_id = r.le(idw);
  out.flags = static_cast<std::uint16_t>(r.le(2));
  std::size_t used = idw + 2;
  if (v2) {
    auto extra = r.le(2);
    used += 2;
    if (extra < 2) {
      err = "bad extra data length";
      return false;
    }
    r.take(static_cast<std::size_t>(extra - 2));
  }
  if (post_len > used) r.take(post_len - used);
  const int kind = v2 ? type - 30 : type - 23; /* 0 write, 1 update, 2 delete */
  out.op = kind == 0 ? "insert" : kind == 1 ? "update" : "delete";
  auto n = r.lenenc();
  if (r.bad || n != tm.cols.size()) {
    err = "column count does not match the table map";
    return false;
  }
  const std::size_t nb = static_cast<std::size_t>((n + 7) / 8);
  auto bm1 = r.take(nb);
  auto bm2 = kind == 1 ? r.take(nb) : bm1;
  if (r.bad) {
    err = "truncated rows event";
    return false;
  }
  auto bit = [](std::string_view bm, std::size_t i) {
    return (static_cast<unsigned char>(bm[i / 8]) >> (i % 8) & 1) != 0;
  };
  auto image = [&](std::string_view bm, std::vector<std::optional<std::string>>& vals, std::vector<bool>& unknown) {
    std::size_t present = 0;
    for (std::size_t i = 0; i < n; ++i) present += bit(bm, i) ? 1 : 0;
    auto nulls = r.take((present + 7) / 8);
    vals.assign(static_cast<std::size_t>(n), std::nullopt);
    unknown.assign(static_cast<std::size_t>(n), true);
    std::size_t j = 0;
    for (std::size_t i = 0; i < n && !r.bad; ++i) {
      if (!bit(bm, i)) continue;
      unknown[i] = false;
      const bool is_null = bit(nulls, j++);
      if (is_null) continue;
      std::string v;
      if (!decode_value(r, tm.cols[i], v)) {
        err = "cannot decode column " + tm.cols[i].name + " of type " + std::to_string(tm.cols[i].type);
        return false;
      }
      clip(v);
      vals[i] = std::move(v);
    }
    return !r.bad;
  };
  while (!r.empty()) {
    /* An image with no columns in its bitmap reads no bytes; the loop
       would then never reach the end of the event. */
    const std::size_t before_row = r.s.size();
    db::RowChange rc;
    bool ok = true;
    if (kind == 0) {
      ok = image(bm1, rc.after, rc.unknown_after);
      rc.has_after = true;
    } else if (kind == 1) {
      ok = image(bm1, rc.before, rc.unknown_before) && image(bm2, rc.after, rc.unknown_after);
      rc.has_before = rc.has_after = true;
    } else {
      ok = image(bm1, rc.before, rc.unknown_before);
      rc.has_before = true;
    }
    if (!ok || r.bad) {
      if (err.empty()) err = "truncated row";
      return false;
    }
    if (r.s.size() == before_row) {
      err = "row image is empty but the event has more data";
      return false;
    }
    ++out.row_count;
    if (out.rows.size() < keep) out.rows.push_back(std::move(rc));
  }
  return true;
}

/* ---- client ---- */

bool Client::write_packet(std::string_view payload, std::int64_t deadline, std::string& err) {
  std::string buf;
  for (;;) {
    const std::size_t n = std::min<std::size_t>(payload.size(), 0xffffff);
    buf.clear();
    put_le(buf, n, 3);
    buf.push_back(static_cast<char>(seq_++));
    buf.append(payload.substr(0, n));
    if (!conn_.write_all(buf, deadline, err)) return false;
    payload.remove_prefix(n);
    if (n < 0xffffff) return true;
  }
}

bool Client::read_packet(std::string& payload, std::int64_t deadline, std::string& err) {
  payload.clear();
  for (;;) {
    std::string h;
    if (!conn_.read_exact(4, h, deadline, err)) return false;
    const std::size_t len = static_cast<unsigned char>(h[0]) | (static_cast<unsigned char>(h[1]) << 8) |
                            (static_cast<std::size_t>(static_cast<unsigned char>(h[2])) << 16);
    seq_ = static_cast<std::uint8_t>(static_cast<unsigned char>(h[3]) + 1);
    if (payload.size() + len > (64u << 20)) {
      err = "packet too large";
      return false;
    }
    if (len > 0 && !conn_.read_exact(len, payload, deadline, err)) return false;
    if (len < 0xffffff) return true;
  }
}

void Client::close() {
  conn_.close();
  seq_ = 0;
}

bool Client::connect(const MysqlOptions& o, const std::string& password, std::int64_t deadline, std::string& err) {
  close();
  if (privops::Broker* b = privops::broker()) {
    /* D311: the broker logs in; the password never reaches collect. */
    nlohmann::json facts;
    const int fd = b->db_connect("mysql", "", false, facts, err);
    if (fd < 0) return false;
    conn_.adopt(fd);
    version_ = printable(facts.value("version", std::string()), 64);
    thread_id_ = facts.value("thread_id", std::uint32_t{0});
    return true;
  }
  if (!conn_.open(o.socket, o.host, o.port != 0 ? o.port : 3306, deadline, err)) return false;
  if (!authenticate(o, password, deadline, err)) {
    close();
    return false;
  }
  return true;
}

namespace {

bool rsa_encrypt(std::string_view pem, std::string_view plain, std::string& out, std::string& err) {
  BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
  if (bio == nullptr) {
    err = "out of memory";
    return false;
  }
  EVP_PKEY* key = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (key == nullptr) {
    err = "the server sent an unreadable public key";
    return false;
  }
  bool ok = false;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(key, nullptr);
  std::size_t len = 0;
  if (ctx != nullptr && EVP_PKEY_encrypt_init(ctx) == 1 && EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) == 1 &&
      EVP_PKEY_encrypt(ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(plain.data()), plain.size()) == 1) {
    out.assign(len, '\0');
    if (EVP_PKEY_encrypt(ctx, reinterpret_cast<unsigned char*>(out.data()), &len,
                         reinterpret_cast<const unsigned char*>(plain.data()), plain.size()) == 1) {
      out.resize(len);
      ok = true;
    }
  }
  if (!ok) err = "RSA encryption of the password failed";
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(key);
  return ok;
}

}

bool Client::authenticate(const MysqlOptions& o, const std::string& password, std::int64_t deadline, std::string& err) {
  std::string p;
  if (!read_packet(p, deadline, err)) return false;
  if (!p.empty() && static_cast<unsigned char>(p[0]) == 0xff) {
    err = error_text(p);
    return false;
  }
  db::Reader r(p);
  if (r.u8() != 10) {
    err = "unsupported handshake protocol";
    return false;
  }
  version_ = printable(r.cstr(), 64);
  thread_id_ = static_cast<std::uint32_t>(r.le(4));
  std::string nonce(r.take(8));
  r.u8();
  std::uint32_t caps = static_cast<std::uint32_t>(r.le(2));
  r.u8();
  r.le(2);
  caps |= static_cast<std::uint32_t>(r.le(2)) << 16;
  const std::size_t alen = r.u8();
  r.take(10);
  if (r.bad || (caps & kProtocol41) == 0 || (caps & kPluginAuth) == 0) {
    err = "the server is too old (protocol 4.1 with auth plugins is required)";
    return false;
  }
  const std::size_t part2 = std::max<std::size_t>(13, alen > 8 ? alen - 8 : 0);
  auto n2 = r.take(std::min(part2, r.s.size()));
  nonce.append(n2.substr(0, std::min<std::size_t>(12, n2.size())));
  std::string plugin(r.s);
  while (!plugin.empty() && plugin.back() == '\0') plugin.pop_back();
  if (plugin != kNative && plugin != kSha2) plugin = kSha2;

  auto scramble = [&](const std::string& pl, std::string_view salt) {
    return pl == kNative ? native_scramble(password, salt) : sha2_scramble(password, salt);
  };

  std::uint32_t mine = kLongPassword | kLongFlag | kProtocol41 | kTransactions | kSecureConnection | kPluginAuth |
                       kPluginAuthLenenc;
  if ((caps & kConnectAttrs) != 0) mine |= kConnectAttrs;
  std::string resp;
  put_le(resp, mine, 4);
  put_le(resp, 16u << 20, 4);
  resp.push_back(static_cast<char>(45)); /* utf8mb4_general_ci */
  resp.append(23, '\0');
  resp += o.user;
  resp.push_back('\0');
  put_lenenc_str(resp, scramble(plugin, nonce));
  resp += plugin;
  resp.push_back('\0');
  if ((mine & kConnectAttrs) != 0) {
    std::string attrs;
    put_lenenc_str(attrs, "_client_name");
    put_lenenc_str(attrs, "eclipse-agent");
    put_lenenc_str(attrs, "program_name");
    put_lenenc_str(attrs, "eclipse-agent");
    put_lenenc_str(resp, attrs);
  }
  if (!write_packet(resp, deadline, err)) return false;

  for (int round = 0; round < 6; ++round) {
    if (!read_packet(p, deadline, err)) return false;
    if (p.empty()) {
      err = "empty authentication reply";
      return false;
    }
    const auto c = static_cast<unsigned char>(p[0]);
    if (c == 0x00) return true;
    if (c == 0xff) {
      err = error_text(p);
      return false;
    }
    if (c == 0xfe) {
      db::Reader s(p);
      s.u8();
      plugin = std::string(s.cstr());
      std::string salt(s.s);
      while (!salt.empty() && salt.back() == '\0') salt.pop_back();
      if (plugin != kNative && plugin != kSha2) {
        err = "the server asks for auth plugin " + printable(plugin, 64) + ", which the agent does not support";
        return false;
      }
      nonce = salt;
      if (!write_packet(scramble(plugin, nonce), deadline, err)) return false;
      continue;
    }
    if (c == 0x01 && plugin == kSha2 && p.size() >= 2) {
      const auto step = static_cast<unsigned char>(p[1]);
      if (step == 3) continue; /* fast path, OK follows */
      if (step != 4) {
        err = "unexpected caching_sha2_password step";
        return false;
      }
      std::string clear = password;
      clear.push_back('\0');
      if (!o.socket.empty()) {
        /* A unix socket is a secure transport for the server. */
        if (!write_packet(clear, deadline, err)) return false;
        continue;
      }
      if (!write_packet(std::string(1, '\x02'), deadline, err)) return false;
      std::string key;
      if (!read_packet(key, deadline, err)) return false;
      if (key.empty() || key[0] != 0x01) {
        err = key.size() > 0 && static_cast<unsigned char>(key[0]) == 0xff ? error_text(key)
                                                                          : "the server sent no public key";
        return false;
      }
      for (std::size_t i = 0; i < clear.size(); ++i) {
        clear[i] = static_cast<char>(clear[i] ^ nonce[i % std::max<std::size_t>(1, nonce.size())]);
      }
      std::string enc;
      if (!rsa_encrypt(std::string_view(key).substr(1), clear, enc, err)) return false;
      if (!write_packet(enc, deadline, err)) return false;
      continue;
    }
    err = "unexpected authentication reply";
    return false;
  }
  err = "authentication did not finish";
  return false;
}

bool Client::command(std::uint8_t cmd, std::string_view arg, std::int64_t deadline, std::string& err) {
  seq_ = 0;
  std::string p(1, static_cast<char>(cmd));
  p.append(arg);
  return write_packet(p, deadline, err);
}

bool Client::query(const std::string& sql, Result& out, std::int64_t deadline, std::string& err) {
  out = Result{};
  if (!command(0x03, sql, deadline, err)) return false;
  std::string p;
  if (!read_packet(p, deadline, err)) return false;
  if (p.empty()) {
    err = "empty reply";
    return false;
  }
  const auto c = static_cast<unsigned char>(p[0]);
  if (c == 0xff) {
    out.message = error_text(p, &out.error);
    return true;
  }
  if (c == 0x00) return true;
  db::Reader r(p);
  auto n = r.lenenc();
  if (r.bad || n == 0 || n > 4096) {
    err = "bad column count";
    return false;
  }
  for (std::uint64_t i = 0; i < n; ++i) {
    std::string cd;
    if (!read_packet(cd, deadline, err)) return false;
    db::Reader d(cd);
    for (int k = 0; k < 4; ++k) d.lenenc_str();
    out.names.emplace_back(d.lenenc_str());
  }
  if (!read_packet(p, deadline, err)) return false; /* EOF after the columns */
  for (;;) {
    if (!read_packet(p, deadline, err)) return false;
    if (!p.empty() && static_cast<unsigned char>(p[0]) == 0xfe && p.size() < 9) break;
    if (!p.empty() && static_cast<unsigned char>(p[0]) == 0xff) {
      out.message = error_text(p, &out.error);
      break;
    }
    db::Reader row(p);
    std::vector<std::optional<std::string>> vals;
    for (std::uint64_t i = 0; i < n; ++i) {
      bool null = false;
      auto len = row.lenenc(&null);
      if (null) {
        vals.emplace_back(std::nullopt);
      } else {
        vals.emplace_back(std::string(row.take(static_cast<std::size_t>(len))));
      }
    }
    if (row.bad) {
      err = "bad row";
      return false;
    }
    if (out.rows.size() < 100000) out.rows.push_back(std::move(vals));
  }
  return true;
}

/* ---- collector ---- */

namespace {

std::string esc(std::string_view s) {
  std::string out;
  for (char c : s) {
    if (c == '\'' || c == '\\') out.push_back('\\');
    if (c == '\0') continue;
    out.push_back(c);
  }
  return out;
}

std::string val(const std::optional<std::string>& v) { return v ? *v : std::string(); }

}

MysqlCollector::MysqlCollector(const MysqlOptions& o, const DatabasesConfig& all, StateStore* state,
                               std::shared_ptr<db::DbControl> control)
    : conf_(o),
      opt_(o),
      all_(all),
      policy_(o, all),
      control_(std::move(control)),
      state_(state),
      burst_(static_cast<std::uint64_t>(std::max(all.burst_per_minute, 0))) {
  apply_choice();
  if (state_ != nullptr) {
    auto j = state_->get("mysql.binlog");
    if (j.is_object() && j.value("file", "").size() > 0 && j.value("pos", 0ull) >= 4) {
      saved_file_ = j.value("file", "");
      saved_pos_ = j.value("pos", 0ull);
    }
  }
}

MysqlCollector::~MysqlCollector() = default;

int MysqlCollector::fd() const { return streaming_ ? dump_.fd() : -1; }

void MysqlCollector::stop(const std::string& why, std::int64_t now) {
  if (streaming_ || status_ != "error" || error_ != why) log::warn("mysql monitor: ", why);
  ctl_.close();
  dump_.close();
  streaming_ = false;
  pending_.clear();
  maps_.clear();
  status_ = "error";
  error_ = why;
  next_try_ = now + backoff_;
  backoff_ = std::min<std::int64_t>(backoff_ * 2, 60000);
}

bool MysqlCollector::start(std::int64_t now, Sink& sink) {
  (void)sink;
  std::string err;
  /* In the collect process the broker reads the file and logs in (D311). */
  if (!privops::broker() && !db::read_password(opt_.password_file, password_, err)) {
    stop("password file: " + err, now);
    return false;
  }
  const auto deadline = mono_now_ms() + 10000;
  if (!ctl_.connect(opt_, password_, deadline, err)) {
    stop("connect: " + err, now);
    return false;
  }
  Client::Result res;
  ctl_.query("SET SESSION sql_mode = ''", res, deadline, err);
  if (!ctl_.query("SHOW GLOBAL VARIABLES WHERE Variable_name IN ('version', 'log_bin', 'binlog_format', "
                  "'binlog_row_image', 'binlog_row_metadata', 'binlog_rows_query_log_events', 'performance_schema', "
                  "'binlog_checksum', 'binlog_transaction_compression', 'server_id')",
                  res, deadline, err)) {
    stop("query: " + err, now);
    return false;
  }
  if (res.error != 0) {
    stop("reading server variables: " + res.message, now);
    return false;
  }
  vars_.clear();
  for (const auto& row : res.rows) {
    if (row.size() >= 2) vars_[val(row[0])] = val(row[1]);
  }
  auto var = [&](const char* k) {
    auto it = vars_.find(k);
    return it == vars_.end() ? std::string() : it->second;
  };
  problems_.clear();
  if (var("log_bin") != "ON" && var("log_bin") != "1") {
    stop("binary logging is off on the server (log_bin)", now);
    return false;
  }
  if (var("binlog_format") != "ROW") problems_.push_back("binlog_format is " + var("binlog_format") + "; row changes need ROW");
  if (var("binlog_row_image") != "FULL") {
    problems_.push_back("binlog_row_image is " + var("binlog_row_image") + "; old values of unchanged columns are missing");
  }
  if (var("binlog_rows_query_log_events") != "ON") {
    problems_.push_back("binlog_rows_query_log_events is OFF; statements are not shown");
  }
  if (var("binlog_row_metadata") != "FULL") {
    problems_.push_back("binlog_row_metadata is not FULL; column names are read from information_schema");
  }
  if (var("performance_schema") != "ON") problems_.push_back("performance_schema is OFF; users cannot be identified");
  if (var("binlog_transaction_compression") == "ON") {
    problems_.push_back("binlog_transaction_compression is ON; compressed transactions cannot be read");
  }
  checksum_ = var("binlog_checksum") == "CRC32";

  if (saved_file_.empty()) {
    if (!ctl_.query("SHOW BINARY LOG STATUS", res, deadline, err)) {
      stop("query: " + err, now);
      return false;
    }
    if (res.error != 0 && !ctl_.query("SHOW MASTER STATUS", res, deadline, err)) {
      stop("query: " + err, now);
      return false;
    }
    if (res.error != 0 || res.rows.empty() || res.rows[0].size() < 2) {
      stop("cannot read the binlog position (the account needs REPLICATION CLIENT): " + res.message, now);
      return false;
    }
    saved_file_ = val(res.rows[0][0]);
    std::uint64_t pos = 4;
    parse_u64(val(res.rows[0][1]), pos);
    saved_pos_ = pos;
    if (state_ != nullptr) state_->set("mysql.binlog", {{"file", saved_file_}, {"pos", saved_pos_}});
  }
  file_ = saved_file_;
  pos_ = saved_pos_;

  if (!dump_.connect(opt_, password_, deadline, err)) {
    stop("connect: " + err, now);
    return false;
  }
  if (!dump_.query("SET @master_binlog_checksum = @@global.binlog_checksum, @source_binlog_checksum = "
                   "@@global.binlog_checksum, @master_heartbeat_period = 15000000000, @source_heartbeat_period = "
                   "15000000000",
                   res, deadline, err) ||
      res.error != 0) {
    stop("binlog setup: " + (err.empty() ? res.message : err), now);
    return false;
  }
  std::string arg;
  put_le(arg, std::min<std::uint64_t>(saved_pos_, 0xffffffffu), 4);
  put_le(arg, 0, 2);
  put_le(arg, opt_.server_id != 0 ? static_cast<std::uint32_t>(opt_.server_id) : kDefaultServerId, 4);
  arg += saved_file_;
  if (!dump_.command(0x12, arg, deadline, err)) {
    stop("binlog dump: " + err, now);
    return false;
  }
  streaming_ = true;
  status_ = "streaming";
  error_.clear();
  backoff_ = 5000;
  last_rx_ = now;
  in_.clear();
  payload_.clear();
  dropping_ = false;
  maps_.clear();
  pending_.clear();
  post_len_.clear();
  threads_ok_ = true;
  poll_threads(now, 0);
  log::info("mysql monitor: streaming from ", file_, ":", pos_, " (MySQL ", ctl_.server_version(), ")");
  return true;
}

void MysqlCollector::poll_threads(std::int64_t now, std::uint32_t only) {
  if (!ctl_.is_open() || !threads_ok_) return;
  std::string sql =
      "SELECT t.PROCESSLIST_ID, t.PROCESSLIST_USER, t.PROCESSLIST_HOST, (SELECT a.ATTR_VALUE FROM "
      "performance_schema.session_connect_attrs a WHERE a.PROCESSLIST_ID = t.PROCESSLIST_ID AND a.ATTR_NAME = "
      "'program_name' LIMIT 1) FROM performance_schema.threads t WHERE t.PROCESSLIST_ID IS NOT NULL AND "
      "t.PROCESSLIST_USER IS NOT NULL";
  if (only != 0) sql += " AND t.PROCESSLIST_ID = " + std::to_string(only);
  Client::Result res;
  std::string err;
  if (!ctl_.query(sql, res, mono_now_ms() + 3000, err)) {
    stop("control connection: " + err, now);
    return;
  }
  if (only == 0) last_threads_ = now;
  if (res.error != 0) {
    threads_ok_ = false;
    problems_.push_back("performance_schema.threads is not readable (" + res.message +
                        "); grant SELECT ON performance_schema.* to identify users");
    return;
  }
  for (const auto& row : res.rows) {
    if (row.size() < 4) continue;
    std::uint64_t id = 0;
    if (!parse_u64(val(row[0]), id)) continue;
    auto& w = threads_[static_cast<std::uint32_t>(id)];
    w.user = val(row[1]);
    w.host = val(row[2]);
    w.program = val(row[3]);
    w.seen = now;
  }
  if (only == 0) {
    for (auto it = threads_.begin(); it != threads_.end();) {
      it = now - it->second.seen > 600000 ? threads_.erase(it) : std::next(it);
    }
  }
}

db::Identity MysqlCollector::identity(std::uint32_t thread, std::int64_t now) {
  db::Identity id;
  id.source = "unknown";
  if (thread == 0) return id;
  id.conn = std::to_string(thread);
  auto it = threads_.find(thread);
  if (it == threads_.end() && threads_ok_ && streaming_) {
    poll_threads(now, thread);
    it = threads_.find(thread);
    if (it == threads_.end()) {
      /* Gone already: remember the miss so a burst does not query again. */
      threads_[thread].seen = now;
      return id;
    }
  }
  if (it == threads_.end() || it->second.user.empty()) return id;
  id.user = it->second.user;
  id.client = it->second.host == "localhost" ? "local" : it->second.host;
  id.app = it->second.program;
  id.source = "performance_schema";
  return id;
}

void MysqlCollector::fill_names(TableMap& tm, std::int64_t now) {
  if (tm.names_known && tm.key_known) return;
  const std::string key = tm.db + "." + tm.table;
  auto it = names_.find(key);
  if (it == names_.end() || now - it->second.at > 600000) {
    Names n;
    n.at = now;
    if (ctl_.is_open()) {
      Client::Result res;
      std::string err;
      const std::string sql = "SELECT COLUMN_NAME, COLUMN_KEY FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = '" +
                              esc(tm.db) + "' AND TABLE_NAME = '" + esc(tm.table) + "' ORDER BY ORDINAL_POSITION";
      if (!ctl_.query(sql, res, mono_now_ms() + 3000, err)) {
        stop("control connection: " + err, now);
        return;
      }
      for (const auto& row : res.rows) {
        if (row.size() < 2) continue;
        n.names.push_back(val(row[0]));
        n.key.push_back(val(row[1]) == "PRI");
      }
    }
    it = names_.insert_or_assign(key, std::move(n)).first;
  }
  const auto& n = it->second;
  if (n.names.size() != tm.cols.size()) return;
  for (std::size_t i = 0; i < tm.cols.size(); ++i) {
    if (!tm.names_known) tm.cols[i].name = n.names[i];
    if (!tm.key_known) tm.cols[i].key = n.key[i];
  }
  tm.names_known = tm.key_known = true;
}

void MysqlCollector::apply_choice() {
  if (!control_) return;
  choice_gen_ = control_->generation();
  const auto c = control_->get("mysql");
  managed_ = c.managed;
  opt_ = db::with_choice(conf_, c);
  policy_ = db::Policy(opt_, all_);
  /* The table maps carry a "watched" answer through fill_names; a table
     that is watched now gets its names on its next map event. */
}

void MysqlCollector::discover(std::int64_t now, std::int64_t wall) {
  last_discover_ = now;
  if (control_) disc_gen_ = control_->discover_generation("mysql");
  db::Discovery d;
  d.at = wall;
  const auto deadline = mono_now_ms() + 10000;
  const std::string system = "('mysql', 'sys', 'information_schema', 'performance_schema')";
  auto system_db = [](const std::string& s) {
    return s == "mysql" || s == "sys" || s == "information_schema" || s == "performance_schema";
  };
  std::vector<std::string> failed;
  auto run = [&](const std::string& what, const std::string& sql, Client::Result& res) {
    std::string err;
    if (!ctl_.query(sql, res, deadline, err)) {
      stop("control connection: " + err, now);
      return false;
    }
    if (res.error != 0) {
      failed.push_back(what + " (" + res.message + ")");
      return false;
    }
    return true;
  };
  /* Only names: the account needs no access to the tables themselves,
     and the mysql schema (password hashes) is never read. */
  Client::Result res;
  if (run("database list", "SHOW DATABASES", res)) {
    for (const auto& row : res.rows) {
      if (!row.empty() && !system_db(val(row[0]))) db::discovery_add(d, val(row[0]), "", -1);
    }
  }
  if (!ctl_.is_open()) return;
  if (run("information_schema.TABLES",
          "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_ROWS FROM information_schema.TABLES WHERE TABLE_TYPE = 'BASE TABLE' "
          "AND TABLE_SCHEMA NOT IN " + system + " ORDER BY 1, 2 LIMIT 1001",
          res)) {
    for (const auto& row : res.rows) {
      if (row.size() < 3) continue;
      std::int64_t rows = -1;
      std::uint64_t n = 0;
      if (row[2] && parse_u64(val(row[2]), n)) rows = static_cast<std::int64_t>(n);
      db::discovery_add(d, val(row[0]), val(row[1]), rows);
    }
  }
  if (!ctl_.is_open()) return;
  /* Tables used since the server started, also those the account cannot
     see in information_schema. */
  if (run("performance_schema table list",
          "SELECT DISTINCT OBJECT_SCHEMA, OBJECT_NAME FROM performance_schema.table_io_waits_summary_by_table WHERE "
          "OBJECT_TYPE = 'TABLE' AND OBJECT_SCHEMA NOT IN " + system + " ORDER BY 1, 2 LIMIT 1001",
          res)) {
    for (const auto& row : res.rows) {
      if (row.size() >= 2) db::discovery_add(d, val(row[0]), val(row[1]), -1);
    }
  }
  if (!ctl_.is_open()) return;
  if (run("account list",
          "SELECT DISTINCT USER FROM performance_schema.accounts WHERE USER IS NOT NULL ORDER BY 1 LIMIT 201", res)) {
    for (const auto& row : res.rows) {
      if (!row.empty() && !val(row[0]).empty()) d.users.insert(val(row[0]));
    }
  }
  if (!ctl_.is_open()) return;
  for (const auto& t : seen_tables_) {
    const auto dot = t.find('.');
    if (dot != std::string::npos) db::discovery_add(d, t.substr(0, dot), t.substr(dot + 1), -1);
  }
  for (const auto& u : seen_users_) d.users.insert(u);
  if (!failed.empty()) {
    d.error = "could not read the ";
    for (std::size_t i = 0; i < failed.size(); ++i) d.error += (i > 0 ? "; " : "") + failed[i];
  }
  found_ = std::move(d);
  reported_.clear(); /* send the section now */
}

void MysqlCollector::save_position() {
  saved_file_ = file_;
  saved_pos_ = pos_;
  if (state_ != nullptr) state_->set("mysql.binlog", {{"file", saved_file_}, {"pos", saved_pos_}});
}

void MysqlCollector::flush_statement(std::int64_t wall, Sink& sink) {
  (void)wall;
  if (!pending_.empty()) {
    const auto who = identity(thread_, mono_now_ms());
    if (!who.user.empty() && seen_users_.size() < db::kMaxDiscoveredUsers) seen_users_.insert(who.user);
    const bool send = policy_.user_watched(who.user);
    for (auto& p : pending_) {
      if (!send) {
        ++skipped_users_;
        continue;
      }
      p.change.who = who;
      p.change.statement = rows_query_;
      counters_.add(p.change);
      /* D162: past db.burst_per_minute the rest of the minute is folded
         into one db.change.burst; the binlog is read at every load level.
         Schema and privilege statements do not come through here. */
      const bool bulk = p.change.row_count >= policy_.bulk_rows();
      if (burst_.admit(p.change, bulk, load::level(), mono_now_ms(), wall_now_ms(), sink)) {
        sink.event(db::make_change_event(p.change, policy_));
      } else {
        load::count_shed("db_burst", 1);
      }
    }
    pending_.clear();
  }
  rows_query_.clear();
}

void MysqlCollector::handle_packet(std::string_view p, std::int64_t wall, Sink& sink) {
  const auto now = mono_now_ms();
  last_rx_ = now;
  if (p.empty()) return;
  const auto c = static_cast<unsigned char>(p[0]);
  if (c == 0x00) {
    handle_event(p.substr(1), wall, sink);
    return;
  }
  if (c == 0xff) {
    std::uint16_t code = 0;
    auto msg = error_text(p, &code);
    if (code == 1236) {
      /* The saved position is gone (purged binlog). Start again at the
         current end and say what was missed. */
      Event e;
      e.ts = wall;
      e.category = "db";
      e.type = "db.gap";
      e.severity = 6;
      e.fields = {{"engine", "mysql"}, {"database", "(all)"}, {"from", saved_file_ + ":" + std::to_string(saved_pos_)}, {"reason", msg}};
      e.raw = "MySQL binlog position " + saved_file_ + ":" + std::to_string(saved_pos_) +
              " is no longer on the server; changes in between were not seen";
      sink.event(std::move(e));
      saved_file_.clear();
      saved_pos_ = 0;
      if (state_ != nullptr) state_->set("mysql.binlog", nullptr);
      stop("binlog position lost: " + msg, now);
      next_try_ = now;
      return;
    }
    stop("binlog stream: " + msg, now);
    return;
  }
  if (c == 0xfe && p.size() < 9) {
    stop("the server ended the binlog stream", now);
    return;
  }
}

void MysqlCollector::handle_event(std::string_view ev, std::int64_t wall, Sink& sink) {
  if (ev.size() < 19) return;
  db::Reader h(ev);
  const auto ts = static_cast<std::int64_t>(h.le(4));
  const auto type = h.u8();
  h.le(4);
  h.le(4);
  const auto log_pos = h.le(4);
  const auto flags = h.le(2);
  (void)flags;
  std::string_view body = ev.substr(19);

  if (type == 15) { /* FORMAT_DESCRIPTION */
    /* The body ends with the checksum algorithm byte, then the CRC when
       the stream carries checksums (set from binlog_checksum). */
    const std::size_t tail = checksum_ ? 5 : 1;
    if (body.size() > 57 + tail) {
      auto lens = body.substr(57, body.size() - 57 - tail);
      post_len_.assign(lens.begin(), lens.end());
    }
    return;
  }
  if (checksum_) {
    if (body.size() < 4) return;
    body.remove_suffix(4);
  }
  if (log_pos != 0) pos_ = log_pos;
  auto post = [&](std::uint8_t t, std::size_t dflt) {
    return t >= 1 && t <= post_len_.size() ? static_cast<std::size_t>(post_len_[t - 1]) : dflt;
  };
  const auto now = mono_now_ms();
  if (ts > 0 && type != 27 && type != 35) {
    lag_sec_ = std::max<std::int64_t>(0, wall / 1000 - ts);
    last_event_wall_ = wall;
  }

  switch (type) {
    case 4: { /* ROTATE */
      db::Reader r(body);
      auto p = r.le(8);
      std::string name(r.s);
      if (!r.bad && !name.empty()) {
        file_ = name;
        pos_ = p;
      }
      return;
    }
    case 2: { /* QUERY */
      db::Reader r(body);
      const std::size_t pl = post(2, 13);
      const auto thread = static_cast<std::uint32_t>(r.le(4));
      r.le(4);
      const auto dlen = r.u8();
      r.le(2);
      const auto slen = r.le(2);
      if (pl > 13) r.take(pl - 13);
      r.take(static_cast<std::size_t>(slen));
      std::string dbname(r.take(dlen));
      r.u8();
      if (r.bad) return;
      std::string_view q = r.s;
      if (q == "BEGIN") {
        thread_ = thread;
        rows_query_.clear();
        return;
      }
      if (q == "COMMIT") {
        flush_statement(wall, sink);
        save_position();
        thread_ = 0;
        return;
      }
      if (q.substr(0, 3) == "XA ") return;
      int sev = 0;
      const auto kind = db::classify_statement(q, sev);
      if (!kind.empty()) {
        names_.clear();
        const auto who = identity(thread, now);
        const std::string stmt = kind == "db.privilege" ? db::mask_secrets(q, 1024) : db::show_value(q, 1024, false);
        Event e;
        e.ts = ts * 1000;
        e.category = "db";
        e.type = kind;
        e.severity = sev;
        e.fields = {{"engine", "mysql"},
                    {"database", dbname},
                    {"statement", stmt},
                    {"user", who.user.empty() ? "unknown" : who.user},
                    {"identity", who.source},
                    {"position", file_ + ":" + std::to_string(pos_)}};
        if (!who.client.empty()) e.fields["client"] = who.client;
        if (!who.app.empty()) e.fields["app"] = db::show_value(who.app, 64, false);
        if (!who.conn.empty()) e.fields["conn"] = who.conn;
        std::string by = who.user.empty() ? "unknown" : who.user;
        if (!who.client.empty()) by += "@" + who.client;
        e.raw = db::show_value(std::string(kind == "db.privilege" ? "Privilege change" : "DDL") + " on mysql by " + by +
                                   ": " + stmt,
                               512, false);
        sink.event(std::move(e));
      }
      if (thread_ == 0) save_position();
      return;
    }
    case 29: /* ROWS_QUERY */
      if (!body.empty()) rows_query_ = std::string(body.substr(1));
      return;
    case 19: { /* TABLE_MAP */
      TableMap tm;
      if (!parse_table_map(body, post(19, 8), tm)) return;
      if (seen_tables_.size() < db::kMaxDiscoveredTables) seen_tables_.insert(tm.db + "." + tm.table);
      if (policy_.watched(tm.db + "." + tm.table, tm.table)) fill_names(tm, now);
      maps_[tm.id] = std::move(tm);
      return;
    }
    case 23:
    case 24:
    case 25:
    case 30:
    case 31:
    case 32: {
      const bool v2 = type >= 30;
      db::Reader idr(body);
      const std::size_t pl = post(type, v2 ? 10 : 8);
      const auto id = idr.le(pl == 6 ? 4 : 6);
      auto mit = maps_.find(id);
      bool stmt_end = false;
      if (mit != maps_.end() && policy_.watched(mit->second.db + "." + mit->second.table, mit->second.table)) {
        RowsEvent re;
        std::string err;
        if (!parse_rows(body, type, pl, mit->second, kKeepRows, re, err)) {
          log::debug("mysql monitor: skipped a rows event for ", mit->second.db, ".", mit->second.table, ": ", err);
          db::Reader fr(body);
          fr.le(pl == 6 ? 4 : 6);
          stmt_end = (fr.le(2) & 1) != 0;
        } else {
          stmt_end = (re.flags & 1) != 0;
          const auto& tm = mit->second;
          Pending* target = nullptr;
          if (!pending_.empty() && pending_.back().table_id == id && pending_.back().change.op == re.op) {
            target = &pending_.back();
          } else {
            Pending np;
            np.table_id = id;
            auto& c = np.change;
            c.engine = "mysql";
            c.database = tm.db;
            c.table = tm.table;
            c.op = re.op;
            for (const auto& col : tm.cols) {
              c.columns.push_back(col.name);
              c.key.push_back(col.key);
            }
            c.ts = ts * 1000;
            c.position = file_ + ":" + std::to_string(pos_);
            pending_.push_back(std::move(np));
            target = &pending_.back();
          }
          auto& c = target->change;
          c.row_count += re.row_count;
          for (auto& row : re.rows) {
            if (c.rows.size() >= kKeepRows) break;
            c.rows.push_back(std::move(row));
          }
        }
      } else {
        db::Reader fr(body);
        fr.le(pl == 6 ? 4 : 6);
        stmt_end = (fr.le(2) & 1) != 0;
      }
      if (stmt_end) {
        flush_statement(wall, sink);
        maps_.clear();
      }
      return;
    }
    case 16: /* XID */
      flush_statement(wall, sink);
      save_position();
      thread_ = 0;
      return;
    case 40: /* TRANSACTION_PAYLOAD */
      if (!warned_compressed_) {
        warned_compressed_ = true;
        log::warn("mysql monitor: compressed binlog transactions cannot be decoded; turn off "
                  "binlog_transaction_compression");
      }
      return;
    default:
      return;
  }
}

void MysqlCollector::on_readable(std::int64_t wall, Sink& sink) {
  if (!streaming_) return;
  std::string err;
  const bool alive = dump_.conn().read_some(in_, 1u << 20, err);
  std::size_t off = 0;
  while (streaming_ && in_.size() - off >= 4) {
    const std::size_t len = static_cast<unsigned char>(in_[off]) | (static_cast<unsigned char>(in_[off + 1]) << 8) |
                            (static_cast<std::size_t>(static_cast<unsigned char>(in_[off + 2])) << 16);
    if (in_.size() - off - 4 < len) break;
    std::string_view chunk = std::string_view(in_).substr(off + 4, len);
    off += 4 + len;
    if (!dropping_) {
      if (payload_.size() + len > kMaxEvent) {
        dropping_ = true;
        std::string().swap(payload_);
      } else {
        payload_.append(chunk);
      }
    }
    if (len < 0xffffff) {
      if (dropping_) {
        ++dropped_events_;
        log::warn("mysql monitor: skipped a binlog event larger than ", kMaxEvent >> 20, " MB");
        dropping_ = false;
        /* Statement data may now be incomplete. */
        pending_.clear();
      } else {
        std::string pkt;
        pkt.swap(payload_);
        handle_packet(pkt, wall, sink);
      }
      payload_.clear();
    }
  }
  if (!streaming_) {
    in_.clear();
    return;
  }
  in_.erase(0, off);
  if (!alive) stop("binlog stream: " + err, mono_now_ms());
}

void MysqlCollector::report(std::int64_t wall, Sink& sink, bool notify) {
  json j = {{"status", status_},
            {"server_version", ctl_.server_version()},
            {"position", file_.empty() ? "" : file_ + ":" + std::to_string(pos_)},
            {"identity", threads_ok_ ? "performance_schema" : "unavailable"},
            {"problems", problems_},
            {"dropped_events", dropped_events_},
            {"tables", opt_.tables},
            {"ignore_tables", opt_.ignore_tables},
            {"users", opt_.users},
            {"ignore_users", opt_.ignore_users},
            {"managed", managed_},
            {"skipped_by_user", skipped_users_}};
  if (!error_.empty()) j["error"] = error_;
  if (found_.at > 0) j["discovery"] = db::discovery_json(found_);
  for (const auto& [k, v] : vars_) {
    if (k != "version") j["vars"][k] = v;
  }
  if (last_event_wall_ > 0) j["last_event"] = last_event_wall_;
  (void)wall;
  sink.set_section("db_mysql", std::move(j), notify);
  last_report_ = mono_now_ms();
  reported_ = status_ + "|" + error_ + "|" + std::to_string(problems_.size());
  reported_event_ = last_event_wall_;
}

void MysqlCollector::tick(std::int64_t wall, Sink& sink) {
  const auto now = mono_now_ms();
  if (control_ && control_->generation() != choice_gen_) {
    apply_choice();
    reported_.clear();
  }
  burst_.flush(now, wall, sink);
  if (streaming_ && ctl_.is_open()) {
    const bool asked = control_ && control_->discover_generation("mysql") != disc_gen_;
    const bool due = all_.discover_hours > 0 && now - last_discover_ >= std::int64_t{all_.discover_hours} * 3600000;
    if (found_.at == 0 || asked || due) discover(now, wall);
  }
  if (!streaming_) {
    if (now >= next_try_) start(now, sink);
  } else if (now - last_rx_ > 60000) {
    stop("no data from the server for 60 s", now);
  } else if (now - last_threads_ >= opt_.thread_poll_ms) {
    poll_threads(now, 0);
  }
  if (last_minute_ == 0 || now - last_minute_ >= 60000) {
    last_minute_ = now;
    counters_.flush(wall, "db.mysql", sink);
    sink.sample(wall, "db.mysql.connected", streaming_ ? 1.0 : 0.0);
    sink.sample(wall, "db.mysql.lag_sec", static_cast<double>(streaming_ ? lag_sec_ : 0));
  }
  const std::string state = status_ + "|" + error_ + "|" + std::to_string(problems_.size());
  if (state != reported_ || (last_event_wall_ != reported_event_ && now - last_report_ >= 60000)) {
    /* A new change shows on the dashboard within about a minute. */
    report(wall, sink, true);
  } else if (now - last_report_ >= 300000) {
    report(wall, sink, false);
  }
}

/* The broker's side of db_connect (D311): log in as the collector would
   and hand over the socket. */
int broker_login(const MysqlOptions& o, nlohmann::json& facts, std::string& err) {
  std::string password;
  if (!db::read_password(o.password_file, password, err)) {
    err = "password file: " + err;
    return -1;
  }
  Client c;
  const bool ok = c.connect(o, password, mono_now_ms() + 10000, err);
  if (!password.empty()) OPENSSL_cleanse(password.data(), password.size());
  if (!ok) return -1;
  facts = {{"version", c.server_version()}, {"thread_id", c.thread_id()}};
  return c.conn().release();
}

}
