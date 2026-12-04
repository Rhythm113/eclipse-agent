/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Raw BTF downgrade for libbpf 0.5, see btf_fix.hpp. Layout (little or
 * big endian, the host's own): a header (magic 0xeB9F, version 1,
 * flags, hdr_len, type_off, type_len, str_off, str_len), then the type
 * section and the string section at offsets from the end of the header.
 * Each type is 12 bytes (name_off, info, size or type) plus data that
 * depends on its kind; info holds vlen in bits 0-15, the kind in bits
 * 24-28 and kind_flag in bit 31.
 */

#include "edr/btf_fix.hpp"

#include <cstdint>
#include <cstring>

namespace eclipse::edr {

namespace {

constexpr std::uint16_t kMagic = 0xeB9F;
constexpr std::size_t kHeader = 24;

enum : std::uint32_t {
  kInt = 1, kPtr, kArray, kStruct, kUnion, kEnum, kFwd, kTypedef, kVolatile, kConst, kRestrict,
  kFunc, kFuncProto, kVar, kDatasec, kFloat, kDeclTag, kTypeTag, kEnum64
};

std::uint32_t rd32(std::string_view s, std::size_t at) {
  std::uint32_t v;
  std::memcpy(&v, s.data() + at, 4);
  return v;
}

void put32(std::string& s, std::uint32_t v) { s.append(reinterpret_cast<const char*>(&v), 4); }

std::uint32_t info(std::uint32_t kind, std::uint32_t vlen) { return (kind << 24) | (vlen & 0xffff); }

/* Bytes after the 12 byte common part, or -1 for a kind not known here. */
long extra(std::uint32_t kind, std::uint32_t vlen) {
  switch (kind) {
    case kInt: return 4;
    case kPtr: case kFwd: case kTypedef: case kVolatile: case kConst: case kRestrict:
    case kFunc: case kFloat: case kTypeTag: return 0;
    case kArray: return 12;
    case kStruct: case kUnion: case kDatasec: case kEnum64: return 12L * vlen;
    case kEnum: case kFuncProto: return 8L * vlen;
    case kVar: case kDeclTag: return 4;
    default: return -1;
  }
}

struct Sections {
  std::string_view types;
  std::string_view strings;
};

bool sections(std::string_view raw, Sections& out, std::string& error) {
  if (raw.size() < kHeader) {
    error = "too short for a BTF header";
    return false;
  }
  std::uint16_t magic;
  std::memcpy(&magic, raw.data(), 2);
  if (magic != kMagic) {
    error = "not raw BTF in host byte order";
    return false;
  }
  if (static_cast<unsigned char>(raw[2]) != 1) {
    error = "BTF version " + std::to_string(static_cast<unsigned char>(raw[2])) + " is not 1";
    return false;
  }
  const std::uint64_t hdr = rd32(raw, 4);
  const std::uint64_t toff = rd32(raw, 8), tlen = rd32(raw, 12), soff = rd32(raw, 16), slen = rd32(raw, 20);
  if (hdr < kHeader || hdr + toff + tlen > raw.size() || hdr + soff + slen > raw.size() || (tlen & 3) != 0) {
    error = "BTF header points outside the data";
    return false;
  }
  out.types = raw.substr(static_cast<std::size_t>(hdr + toff), static_cast<std::size_t>(tlen));
  out.strings = raw.substr(static_cast<std::size_t>(hdr + soff), static_cast<std::size_t>(slen));
  return true;
}

}

bool btf_needs_downgrade(std::string_view raw) {
  Sections sec;
  std::string error;
  if (!sections(raw, sec, error)) return true;
  std::size_t at = 0;
  while (at + 12 <= sec.types.size()) {
    const std::uint32_t i = rd32(sec.types, at + 4);
    const std::uint32_t kind = (i >> 24) & 0x1f;
    if (kind > kFloat) return true;
    const long more = extra(kind, i & 0xffff);
    if (more < 0) return true;
    at += 12 + static_cast<std::size_t>(more);
  }
  return at != sec.types.size();
}

BtfDowngrade downgrade_btf(std::string_view raw) {
  BtfDowngrade r;
  Sections sec;
  if (!sections(raw, sec, r.error)) return r;

  std::string types;
  types.reserve(sec.types.size());
  std::size_t at = 0;
  while (at < sec.types.size()) {
    if (at + 12 > sec.types.size()) {
      r.error = "type section ends inside a type";
      return r;
    }
    const std::uint32_t name = rd32(sec.types, at);
    const std::uint32_t i = rd32(sec.types, at + 4);
    const std::uint32_t size_type = rd32(sec.types, at + 8);
    const std::uint32_t kind = (i >> 24) & 0x1f;
    const std::uint32_t vlen = i & 0xffff;
    const long more = extra(kind, vlen);
    if (more < 0) {
      r.error = "unknown BTF kind " + std::to_string(kind) + " (type " + std::to_string(r.types + 1) + ")";
      return r;
    }
    if (at + 12 + static_cast<std::size_t>(more) > sec.types.size()) {
      r.error = "type section ends inside a type";
      return r;
    }
    const std::string_view body = sec.types.substr(at + 12, static_cast<std::size_t>(more));
    switch (kind) {
      case kDeclTag:
        put32(types, 0);
        put32(types, info(kInt, 0));
        put32(types, 1);
        put32(types, 8); /* encoding none, offset 0, 8 bits */
        ++r.decl_tags;
        break;
      case kTypeTag:
        put32(types, 0);
        put32(types, info(kConst, 0));
        put32(types, size_type);
        ++r.type_tags;
        break;
      case kEnum64:
        put32(types, name);
        put32(types, info(kEnum, vlen));
        put32(types, size_type);
        for (std::uint32_t k = 0; k < vlen; ++k) {
          put32(types, rd32(body, 12 * static_cast<std::size_t>(k)));     /* name_off */
          put32(types, rd32(body, 12 * static_cast<std::size_t>(k) + 4)); /* low 32 bits of the value */
        }
        ++r.enum64s;
        break;
      default:
        types.append(sec.types.substr(at, 12 + static_cast<std::size_t>(more)));
        break;
    }
    ++r.types;
    at += 12 + static_cast<std::size_t>(more);
  }

  std::string& out = r.data;
  out.reserve(kHeader + types.size() + sec.strings.size());
  const std::uint16_t magic = kMagic;
  out.append(reinterpret_cast<const char*>(&magic), 2);
  out.push_back(1);
  out.push_back(0);
  put32(out, static_cast<std::uint32_t>(kHeader));
  put32(out, 0);
  put32(out, static_cast<std::uint32_t>(types.size()));
  put32(out, static_cast<std::uint32_t>(types.size()));
  put32(out, static_cast<std::uint32_t>(sec.strings.size()));
  out += types;
  out.append(sec.strings);
  r.ok = true;
  return r;
}

}
