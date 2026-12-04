/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Evidence bundle encoder and decoder. See bundle.hpp.
 */

#include "memf/bundle.hpp"

#include <algorithm>

namespace eclipse::memf {

namespace {

void put16(std::string& o, std::uint16_t v) {
  o.push_back(static_cast<char>(v & 0xff));
  o.push_back(static_cast<char>(v >> 8));
}

void put32(std::string& o, std::uint32_t v) {
  for (int i = 0; i < 4; ++i) o.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

void put64(std::string& o, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) o.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

std::uint64_t get_le(std::string_view s, std::size_t n) {
  std::uint64_t v = 0;
  for (std::size_t i = 0; i < n; ++i) v |= static_cast<std::uint64_t>(static_cast<unsigned char>(s[i])) << (8 * i);
  return v;
}

/* Appends one section, clipped to what is left of the caps. */
void section(std::string& o, Section type, std::string_view body, bool& clipped) {
  if (body.empty()) return;
  constexpr std::size_t kHeader = 8;
  if (o.size() + kHeader >= bundle_limits::kMaxTotal) {
    clipped = true;
    return;
  }
  std::size_t room = std::min(bundle_limits::kMaxSection, bundle_limits::kMaxTotal - o.size() - kHeader);
  if (body.size() > room) {
    body = body.substr(0, room);
    clipped = true;
  }
  put16(o, static_cast<std::uint16_t>(type));
  put16(o, 0);
  put32(o, static_cast<std::uint32_t>(body.size()));
  o.append(body.data(), body.size());
}

}

std::string encode(const Bundle& b) {
  std::string o;
  o.append("EMFB", 4);
  put16(o, kBundleVersion);
  put16(o, 0); /* flags, patched below */
  bool clipped = false;

  section(o, Section::Meta, b.meta_json, clipped);

  std::string_view maps = b.maps;
  if (maps.size() > bundle_limits::kMaxMaps) {
    maps = maps.substr(0, bundle_limits::kMaxMaps);
    clipped = true;
  }
  section(o, Section::Maps, maps, clipped);

  auto with_base = [&](Section type, std::uint64_t base, const std::string& bytes) {
    if (bytes.empty()) return;
    std::string body;
    std::size_t keep = std::min(bytes.size(), bundle_limits::kMaxSection - 8);
    if (keep < bytes.size()) clipped = true;
    body.reserve(8 + keep);
    put64(body, base);
    body.append(bytes.data(), keep);
    section(o, type, body, clipped);
  };
  with_base(Section::Region, b.region_base, b.region);
  with_base(Section::Stack, b.stack_base, b.stack);

  if (!b.regs.empty()) {
    std::size_t n = std::min(b.regs.size(), bundle_limits::kMaxRegs);
    if (n < b.regs.size()) clipped = true;
    std::string body;
    put32(body, static_cast<std::uint32_t>(n));
    for (std::size_t i = 0; i < n; ++i) put64(body, b.regs[i]);
    section(o, Section::Regs, body, clipped);
  }

  if (clipped || b.truncated) o[6] = static_cast<char>(static_cast<unsigned char>(o[6]) | kBundleTruncated);
  return o;
}

bool decode(std::string_view data, Bundle& out, std::string& err) {
  out = Bundle{};
  if (data.size() > bundle_limits::kMaxTotal) {
    err = "bundle too large";
    return false;
  }
  if (data.size() < 8 || data.substr(0, 4) != "EMFB") {
    err = "not a bundle";
    return false;
  }
  if (get_le(data.substr(4), 2) != kBundleVersion) {
    err = "unknown bundle version";
    return false;
  }
  out.truncated = (get_le(data.substr(6), 2) & kBundleTruncated) != 0;
  data.remove_prefix(8);
  std::size_t count = 0;
  bool seen[6] = {false, false, false, false, false, false};
  while (!data.empty()) {
    if (data.size() < 8) {
      err = "short section header";
      return false;
    }
    if (++count > bundle_limits::kMaxSections) {
      err = "too many sections";
      return false;
    }
    auto type = static_cast<std::uint16_t>(get_le(data, 2));
    auto len = static_cast<std::size_t>(get_le(data.substr(4), 4));
    data.remove_prefix(8);
    if (len > bundle_limits::kMaxSection || len > data.size()) {
      err = "section length out of range";
      return false;
    }
    auto body = data.substr(0, len);
    data.remove_prefix(len);
    if (type >= 1 && type <= 5) {
      if (seen[type]) {
        err = "duplicate section";
        return false;
      }
      seen[type] = true;
    }
    switch (static_cast<Section>(type)) {
      case Section::Meta:
        out.meta_json.assign(body.data(), body.size());
        break;
      case Section::Maps:
        if (body.size() > bundle_limits::kMaxMaps) {
          err = "maps section too large";
          return false;
        }
        out.maps.assign(body.data(), body.size());
        break;
      case Section::Region:
      case Section::Stack: {
        if (body.size() < 8) {
          err = "memory section without a base";
          return false;
        }
        auto base = get_le(body, 8);
        auto bytes = body.substr(8);
        if (base + bytes.size() < base) {
          err = "memory section wraps";
          return false;
        }
        if (type == static_cast<std::uint16_t>(Section::Region)) {
          out.region_base = base;
          out.region.assign(bytes.data(), bytes.size());
        } else {
          out.stack_base = base;
          out.stack.assign(bytes.data(), bytes.size());
        }
        break;
      }
      case Section::Regs: {
        if (body.size() < 4) {
          err = "short register section";
          return false;
        }
        auto n = static_cast<std::size_t>(get_le(body, 4));
        if (n > bundle_limits::kMaxRegs || body.size() != 4 + 8 * n) {
          err = "bad register count";
          return false;
        }
        out.regs.resize(n);
        for (std::size_t i = 0; i < n; ++i) out.regs[i] = get_le(body.substr(4 + 8 * i), 8);
        break;
      }
      default:
        break; /* a newer writer's section */
    }
  }
  return true;
}

}
