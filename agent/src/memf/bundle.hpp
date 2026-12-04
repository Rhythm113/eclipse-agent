/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The evidence bundle memory forensics writes for a frozen process
 * (Phase 23, PLAN 14.4). A small binary container, little endian:
 *
 *   "EMFB"  u16 version (1)  u16 flags (bit 0: something was clipped)
 *   then sections: u16 type, u16 reserved, u32 len, len bytes
 *
 *   1 META    JSON text: who, what, why, fds, environ, stack labels
 *   2 MAPS    /proc/PID/maps text
 *   3 REGION  u64 base, then the bytes of the flagged region
 *   4 STACK   u64 base, then a slice of the stack around sp
 *   5 REGS    u32 word count, then that many u64 user registers
 *
 * encode() clips every section to its cap and sets the flag; decode()
 * rejects anything over the caps, skips unknown section types and never
 * reads past its input. The server (23c) reads the same format.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace eclipse::memf {

namespace bundle_limits {
constexpr std::size_t kMaxSection = 2u << 20; /* bytes of one section */
constexpr std::size_t kMaxTotal = 4u << 20;   /* bytes of a whole bundle */
constexpr std::size_t kMaxSections = 16;
constexpr std::size_t kMaxMaps = 1u << 20;    /* bytes of maps text kept */
constexpr std::size_t kMaxRegs = 64;          /* register words */
}

constexpr std::uint16_t kBundleVersion = 1;
constexpr std::uint16_t kBundleTruncated = 1;

enum class Section : std::uint16_t { Meta = 1, Maps = 2, Region = 3, Stack = 4, Regs = 5 };

struct Bundle {
  std::string meta_json;
  std::string maps;
  std::uint64_t region_base = 0;
  std::string region; /* raw bytes */
  std::uint64_t stack_base = 0;
  std::string stack;  /* raw bytes */
  std::vector<std::uint64_t> regs;
  bool truncated = false; /* decode: the writer clipped something */
};

/* Encodes b; empty sections are left out. */
std::string encode(const Bundle& b);

/* Decodes data into out. false with err on anything malformed. */
bool decode(std::string_view data, Bundle& out, std::string& err);

}
