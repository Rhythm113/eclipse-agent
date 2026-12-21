/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * libFuzzer target for the learned behaviour of memory forensics (PLAN
 * 16.2.4, AC27c.8): the first byte picks the input. 0: the store file
 * (learned.json), which must either be refused or come back unchanged
 * through serialize, and stay within its bounds. 1: a command line for
 * command_programs, which must return at most 16 short names without '/'.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "memf/learned.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 1) return 0;
  const std::string_view in(reinterpret_cast<const char*>(data + 1), size - 1);
  if (data[0] % 2 == 0) {
    eclipse::memf::LearnLimits lim;
    lim.programs = 8;
    lim.dests = 8;
    lim.services = 4;
    lim.children = 8;
    eclipse::memf::Learned l(lim);
    std::string err;
    if (!l.parse(in, err)) return 0;
    const std::string once = l.serialize();
    eclipse::memf::Learned again(lim);
    if (!again.parse(once, err) || again.serialize() != once) __builtin_trap();
    const auto s = l.summary(1700000000000, 4, 4);
    if (s["programs"].get<std::size_t>() > 8 || s["services"].get<std::size_t>() > 4) __builtin_trap();
    std::vector<std::string> unknown;
    (void)l.destination("/usr/bin/x", "10.0.0.0/24:1", 1700000000000);
    (void)l.children("svc", {"sh", "id"}, 1700000000000, unknown);
    return 0;
  }
  const auto progs = eclipse::memf::command_programs(in);
  if (progs.size() > 16) __builtin_trap();
  for (const auto& p : progs)
    if (p.empty() || p.size() > 64 || p.find('/') != std::string::npos) __builtin_trap();
  return 0;
}
