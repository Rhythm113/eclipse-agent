/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * libFuzzer target for what the bpf process reads (PLAN 14.23.2 D297):
 * one request on its channel. A request the checker accepts must keep to
 * the list's bounds: egress cgroups under /sys/fs/cgroup with no "." or
 * ".." step, at most 1024 entries in a list, a known mode. The accepted
 * args then go through the same conversions the child uses.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "memf_events.h"
#include "privsep/bpfproc.hpp"
#include "privsep/bpfwire.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::privsep;
  const std::string_view in(reinterpret_cast<const char*>(data), size);
  BpfRequest r;
  std::string err;
  if (!parse_bpf_request(in, r, err)) return 0;
  switch (r.op) {
    case BpfOp::MfEgress: {
      const auto c = egress_from_json(r.args);
      if (c.services.size() > 256 || c.allow.size() > 1024 || c.nets.size() > 1024) __builtin_trap();
      for (const auto& s : c.services) {
        if (s.path.empty()) continue;
        if (s.path != "/sys/fs/cgroup" && s.path.rfind("/sys/fs/cgroup/", 0) != 0) __builtin_trap();
        if (s.path.find("/../") != std::string::npos || s.path.find("/./") != std::string::npos) __builtin_trap();
        if (s.path.size() >= 3 && s.path.compare(s.path.size() - 3, 3, "/..") == 0) __builtin_trap();
      }
      for (const auto& a : c.allow) {
        if (a.prefix > 128 || a.ports.size() > EG_PORTS) __builtin_trap();
      }
      (void)egress_to_json(c);
      break;
    }
    case BpfOp::MfConfig:
      if (r.args.at("mode").get<std::uint64_t>() > MF_MODE_ENFORCE) __builtin_trap();
      if (r.args.at("web_uids").size() > 64) __builtin_trap();
      break;
    case BpfOp::MfJit:
    case BpfOp::MfKillThreaded: {
      const auto v = inodes_from_json(r.args.at("inodes"));
      if (v.size() > 1024) __builtin_trap();
      break;
    }
    case BpfOp::MfSocketExempt: {
      const auto v = exempt_from_json(r.args.at("entries"));
      if (v.size() > 1024) __builtin_trap();
      break;
    }
    case BpfOp::MfMark:
      if (r.args.at("pid").get<std::uint64_t>() <= 1) __builtin_trap();
      break;
    default:
      break;
  }
  return 0;
}
