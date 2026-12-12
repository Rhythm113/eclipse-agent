/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * libFuzzer target for what the broker reads from the collect process
 * (PLAN 14.23.3 D314): one request on its channel. A request the checker
 * accepts must keep to the list's bounds: plain absolute paths, a pid
 * with a start time (above 1 for a signal), SIGSTOP or SIGCONT only, at most 16 argv
 * entries, a short script name, a DNS name.
 */

#include <signal.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "privsep/collectwire.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::privsep;
  const std::string_view in(reinterpret_cast<const char*>(data), size);
  CollectRequest r;
  std::string err;
  if (!parse_collect_request(in, r, err)) return 0;
  if (r.id == 0) __builtin_trap();
  const auto& a = r.args;
  switch (r.op) {
    case CollectOp::FileOpen:
    case CollectOp::FileList:
    case CollectOp::FileStat: {
      const auto& p = a.at("path").get_ref<const std::string&>();
      if (!plain_path(p) || p.find("/../") != std::string::npos || p.find("/./") != std::string::npos) __builtin_trap();
      break;
    }
    case CollectOp::ProcLink:
    case CollectOp::ProcFds:
    case CollectOp::ProcOpen:
      if (a.at("pid").get<std::uint64_t>() == 0 || a.at("start").get<std::uint64_t>() == 0) __builtin_trap();
      break;
    case CollectOp::Signal: {
      const auto sig = a.at("sig").get<std::uint64_t>();
      if (sig != SIGSTOP && sig != SIGCONT) __builtin_trap();
      if (a.at("pid").get<std::uint64_t>() <= 1) __builtin_trap();
      break;
    }
    case CollectOp::RunStart:
      if (a.at("argv").size() > 16 || a.at("argv").empty()) __builtin_trap();
      break;
    case CollectOp::ScriptRun: {
      const auto& n = a.at("name").get_ref<const std::string&>();
      if (n.empty() || n.size() > 32 || n.find('/') != std::string::npos || n.find('.') != std::string::npos)
        __builtin_trap();
      break;
    }
    case CollectOp::Resolve:
      if (!host_name(a.at("host").get_ref<const std::string&>())) __builtin_trap();
      break;
    default:
      break;
  }
  (void)collect_op_name(r.op);
  return 0;
}
