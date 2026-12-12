/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Probe for builds without libbpf (Ubuntu 18.04): EDR is reported as
 * unavailable and nothing is loaded.
 */

#include <sys/utsname.h>
#include <unistd.h>

#include "edr/probe.hpp"

namespace eclipse::edr {

std::unique_ptr<Probe> Probe::open_local(std::string& reason) {
  reason = "built without eBPF support";
  return nullptr;
}

std::string kernel_release() {
  utsname u{};
  if (::uname(&u) != 0) return {};
  return u.release;
}

bool kernel_btf() { return ::access("/sys/kernel/btf/vmlinux", R_OK) == 0; }

}
