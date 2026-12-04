/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Probe for builds without libbpf (Ubuntu 18.04): memory forensics runs on
 * tier C only (audit rules and the /proc scanner).
 */

#include "memf/probe.hpp"

namespace eclipse::memf {

std::unique_ptr<Probe> Probe::open(std::string& reason) {
  reason = "built without eBPF support";
  return nullptr;
}

}
