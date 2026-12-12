/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Probe for builds without libbpf (Ubuntu 18.04): memory forensics runs on
 * tier C only (audit rules and the /proc scanner). The broker's map
 * helpers have nothing to work on there.
 */

#include "memf/probe.hpp"

namespace eclipse::memf {

std::unique_ptr<Probe> Probe::open_local(std::string& reason) {
  reason = "built without eBPF support";
  return nullptr;
}

namespace kernel {

std::vector<FrozenEntry> frozen_entries(int) { return {}; }
void frozen_delete(int, std::uint32_t) {}
bool resume(std::uint32_t, std::uint64_t) { return false; }
void resume_all(int, const char*, std::vector<ResumedEntry>*) {}
bool lease_write(int, std::uint64_t) { return false; }
std::uint32_t map_id(int) { return 0; }
std::string prepare_pins(unsigned, unsigned, std::vector<ResumedEntry>&) { return {}; }
std::map<std::string, int> tracepoint_ids() { return {}; }

}

}
