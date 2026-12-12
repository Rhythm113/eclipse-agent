/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * See bpf_env.hpp. Also the one Probe::open of each probe: the broker
 * installs a factory that opens the probe in the bpf child; without one
 * (tests, the bpf child itself) the probe is loaded in this process.
 */

#include "edr/bpf_env.hpp"

#include <unistd.h>

#include <atomic>

#include "edr/probe.hpp"
#include "memf/probe.hpp"

namespace eclipse {

namespace bpfenv {

Env& env() {
  static Env e;
  return e;
}

std::uint32_t agent_tgid() {
  const auto t = env().self_tgid;
  return t != 0 ? t : static_cast<std::uint32_t>(::getpid());
}

}

namespace {
std::atomic<edr::Probe::Factory> g_edr_factory{nullptr};
std::atomic<memf::Probe::Factory> g_memf_factory{nullptr};
}

void edr::Probe::set_factory(Factory f) { g_edr_factory.store(f); }

std::unique_ptr<edr::Probe> edr::Probe::open(std::string& reason) {
  if (auto f = g_edr_factory.load()) return f(reason);
  return open_local(reason);
}

void memf::Probe::set_factory(Factory f) { g_memf_factory.store(f); }

std::unique_ptr<memf::Probe> memf::Probe::open(std::string& reason) {
  if (auto f = g_memf_factory.load()) return f(reason);
  return open_local(reason);
}

}
