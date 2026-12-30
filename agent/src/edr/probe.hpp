/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The kernel side of EDR: loads the embedded eBPF object (bpf/edr.bpf.c),
 * attaches its probes and hands ring buffer records to the collector.
 *
 * Built from probe_bpf.cpp when libbpf is available (ECLIPSE_HAVE_EDR),
 * otherwise from probe_stub.cpp, where open() always fails with a reason
 * (the Ubuntu 18.04 build). A failure is never fatal for the agent: the
 * collector reports EDR as unavailable in the inventory and carries on.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "core/maint.hpp"

namespace eclipse::edr {

struct ProbeState {
  std::string name;  /* exec, connect_listen, accept, file, exit, rename, link, symlink, mode, maint, maint_exit; dns_udp, dns_udp6, dns_tcp */
  bool attached = false;
  std::string error; /* why it is not attached */
};

/* The error of a loaded DNS probe that is not attached because DNS
   logging is off; it can be attached when it is turned on. */
inline constexpr char kDnsProbeOff[] = "DNS logging is off";

class Probe {
 public:
  virtual ~Probe() = default;

  /* Loads and attaches. nullptr with reason when EDR cannot run here
     (no eBPF support in this build, no kernel BTF, too old a kernel,
     missing privileges). Probes that fail on their own are listed in
     probes() and the rest keep working; when none attaches open() fails. */
  static std::unique_ptr<Probe> open(std::string& reason);

  /* open() asks the factory when one is set (the broker: the probe runs in
     the bpf child, D295), else loads here with open_local(). */
  using Factory = std::unique_ptr<Probe> (*)(std::string& reason);
  static void set_factory(Factory f);
  static std::unique_ptr<Probe> open_local(std::string& reason);

  /* Descriptor that becomes readable when records are waiting. */
  virtual int fd() const = 0;

  /* Calls fn for every waiting record. Returns the number consumed. */
  virtual int consume(const std::function<void(const void* data, std::size_t size)>& fn) = 0;

  /* Which record kinds the kernel side emits (EDR_KIND_* bits); 0 makes
     the probes return at once. */
  virtual bool set_kinds(std::uint32_t kinds) = 0;

  /* Phase 27a: the package managers whose descendants the kernel tags, and
     those already running. false when this probe cannot. */
  virtual bool set_maint(const std::vector<maint::Tool>& tools, const std::vector<maint::Seed>& seeds) {
    (void)tools;
    (void)seeds;
    return false;
  }

  /* Records lost because the ring buffer was full, since load. */
  virtual std::uint64_t drops() const = 0;

  virtual std::vector<ProbeState> probes() const = 0;

  /* The DNS probes, attached only while the kinds include EDR_KIND_DNS;
     empty when this probe has none. */
  virtual std::vector<ProbeState> dns_probes() const { return {}; }

  /* In the bpf child (bpf_env.hpp): the ring buffer map and its size in
     bytes, handed to the broker's reader. -1 and 0 elsewhere. */
  virtual int ring_fd() const { return -1; }
  virtual std::uint32_t ring_size() const { return 0; }
};

/* Kernel release (uname -r) and whether /sys/kernel/btf/vmlinux exists,
   for the inventory. */
std::string kernel_release();
bool kernel_btf();

}
