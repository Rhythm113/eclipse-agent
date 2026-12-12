/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Where the two eBPF probes run (PLAN 14.23.2, D295 to D299). In the
 * broker of 0.1.4 they ran as root and did everything themselves. In the
 * bpf child (user eclipse-bpf) they only load, attach and serve maps:
 *
 *   - child: no libbpf ring buffer reader (the ring buffer fds go to the
 *     broker, privsep/ringbuf.hpp), no watchdog, no resume, no cleanup of
 *     other builds' pins (all need CAP_KILL or root, D302);
 *   - self_tgid: the broker's pid, the "agent" of the kernel side; the
 *     child's own getpid() is 1 in its PID namespace;
 *   - scratch_dir: where the downgraded BTF goes instead of /tmp (D299);
 *   - tracepoint_ids: "category/name" to the id the broker read from
 *     tracefs, which the child cannot read (D298);
 *   - pin_dir_fd: the pin folder the broker prepared and opened (D299);
 *     the child pins through /proc/self/fd/N, because /sys/fs/bpf is
 *     often 0700 root and eclipse-bpf cannot walk to it by path. -1: no
 *     pins.
 *
 * Set once before the first probe opens; read only afterwards.
 */

#pragma once

#include <cstdint>
#include <map>
#include <string>

namespace eclipse::bpfenv {

struct Env {
  bool child = false;
  std::uint32_t self_tgid = 0;
  std::string scratch_dir = "/tmp";
  std::map<std::string, int> tracepoint_ids;
  int pin_dir_fd = -1;
};

Env& env();

/* The pid the kernel side treats as the agent: self_tgid when set, else
   this process. */
std::uint32_t agent_tgid();

}
