/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The kernel side of memory forensics (Phase 23, PLAN 14): loads the
 * embedded eBPF object (bpf/memforensics.bpf.c), picks the best tier the
 * kernel allows (load_plan() in plan.hpp), attaches, and hands ring buffer
 * records to the engine.
 *
 * Built from probe_bpf.cpp when libbpf is available, otherwise from
 * probe_stub.cpp, where open() fails with a reason. A failure is never
 * fatal: the engine falls back to tier C (audit rules and the /proc
 * scanner) and says why in the inventory.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace eclipse::memf {

struct HookState {
  std::string name; /* mprotect, mmap, connect, exec, creds, dup, dup2, dup3, memfd, ptrace, vmwrite, uring, signal, fork */
  bool attached = false;
  std::string error;
  std::string via; /* a fallback that attached in place of the tracepoint */
};

/* What was loaded, for the inventory. */
struct ProbeInfo {
  char tier = 'C';        /* A: BPF LSM hooks; B: fentry or kprobes */
  std::string flavour;    /* lsm, fentry, kprobe */
  std::string creds;      /* fentry or kprobe: how commit_creds is hooked */
  bool find_vma = false;  /* addresses checked in the kernel (Linux 5.17 on) */
  std::string fallback;   /* why a better attempt was not used, when one failed */
  std::vector<HookState> hooks;
};

/* An allowed JIT runtime's executable (the kernel's dev_t encoding). */
struct JitInode {
  std::uint64_t ino = 0;
  std::uint32_t dev = 0;
};

/* An S3 exemption (PLAN 23d): a TCP socket on local port `port` may sit on
   fd 0 to 2 when its program is the executable with this inode and device. */
struct SocketExempt {
  std::uint64_t ino = 0;
  std::uint32_t dev = 0;
  std::uint16_t port = 0;
  bool operator==(const SocketExempt& o) const { return ino == o.ino && dev == o.dev && port == o.port; }
  bool operator<(const SocketExempt& o) const {
    if (ino != o.ino) return ino < o.ino;
    if (dev != o.dev) return dev < o.dev;
    return port < o.port;
  }
};

/* A process the kernel stopped and the agent has not resumed yet. */
struct FrozenEntry {
  std::uint32_t pid = 0;
  std::uint64_t start_time = 0; /* start_boottime ns */
  std::uint64_t ts = 0;         /* CLOCK_MONOTONIC ns of the stop */
};

/* A process the watchdog resumed on the agent's behalf (D168): the
   collector missed freeze_max_ms, or the entry was left by an agent that
   stopped. */
struct ResumedEntry {
  std::uint32_t pid = 0;
  std::string reason; /* "deadline", "startup", "stop" */
  bool resumed = false; /* false: the process was gone or its pid reused */
};

/* The egress maps (PLAN 14.5). Addresses are 16 bytes, IPv4 as ::ffff:a.b.c.d. */
struct EgressService {
  std::uint64_t cgid = 0;
  std::uint32_t id = 0;
  bool accepted = false;
  std::string path; /* the cgroup directory, for the attach */
};
struct EgressAllow {
  std::uint64_t cgid = 0;
  std::uint8_t addr[16] = {};
  std::uint32_t prefix = 128; /* bits of the address */
  std::vector<std::uint16_t> ports; /* empty: any (at most 8) */
};
struct EgressNet {
  std::uint8_t addr[16] = {};
  std::uint32_t prefix = 128;
  std::uint8_t flags = 0; /* EG_NET_* */
};
struct EgressConfig {
  std::vector<EgressService> services;
  std::vector<EgressAllow> allow;
  std::vector<EgressNet> nets;
};
struct EgressStatus {
  bool loaded = false;
  bool with_pid = false; /* Linux 6.1 and later: pid, uid and comm in S11 */
  std::string error;
  std::vector<std::string> attached; /* cgroup paths */
};

class Probe {
 public:
  virtual ~Probe() = default;

  /* Loads and attaches; nullptr with reason when no attempt of the plan
     works here. Mode is off until configure() is called. */
  static std::unique_ptr<Probe> open(std::string& reason);

  virtual int fd() const = 0;
  virtual int consume(const std::function<void(const void* data, std::size_t size)>& fn) = 0;

  /* mode: MF_MODE_*; web_uids: at most MF_WEB_UIDS are used. */
  virtual bool configure(std::uint32_t mode, std::uint32_t combo_per_min, const std::vector<std::uint32_t>& web_uids) = 0;
  /* Replaces the protected process list. */
  virtual bool set_protected(const std::vector<std::uint32_t>& pids) = 0;
  /* Replaces the allowed JIT executables. */
  virtual bool set_jit(const std::vector<JitInode>& inodes) = 0;
  /* Adds signal bits to a process's entry in suspicious_pids (the agent's
     S8 verdict), stamped with CLOCK_MONOTONIC now. */
  virtual bool mark(std::uint32_t pid, std::uint32_t bits) = 0;

  virtual std::uint64_t drops() const = 0;
  virtual ProbeInfo info() const = 0;

  /* ---- 23b. Defaults do nothing, for probes without a kernel side. ---- */

  /* Programs whose threaded processes may still be killed (D169). */
  virtual bool set_kill_threaded(const std::vector<JitInode>& inodes) {
    (void)inodes;
    return true;
  }
  /* Replaces the S3 exemptions (PLAN 23d). */
  virtual bool set_socket_exempt(const std::vector<SocketExempt>& entries) {
    (void)entries;
    return true;
  }
  /* The longest a process stays stopped before the watchdog resumes it. */
  virtual void set_freeze_max_ms(int ms) { (void)ms; }
  /* The collector is alive. The lease in mf_lease is renewed only while
     the last heartbeat is under 3 s old, so a hung collector stops the
     kernel from freezing anything (D168). */
  virtual void heartbeat() {}
  virtual std::vector<FrozenEntry> frozen() { return {}; }
  /* Removes the entry; the caller resumed (or killed) the process. */
  virtual void unfreeze(std::uint32_t pid) { (void)pid; }
  /* What the watchdog resumed since the last call. */
  virtual std::vector<ResumedEntry> take_resumed() { return {}; }
  /* Loads the egress programs on first use, fills the maps and attaches to
     the services' cgroups (detaching from those no longer listed). */
  virtual bool set_egress(const EgressConfig& cfg, std::string& error) {
    (void)cfg;
    error = "egress needs the eBPF probe";
    return false;
  }
  virtual EgressStatus egress_status() const { return {}; }
  /* D177: links that were detached behind our back, re-attached. */
  virtual std::vector<std::string> check_links() { return {}; }
  /* Resumes every frozen process and removes the pins (a clean stop). */
  virtual void shutdown() {}
};

}
