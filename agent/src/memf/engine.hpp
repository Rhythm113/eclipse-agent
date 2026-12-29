/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The pure part of memory forensics (Phase 23, PLAN 14.3 and 14.5):
 * decoding ring buffer records, checking addresses the kernel could not,
 * the verdict (the same rules finish() applies in memforensics.bpf.c),
 * the agent's S5 and S8 decisions, audit record parsing for tier C, and
 * the event fields. Nothing here touches the system, so all of it is
 * unit tested and fuzzed.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "memf/procfs.hpp"

namespace eclipse::memf {

struct Origin {
  std::uint64_t addr = 0, start = 0, end = 0;
  std::uint32_t kind = 0; /* MF_O_* */
  std::uint32_t what = 0; /* MF_W_* */
};

/* An mf_hit record in C++ types. */
struct Hit {
  std::uint32_t hook = 0, pid = 0, tid = 0, ppid = 0, uid = 0, euid = 0;
  std::uint32_t signals = 0, prior = 0, flags = 0;
  std::int32_t nr = -1;
  std::uint64_t ts = 0, start_time = 0; /* CLOCK_MONOTONIC ns; start_boottime ns */
  std::uint64_t ip = 0, sp = 0, ret = 0, a0 = 0, a1 = 0, a2 = 0;
  std::uint64_t exe_ino = 0;
  std::uint32_t exe_dev = 0, fd = 0;
  std::uint16_t family = 0, rport = 0;
  std::uint8_t raddr[16] = {};
  std::vector<Origin> origins;
  std::vector<std::uint64_t> regs;
  std::string comm, pcomm, path;
  std::string cmdline; /* S8 exec hits: the new program's command line (cmdline_text) */
  std::uint32_t maint_tool = 0, maint_pid = 0; /* the package manager it runs below (core/maint.hpp) */
};

struct Tamper {
  std::uint32_t kind = 0, pid = 0, uid = 0, sig = 0, target = 0;
  std::uint64_t ts = 0;
  std::string comm;
  std::uint32_t maint_tool = 0, maint_pid = 0;
};

/* The record type (MF_EV_*), or 0 for a record too short to hold one. */
std::uint32_t record_type(const void* data, std::size_t size);
/* false for a record of the wrong type or size. */
bool decode_hit(const void* data, std::size_t size, Hit& out);
bool decode_tamper(const void* data, std::size_t size, Tamper& out);

const char* hook_name(std::uint32_t hook);
const char* what_name(std::uint32_t what);
const char* origin_kind_name(std::uint32_t kind);
const char* tamper_kind_name(std::uint32_t kind);
/* "S1", "S2", ... for the bits set, in order. */
std::vector<std::string> signal_names(std::uint32_t bits);

/* For records the kernel could not check (MF_F_UNCHECKED or MF_F_BUSY):
   classifies every origin still unknown against the process's maps and
   sets S2 (or S2 with MF_F_S2_FRAME) as the kernel would have. A JIT
   runtime is judged on its instruction pointer alone. true when S2 was
   added. */
bool check_origins(Hit& h, const std::vector<MapEntry>& maps);

/* True when a connect goes somewhere other than loopback. */
bool outbound(const Hit& h);
/* "1.2.3.4" or "2001:db8::1" for the connect address. */
std::string connect_addr(const Hit& h);

/* The rule of finish() in memforensics.bpf.c. */
struct Verdict {
  bool act = false;
  bool combo = false;
  std::uint32_t high = 0;
};
Verdict judge(std::uint32_t signals, std::uint32_t prior, std::uint32_t flags, bool is_outbound);

/* Tier C /proc scan interval at a load level (PLAN 16.2.4 AC27c.3): the
   configured interval below level 2, three times it (at least 15 s) at
   level 2, six times it (at least 30 s) at level 3. The scan never stops:
   on tier C it is the only sensor for S1, S4 and S9 (F8). */
int scan_interval_sec(int configured_sec, int load_level);

/* /proc/PID/cmdline as one line: NULs become spaces, other control bytes
   '?', at most max bytes ("..." when cut). */
std::string cmdline_text(std::string_view raw, std::size_t max);
/* The rate-limit shape of a command line (PLAN 16.2.4 AC27c.2): runs of
   digits become '#' and the result is cut at 160 bytes, so one program
   called again with other file names or ids shares a bucket while a
   different command does not. */
std::string command_shape(std::string_view cmdline);

/* Named like a kernel thread (S4): kworker/, migration/, ksoftirqd/,
   kthreadd, rcu_, watchdog/, kswapd, jbd2/ or a leading '['. */
bool kthread_name(std::string_view comm);

/* Under /tmp, /var/tmp or /dev/shm, or a memfd (S5). */
bool temp_path(std::string_view path);
/* Joins a relative exec path to the working directory (no file system
   access; ".." is resolved lexically). An absolute path is returned as is. */
std::string join_path(std::string_view cwd, std::string_view path);

/* The S8 verdict for a program a web worker ran: its base name is a shell,
   interpreter or network tool and neither it nor its path is allowed. */
bool s8_program(std::string_view path, const std::vector<std::string>& allowed);

/* ---- tier C: audit records ---- */

struct AuditSyscall {
  std::uint64_t serial = 0;
  int syscall = -1;
  std::uint32_t arch = 0;
  bool success = false;
  std::int64_t exit = 0;
  std::uint64_t a0 = 0, a1 = 0, a2 = 0;
  int pid = 0, ppid = 0;
  std::uint32_t uid = 0xffffffffu, euid = 0xffffffffu;
  std::string comm, exe, key;
};

/* The serial of "audit(SEC.MS:SERIAL): ...", or 0. */
std::uint64_t audit_serial(std::string_view text);
/* A SYSCALL record (type 1300). */
bool parse_audit_syscall(std::string_view text, AuditSyscall& out);
/* A SOCKADDR record (type 1306): an IPv4 or IPv6 address. */
struct AuditSockaddr {
  std::uint16_t family = 0;
  std::uint16_t port = 0;
  std::uint8_t addr[16] = {};
};
bool parse_audit_sockaddr(std::string_view text, AuditSockaddr& out);

/* ---- events ---- */

std::string hex64(std::uint64_t v);

/* The fields every rce.* event carries, from the record alone. */
nlohmann::json hit_fields(const Hit& h, const std::string& mode, char tier);

/* What enforce mode does (or, in shadow, would do): "deny" where tier A
   refuses the hook, "kill" when the verdict acts ("kill_children" for a
   soft target: protected, or threaded and not in kill_threaded, D169),
   "destroy" with established TCP, "block" for an outbound address. An
   egress hit is "deny", a payload hit "drop". */
nlohmann::json would(const Hit& h, char tier, bool acts, bool has_tcp, bool soft = false);

/* rce.intercepted (9), rce.storm (8) or rce.suspect (6). */
struct EventKind {
  const char* type;
  int severity;
};
EventKind event_kind(bool acts, bool storm);

/* ---- the auth chain (D228, PLAN 14.19 stage 2) ---- */

/* The program names that are never frozen, killed or blocked, nor their
   descendants: sshd, sshd-session, sudo, su, runuser, login, pkexec and the
   agent. PID 1 (systemd) is protected as pid 1, not by name: every process
   has it as an ancestor, so a name match there would exempt everything. */
bool auth_chain_name(std::string_view comm);

/* True when pid, or an ancestor of it below PID 1, has an auth-chain name.
   The walk reads proc_root/PID/stat and proc_root/PID/comm, at most 64 levels. */
bool in_auth_chain(const std::string& proc_root, int pid);

}
