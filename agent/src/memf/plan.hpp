/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The order in which the memory forensics loader tries its programs, kept
 * apart from libbpf so the unit tests run in every build.
 *
 * Tier A uses the BPF LSM hooks (needs "bpf" in /sys/kernel/security/lsm),
 * tier B fmod_ret programs on the security_* functions (they can refuse a
 * call too), then fentry or, where fentry is missing, kprobes on the same
 * functions (these only report). commit_creds is always hooked with fentry or a kprobe. Each
 * comes with bpf_find_vma (Linux 5.17 on, "fv") and without. libbpf 0.5
 * reading a downgraded kernel BTF cannot attach lsm or fentry programs, so
 * only kprobes are tried there.
 */

#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace eclipse::memf {

struct LoadAttempt {
  std::string flavour; /* lsm, fmodret, fentry, kprobe */
  std::string creds;   /* fentry, kprobe */
  bool fv = false;
  char tier() const { return flavour == "lsm" ? 'A' : 'B'; }
  /* The hooks can refuse a call (enforce mode). */
  bool can_deny() const { return flavour == "lsm" || flavour == "fmodret"; }
  /* The programs this attempt loads, besides those always loaded. */
  std::vector<std::string> programs() const;
};

/* lsm_active: "bpf" is an active LSM; fentry_ok: libbpf can attach fentry
   (and lsm) programs here. */
std::vector<LoadAttempt> load_plan(bool lsm_active, bool fentry_ok);

/* Programs loaded in every attempt (tracepoints and raw tracepoints) and
   the hook name each reports as. A syscall tracepoint has a kprobe twin
   (kprog) attached to the syscall's entry point (syscall, after the
   architecture's __x64_sys_ or __arm64_sys_ prefix; ret: a kretprobe)
   when the kernel has no syscall tracepoints. */
struct AlwaysProgram {
  const char* prog;
  const char* hook;
  const char* kprog = nullptr;
  const char* syscall = nullptr;
  bool ret = false;
};

/* The architecture's syscall entry point prefix. */
#if defined(__aarch64__)
constexpr const char* kSyscallPrefix = "__arm64_sys_";
#else
constexpr const char* kSyscallPrefix = "__x64_sys_";
#endif
extern const AlwaysProgram kAlwaysPrograms[10];

/* BPF LSM programs that guard the agent's own links and maps (D178),
   loaded with tier A when they attach; their absence is not fatal. */
std::vector<std::string> lsm_self_programs();

/* The egress programs (PLAN 14.5), loaded by a second instance of the
   object and attached per cgroup. The _p ones read the caller's pid and
   name (Linux 6.1 on). */
std::vector<std::string> egress_programs();

/* Every program in the object, for turning autoload off. */
std::vector<std::string> all_programs();

/* True when the comma separated LSM list names "bpf". */
bool lsm_list_has_bpf(std::string_view list);

/*
 * D177, corrected by D310: what the link check makes of an egress cgroup
 * link. link_ok is false when the kernel no longer reports the link on a
 * live cgroup with our program. attached is the cgroup id (the inode of
 * the cgroup folder) when the link was made; now is the id at the same
 * path today, 0 when the folder is gone. A cgroup the kernel removed (its
 * last process left: a session scope at logout, a restarted service)
 * detaches its links itself, which is not tampering.
 */
enum class LinkCheck {
  Ok,       /* attached as made */
  Tamper,   /* the same cgroup is alive but lost or changed its link */
  Gone,     /* the cgroup was removed: drop the links */
  Replaced, /* a new cgroup at the same path: attach to it, no event */
};
LinkCheck link_check(bool link_ok, unsigned long long attached, unsigned long long now);

}
