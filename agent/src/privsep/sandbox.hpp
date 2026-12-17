/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The child sandbox (PLAN 14.23 D262, D284). The broker starts a child
 * with spawn(): new mount, IPC, UTS and PID namespaces where it may, a
 * fresh /proc, every fd closed but the channel (fd 3) and stderr, its own
 * user with no groups and no capabilities, no-new-privs, then an exec of
 * this binary with an empty environment. The child calls lock_down()
 * before it reads anything: non-dumpable, Landlock where the kernel has
 * it, and a seccomp allowlist. Required: not root, no capability,
 * no-new-privs, seccomp. Best effort: the namespaces and Landlock.
 *
 * The bpf child (PLAN 14.23.2, D300, D301) is the one exception to "no
 * capability": it keeps exactly the set the broker names (CAP_BPF,
 * CAP_PERFMON and CAP_NET_ADMIN, or CAP_SYS_ADMIN and CAP_NET_ADMIN on
 * kernels without CAP_BPF) through the uid change as ambient
 * capabilities, gets an empty network namespace too, a seqpacket channel
 * that carries fds, and the pin folder as fd 5.
 */

#pragma once

#include <sys/types.h>

#include <cstdint>

#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace eclipse::privsep {

inline constexpr const char* kNetUser = "eclipse-net";
inline constexpr const char* kBpfUser = "eclipse-bpf";
/* kCollectUser ("eclipse-collect") is in collectwire.hpp. */
/* The fd the bpf child finds its pin folder on (D299). */
inline constexpr int kChildPinFd = 5;

struct Account {
  uid_t uid = 0;
  gid_t gid = 0;
};

/* The user from /etc/passwd (not NSS, so static builds need nothing). */
std::optional<Account> find_account(const std::string& name);

/* The gid of a group from /etc/group, the same way. */
std::optional<gid_t> find_group(const std::string& name);

/* A system user with its own group and no login: useradd, else busybox
   addgroup and adduser. True when the user exists afterwards. */
bool create_system_user(const std::string& name, const std::string& comment);

/* find_account, creating the user when it is missing (D276). */
std::optional<Account> ensure_account(const std::string& name, const std::string& comment, std::string& err);

struct SpawnSpec {
  std::vector<std::string> args; /* after argv[0], e.g. {"child", "net"} */
  bool change_user = true;       /* false when the broker itself is not root (tests) */
  Account account;
  bool namespaces = true;
  /* The child's working directory, set before the exec. Net's folder
     sits in the root-only state directory, which eclipse-net cannot pass
     through; it reaches its folder as "." (D281). */
  std::string cwd;
  /* The bpf child only (D300, D301). */
  std::uint64_t caps = 0;  /* capability bits kept as ambient; 0: none */
  bool new_net = false;    /* an empty network namespace */
  bool seqpacket = false;  /* SOCK_SEQPACKET channel (fds over SCM_RIGHTS) */
  bool memlock = false;    /* RLIMIT_MEMLOCK unlimited (kernels before 5.11) */
  int extra_fd = -1;       /* duplicated to kChildPinFd in the child */
  /* The collect child (D312): it watches the host, so it keeps the host's
     mount, PID and network namespaces and gets only new IPC and UTS. */
  bool host_view = false;
  /* Supplementary groups after the user change (the collect child gets
     systemd-journal to read the journal files, Phase 26a, D348); empty:
     none. */
  std::vector<gid_t> groups;
};

struct Child {
  pid_t pid = -1;
  int fd = -1; /* the broker's end of the channel, non-blocking */
};

std::optional<Child> spawn(const SpawnSpec& spec, std::string& err);

enum class Profile { Net, Attack, Bpf, BpfAttack, Collect, CollectAttack };

struct LockFacts {
  bool landlock = false;
  int landlock_abi = 0;
  bool seccomp = false;
};

/* Run first in the child. rw_dir is the one folder it may write. Returns
   false with err when a required part is missing; the child must exit. */
bool lock_down(Profile p, const std::string& rw_dir, LockFacts& facts, std::string& err);
/* The same with several writable folders and the exact capability set the
   process must hold (the bpf profiles; 0 for the others). */
bool lock_down(Profile p, const std::vector<std::string>& rw_dirs, std::uint64_t caps, LockFacts& facts,
               std::string& err);

/* Capability numbers (linux/capability.h names them only on new headers). */
inline constexpr int kCapNetAdmin = 12;
inline constexpr int kCapSysAdmin = 21;
inline constexpr int kCapPerfmon = 38;
inline constexpr int kCapBpf = 39;
inline constexpr std::uint64_t cap_bit(int c) { return 1ULL << c; }
/* The highest capability this kernel knows (/proc/sys/kernel/cap_last_cap). */
int cap_last_cap();
/* This process's permitted set. */
std::uint64_t own_permitted();
/* D301: the set for the bpf child here, limited to what the broker holds;
   why says which variant and what was missing. */
std::uint64_t bpf_caps(std::string& why);
/* "cap_bpf,cap_perfmon,..." for status and logs. */
std::string cap_names(std::uint64_t caps);

/* What /proc says about a process: uid, CapEff, NoNewPrivs, Seccomp and
   which namespaces differ from the caller's. */
nlohmann::json process_facts(pid_t pid);

}
