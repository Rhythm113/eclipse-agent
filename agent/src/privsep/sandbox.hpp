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
 */

#pragma once

#include <sys/types.h>

#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace eclipse::privsep {

inline constexpr const char* kNetUser = "eclipse-net";

struct Account {
  uid_t uid = 0;
  gid_t gid = 0;
};

/* The user from /etc/passwd (not NSS, so static builds need nothing). */
std::optional<Account> find_account(const std::string& name);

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
};

struct Child {
  pid_t pid = -1;
  int fd = -1; /* the broker's end of the channel, non-blocking */
};

std::optional<Child> spawn(const SpawnSpec& spec, std::string& err);

enum class Profile { Net, Attack };

struct LockFacts {
  bool landlock = false;
  int landlock_abi = 0;
  bool seccomp = false;
};

/* Run first in the child. rw_dir is the one folder it may write. Returns
   false with err when a required part is missing; the child must exit. */
bool lock_down(Profile p, const std::string& rw_dir, LockFacts& facts, std::string& err);

/* What /proc says about a process: uid, CapEff, NoNewPrivs, Seccomp and
   which namespaces differ from the caller's. */
nlohmann::json process_facts(pid_t pid);

}
