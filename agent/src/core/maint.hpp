/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Maintenance lineage (Phase 27a, PLAN 16.2.6): is a process working for a
 * package manager? The kernel answers it (bpf/maint.bpf.h); this file is
 * the agent's half:
 *
 *   resolve   the package managers installed here, by the inode and device
 *             of their file. A file counts only when it and every folder on
 *             the way to it belong to root and nobody else may write them;
 *   running   package managers that ran before the probes were loaded, such
 *             as the apt that is upgrading this agent;
 *   lineage   the same answer read from /proc, for hosts without eBPF
 *             (tier C, the audit source of command monitoring);
 *   describe  the "maint" object of an event: the tool, its file and pid,
 *             who says so (kernel or proc) and what started it.
 *
 * Names are never compared to decide anything: a process's name only picks
 * which ones in /proc are worth a closer look.
 */

#pragma once

#include <sys/stat.h>
#include <sys/types.h>

#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace eclipse::maint {

inline constexpr std::int64_t kRefreshMs = 15000; /* an upgraded tool is a new inode */
inline constexpr int kDepth = 24;                 /* as MT_DEPTH */
inline constexpr std::size_t kMaxStartedBy = 24;
inline constexpr std::size_t kMaxDescribed = 256;
inline constexpr std::size_t kMaxSeeds = 1024;

/* A known package manager file. The id is its place in the table, from 1. */
struct Known {
  const char* tool; /* apt, dpkg, ... */
  const char* path;
};
const std::vector<Known>& known();
/* The table's row for an id, nullptr for an unknown one. */
const Known* known(std::uint32_t id);

/* An installed one. */
struct Tool {
  std::uint64_t ino = 0;
  std::uint32_t dev = 0; /* the kernel's dev_t: major << 20 | minor */
  std::uint32_t id = 0;
  std::string file; /* the path with every link resolved */
  std::string interp, interp_arg; /* a script's first line; only the /proc side uses it */
  bool operator==(const Tool& o) const { return ino == o.ino && dev == o.dev && id == o.id && file == o.file; }
};

/* A package manager that is already running. */
struct Seed {
  std::uint32_t pid = 0;
  std::uint64_t start = 0; /* clock ticks since boot, /proc/PID/stat field 22 */
  std::uint32_t id = 0;
};

/* What the kernel or /proc found for a process; id 0: nothing. */
struct Lineage {
  std::uint32_t id = 0;
  std::uint32_t pid = 0;
};

/*
 * Whether path names a regular file that only owner can change: the file,
 * its folders and any link on the way belong to owner and are not writable
 * by group or others. resolved is the path without links, st its stat.
 * Folders above base are not looked at (the tests' own root).
 */
bool trusted_file(const std::string& path, uid_t owner, std::string& resolved, struct stat& st,
                  const std::string& base = {});

/* The device of the mount that holds path, from the text of
   /proc/self/mountinfo, in the kernel's encoding; 0 when none matches.
   stat() shows another number than the kernel's on btrfs. */
std::uint32_t mount_dev(std::string_view mountinfo, std::string_view path);

class Registry {
 public:
  /* For the tests: another root folder, /proc and owner. */
  explicit Registry(std::string root = {}, std::string proc_root = "/proc", uid_t owner = 0)
      : root_(std::move(root)), proc_root_(std::move(proc_root)), owner_(owner) {}

  /* Looks the tools up again when the last time is kRefreshMs ago. */
  void refresh(std::int64_t mono_ms);
  /* Changes whenever the tools did; 0 before the first refresh. */
  std::uint64_t generation() const;
  std::vector<Tool> tools() const;

  std::vector<Seed> running() const;
  Lineage lineage(std::uint32_t pid) const;
  /* The event field; null when l names nothing. via: kernel or proc. */
  nlohmann::json describe(const Lineage& l, const char* via);

 private:
  struct Described {
    std::uint32_t id = 0;
    std::uint64_t start = 0;
    std::uint64_t used = 0;
    nlohmann::json j;
  };
  /* The oldest process of a systemd unit, for its youngest known parent. */
  struct Top {
    std::uint64_t start = 0;
    std::string main;
  };
  std::uint32_t tool_of(int pid, const std::string& comm) const;
  std::string unit_main(int pid, std::uint64_t start);

  std::string root_, proc_root_;
  uid_t owner_;
  mutable std::mutex mu_;
  std::int64_t at_ = 0;
  std::uint64_t gen_ = 0;
  std::vector<Tool> tools_;
  std::map<std::uint32_t, Described> described_;
  std::map<int, Top> tops_;
  std::uint64_t clock_ = 0;
};

/* The one of this process, shared by the collectors. */
Registry& registry();

}
