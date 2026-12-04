/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The tier C /proc scanner (Phase 23, PLAN 14.2). Where no eBPF tier
 * loads, the agent walks /proc every scan_interval_sec and looks for what
 * is still visible after the fact:
 *
 *   S4  a process named like a kernel thread (comm, or argv[0] "[...]")
 *       that is not one: it has an executable
 *   S5  its executable is under /tmp, /var/tmp or /dev/shm, or a memfd
 *   S1  anonymous executable memory in a process of web lineage (a web
 *       user's process or one descended from it), JIT runtimes excepted
 *   S9  a root process descended from a web user's process
 *
 * Every finding is reported once per (pid, start, signal). scan_signals()
 * is pure; Scanner reads /proc and remembers what it reported.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace eclipse::memf {

namespace scan_limits {
constexpr std::size_t kMaxProcs = 2048;
constexpr int kLineage = 16; /* ancestors walked for web lineage */
}

struct ScanProc {
  int pid = 0, ppid = 0;
  std::uint32_t uid = 0, euid = 0;
  std::uint64_t start = 0; /* ticks */
  std::string comm, argv0, exe;
  bool kernel = false; /* a kernel thread: no executable and no command line */
  bool zombie = false;
};

struct ScanContext {
  std::set<std::uint32_t> web_uids;
  std::vector<std::string> jit; /* executables allowed anonymous executable memory */
  std::set<int> skip;           /* protected pids */
};

struct Finding {
  int pid = 0;
  std::uint64_t start = 0;
  std::uint32_t signal = 0; /* one MF_S* bit */
  std::uint32_t flags = 0;  /* MF_F_STACK or MF_F_HEAP for S1, MF_F_WEB */
  std::string detail;       /* the name, path or mapping that matched */
  std::uint64_t addr = 0, end = 0; /* S1: the mapping */
};

/* read_maps returns /proc/PID/maps text, or nullopt. */
std::vector<Finding> scan_signals(const std::map<int, ScanProc>& procs, const ScanContext& ctx,
                                  const std::function<std::optional<std::string>(int pid)>& read_maps);

/* True when pid or one of its ancestors runs as a web user. self: count
   pid itself. */
bool web_lineage(const std::map<int, ScanProc>& procs, int pid, const std::set<std::uint32_t>& web, bool self);

class Scanner {
 public:
  explicit Scanner(std::string proc_root = "/proc") : root_(std::move(proc_root)) {}

  /* Reads at most kMaxProcs processes. */
  std::map<int, ScanProc> read() const;
  /* New findings only. */
  std::vector<Finding> scan(const ScanContext& ctx);

 private:
  std::string root_;
  std::set<std::tuple<int, std::uint64_t, std::uint32_t>> seen_;
};

}
