/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Parsers for the /proc files memory forensics reads from a frozen
 * process (Phase 23, PLAN 14.4): maps, stat, status, fd link targets and
 * environ. They take string_views of what was read and never read past
 * them; a process under attack controls its own comm, environment and the
 * names of its mappings, so every field is capped and nothing is trusted.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace eclipse::memf {

namespace procfs_limits {
constexpr std::size_t kMaxMaps = 8192;      /* mappings kept from one maps file */
constexpr std::size_t kMaxPath = 512;       /* bytes of a mapping or fd path */
constexpr std::size_t kMaxEnv = 128;        /* environment entries kept */
constexpr std::size_t kMaxEnvValue = 256;   /* bytes of one masked entry */
}

/* One line of /proc/PID/maps. */
struct MapEntry {
  std::uint64_t start = 0;
  std::uint64_t end = 0;
  bool r = false, w = false, x = false, shared = false;
  std::uint64_t offset = 0;
  std::uint32_t dev_major = 0, dev_minor = 0;
  std::uint64_t inode = 0;
  std::string path; /* empty for anonymous memory; [heap], [stack], [vdso], memfd:NAME (deleted), ... */

  bool anonymous() const { return path.empty(); }
  bool deleted() const;   /* the path ends in " (deleted)" */
  bool memfd() const;     /* "memfd:" or "/memfd:" */
  bool special() const;   /* [vdso], [vsyscall], [vvar], [uprobes] */
  bool stack() const;     /* [stack] or [stack:TID] */
  bool heap() const { return path == "[heap]"; }
  bool contains(std::uint64_t a) const { return a >= start && a < end; }
};

/* Parses maps; malformed lines are skipped, at most kMaxMaps are kept.
   truncated is set when lines were dropped for the cap. */
std::vector<MapEntry> parse_maps(std::string_view text, bool* truncated = nullptr);

/* The mapping holding addr, or nullptr. maps must be sorted by start (as
   the kernel writes them); unsorted input is searched linearly. */
const MapEntry* find_map(const std::vector<MapEntry>& maps, std::uint64_t addr);

/* What an address points into, in MF_W_* terms (memf_events.h): the agent's
   check of an origin when the kernel could not run bpf_find_vma. */
std::uint32_t classify_addr(const std::vector<MapEntry>& maps, std::uint64_t addr, std::uint64_t* start = nullptr,
                            std::uint64_t* end = nullptr);

/* /proc/PID/stat. comm may hold spaces and ')' so it runs to the last ')'. */
struct Stat {
  int pid = 0;
  std::string comm;
  char state = 0;
  int ppid = 0;
  int pgrp = 0;
  int session = 0;
  std::uint64_t start_time = 0; /* clock ticks since boot (field 22) */
};
bool parse_stat(std::string_view text, Stat& out);

/* The fields of /proc/PID/status used here. */
struct Status {
  std::string name;
  int pid = 0, ppid = 0, tracer_pid = 0;
  std::uint32_t uid[4] = {0, 0, 0, 0}; /* real, effective, saved, filesystem */
  std::uint32_t gid[4] = {0, 0, 0, 0};
  std::uint64_t cap_eff = 0, cap_prm = 0;
  int no_new_privs = 0;
  int seccomp = 0;
  int threads = 0;
  std::string state; /* "T (stopped)" */
  bool has_uid = false;
};
bool parse_status(std::string_view text, Status& out);

/* An fd's link target (readlink of /proc/PID/fd/N). */
struct FdTarget {
  std::string kind;      /* socket, pipe, anon, file, other */
  std::uint64_t inode = 0; /* socket and pipe */
  std::string path;      /* file: the path; anon: the anon_inode name (memfd shows as a file) */
  bool deleted = false;
};
FdTarget parse_fd_link(std::string_view link);

/* /proc/PID/environ: NUL separated NAME=VALUE entries, at most kMaxEnv,
   each masked like an EDR command line (secret names have their value
   replaced) and cut to kMaxEnvValue printable bytes. */
std::vector<std::string> parse_environ(std::string_view raw, bool* truncated = nullptr);

/* True for a NAME of an environment entry that holds a secret. */
bool secret_env_name(std::string_view name);

/* Printable ASCII, other bytes as '?', at most max bytes. */
std::string printable(std::string_view s, std::size_t max);

}
