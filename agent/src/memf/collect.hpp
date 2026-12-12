/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Freeze, collect, resume (Phase 23, PLAN 14.4). A process is identified
 * by its pid and its start time in clock ticks, and that pair is checked
 * before every signal, so a pid reused while the agent worked is never
 * stopped, resumed or read by mistake.
 *
 * collect() reads, under a deadline, what a frozen process shows in /proc:
 * stat, status, maps, the flagged region and a slice of the stack (pread
 * of /proc/PID/mem), the open descriptors with their TCP peers, the
 * masked environment and the process tree. It holds the executable open
 * so it can be hashed and, when it would vanish, copied after the process
 * is resumed.
 *
 * The ledger (state_dir/memforensics.json) lists every process the agent
 * stopped and has not resumed yet, so a crash never leaves one stopped
 * for good: the next start resumes it. The bundle store keeps evidence
 * bundles under state_dir/memforensics/bundles (0700, files 0600), oldest
 * removed first.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "memf/bundle.hpp"
#include "memf/engine.hpp"

namespace eclipse::memf {

namespace collect_limits {
constexpr std::size_t kMaxFds = 256;
constexpr int kTreeDepth = 8;
constexpr std::size_t kStackBelow = 1024;
constexpr std::size_t kStackAbove = 7168;
constexpr std::uint64_t kMaxExeHash = 32ull << 20;
constexpr std::size_t kStoreFiles = 64;
constexpr std::uint64_t kStoreBytes = 64ull << 20;
}

/* Clock ticks per second (sysconf(_SC_CLK_TCK)). */
long clock_ticks();
/* A start_boottime in ns as /proc/PID/stat field 22 shows it. */
std::uint64_t ns_to_ticks(std::uint64_t ns, long hz);
/* Start times in ticks that name the same process (one tick of rounding). */
bool ticks_match(std::uint64_t a, std::uint64_t b);

/* The start time of pid in ticks, or 0 when it is gone. */
std::uint64_t proc_start(const std::string& proc_root, int pid);
bool same_process(const std::string& proc_root, int pid, std::uint64_t start_ticks);
/* Sends sig only when pid is still the process that started at start_ticks.
   Under /proc it holds a pidfd across the check and the signal (D170). */
bool signal_checked(const std::string& proc_root, int pid, std::uint64_t start_ticks, int sig);
/* The parent of a process; 0 when it cannot be read. */
int parent_pid(const std::string& proc_root, int pid);
/* True when the process named by pid and start_ticks is stopped (state T or t). */
bool is_stopped(const std::string& proc_root, int pid, std::uint64_t start_ticks);

/* {pid, comm, uid, exe} from the process up to kTreeDepth ancestors. */
nlohmann::json process_tree(const std::string& proc_root, int pid);

struct CollectRequest {
  std::string proc_root = "/proc";
  Hit hit;
  std::uint64_t start_ticks = 0;
  std::int64_t deadline_ms = 0; /* CLOCK_MONOTONIC ms */
  std::size_t max_dump_bytes = 65536;
  bool want_tcp = true;
  bool want_fds = true; /* false under load level 2 (PLAN 14.13) */
  bool want_env = true;
  /* Extra key names whose values are zeroed on the stack (D177): the
     database redact_columns globs. */
  std::vector<std::string> redact_names;
};

struct Collected {
  Bundle bundle;
  nlohmann::json meta = nlohmann::json::object();
  bool deadline_hit = false;
  bool has_tcp = false;
  int exe_fd = -1;          /* the caller closes it (finish_exe) */
  std::string exe_path;     /* the /proc/PID/exe link */
  bool copy_exe = false;    /* deleted, a memfd or under a temp path */
  std::vector<std::uint64_t> sockets; /* TCP socket inodes on any fd */
};

/* Reads everything; never signals. */
Collected collect(const CollectRequest& req);

/* After resume: sha256 of the held executable (at most kMaxExeHash bytes)
   and, when copy_exe is set, its bytes in out_copy. Closes the fd. */
void finish_exe(Collected& c, std::string& sha256, std::string& out_copy);

/* The list of processes the agent stopped. */
class Ledger {
 public:
  struct Entry {
    int pid = 0;
    std::uint64_t start = 0; /* ticks */
    std::int64_t ts = 0;     /* wall ms */
    /* owner_pid 0: a process the agent froze. Otherwise this is the parent
       of the frozen child owner_pid (owner_start), which a wrapper such as
       runuser stops when the child stops (PLAN 23e). */
    int owner_pid = 0;
    std::uint64_t owner_start = 0;
    /* Wall ms after which the dead-man switch may resume this entry (D248):
       freeze time + freeze deadline + deadman_grace_sec. 0 when the file
       predates it; the switch then reads it as ts + 60 s + grace. */
    std::int64_t until = 0;
  };

  explicit Ledger(std::string path) : path_(std::move(path)) {}

  /* Reads the file left by the last run (none: clean, nothing stopped). */
  void load(bool& clean, std::vector<Entry>& stopped) const;
  /* Writes the current list with clean false (running). false on failure. */
  bool add(const Entry& e);
  /* Removes the frozen process (not its parent entries). */
  bool remove(int pid, std::uint64_t start);
  /* Removes the parent entries that belong to the frozen child. */
  bool remove_owned(int pid, std::uint64_t start);
  /* Replaces the whole list and writes it (clean when the list is empty).
     Used by the dead-man switch, which works on the file rather than on a
     running agent's list (D248). */
  bool set_entries(const std::vector<Entry>& list);
  /* True when any entry names this process. */
  bool holds(int pid, std::uint64_t start) const;
  /* Marks a clean stop. */
  bool close_clean();
  /* Starts a run: empty list, clean false. */
  bool begin();
  const std::vector<Entry>& entries() const { return entries_; }

 private:
  bool save(bool clean);
  std::string path_;
  std::vector<Entry> entries_;
};

/* Evidence bundles on disk. */
class BundleStore {
 public:
  explicit BundleStore(std::string dir, std::size_t max_files = collect_limits::kStoreFiles,
                       std::uint64_t max_bytes = collect_limits::kStoreBytes)
      : dir_(std::move(dir)), max_files_(max_files), max_bytes_(max_bytes) {}

  /* Stores data as ID.EXT (ID from the time, the pid and a counter);
     returns the id, or empty with err. Removes the oldest files to keep
     within the caps. */
  std::string put(const std::string& data, const std::string& ext, std::int64_t wall_ms, int pid, std::string& err);
  const std::string& dir() const { return dir_; }

 private:
  void prune();
  std::string dir_;
  std::size_t max_files_;
  std::uint64_t max_bytes_;
  unsigned counter_ = 0;
};

}
