/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Child processes for collectors that must ask a system tool (smartctl,
 * apt-get, journalctl). Children get a fixed PATH, LC_ALL=C, /dev/null
 * on stdin and stderr, no inherited descriptors and their own process
 * group, so a timeout can kill the whole tree. Nothing goes through a
 * shell: argv is passed as is.
 */

#pragma once

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace eclipse::proc {

struct Result {
  bool started = false;
  bool timed_out = false;
  bool truncated = false;
  int exit_code = -1; /* -1 when killed by a signal or not started */
  std::string out;
  std::string error;
};

/* Runs argv[0] (an absolute path) and collects stdout, at most max_out
   bytes. The child is killed after timeout_ms. */
Result run(const std::vector<std::string>& argv, int timeout_ms, std::size_t max_out = 8u << 20);

/* As run(), with input on the child's stdin instead of /dev/null and, when
   merge_stderr is set, stderr in out too. The input is written before the
   child is read, so it must fit in a pipe: at most kMaxInput bytes. Used
   by the setup to feed SQL to mysql and psql. */
inline constexpr std::size_t kMaxInput = 60000;
Result run_input(const std::vector<std::string>& argv, const std::string& input, int timeout_ms,
                 bool merge_stderr = true, std::size_t max_out = 1u << 20);

/* Kills running children and makes later run() calls fail at once. Used
   at shutdown so a slow apt-get cannot hold the agent up. */
void cancel_all();
/* Undoes cancel_all; for tests that stop a collector hub. */
void reset_cancel();

/* Starts argv[0] (an absolute path) with the same fixed environment as
   run(), stdin from /dev/null and stdout and stderr appended to out_path
   (created 0600), in its own process group, and does not wait for it.
   Used for package updates on hosts without systemd-run (Phase 22d).
   Returns the pid, or -1 with err set. */
pid_t spawn_detached(const std::vector<std::string>& argv, const std::string& out_path, std::string& err);

/* Starts argv[0] (an absolute path) as run() does, in its own process
   group, stdout on a pipe whose read end is returned in read_fd, and does
   not wait. The broker's runs for the collect process (PLAN 14.23.3). */
pid_t spawn_piped(const std::vector<std::string>& argv, int& read_fd, std::string& err);
/* SIGKILL to the process group of pid and to pid. */
void kill_tree(pid_t pid);

/* Whether pid still runs. A child of this process is reaped when it has
   exited. Any other pid counts only while proc_root/PID/cmdline contains
   marker, so a reused pid is not taken for it. */
bool alive(pid_t pid, const std::string& marker, const std::string& proc_root = "/proc");

/* A long running child whose stdout is read through a non-blocking pipe. */
class Child {
 public:
  static std::unique_ptr<Child> spawn(const std::vector<std::string>& argv, std::string& err);
  ~Child();
  Child(const Child&) = delete;
  Child& operator=(const Child&) = delete;

  int fd() const { return fd_; }

  /* Appends what is available to buf without blocking. Returns false at
     end of file or on error, after which the child should be dropped. */
  bool read_some(std::string& buf, std::size_t max);

 private:
  Child(pid_t pid, int fd, std::uint64_t remote = 0) : pid_(pid), fd_(fd), remote_(remote) {}
  pid_t pid_;
  int fd_;
  std::uint64_t remote_; /* the broker's handle in the collect process (D314) */
};

}
