/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Privileged operations of the collectors (PLAN 14.23.3, D314).
 *
 * The collectors run in the collect process as an ordinary user. What
 * such a user cannot do (a root-only log, another user's /proc entries,
 * an external program, a database login, a signal) is asked of the root
 * broker through the Broker interface below. Every helper first tries
 * the operation itself, so a root agent, the tests and a world-readable
 * file never involve the broker; only a refused access goes to it. With
 * no broker installed the helpers do exactly what the code did before.
 */

#pragma once

#include <sys/stat.h>
#include <sys/types.h>

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace eclipse::privops {

struct DirEntry {
  std::string name;
  struct stat st {};
  bool stat_ok = false;
};

/* A program or script the broker started: its stdout and a handle. */
struct RunHandle {
  int fd = -1;     /* stdout */
  int err_fd = -1; /* stderr of a script; -1 for programs */
  std::uint64_t id = 0;
};

class Broker {
 public:
  virtual ~Broker() = default;
  /* Files on the broker's allowlist, read only. err is an errno value. */
  virtual int file_open(const std::string& path, int& err) = 0;
  virtual bool file_list(const std::string& path, std::vector<DirEntry>& out, int& err) = 0;
  virtual bool file_stat(const std::string& path, bool follow, struct stat& st, int& err) = 0;
  /* /proc entries of another user's process; start is its start time in
     clock ticks. EAGAIN: the broker's rate limit. */
  virtual std::string proc_link(int pid, std::uint64_t start, const std::string& what, int& err) = 0;
  virtual bool proc_fds(int pid, std::uint64_t start, std::vector<std::pair<int, std::string>>& out, int& err) = 0;
  virtual int proc_open(int pid, std::uint64_t start, const std::string& what, int& err) = 0;
  /* SIGSTOP and SIGCONT only (the memforensics freeze). */
  virtual bool signal(int pid, std::uint64_t start, int sig, int& err) = 0;
  /* Programs from the broker's table (D314). */
  virtual bool run_start(const std::vector<std::string>& argv, RunHandle& h, std::string& err) = 0;
  /* done: the program ended; status: its raw wait status. */
  virtual bool run_wait(std::uint64_t id, bool& done, int& status) = 0;
  virtual void run_kill(std::uint64_t id) = 0;
  virtual bool script_list(nlohmann::json& out, std::string& err) = 0;
  virtual bool script_run(const std::string& name, RunHandle& h, std::string& err) = 0;
  /* Audit: rule sets the broker sets, and a bound read-only feed. */
  virtual bool audit_rules(const std::string& set, const nlohmann::json& params, std::string& err) = 0;
  /* facts: "locked" (rules cannot change), "enabled_now". */
  virtual int audit_read(nlohmann::json& facts, std::string& err) = 0;
  /* A logged-in database socket; facts: what the login learned. */
  virtual int db_connect(const std::string& engine, const std::string& database, bool replication,
                         nlohmann::json& facts, std::string& err) = 0;
  /* A connected socket to a status page (D314); target names it. */
  virtual int status_connect(const nlohmann::json& target, std::string& err) = 0;
  virtual std::vector<std::string> resolve(const std::string& host, std::string& err) = 0;
};

/* The broker of this process, or nullptr (root agent, tests). */
Broker* broker();
void install(Broker* b);

/* open(path, O_RDONLY | O_CLOEXEC | flags), else the broker's copy. -1
   with errno set when neither works. */
int open_read(const std::string& path, int flags = 0);
/* The entries of a folder with their lstat (no "." and ".."). */
bool list_dir(const std::string& path, std::vector<DirEntry>& out);
/* stat (follow) or lstat of a path. */
bool stat_path(const std::string& path, struct stat& st, bool follow = true);

/* The start time of pid (field 22 of /proc/PID/stat), 0 when gone. */
std::uint64_t proc_start(const std::string& proc_root, int pid);
/* readlink of proc_root/PID/what (exe, cwd); "" when it cannot be read. */
std::string proc_link(const std::string& proc_root, int pid, const char* what);
/* readlink of any path; /proc/PID/exe, cwd and fd/N of another user's
   process through the broker. "" when it cannot be read. */
std::string readlink_path(const std::string& path);
/* open of proc_root/PID/what (exe, maps, mem, environ) read only. */
int proc_open(const std::string& proc_root, int pid, const char* what);
/* The text of proc_root/PID/what (maps, environ) through proc_open, at
   most max bytes; nullopt when it cannot be read. */
std::optional<std::string> proc_read(const std::string& proc_root, int pid, const char* what, std::size_t max);
/* (fd number, link) of every proc_root/PID/fd entry. */
bool proc_fd_links(const std::string& proc_root, int pid, std::vector<std::pair<int, std::string>>& out);
/* The pids of the agent's own processes (broker, net, bpf, collect): the
   collect process learns them from the broker; elsewhere this process. */
std::vector<int> agent_pids();
void set_agent_pids(std::vector<int> pids);
bool is_agent_pid(int pid);

/* Whether the last proc_* call of this thread was refused by the
   broker's rate limit (D311); cleared by the next call. */
bool limited();

}
