/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The broker's side of the collect process (PLAN 14.23.3, D311 to D322).
 *
 * CollectHost starts the child (user eclipse-collect, no capabilities,
 * the host's view, D312) in its own folder (D316), gives it the text of
 * agent.conf, serves its requests (collectwire.hpp) on a thread of its
 * own, and restarts it after 1, 2, 4 ... 60 s when it dies (D319).
 *
 * Every request is checked by parse_collect_request and then against
 * the broker's own rules: the file allowlist built from the root config,
 * the start time of a process, the run table (runtable.hpp), the audit
 * rule sets, the configured databases and status pages, and rate limits.
 * Slow requests (database logins, status pages, name lookups) run on two
 * worker threads so a hung server never holds up the others.
 *
 * Setters the broker verified (D265) go to collect as a "command"
 * message; collect's answer comes back with command_result and is taken
 * by the broker's loop with take_results().
 */

#pragma once

#include <sys/types.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "core/config.hpp"
#include "privsep/collectwire.hpp"
#include "privsep/sandbox.hpp"

namespace eclipse {
class StateStore;
namespace collectors::scripts {
class ScriptsCollector;
}
}

namespace eclipse::privsep {

class BpfHost;

/* The files and folders collect may have the broker open (D314). Paths
   are the real ones (symbolic links resolved). */
class FileAllow {
 public:
  void add_file(const std::string& path);
  void add_dir(const std::string& path);
  bool file_ok(const std::string& real) const;
  bool dir_ok(const std::string& real) const;
  void clear();
  nlohmann::json to_json() const;

 private:
  std::set<std::string> files_;
  std::set<std::string> dirs_;
};

/* The allowlist of a config: logs, web roots, PHP session folders,
   /dev/kmsg and two sysctls. php_dirs are the session folders PHP's own
   settings name. */
FileAllow build_allowlist(const Config& cfg, const std::vector<std::string>& php_dirs);

class CollectHost {
 public:
  struct Deps {
    Config cfg;
    std::string conf_text;
    std::string log_level = "info";
    BpfHost* bpf = nullptr;
    collectors::Sink* sink = nullptr; /* the broker's own events (scripts) */
    /* A new channel to net: collect's end, or -1 with err. */
    std::function<int(std::string& err)> net_peer;
    /* Wakes the broker's loop: a command result is waiting, or the child's
       channel closed (Phase 26b: the loop no longer wakes every 250 ms). */
    std::function<void()> wake;
  };

  explicit CollectHost(Deps d);
  ~CollectHost();
  CollectHost(const CollectHost&) = delete;
  CollectHost& operator=(const CollectHost&) = delete;

  /* On the broker's loop: starts or restarts the child, notices its end,
     reaps finished programs, refreshes the allowlist. */
  void poll(std::int64_t now_ms);
  /* When poll() starts the child again (mono ms), or INT64_MAX while it
     runs; the broker sleeps no longer than this (Phase 26). */
  std::int64_t restart_due();
  pid_t pid();
  bool running() { return pid() > 0; }

  /* A verified setter for collect; false when collect is not running. */
  bool send_command(const std::string& cid, const std::string& name, const nlohmann::json& args);
  /* A message to collect: {"ev": "pids", ...} or {"ev": "inv_dirty"}. */
  bool send_event(const nlohmann::json& ev);
  /* collect's answers to send_command: (cid, result object). */
  std::vector<std::pair<std::string, nlohmann::json>> take_results();
  /* Restarts noticed since the last call: the reasons. */
  std::vector<std::string> take_restarts();

  nlohmann::json facts();
  /* Asks the child to stop, waits up to wait_ms, then kills it. */
  void stop(int wait_ms = 6000);
  /* privsep-test (D320): serves the requests of a child it started
     itself, without starting collect. */
  void attach_for_test(pid_t pid, int fd);

 private:
  struct Run {
    pid_t pid = -1;
    bool done = false;
    int status = 0;
    bool script = false;
    std::int64_t started = 0;
  };
  struct Bucket {
    double tokens = 0;
    double per_sec = 0;
    double burst = 0;
    std::int64_t at = 0;
    bool take(std::int64_t now_ms);
  };

  bool start_child(std::int64_t now, std::string& err);
  void prepare_dir();
  void gone(const std::string& why, std::int64_t now);
  void serve(int fd);
  void work();
  nlohmann::json handle(const CollectRequest& r, std::vector<int>& fds, bool& slow);
  nlohmann::json handle_slow(const CollectRequest& r, std::vector<int>& fds);
  bool reply(std::uint64_t id, nlohmann::json resp, const std::vector<int>& fds);
  void kill_runs();
  void reap_runs();
  void refresh_allow(std::int64_t now);

  nlohmann::json file_open(const std::string& path, std::vector<int>& fds);
  nlohmann::json file_list(const std::string& path, std::uint64_t from);
  nlohmann::json file_stat(const std::string& path, bool follow);
  nlohmann::json proc_op(const CollectRequest& r, std::vector<int>& fds);
  nlohmann::json signal_op(const CollectRequest& r);
  nlohmann::json run_start(const std::vector<std::string>& argv, std::vector<int>& fds);
  nlohmann::json script_op(const CollectRequest& r, std::vector<int>& fds);
  nlohmann::json audit_op(const CollectRequest& r, std::vector<int>& fds);
  nlohmann::json db_connect(const CollectRequest& r, std::vector<int>& fds);
  nlohmann::json status_connect(const CollectRequest& r, std::vector<int>& fds);
  nlohmann::json resolve(const std::string& host);

  Deps d_;
  std::string dir_;
  Account account_;
  bool change_user_ = false;

  std::mutex mu_; /* pid_, fd_, server_ */
  pid_t pid_ = -1;
  int fd_ = -1;
  std::thread server_;
  std::mutex send_mu_;

  std::int64_t started_ = 0;
  std::int64_t next_start_ = 0;
  int failures_ = 0;
  std::uint64_t restarts_ = 0;
  std::string error_;
  bool dir_ready_ = false;

  std::mutex res_mu_;
  std::vector<std::pair<std::string, nlohmann::json>> results_;
  std::vector<std::string> restart_reasons_;

  std::mutex allow_mu_;
  FileAllow allow_;
  std::int64_t next_allow_ = 0;

  std::mutex run_mu_;
  std::map<std::uint64_t, Run> runs_;
  std::uint64_t next_run_ = 1;

  std::mutex rate_mu_;
  Bucket proc_{2000, 1000, 2000, 0};
  Bucket mem_{30, 0.5, 30, 0};
  Bucket stop_{60, 1, 60, 0};
  Bucket files_{2000, 1000, 2000, 0};

  std::mutex audit_mu_;
  int audit_ctl_ = -1;

  std::mutex scripts_mu_;
  std::unique_ptr<StateStore> scripts_state_;
  std::unique_ptr<collectors::scripts::ScriptsCollector> scripts_;

  std::mutex dns_mu_;
  std::map<std::string, std::pair<std::int64_t, std::vector<std::string>>> dns_cache_;

  /* The slow requests' queue and its two workers. */
  std::mutex work_mu_;
  std::condition_variable work_cv_;
  std::deque<CollectRequest> work_q_;
  bool work_stop_ = false;
  std::vector<std::thread> workers_;

  std::mutex count_mu_;
  std::map<std::string, std::uint64_t> counts_;
  std::uint64_t refused_ = 0;
  std::uint64_t limited_ = 0;
  std::string last_refusal_;
};

}
