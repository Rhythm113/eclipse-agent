/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Custom scripts (Phase 11). Root places a program in
 * /etc/eclipse-agent/scripts.d/ together with a JSON sidecar NAME.json;
 * the agent runs it on the sidecar's interval as the sidecar's user and
 * turns the JSON lines it prints into events (script.NAME.SUFFIX) and
 * metrics (script.NAME.METRIC). The server can never send code: the only
 * way in is a file that root wrote on the host.
 *
 * Safety rules, checked before every run:
 *   - every directory from / down to scripts.d is owned by root, is not a
 *     symlink and is not writable by group or others;
 *   - the script and its sidecar are regular files owned by root, not
 *     writable by group or others, opened without following symlinks;
 *   - the default user is the unprivileged eclipse-script; root runs a
 *     script only when the sidecar says "user": "root".
 * The program is executed through the descriptor that was checked
 * (execveat), so the file that ran is the file that was checked and
 * hashed. See docs/SCRIPTS.md.
 */

#pragma once

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "core/config.hpp"
#include "core/state.hpp"

namespace eclipse::collectors::scripts {

/* Limits, shared with the docs and the tests. */
constexpr std::size_t kMaxScripts = 64;
constexpr std::size_t kMaxScriptBytes = 1u << 20;
constexpr std::size_t kMaxSidecarBytes = 64u << 10;
constexpr std::size_t kMaxOutputBytes = 256u << 10;
constexpr std::size_t kMaxLineBytes = 16u << 10;
constexpr int kMaxLines = 1000;
constexpr int kMaxEventsPerRun = 100;
constexpr int kMaxMetricsPerRun = 100;
constexpr int kMaxErrorsPerRun = 5;
constexpr std::size_t kMaxFields = 32;
constexpr std::size_t kMaxFieldKey = 40;
constexpr std::size_t kMaxFieldString = 1024;
constexpr std::size_t kMaxMessage = 1024;
constexpr std::size_t kMaxNameTotal = 64; /* event type and metric name */
constexpr std::size_t kStderrTail = 4096;
constexpr int kDefaultSeverity = 3;
constexpr const char* kDefaultUser = "eclipse-script";

/* The sidecar NAME.json. */
struct Spec {
  bool enabled = true;
  int interval_sec = 300;
  int timeout_sec = 30;
  std::string user = kDefaultUser;
  std::vector<std::string> args;
  std::string description;
};

/* Parses and checks a sidecar (JSON, block comments allowed). */
bool parse_sidecar(std::string_view text, Spec& out, std::string& err);

/* Script file name: NAME or NAME.EXT, NAME [a-z0-9_]{1,32}, EXT
   [a-z0-9]{1,8} and not "json". Sets name on success. */
bool script_file_name(std::string_view file, std::string& name);

/* Names the directory scan skips without a word: dot files, editor
   backups and package manager leftovers. */
bool skipped_file_name(std::string_view file);

/* script.error, script.refused and script.changed are the agent's own. */
bool reserved_name(std::string_view name);

/* One output line, parsed. */
struct Line {
  bool is_event = false;
  std::string name; /* full event type or metric name */
  int severity = kDefaultSeverity;
  nlohmann::json fields = nlohmann::json::object();
  std::string message;
  double value = 0;
};

/* Parses one line printed by script `script`. Empty lines must be skipped
   by the caller. err says why a line was refused. */
bool parse_line(std::string_view line, const std::string& script, Line& out, std::string& err);

/* Collects one run's stdout: splits it into lines, applies the per run
   limits and reports events, metrics and script.error events. */
class RunOutput {
 public:
  RunOutput(std::string script, std::string sha256) : script_(std::move(script)), sha256_(std::move(sha256)) {}

  /* Feeds stdout bytes. Returns false once the output or line limit is
     passed; the run must then be stopped. */
  bool feed(std::string_view chunk, Sink& sink);
  /* Parses a last line without a newline and reports suppressed errors. */
  void finish(Sink& sink);

  /* A script.error event, counted against the per run limit. */
  void error(Sink& sink, const std::string& reason, const std::string& detail, nlohmann::json extra = nullptr);

  int events() const { return events_; }
  int metrics() const { return metrics_; }
  int errors() const { return errors_; }
  int lines() const { return lines_; }
  std::size_t bytes() const { return bytes_; }
  const std::string& last_error() const { return last_error_; }

 private:
  void handle_line(std::string_view line, Sink& sink);

  std::string script_;
  std::string sha256_;
  std::string pending_;
  bool discarding_ = false;
  bool over_ = false;
  std::size_t bytes_ = 0;
  int lines_ = 0;
  int events_ = 0;
  int metrics_ = 0;
  int errors_ = 0;
  int suppressed_ = 0;
  bool events_full_reported_ = false;
  bool metrics_full_reported_ = false;
  std::string last_error_;
};

/* What the directory checks trust. The agent uses the defaults; the tests
   point it at a temporary directory owned by the user running them. */
struct Policy {
  uid_t owner = 0;
  bool check_ancestors = true;
  std::int64_t first_delay_ms = 10000;
  std::int64_t scan_interval_ms = 30000;
};

/* Lower case hex sha256. */
std::string sha256_hex(std::string_view data);

class ScriptsCollector : public Collector {
 public:
  ScriptsCollector(const ScriptsOptions& opt, StateStore* state, Policy policy = {});
  ~ScriptsCollector() override;
  ScriptsCollector(const ScriptsCollector&) = delete;
  ScriptsCollector& operator=(const ScriptsCollector&) = delete;

  const char* name() const override { return "scripts"; }
  std::int64_t interval_ms() const override;
  std::int64_t first_delay_ms() const override { return 2000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;

  /* True while a script is running (tests). */
  bool busy() const { return !runs_.empty(); }

  /* PLAN 14.23.3 (D314), the broker's side for the collect process: a scan
     as tick() makes it (its script.changed and script.refused events go
     to sink), as JSON for apply_snapshot(); and the start of a script the
     last scan found ready, with its stdout and stderr pipes. */
  nlohmann::json snapshot(Sink& sink);
  bool spawn(const std::string& name, Sink& sink, pid_t& pid, int& out_fd, int& err_fd, std::string& err);

 private:
  struct FileId {
    dev_t dev = 0;
    ino_t ino = 0;
    off_t size = 0;
    std::int64_t mtime_ns = 0;
    std::int64_t ctime_ns = 0;
    bool operator==(const FileId& o) const {
      return dev == o.dev && ino == o.ino && size == o.size && mtime_ns == o.mtime_ns && ctime_ns == o.ctime_ns;
    }
  };

  struct Script {
    std::string name;
    std::string file;
    Spec spec;
    std::string status; /* ok | refused | disabled | ignored */
    std::string reason;
    std::string sha256;
    std::string config_sha256;
    FileId script_id;
    uid_t uid = 0;
    gid_t gid = 0;
    std::vector<gid_t> groups;
    std::int64_t next_run = 0; /* mono ms, 0 = not scheduled */
    bool running = false;
    std::string reported_reason; /* last reason sent as script.refused */
    /* Last run. */
    std::int64_t last_run = 0; /* wall ms */
    std::int64_t duration_ms = 0;
    int exit_code = 0;
    std::string result;
    int events = 0;
    int metrics = 0;
    int errors = 0;
    std::string last_error;
  };

  struct Run;

  void scan(Sink& sink, std::int64_t mono);
  /* The collect process: the broker's scan (D314). */
  void apply_snapshot(const nlohmann::json& snap, std::int64_t mono);
  bool launch(Script& s, Sink& sink, pid_t& pid, int& out_fd, int& err_fd, std::string& reason, std::string& detail);
  void kill_run(Run& r);
  void start_due(Sink& sink, std::int64_t mono);
  bool start(Script& s, Sink& sink);
  void poll_runs(Sink& sink, std::int64_t mono);
  void finish_run(Run& r, Sink& sink, std::int64_t mono);
  void publish(Sink& sink);
  void note_change(Sink& sink, Script& s, const std::string& action, const std::string& previous);
  void refuse(Script& s, const std::string& reason);

  ScriptsOptions opt_;
  StateStore* state_;
  Policy policy_;
  std::map<std::string, Script> scripts_;
  std::vector<std::unique_ptr<Run>> runs_;
  std::string dir_problem_;
  std::string reported_dir_problem_;
  bool dir_present_ = false;
  std::int64_t next_scan_ = 0;
  bool dirty_ = true;
  bool notify_ = false;
  bool hashes_loaded_ = false;
  nlohmann::json hashes_ = nlohmann::json::object(); /* name -> {sha256, config} */
};

}
