/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Web server collectors (Phase 4), for the modes php-apache, php-nginx and
 * java-tomcat.
 *
 * WebLogCollector (fast lane) follows the access and error logs: request
 * and status counts per minute, request rate spikes, 5xx bursts, clients
 * that collect many 4xx answers (scans), attack patterns in request lines
 * and error level log lines.
 *
 * WebStatusCollector (web lane) asks the local status pages (Apache
 * mod_status, php-fpm status, the Tomcat manager), counts PHP sessions
 * and watches the webroot for new or changed executable files, which is
 * how most web shells show up.
 *
 * Session ids, cookies and query strings with credentials are never sent:
 * sessions are counted by hashed file names, and paths in events are cut
 * at the query string.
 */

#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "collectors/net.hpp"
#include "collectors/php.hpp"
#include "core/config.hpp"
#include "core/state.hpp"

namespace eclipse::collectors {

/* ---- parsers, public for tests ---- */

struct AccessLine {
  std::string vhost;     /* only with a vhost prefix (Apache vhost_combined) */
  std::string client;
  std::int64_t ts = 0;   /* 0 when the time could not be read */
  std::string method;
  std::string target;    /* as logged, with the query string */
  int status = 0;
  std::uint64_t bytes = 0;
  std::string user_agent;
};

/* Common and combined log format, with an optional "host:port" prefix.
   This covers the Apache and nginx defaults and the Tomcat access log. */
bool parse_access_line(std::string_view line, AccessLine& out);

/* "10/Nov/2026:12:34:56 +0000" to ms since the epoch. */
bool parse_clf_time(std::string_view s, std::int64_t& ms);

/* Percent and '+' decoding, lower case. Invalid escapes are kept. */
std::string url_decode_lower(std::string_view s);

/* Path without the query string, printable, at most max bytes. */
std::string strip_query(std::string_view target, std::size_t max = 300);

/* "" or one of jndi, cmd_injection, sqli, file_inclusion, ssrf, traversal,
   xss, sensitive_file, scanner, tried in that order. file_inclusion is a
   stream wrapper (php://, phar://, data://, ...) or a remote script URL in a
   parameter; ssrf is a URL in the query string that points at an internal or
   cloud metadata address, or a gopher:// or dict:// URL. */
std::string attack_kind(std::string_view target, std::string_view user_agent);
/* A shell command chained after ; | || && a newline or a backtick in the
   query of a decoded, lower-cased target (part of cmd_injection). */
bool shell_chain(std::string_view decoded_lower);

/* Whether a lower-case path without its query is a login, token or admin
   endpoint; 401 and 403 answers there feed web.auth.burst. */
bool login_path(std::string_view path);

struct ErrorLine {
  std::string level;     /* error, crit, alert, emerg, severe, fatal, oom */
  std::string kind;      /* server, php_fatal, oom */
  std::string client;
  std::string message;
  int severity = 0;
};

/* Classifies an Apache, nginx or Tomcat error log line (the format is
   recognised from the line). Returns false for lines below error level and
   for stack trace continuation lines. */
bool parse_error_line(std::string_view line, ErrorLine& out);

struct ApacheStatus {
  double busy = 0, idle = 0, slots = 0, req_per_sec = 0;
  bool has_workers = false;
};
bool parse_apache_status(std::string_view text, ApacheStatus& out);

struct FpmStatus {
  std::string pool;
  std::int64_t start_time = 0;
  double active = 0, idle = 0, total = 0, listen_queue = 0;
  std::uint64_t accepted = 0, max_children_reached = 0, slow_requests = 0;
};
bool parse_fpm_status(std::string_view json_text, FpmStatus& out);

struct TomcatApp {
  std::string path;
  std::string state;
  std::uint64_t sessions = 0;
  std::string name;
};
/* Manager text API "/list". False unless the reply starts with "OK". */
bool parse_tomcat_list(std::string_view text, std::vector<TomcatApp>& out);

struct TomcatStatus {
  double heap_free = 0, heap_total = 0, heap_max = 0;
  double threads_max = 0, threads_busy = 0, threads_current = 0;
  std::vector<std::string> connectors;
  bool has_memory = false, has_threads = false;
};
/* Manager "/status?XML=true". */
bool parse_tomcat_status(std::string_view xml, TomcatStatus& out);

/* session.gc_maxlifetime from php.ini text, or 0. */
int parse_gc_maxlifetime(std::string_view ini);

/* Web shell indicators in the first bytes of a file (lower case, without
   white space). */
std::vector<std::string> shell_indicators(std::string_view content);

/* True for the extensions the webroot scan watches. */
bool watched_extension(std::string_view filename, std::string& ext);

/* ---- collectors ---- */

class WebLogCollector : public Collector {
 public:
  WebLogCollector(std::string mode, WebConfig cfg, StateStore* state);
  const char* name() const override { return "web-log"; }
  std::int64_t interval_ms() const override { return 1000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;

  /* Handles one line of an access or error log. Public for tests. */
  void handle_access(std::string_view line, std::int64_t wall_ms, Sink& sink);
  void handle_error(std::string_view line, std::string_view source, std::int64_t wall_ms, Sink& sink);
  /* Closes the current 10 second bucket and, when due, the minute. */
  void close_bucket(std::int64_t wall_ms, Sink& sink);
  void close_minute(std::int64_t wall_ms, Sink& sink);

 private:
  struct Log {
    std::string role;     /* access or error */
    std::string path;
    std::string key;      /* StateStore key */
    bool ok = false;
    std::uint64_t lines = 0;
  };
  struct Client {
    std::uint64_t requests = 0, c4xx = 0, auth_fail = 0;
    std::vector<std::string> paths_4xx, paths_auth;
  };
  struct Attack {
    std::uint64_t extra = 0;
    std::string sample;
  };

  void resolve_logs(std::int64_t mono);
  void tail(Log& log, std::int64_t wall_ms, Sink& sink);
  bool own_request(const AccessLine& a) const;

  std::string mode_;
  WebConfig cfg_;
  StateStore* state_;
  std::vector<Log> logs_;
  std::int64_t resolved_at_ = -1;

  /* 10 second buckets for the spike detector. */
  SpikeDetector det_;
  std::uint64_t bucket_requests_ = 0;
  std::int64_t bucket_start_ = 0;
  std::int64_t spike_started_ = 0;

  /* The current minute. */
  std::int64_t minute_start_ = 0;
  std::uint64_t requests_ = 0, bytes_ = 0, errors_ = 0, attacks_ = 0;
  std::uint64_t status_[6] = {0, 0, 0, 0, 0, 0};
  std::map<std::string, Client> clients_;
  std::map<std::string, std::uint64_t> paths_5xx_;
  std::map<std::pair<std::string, std::string>, Attack> attack_seen_;
  std::uint64_t error_events_ = 0, errors_suppressed_ = 0;
  std::uint64_t clients_overflow_ = 0, unparsed_ = 0;
  std::string sources_sent_;  /* log list of the last minute, to see changes */
};

class WebStatusCollector : public Collector {
 public:
  /* host_root prefixes the paths of PHP discovery and session folders;
     the tests point it at a fake root. */
  WebStatusCollector(std::string mode, WebConfig cfg, StateStore* state, std::string state_dir,
                     std::string host_root = "");
  const char* name() const override { return "web-status"; }
  std::int64_t interval_ms() const override { return cfg_.status_interval_sec * 1000LL; }
  bool stretchable() const override { return true; }
  std::int64_t first_delay_ms() const override { return 5000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;

  /* Steps, public for tests. Each returns its inventory part. */
  nlohmann::json php_sessions(std::int64_t wall_ms, Sink& sink);
  /* The PHP found on the host and the versions watched (web["php"]). */
  nlohmann::json php_inventory() const;
  nlohmann::json scan_webroot(std::int64_t wall_ms, Sink& sink);
  nlohmann::json tomcat_apps(const std::vector<TomcatApp>& apps, std::int64_t wall_ms, Sink& sink);

 private:
  struct FileMeta {
    std::uint64_t size = 0;
    std::int64_t mtime = 0;
    std::uint64_t inode = 0;
  };
  struct FpmPrev {
    std::int64_t start_time = 0;
    std::uint64_t max_children = 0, slow = 0;
  };

  nlohmann::json apache(std::int64_t wall_ms, Sink& sink);
  nlohmann::json fpm(std::int64_t wall_ms, Sink& sink);
  nlohmann::json tomcat(std::int64_t wall_ms, Sink& sink);
  void refresh_php(std::int64_t mono);
  std::string scan_root() const;
  void load_baseline();
  void save_baseline();

  std::string mode_;
  WebConfig cfg_;
  StateStore* state_;
  std::string baseline_path_;
  std::string host_root_;

  struct VarNames {
    std::int64_t mtime = 0;
    std::uint64_t size = 0;
    std::vector<std::string> names;
    bool ok = false;
  };
  std::vector<php::Install> installs_;
  std::int64_t discovered_at_ = -1;
  /* Session file (hash of folder and name) to the time the agent first saw
     it; 0 for files already there at the first look. */
  std::unordered_map<std::uint64_t, std::int64_t> seen_;
  std::unordered_map<std::uint64_t, VarNames> var_names_;
  bool sessions_primed_ = false;

  std::map<std::string, FpmPrev> fpm_prev_;

  std::string baseline_root_;
  std::map<std::string, FileMeta> baseline_;
  bool baseline_loaded_ = false;
  bool has_baseline_ = false;
  bool notify_ = false;
  std::int64_t next_scan_ = 0;
  nlohmann::json last_scan_ = nlohmann::json::object();
  nlohmann::json recent_changes_ = nlohmann::json::array();

  nlohmann::json last_ = nlohmann::json::object();
};

}
