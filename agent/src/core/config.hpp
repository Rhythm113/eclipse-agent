/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Agent configuration: JSON with block comments, see packaging/agent.conf.
 */

#pragma once

#include <cstdint>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace eclipse {

inline constexpr const char* kDefaultConfigPath = "/etc/eclipse-agent/agent.conf";

struct WebConfig {
  std::string webroot = "/var/www";
  std::string php_session_path = "/var/lib/php/sessions";
  int session_lifetime_sec = 0; /* 0: session.gc_maxlifetime from php.ini, else 1440 */
  /* PHP versions whose sessions are listed ("8.3", "system"); empty: all found. */
  std::vector<std::string> php_versions;

  /* Empty log paths take the default of the mode. */
  std::string access_log;
  std::string error_log;

  /* Status pages, loopback only. Empty takes the default of the mode. */
  std::string apache_status_url;
  std::string fpm_status_url; /* http://127.0.0.1/... or fcgi:/run/php/x.sock or fcgi:127.0.0.1:9000 */
  std::string fpm_status_path = "/status";

  std::string catalina_base = "/opt/tomcat";
  std::string manager_url = "http://127.0.0.1:8080/manager/text";
  std::string manager_user;
  std::string manager_password_file = "/etc/eclipse-agent/tomcat-manager.pass";

  int status_interval_sec = 30;
  int scan_interval_sec = 60;
  int max_files = 100000;

  /* Access log analysis. */
  double min_rps = 20;        /* request spike floor, requests per second */
  double z = 4.0;
  int consecutive = 3;        /* 10 second samples */
  int warmup = 60;
  int min_5xx = 20;           /* per minute */
  double ratio_5xx = 0.2;
  int scan_4xx = 60;          /* 4xx answers to one client per minute */
  int auth_fail = 10;         /* 401 and 403 on login paths, one client per minute */
};

/* Database change monitors (Phase 5). Passwords are read from files, mode
   0600 owner root, and only sent to a unix socket or a loopback address. */
struct DbCommon {
  bool enabled = false;
  std::string socket;          /* unix socket path; empty means host:port */
  std::string host = "127.0.0.1";
  int port = 0;                /* 0: 3306 for MySQL, 5432 for PostgreSQL */
  std::string user = "eclipse";
  std::string password_file;
  /* "db.table" globs with '*'. Empty tables means every table. */
  std::vector<std::string> tables;
  std::vector<std::string> ignore_tables;
  std::vector<std::string> redact_columns;
  /* Database account globs (Phase 20): changes made by an account in
     ignore_users, or by one not in a non-empty users, are not sent. A
     change whose account is not known is always sent. */
  std::vector<std::string> users;
  std::vector<std::string> ignore_users;
};

struct MysqlOptions : DbCommon {
  int server_id = 0;           /* replica id the agent uses; 0 derives one */
  int thread_poll_ms = 1000;   /* performance_schema.threads refresh */
};

struct PgOptions : DbCommon {
  std::vector<std::string> databases;  /* one replication slot each */
  std::string publication = "eclipse";
  std::string slot_prefix = "eclipse_";
  /* Keep the publication in step with the chosen tables through
     eclipse.sync_watch() (postgres-setup.sql). A choice made on the
     dashboard turns it on for that engine. */
  bool sync_publication = false;
};

struct DatabasesConfig {
  MysqlOptions mysql;
  PgOptions postgresql;
  int max_rows = 10;           /* rows with their diff in one event */
  int max_value_bytes = 256;   /* longer values are cut */
  int bulk_rows = 100;         /* a statement touching this many rows is bulk */
  /* Changes sent one by one per database, table and operation in a
     minute; the rest of that minute go into one db.change.burst (D162).
     Bulk, schema and privilege changes and a new account always go one by
     one. 0 sends every change below load level 3. */
  int burst_per_minute = 120;
  /* Hours between discoveries of the databases, tables and users the
     dashboard offers on its Database page (Phase 20); 0 runs it only at
     start and when the dashboard asks. */
  int discover_hours = 24;
};

struct DiskOptions {
  bool enabled = true;
  int interval_sec = 30;
  std::vector<std::string> ignore_mounts = {"/snap/", "/var/lib/docker/", "/var/lib/containers/", "/run/"};
};

struct SmartOptions {
  bool enabled = true;
  int interval_sec = 3600;
};

struct UpdatesOptions {
  bool enabled = true;
  int interval_sec = 3600;
};

struct ModulesOptions {
  bool enabled = true;
  int interval_sec = 10;
  bool audit = true;
};

struct SshOptions {
  bool enabled = true;
  std::string source = "auto";
  std::string auth_log = "/var/log/auth.log";
};

struct NetOptions {
  bool enabled = true;
  int interval_sec = 5;
  std::vector<std::string> ignore_interfaces = {"lo", "veth*"};
  double z = 4.0;
  int consecutive = 3;
  int warmup = 60;
  double min_bps = 1e6;
  double min_pps = 2000;
  double min_syn_recv = 100;
  double max_bps = 0;
  double max_pps = 0;
  double max_syn_recv = 0;
};

/* Memory safety (Phase 7). memsec checks kernel hardening settings and
   the executables of running processes; crashes follows segfaults,
   glibc abort messages and core dumps; packages reports the dpkg
   inventory the server matches against the Ubuntu CVE feed. */
struct MemsecOptions {
  bool enabled = true;
  int interval_sec = 300;
  int max_binaries = 300;     /* entries kept in the inventory section */
};

struct CrashOptions {
  bool enabled = true;
  std::string source = "auto"; /* auto | journal | kmsg */
};

struct PackagesOptions {
  bool enabled = true;
  int interval_sec = 60;       /* how often dpkg's status file is checked */
};

/* Custom scripts (Phase 11): programs root placed in dir, each with a
   NAME.json sidecar. See docs/SCRIPTS.md. */
struct ScriptsOptions {
  bool enabled = true;
  std::string dir = "/etc/eclipse-agent/scripts.d";
  int max_parallel = 4;        /* scripts running at the same time */
};

/* EDR (Phase 14): eBPF process, network and file activity, learning and
   deviation reports. The server switches learning and sends the profile;
   these options only bound what the agent does. See docs/EDR.md. */
struct EdrOptions {
  bool enabled = true;
  int alerts_per_minute = 60; /* deviation events per minute, the rest are counted; see EdrCollector::in_budget */
};

/* Phase 16: DNS query logging on the EDR probes. Only the default; the
   server's dns.set (kept in state_dir/dns.json) wins once it is sent. */
struct DnsOptions {
  bool enabled = false;
};

/* Phase 20: command monitoring. Logins, privilege changes and every
   command of a login session. The server's cmd.set (kept in
   state_dir/commands.json) wins over these defaults once it is sent. */
struct CommandsOptions {
  bool enabled = true;
  std::string scope = "all";     /* "all" users, or "root": commands run as or by root */
  int max_per_minute = 600;      /* cmd.exec events a minute, the rest are counted */
  /* Sessions opened by these programs (cron jobs) are not followed. */
  std::vector<std::string> ignore_services = {"cron", "crond", "atd", "anacron"};
};

/* Phase 20: syslog forwarding. The host's journal (or the classic syslog
   files where there is no journald) as syslog.* events. The server's
   syslog.set (kept in state_dir/syslog.json) wins over these defaults
   once it is sent. See docs/SYSLOG.md. */
struct SyslogOptions {
  bool enabled = true;
  std::string source = "auto"; /* auto | journal | file */
  std::vector<std::string> files = {"/var/log/syslog", "/var/log/messages"};
  int min_priority = 4;        /* 0 emerg .. 7 debug; warning and more urgent by default */
  std::vector<std::string> facilities; /* empty: every facility */
  std::vector<std::string> programs;   /* empty: every program */
  /* Programs whose messages other collectors already send (ssh, commands)
     or that log command lines (sudo). Shell globs. */
  std::vector<std::string> ignore_programs = {"sshd", "sshd-session", "sudo", "su", "pkexec", "eclipse-agent"};
  int max_per_minute = 300;    /* syslog events a minute, the rest are counted */
};

struct CollectorsConfig {
  DiskOptions disk;
  SmartOptions smart;
  UpdatesOptions updates;
  ModulesOptions kernel_modules;
  SshOptions ssh;
  NetOptions network;
  MemsecOptions memsec;
  CrashOptions crashes;
  PackagesOptions packages;
  ScriptsOptions scripts;
  EdrOptions edr;
  DnsOptions dns;
  CommandsOptions commands;
  SyslogOptions syslog;
};

/* Emergency SSH (Phase 6). The agent never listens: the server opens a
   multiplexed channel over the agent link and speaks SSH through it. The
   master password is stored only as an Argon2id hash in
   state_dir/master.hash. */
struct EmergencySshOptions {
  bool enabled = true;
  std::string shell = "/bin/bash";
  /* auto | yes | no. The shell runs through systemd-run so it is not
     confined by the agent's own unit sandbox. auto uses it when systemd is
     PID 1. */
  std::string systemd_run = "auto";
  int max_sessions = 4;
  /* Lets the server set the first master password when none is stored.
     Off by default: with it on, whoever controls the server can give
     itself root on every agent that has no master yet. Later changes
     always need a signature from the current password. */
  bool initial_from_server = false;
  /* Failed logins allowed within failure_window_sec before every login is
     refused for lockout_sec. */
  int max_failures = 5;
  int failure_window_sec = 900;
  int lockout_sec = 900;
};

/* Memory forensics and exploit interdiction (Phase 23, PLAN 14). The
   top-level "memforensics" key. */
struct MemforensicsOptions {
  /* off: nothing loads. shadow: detect, freeze, collect, resume, report
     what enforce would have done. enforce: also deny and kill (23b). */
  std::string mode = "shadow";
  int freeze_max_ms = 250;          /* a frozen process is resumed by then */
  int deadman_grace_sec = 30;       /* the dead-man switch resumes a frozen process
                                       this long after its deadline (D248) */
  int max_dump_bytes = 65536;       /* bytes of the flagged region kept */
  int max_actions_per_minute = 10;  /* freezes on weak-signal combinations */
  int scan_interval_sec = 5;        /* the tier C /proc scanner */
  int block_ttl_sec = 900;          /* enforce blocks of remote addresses */
  int learn_days = 14;              /* learned behaviour: how long a program learns (D398) */
  std::vector<std::string> allow_cidrs; /* never blocked by enforce */
  std::vector<std::string> protected_names; /* never frozen ("protected") */
  std::vector<std::string> jit;     /* allowed JIT runtimes, absolute paths */
  std::vector<std::string> s8_children; /* programs a web worker may run */
  std::vector<std::string> web_users = {"www-data", "nginx", "apache", "http", "tomcat", "tomcat9", "tomcat10"};
  /* Programs (process names) whose multi-threaded processes may still be
     frozen and killed (D169); empty by default. */
  std::vector<std::string> kill_threaded;
  /* Destinations whose first payload is not checked for shell traffic
     (S7, D173); empty by default. */
  std::vector<std::string> payload_skip_cidrs;
  /* The egress allowlist per web service (PLAN 14.5): "SERVICE DEST[/LEN]
     [PORT,PORT]", for example "php8.2-fpm 10.0.0.5 5432". A service with
     no line is reported only. */
  std::vector<std::string> egress_allow;
  /* S3 exemptions (PLAN 23d): executable path -> local TCP ports whose
     sockets it may hold on fd 0 to 2. The default is sshd's accepted
     connection on 22; {} turns the exemption off. */
  std::map<std::string, std::vector<std::uint16_t>> socket_exempt = {{"/usr/sbin/sshd", {22}}};
  /* Heavy load (D158): keep enforcing, or behave as shadow at or above
     shadow_level. Only a schedule window or a manual set may do it, unless
     shadow_on_auto also lets the automatic level do it. */
  std::string under_load = "keep";
  int shadow_level = 2;
  bool shadow_on_auto = false;
};

/* Load levels (PLAN 14.13, D155 to D157). Each mark holds the thresholds of
   levels 1, 2 and 3. A level is entered when a measure stays at or above
   its mark for 5 s and left when every measure stays below mark * lower
   for 60 s. */
struct LoadOptions {
  bool automatic = true;             /* load.auto */
  std::vector<std::string> windows;  /* "mon-fri 09:00-18:00 2" */
  std::string tz;                    /* zone of the windows, "" = host */
  double lower = 0.7;
  double sink_eps[3] = {1000, 3000, 8000};
  double sink_fill[3] = {0.3, 0.6, 0.85};
  double outbox[3] = {100, 400, 800};
  double ring_drops[3] = {1, 50, 500};
  double agent_cpu[3] = {0.25, 0.5, 0.85};
  double host_cpu[3] = {30, 60, 85};
};

struct Config {
  std::string server;
  /* How the agent reaches the server (docs/PROTOCOL.md section 6.5): tls
     (port 8443, the default), wss (ws_url only) or auto (the one that last
     worked, switching after a failed attempt). */
  std::string transport = "tls";
  /* wss://HOST[:PORT]/agent, the WebSocket transport. Empty uses the one
     saved at enrollment (enroll --ws-url). */
  std::string ws_url;
  /* CA bundle for the outer TLS of ws_url instead of the system store. */
  std::string ws_ca_file;
  std::string state_dir = "/var/lib/eclipse-agent";
  std::string log_level = "info";
  std::string mode = "none";
  /* Host profile (Phase 26d, D349): auto, minimal, standard or full. */
  std::string profile = "auto";
  WebConfig web;
  CollectorsConfig collectors;
  DatabasesConfig databases;
  EmergencySshOptions emergency_ssh;
  MemforensicsOptions memforensics;
  LoadOptions load;
};

class ConfigError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/* Parses and validates configuration text. Throws ConfigError. */
Config parse_config(std::string_view text);

/* Loads path. A missing file yields defaults; a file readable by group or
   others is accepted with a warning. Throws ConfigError. */
Config load_config(const std::string& path);

}
