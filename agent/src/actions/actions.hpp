/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Host actions (Phase 21, docs/ACTIONS.md): the live lists of the agent
 * page (SSH sessions, TCP connections, address blocks) and the actions an
 * admin can take on them: end an SSH session, end a TCP connection, block
 * an address for a while, end a PHP session and run a package update.
 *
 * The server sends each action only to a connected agent and drops it
 * after two minutes (D93), so nothing here is queued across reconnects.
 * Every target is named by more than a pid: a process also by its start
 * time, a connection by both its addresses and ports, a PHP session by the
 * hash of its id inside a watched folder. Actions run on the Runner's own
 * thread so a slow ufw or nft call never holds up the session loop.
 */

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "core/config.hpp"

namespace eclipse::actions {

/* ---- processes ---- */

/* The fields of /proc/PID/stat used here. start is in clock ticks since
   boot. */
struct ProcStat {
  std::string comm;
  char state = 0;
  int ppid = 0;
  std::uint64_t start = 0;
};
bool parse_stat(std::string_view text, ProcStat& out);

/* What an sshd process title says it is. Listener: the daemon. Monitor:
   "sshd: USER [priv]", the privileged half of a session. User: "sshd:
   USER@TTY" (TTY is "notty" without a terminal). Anything else (an
   unauthenticated connection, "[preauth]", "[net]") is None. OpenSSH 9.8
   and later name the session processes sshd-session. */
enum class SshRole { None, Listener, Monitor, User };
struct SshTitle {
  SshRole role = SshRole::None;
  std::string user;
  std::string tty;
};
SshTitle parse_ssh_title(std::string_view comm, std::string_view cmdline);

struct Proc {
  ProcStat st;
  std::uint32_t euid = 0;
  std::string cmdline; /* read only for sshd processes, NULs as spaces */
};
using ProcTable = std::map<int, Proc>;

/* Every process under proc_root (normally /proc), at most kMaxProcs. */
inline constexpr std::size_t kMaxProcs = 65536;
ProcTable read_procs(const std::string& proc_root);

/* pid and every descendant of pid in t. */
std::vector<int> process_tree(const ProcTable& t, int pid);

struct SshSession {
  int pid = 0;             /* the session root: ending it ends the session */
  std::uint64_t start = 0; /* clock ticks since boot; with pid, the identity */
  std::int64_t start_ms = 0;
  std::string user;
  std::string tty;
  std::string source; /* remote address, empty when not found */
  int source_port = 0;
  bool root = false; /* the user is root or a process of the session runs as root */
  int processes = 0;
  int user_pid = 0; /* the "USER@TTY" process */
};

/* The sessions in t: one per session root, the topmost sshd process of a
   connection below the listener. Connections still logging in are left
   out. source is not filled in here. */
std::vector<SshSession> find_ssh_sessions(const ProcTable& t);

/* ---- TCP ---- */

struct TcpConn {
  int family = 0; /* AF_INET or AF_INET6 */
  std::string local;
  int lport = 0;
  std::string remote;
  int rport = 0;
  int state = 0;
  std::uint32_t uid = 0;
  std::uint64_t inode = 0;
  int pid = 0;
  std::string comm;
};

const char* tcp_state_name(int state);

/* Every TCP socket of the host except listening ones and those in
   TIME_WAIT or CLOSE, through sock_diag. */
bool tcp_dump(std::vector<TcpConn>& out, std::string& err);

/* Ends one connection with SOCK_DESTROY, as "ss -K" does. Needs
   CAP_NET_ADMIN and a kernel built with CONFIG_INET_DIAG_DESTROY. */
bool tcp_destroy(const TcpConn& c, std::string& err);

/* Socket inode to the first process holding it, reading at most max_fds
   descriptors over all processes. */
struct Owner {
  int pid = 0;
  std::string comm;
};
std::map<std::uint64_t, Owner> socket_owners(const std::string& proc_root, std::size_t max_fds);

/* The socket inodes open in one process. */
std::vector<std::uint64_t> socket_inodes(const std::string& proc_root, int pid);

/* ---- addresses and firewall blocks ---- */

/* A single IPv4 or IPv6 address in canonical text. Loopback, unspecified
   and multicast addresses are refused, as are IPv4-mapped IPv6 ones (give
   the IPv4 address). */
bool normalize_address(std::string_view in, std::string& out, int& family, std::string& err);

/* ENABLED=yes in /etc/ufw/ufw.conf. */
bool ufw_enabled(std::string_view conf);

struct Block {
  std::string address;
  int family = 0;
  std::int64_t created_ms = 0;
  std::int64_t until_ms = 0;
  std::string via; /* "ufw" or "nftables" */
  std::string by;
  std::string reason;
};

/* The nft script that replaces the agent's table inet eclipse_block with
   the nftables blocks still running at now. With none, the table is
   removed. */
std::string nft_script(const std::vector<Block>& blocks, std::int64_t now_ms);

inline constexpr int kMaxBlockMinutes = 43200; /* 30 days */
inline constexpr std::size_t kMaxBlocks = 500;

struct Tools {
  std::string ufw = "/usr/sbin/ufw";
  std::string ufw_conf = "/etc/ufw/ufw.conf";
  std::string nft = "/usr/sbin/nft";
  std::string systemd_run = "/usr/bin/systemd-run";
  std::string systemctl = "/bin/systemctl";
  std::string systemd_dir = "/run/systemd/system"; /* present when systemd is init */
};

class Blocks {
 public:
  Blocks(std::string path, Tools tools) : path_(std::move(path)), tools_(std::move(tools)) {}

  /* Reads the file, drops expired blocks (removing their ufw rules) and
     puts the nftables ones back, as after a reboot. */
  void load(std::int64_t now_ms);
  /* protect: addresses that must never be blocked (the server's). */
  nlohmann::json add(const nlohmann::json& args, const std::vector<std::string>& protect, std::int64_t now_ms,
                     std::string& err);
  nlohmann::json remove(const nlohmann::json& args, std::int64_t now_ms, std::string& err);
  /* Removes blocks whose time is up; returns them. */
  std::vector<Block> expire(std::int64_t now_ms);
  nlohmann::json list(std::int64_t now_ms) const;
  /* "ufw", "nftables" or "" when neither can be used. */
  std::string backend() const;
  /* Why backend() is "", for the console; "" when there is a backend. */
  std::string backend_reason() const;

 private:
  bool apply_nft(std::int64_t now_ms, std::string& err);
  bool ufw(const std::vector<std::string>& args, std::string& err);
  void save();

  std::string path_;
  Tools tools_;
  std::vector<Block> blocks_;
};

/* ---- package updates ---- */

/* apt, dnf, yum, zypper or apk by the binaries under root; "" when none. */
std::string detect_manager(const std::string& root);
/* A package name as the managers accept it, never starting with '-'. */
bool valid_package(std::string_view name);
/* A server run id: [a-z0-9-], 1 to 40 characters. */
bool valid_run_id(std::string_view id);

/* The fixed shell script the update unit runs. Its arguments are the
   manager, the scope, the exit file and the package for the package scope. */
extern const char* const kUpdateScript;

/* The systemd-run command line that starts the update unit
   eclipse-update-ID, writing its output to log. Hosts without systemd
   (Alpine with OpenRC) run the same script detached instead:
   update_script_argv, with its output appended to the log by the agent. */
std::vector<std::string> update_argv(const Tools& tools, const std::string& id, const std::string& manager,
                                     const std::string& scope, const std::string& package, const std::string& log,
                                     const std::string& exit_file);

/* /bin/sh -c kUpdateScript eclipse-update MANAGER SCOPE EXIT [PACKAGE]. */
std::vector<std::string> update_script_argv(const std::string& manager, const std::string& scope,
                                            const std::string& package, const std::string& exit_file);

/* "RC REBOOT" written by the script; reboot is yes, no or unknown. */
bool parse_exit_file(std::string_view text, int& rc, std::string& reboot);

struct UpdateRun {
  std::string id;
  std::string scope;
  std::string package;
  std::string manager;
  std::string by;
  std::int64_t started_ms = 0;
  std::uint64_t offset = 0;
  std::uint64_t seq = 0;
  int gone = 0; /* ticks with no exit file and the unit not running */
  long pid = 0; /* the detached script on hosts without systemd, else 0 */
};

class Updates {
 public:
  Updates(std::string dir, Tools tools, std::string root = "")
      : dir_(std::move(dir)), tools_(std::move(tools)), root_(std::move(root)) {}

  /* Picks up a run still going after an agent restart. */
  void load();
  nlohmann::json start(const nlohmann::json& args, std::int64_t now_ms, collectors::Sink& sink, std::string& err);
  /* Sends new output as update.output events and update.finished when the
     unit is done. */
  void tick(std::int64_t now_ms, collectors::Sink& sink);
  nlohmann::json current() const;

  static constexpr std::size_t kChunk = 16384;
  static constexpr std::size_t kPerTick = 65536;

 private:
  bool unit_running(const std::string& id) const;
  bool still_running(const UpdateRun& r) const;
  void save_run() const;

  std::string dir_;
  Tools tools_;
  std::string root_;
  std::unique_ptr<UpdateRun> run_;
};

/* ---- the worker ---- */

struct Options {
  std::string state_dir;
  std::string proc_root = "/proc";
  std::string host_root; /* prefix for PHP folders, empty on a real host */
  std::string mode;
  WebConfig web;
  Tools tools;
};

class Runner {
 public:
  Runner(Options o, collectors::Sink& sink);
  ~Runner();
  Runner(const Runner&) = delete;
  Runner& operator=(const Runner&) = delete;

  static bool handles(std::string_view name);

  void start();
  void stop();
  /* False when the queue is full; the caller answers busy. */
  bool submit(std::string id, std::string name, nlohmann::json args);
  /* CommandResult payloads ready to send. */
  std::vector<std::string> take_results();

  /* Runs one command on the calling thread (tests, and the worker). */
  nlohmann::json run(const std::string& name, const nlohmann::json& args, std::string& err);
  void tick(std::int64_t now_ms);

  static constexpr std::size_t kMaxQueue = 16;
  static constexpr std::size_t kMaxConns = 1000;

 private:
  struct Job {
    std::string id;
    std::string name;
    nlohmann::json args;
  };
  void loop();
  nlohmann::json host_list(std::string& err);
  nlohmann::json ssh_kill(const nlohmann::json& args, std::string& err);
  nlohmann::json tcp_kill(const nlohmann::json& args, std::string& err);
  nlohmann::json php_kill(const nlohmann::json& args, std::string& err);
  nlohmann::json webshell_delete(const nlohmann::json& args, std::string& err);
  std::vector<std::string> own_peers();
  void event(const char* type, int severity, nlohmann::json fields, std::string raw);

  Options o_;
  collectors::Sink& sink_;
  Blocks blocks_;
  Updates updates_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<Job> queue_;
  std::vector<std::string> results_;
  std::atomic<bool> stop_{false};
  bool loaded_ = false;
  std::thread thread_;
};

}
