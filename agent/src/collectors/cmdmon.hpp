/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Command monitoring (Phase 20). Every login and privilege change and
 * every command of a login session, reported with the user who logged in
 * (the loginuid, kept by the kernel across su and sudo), the user the
 * command ran as, the terminal, the directory and the exit status.
 *
 * Sources of commands, best first:
 *   ebpf   the EDR probes (EdrCollector) with EDR_KIND_CMD: exec and exit
 *          of every process that has a loginuid;
 *   audit  where the probes cannot run (no kernel BTF, Ubuntu 18.04): the
 *          agent adds execve, execveat and exit_group audit rules for
 *          processes with a loginuid and reads the records from the audit
 *          multicast group.
 * Logins and privilege changes always come from the audit records PAM,
 * sudo and sshd write (USER_LOGIN, USER_START, USER_END, USER_CMD,
 * USER_AUTH), read from the same multicast group.
 *
 * Events (category "commands"):
 *   session.open             a login (sshd, login, machinectl shell)
 *   session.close            its end, with the number of commands
 *   session.elevate          su, sudo, pkexec, doas, run0 succeeded
 *   session.elevate.failure  ... failed (wrong password, not allowed)
 *   cmd.exec                 one command, sent when it ends, or after 5 s
 *                            with running: true
 *   cmd.exit                 the end of a command sent as running
 *   cmd.suppressed           cmd.exec events over the per-minute cap
 *
 * A command that removes shell history or turns the kernel audit off has
 * the field tamper, a budget of its own per login user, and is sent under
 * load too (Phase 27h), so a burst of other commands does not hide it.
 *
 * The engine runs on the EDR hub lane, the same thread as EdrCollector,
 * so the two share it without locks. Settings (cmd.set) go through
 * CommandControl, which the session thread writes.
 */

#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/audit.hpp"
#include "collectors/collector.hpp"
#include "core/budget.hpp"
#include "core/config.hpp"

namespace eclipse::collectors::cmdmon {

constexpr std::uint32_t kNoAuid = 0xffffffffu;
constexpr std::size_t kMaxPending = 4096;  /* commands waiting for their exit */
constexpr std::size_t kMaxSessions = 512;
constexpr std::size_t kMaxShownSessions = 64; /* in the inventory */
constexpr std::int64_t kRunningMs = 5000;   /* still running after this: sent with running: true */
constexpr std::int64_t kSudoWaitMs = 2000;  /* USER_CMD waits this long for sudo's USER_START */
constexpr std::int64_t kSessionIdleMs = 24LL * 3600 * 1000;
constexpr int kTamperPerMinute = 20; /* per kind of tampering and user, see budget_who() */
constexpr int kElevatePerMinute = 20; /* sudo and su sent under load too, per result and user */

/* The command monitor's settings. cmd.set changes enabled, scope and
   max_per_minute; ignore_services comes from agent.conf only. */
struct Settings {
  bool enabled = true;
  std::string scope = "all"; /* all, root */
  int max_per_minute = 600;
  /* as CommandsOptions: cron jobs are not followed */
  std::vector<std::string> ignore_services = {"cron", "crond", "atd", "anacron"};
};

/* Settings kept in state_dir/commands.json; written by the session
   thread (cmd.set), read by the collectors. */
class CommandControl {
 public:
  explicit CommandControl(std::string path);
  void load(const CommandsOptions& defaults);

  /* cmd.set {"enabled": bool, "scope": "all"|"root", "max_per_minute": n};
     every key optional. Returns the new settings or sets error. */
  nlohmann::json apply(const nlohmann::json& args, std::string& error);

  Settings get() const;
  std::uint64_t generation() const;

 private:
  std::string path_;
  mutable std::mutex mu_;
  Settings s_;
  std::uint64_t gen_ = 1;
};

/* One program start of a login session. */
struct Exec {
  std::int64_t ts = 0; /* wall ms */
  std::uint32_t pid = 0, ppid = 0, uid = 0, euid = 0;
  std::uint32_t auid = kNoAuid;
  std::uint32_t ses = 0xffffffffu;
  std::string tty;    /* pts/0, or empty */
  std::string cwd;
  std::string path;   /* the program, absolute when known */
  std::vector<std::string> argv;
  std::string parent; /* path or name of the parent program */
  std::string source; /* ebpf, audit */
  nlohmann::json maint; /* core/maint.hpp describe(), null outside maintenance */
};

/* Where commands come from right now. */
enum class Source { None, Ebpf, Audit };

class Engine {
 public:
  using UserFn = std::function<std::string(std::uint32_t uid)>;
  using AliveFn = std::function<bool(std::uint32_t pid)>;

  /* boot: the boot id, the first 8 characters prefix session ids so they
     stay unique across reboots. */
  Engine(const std::string& boot, UserFn user, AliveFn alive);

  void configure(const Settings& s);
  const Settings& settings() const { return s_; }
  bool enabled() const { return s_.enabled; }

  /* Set by EdrCollector: whether its exec probe runs with EDR_KIND_CMD. */
  void set_ebpf(bool ok, const std::string& reason);
  /* nullopt until EdrCollector has tried to load the probes. */
  std::optional<bool> ebpf() const { return ebpf_; }
  const std::string& ebpf_reason() const { return ebpf_reason_; }

  void exec(const Exec& e, Sink& sink);
  /* status is a wait status (exit code << 8, or the signal number). */
  void exit_status(std::uint32_t pid, std::uint32_t status, std::int64_t ts, Sink& sink);
  /* An exit code as exit_group gives it (audit source). */
  void exit_code(std::uint32_t pid, int code, std::int64_t ts, Sink& sink);

  /* A user space audit record (USER_LOGIN, USER_START, USER_END,
     USER_CMD, USER_AUTH, USER_ACCT): type and the text after the header. */
  void user_record(int type, std::string_view rest, std::int64_t ts, Sink& sink);

  /* Sends commands running for kRunningMs, pending sudo records, the
     suppressed count; drops gone processes and idle sessions. */
  void tick(std::int64_t wall_ms, Sink& sink);

  std::string session_key(std::uint32_t ses) const;
  nlohmann::json sessions_json() const;
  std::uint64_t sent() const { return sent_; }
  std::uint64_t suppressed_total() const { return suppressed_total_; }
  std::size_t pending() const { return pending_.size(); }

 private:
  struct Session {
    std::uint32_t ses = 0;
    std::uint32_t auid = kNoAuid;
    std::string user, tty, addr, service;
    std::int64_t opened = 0; /* 0: opened before the agent saw it */
    std::int64_t first = 0, last = 0;
    std::uint64_t commands = 0;
    bool open = true;
    bool ignored = false;
  };
  struct Cmd {
    Exec e;
    std::int64_t start = 0;
    bool sent = false;  /* cmd.exec went out with running: true */
    bool top = false;   /* typed at an interactive shell (or sudo, su) */
  };
  struct SudoCmd {
    std::int64_t ts = 0;
    std::uint32_t auid = kNoAuid, uid = kNoAuid, ses = 0;
    std::string via, command, cwd, tty;
    bool cut = false; /* the kernel cut the record: allowed or not is unknown */
  };

  Session& session(std::uint32_t ses, std::uint32_t auid, std::int64_t ts);
  bool keep(const Exec& e) const;
  bool top(const Exec& e) const;
  /* cmd.exec; false when the per-minute cap dropped it. */
  bool emit_exec(const Cmd& c, std::optional<int> code, std::optional<int> signal, std::int64_t ts, bool replaced,
                 Sink& sink);
  /* The end of a pending command: cmd.exec, or cmd.exit when it was
     already sent as running. */
  void finish(Cmd& c, std::optional<int> code, std::optional<int> signal, std::int64_t ts, bool replaced, Sink& sink);
  void ended(std::uint32_t pid, std::optional<int> code, std::optional<int> signal, std::int64_t ts, Sink& sink);
  /* Whether a cmd.exec fits into its minute: with tamper (tamper_kind())
     into the budget of that kind and user, else into max_per_minute. */
  bool allow(const std::string& tamper, const std::string& who, std::int64_t ts);
  void elevation(const SudoCmd& c, const std::string& target, Sink& sink);
  void refused(const SudoCmd& c, Sink& sink);
  /* session.elevate or .failure: kept under load up to kElevatePerMinute. */
  void emit_elevate(std::int64_t ts, const char* type, int severity, std::uint32_t auid, std::uint32_t uid,
                    nlohmann::json fields, std::string raw, Sink& sink);
  /* Who a budget belongs to: the login user and the user the process runs
     as. The login id alone does not do: a daemon has none and may set any. */
  std::string budget_who(std::uint32_t auid, std::uint32_t uid) const;
  /* A sudo record whose USER_START did not come. */
  void unpaired(const SudoCmd& c, Sink& sink);
  void prune(std::int64_t now);

  std::string boot_;
  UserFn user_;
  AliveFn alive_;
  Settings s_;
  std::optional<bool> ebpf_;
  std::string ebpf_reason_;
  std::map<std::uint32_t, Session> sessions_;
  std::map<std::uint32_t, Cmd> pending_;
  std::map<std::uint32_t, SudoCmd> sudo_; /* by sudo's pid */
  std::map<std::uint32_t, bool> shells_;  /* shell pids: interactive or not */
  std::int64_t minute_ = 0;
  int minute_count_ = 0;
  Budget tamper_;
  Budget elevate_;
  std::int64_t suppressed_from_ = 0; /* the minute of the first suppressed_ */
  std::uint64_t suppressed_ = 0;
  std::uint64_t suppressed_total_ = 0;
  std::uint64_t sent_ = 0;
  std::int64_t last_prune_ = 0;
};

/* The command line of a USER_CMD cmd= value: split on spaces for masking. */
std::vector<std::string> split_command(std::string_view cmd);

/* Basename of a path. */
std::string base_name(std::string_view path);

/* "history": removes, moves or overwrites a shell history file; "audit":
   deletes the audit rules, turns audit off or stops auditd; else empty.
   The rules cmd-history-tamper and cmd-audit-tamper match every command
   named here: one that raises no alert must not use up the budget. */
std::string_view tamper_kind(const Exec& e);

/* Collects command records from the audit records (EXECVE, SYSCALL, CWD
   of one event, joined by serial) when eBPF is not the source. */
class AuditExecs {
 public:
  struct Done {
    bool exec = false; /* else an exit_group */
    Exec e;
    int code = 0;
  };
  /* Feeds one record; finished events are appended to out. */
  void record(int type, std::string_view rest, std::int64_t ts, std::uint64_t serial, std::vector<Done>& out);
  /* Finishes events older than 2 s (a lost EOE). */
  void flush(std::int64_t now_ms, std::vector<Done>& out);

 private:
  struct Part {
    std::int64_t ts = 0;
    std::int64_t created = 0;
    bool syscall = false, is_exec = false, is_exit = false, ok = true;
    Exec e;
    int code = 0;
  };
  void finish(Part& p, std::vector<Done>& out);
  std::map<std::uint64_t, Part> parts_;
};

/* Syscall numbers of an audit arch: execve, execveat, exit_group. */
struct ArchCalls {
  std::uint32_t arch;
  std::uint64_t execve, execveat, exit_group;
};
std::optional<ArchCalls> arch_calls(std::uint32_t arch);

/* Runs on the EDR lane next to EdrCollector: settings, the audit socket
   (user records always, command records when eBPF is not the source) and
   the inventory section "commands". */
class CommandCollector : public Collector {
 public:
  CommandCollector(std::shared_ptr<CommandControl> control, std::shared_ptr<Engine> engine);
  ~CommandCollector() override;
  const char* name() const override { return "commands"; }
  std::int64_t interval_ms() const override { return 2000; }
  std::int64_t first_delay_ms() const override { return 1000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;
  int fd() const override { return sk_.mcast; }
  void on_readable(std::int64_t wall_ms, Sink& sink) override;

  /* One audit record, public for the tests. */
  void handle(int type, std::string_view text, Sink& sink);

 private:
  void open_audit();
  void set_rules(bool want);
  void close_audit();
  void deliver(std::vector<AuditExecs::Done>& done, Sink& sink);
  void publish(Sink& sink);

  std::shared_ptr<CommandControl> control_;
  std::shared_ptr<Engine> engine_;
  std::uint64_t gen_ = 0;
  audit::Sockets sk_;
  std::string audit_status_ = "off";
  std::int64_t last_open_ = 0;
  bool rules_ = false;        /* our exec rules are in the kernel */
  std::int64_t rules_at_ = 0;
  std::string rules_error_;
  AuditExecs execs_;
  std::int64_t started_ = 0;
  std::string notified_;
};

}
