/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Command monitoring, see cmdmon.hpp.
 */

#include "collectors/cmdmon.hpp"

#include <fnmatch.h>
#include <linux/audit.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <iterator>
#include <set>

#include "collectors/modules.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "core/maint.hpp"
#include "core/privops.hpp"
#include "edr/edr.hpp"

namespace eclipse::collectors::cmdmon {

using nlohmann::json;

namespace {

constexpr const char* kCategory = "commands";
constexpr const char* kRuleKey = "eclipse_cmd";
constexpr std::int64_t kAuditRetryMs = 300000;
constexpr std::int64_t kEbpfWaitMs = 10000;  /* then the audit source is used */
constexpr std::int64_t kForgetMs = 600000;   /* sent as running, process gone */
constexpr std::int64_t kClosedKeepMs = 60000;
constexpr std::int64_t kPartMs = 2000;       /* audit event without EOE */
constexpr std::size_t kMaxArgs = 128;
constexpr std::size_t kMaxCommandWords = 8192; /* more than an audit record holds */
constexpr std::size_t kMaxParts = 2048;
constexpr std::size_t kMaxSudo = 256;
constexpr std::size_t kMaxShells = 8192;
constexpr std::size_t kMaxText = 1024;
constexpr std::size_t kMaxArgsText = 4096;

constexpr int kUserAuth = 1100;
constexpr int kUserStart = 1105;
constexpr int kUserEnd = 1106;
constexpr int kUserLogin = 1112;
constexpr int kUserCmd = 1123;
constexpr int kSyscall = 1300;
constexpr int kCwd = 1307;
constexpr int kExecve = 1309;
constexpr int kEoe = 1320;

const std::set<std::string_view> kShells = {"bash", "sh", "dash", "zsh", "fish", "ksh", "mksh",
                                            "tcsh", "csh", "rbash", "ash", "busybox"};
const std::set<std::string_view> kElevators = {"sudo", "su", "doas", "pkexec", "run0", "sudo-rs", "su-rs"};
const std::set<std::string_view> kLogins = {"sshd", "sshd-session", "login", "gdm-session-worker", "lightdm", "sddm"};

Settings from_options(const CommandsOptions& o) {
  Settings s;
  s.enabled = o.enabled;
  s.scope = o.scope;
  s.max_per_minute = o.max_per_minute;
  s.ignore_services = o.ignore_services;
  return s;
}

json settings_json(const Settings& s) {
  return {{"enabled", s.enabled}, {"scope", s.scope}, {"max_per_minute", s.max_per_minute}};
}

/* Merges cmd.set arguments into s. */
bool merge(const json& args, Settings& s, std::string& error) {
  if (!args.is_object()) {
    error = "arguments must be an object";
    return false;
  }
  for (auto it = args.begin(); it != args.end(); ++it) {
    const auto& k = it.key();
    const auto& v = it.value();
    if (k == "enabled") {
      if (!v.is_boolean()) {
        error = "enabled must be true or false";
        return false;
      }
      s.enabled = v.get<bool>();
    } else if (k == "scope") {
      if (!v.is_string() || (v.get<std::string>() != "all" && v.get<std::string>() != "root")) {
        error = "scope must be all or root";
        return false;
      }
      s.scope = v.get<std::string>();
    } else if (k == "max_per_minute") {
      if (!v.is_number_integer() || v.get<std::int64_t>() < 10 || v.get<std::int64_t>() > 10000) {
        error = "max_per_minute must be 10 to 10000";
        return false;
      }
      s.max_per_minute = v.get<int>();
    } else {
      error = "unknown setting " + printable(k, 64);
      return false;
    }
  }
  return true;
}

std::uint32_t id_of(const std::map<std::string, std::string>& f, const char* key) {
  auto it = f.find(key);
  std::uint64_t v = 0;
  if (it == f.end() || !parse_u64(it->second, v) || v > 0xffffffffull) return kNoAuid;
  return static_cast<std::uint32_t>(v);
}

std::string get(const std::map<std::string, std::string>& f, const char* key) {
  auto it = f.find(key);
  return it == f.end() ? std::string() : it->second;
}

/* /dev/pts/0, pts0 -> pts/0; ?, (none) -> empty. */
std::string tty_of(std::string_view t) {
  if (t.rfind("/dev/", 0) == 0) t.remove_prefix(5);
  if (t.empty() || t == "?" || t == "(none)" || t == "none") return {};
  std::string s = printable(t, 32);
  if (s.size() > 3 && s.compare(0, 3, "pts") == 0 && s[3] >= '0' && s[3] <= '9') s.insert(3, "/");
  return s;
}

std::string addr_of(std::string_view a) {
  if (a.empty() || a == "?") return {};
  return printable(a, 64);
}

/* A field of the nested msg='...' of a user record, decoded. */
std::string inner(std::string_view msg, std::string_view key) { return audit::decode_value(audit::raw_field(msg, key)); }

/* No script and no -c: a shell people type into. */
bool interactive_args(const std::vector<std::string>& argv) {
  for (std::size_t i = 1; i < argv.size(); ++i) {
    const std::string& a = argv[i];
    if (a == "--") return i + 1 >= argv.size();
    if (a.size() >= 2 && a[0] == '-' && a[1] == '-') continue;
    if (a.size() >= 2 && (a[0] == '-' || a[0] == '+')) {
      if (a[0] == '-' && a.find('c', 1) != std::string::npos) return false;
      continue;
    }
    return false; /* a script */
  }
  return true;
}

/* keep: also sent under load, when events of this severity are only counted. */
void emit(Sink& sink, std::int64_t ts, const char* type, int severity, json fields, std::string raw,
          bool keep = false) {
  Event e;
  e.ts = ts;
  e.category = kCategory;
  e.type = type;
  e.severity = severity;
  e.fields = std::move(fields);
  e.raw = std::move(raw);
  if (keep) {
    sink.keep_event(std::move(e));
  } else {
    sink.event(std::move(e));
  }
}

}

/* ---- settings ---- */

CommandControl::CommandControl(std::string path) : path_(std::move(path)) {}

void CommandControl::load(const CommandsOptions& defaults) {
  Settings s = from_options(defaults);
  if (auto t = fs::read_file(path_, 64u << 10)) {
    std::string err;
    Settings saved = s;
    bool ok = false;
    try {
      ok = merge(json::parse(*t), saved, err);
    } catch (const std::exception& e) {
      err = e.what();
    }
    if (ok) {
      s = saved;
    } else {
      log::warn("commands: ignoring ", path_, ": ", err);
    }
  }
  std::lock_guard<std::mutex> lk(mu_);
  s_ = std::move(s);
  ++gen_;
}

json CommandControl::apply(const json& args, std::string& error) {
  std::lock_guard<std::mutex> lk(mu_);
  Settings s = s_;
  if (!merge(args, s, error)) return nullptr;
  try {
    fs::write_file_atomic(path_, settings_json(s).dump(), 0600);
  } catch (const std::exception& e) {
    error = std::string("cannot save the settings: ") + e.what();
    return nullptr;
  }
  s_ = std::move(s);
  ++gen_;
  return settings_json(s_);
}

Settings CommandControl::get() const {
  std::lock_guard<std::mutex> lk(mu_);
  return s_;
}

std::uint64_t CommandControl::generation() const {
  std::lock_guard<std::mutex> lk(mu_);
  return gen_;
}

/* ---- helpers ---- */

std::vector<std::string> split_command(std::string_view cmd) {
  std::vector<std::string> out;
  std::size_t i = 0;
  while (i < cmd.size() && out.size() < kMaxCommandWords) {
    while (i < cmd.size() && cmd[i] == ' ') ++i;
    if (i >= cmd.size()) break;
    auto end = cmd.find(' ', i);
    if (end == std::string_view::npos) end = cmd.size();
    out.emplace_back(cmd.substr(i, end - i));
    i = end;
  }
  return out;
}

std::string base_name(std::string_view path) {
  while (path.size() > 1 && path.back() == '/') path.remove_suffix(1);
  const auto slash = path.rfind('/');
  if (slash != std::string_view::npos) path.remove_prefix(slash + 1);
  return std::string(path);
}

namespace {

/* auditctl -D or -e 0, also as "-iD" or "-e0" and after another -e. */
bool stops_audit(const std::vector<std::string>& argv) {
  for (std::size_t i = 1; i < argv.size(); ++i) {
    const std::string& a = argv[i];
    if (a.size() < 2 || a[0] != '-' || a[1] == '-') continue;
    for (std::size_t j = 1; j < a.size(); ++j) {
      if (a[j] == 'D') return true;
      if (std::strchr("CefrbaAdSFmRwWkpq", a[j]) == nullptr) continue;
      /* An option with a value: the rest, or the next argument. */
      std::string value = a.substr(j + 1);
      if (value.empty() && i + 1 < argv.size()) value = argv[++i];
      if (a[j] == 'e' && value == "0") return true;
      break;
    }
  }
  return false;
}

}

std::string_view tamper_kind(const Exec& e) {
  static const std::set<std::string_view> kRemovers = {"rm", "shred", "ln", "truncate", "unlink", "mv", "cp"};
  /* The program, and the name it was started by: one file may be many
     tools (busybox, the Rust coreutils). */
  const bool busybox = e.argv.size() > 1 && base_name(e.argv[0]) == "busybox";
  const std::string names[] = {base_name(e.path),
                               e.argv.empty() ? std::string() : base_name(e.argv[busybox ? 1 : 0])};
  auto is = [&](std::string_view n) { return names[0] == n || names[1] == n; };
  auto arg = [&](std::string_view a) {
    for (std::size_t i = 1; i < e.argv.size(); ++i) {
      if (e.argv[i] == a) return i;
    }
    return std::size_t{0};
  };
  if (kRemovers.count(names[0]) || kRemovers.count(names[1])) {
    for (std::size_t i = 1; i < e.argv.size(); ++i) {
      if (e.argv[i].find("_history") != std::string::npos) return "history";
    }
    return {};
  }
  if (is("auditctl")) {
    if (stops_audit(e.argv)) return "audit";
    return {};
  }
  if (is("systemctl") || is("service")) {
    /* systemctl takes patterns: stop 'audit*' */
    const bool unit = std::any_of(e.argv.begin(), e.argv.end(), [](const std::string& a) {
      return a.size() <= 64 && !a.empty() && a[0] != '-' &&
             (::fnmatch(a.c_str(), "auditd.service", 0) == 0 || ::fnmatch(a.c_str(), "auditd", 0) == 0);
    });
    if (!unit) return {};
    if (arg("stop") || (is("systemctl") && (arg("disable") || arg("mask") || arg("kill")))) return "audit";
  }
  return {};
}

std::optional<ArchCalls> arch_calls(std::uint32_t arch) {
  switch (arch) {
    case audit::kArchX86_64: return ArchCalls{arch, 59, 322, 231};
    case audit::kArchI386: return ArchCalls{arch, 11, 358, 252};
    case audit::kArchAarch64: return ArchCalls{arch, 221, 281, 94};
    default: return std::nullopt;
  }
}

/* ---- engine ---- */

Engine::Engine(const std::string& boot, UserFn user, AliveFn alive)
    : boot_(boot.substr(0, 8)), user_(std::move(user)), alive_(std::move(alive)) {}

void Engine::configure(const Settings& s) {
  const bool was = s_.enabled;
  s_ = s;
  if (was && !s_.enabled) {
    pending_.clear();
    sudo_.clear();
    sessions_.clear();
    shells_.clear();
  }
}

void Engine::set_ebpf(bool ok, const std::string& reason) {
  ebpf_ = ok;
  ebpf_reason_ = reason;
}

std::string Engine::session_key(std::uint32_t ses) const {
  if (ses == kNoAuid) return {};
  /* Always with the colon: an unreadable boot id gives ":SES", which the
     server still accepts. */
  return boot_ + ":" + std::to_string(ses);
}

Engine::Session& Engine::session(std::uint32_t ses, std::uint32_t auid, std::int64_t ts) {
  if (sessions_.size() >= kMaxSessions * 2 && !sessions_.count(ses)) prune(ts);
  auto [it, added] = sessions_.try_emplace(ses);
  Session& s = it->second;
  if (added) {
    s.ses = ses;
    s.first = ts;
  }
  if (s.auid == kNoAuid && auid != kNoAuid) {
    s.auid = auid;
    s.user = user_ ? user_(auid) : std::to_string(auid);
  }
  s.last = std::max(s.last, ts);
  return s;
}

bool Engine::keep(const Exec& e) const {
  if (s_.scope == "root") return e.euid == 0 || e.uid == 0 || e.auid == 0;
  return true;
}

bool Engine::top(const Exec& e) const {
  if (auto it = shells_.find(e.ppid); it != shells_.end()) return it->second;
  const std::string p = base_name(e.parent);
  return kShells.count(p) || kElevators.count(p) || kLogins.count(p);
}

void Engine::exec(const Exec& e, Sink& sink) {
  if (!s_.enabled || e.auid == kNoAuid) return;
  const bool fresh = !sessions_.count(e.ses);
  Session& s = session(e.ses, e.auid, e.ts);
  if (fresh) {
    const std::string p = base_name(e.parent);
    for (const auto& svc : s_.ignore_services) {
      if (p == svc) s.ignored = true;
    }
  }
  /* A cron job that removes history or stops the audit is told all the same. */
  if (s.ignored && tamper_kind(e).empty()) return;
  if (s.tty.empty() && !e.tty.empty()) s.tty = e.tty;
  ++s.commands;

  /* Shells, to tell typed commands from those of scripts. */
  std::string a0 = e.argv.empty() ? std::string() : base_name(e.argv[0]);
  const bool login = !a0.empty() && a0[0] == '-';
  if (login) a0.erase(0, 1);
  const std::string prog = base_name(e.path);
  if ((kShells.count(prog) && prog != "busybox") || (prog == "busybox" && kShells.count(a0))) {
    if (shells_.size() >= kMaxShells) prune(e.ts);
    shells_[e.pid] = login || interactive_args(e.argv);
  } else {
    shells_.erase(e.pid);
  }

  if (auto it = pending_.find(e.pid); it != pending_.end()) {
    finish(it->second, std::nullopt, std::nullopt, e.ts, true, sink);
    pending_.erase(it);
  }
  if (!keep(e)) return;
  if (pending_.size() >= kMaxPending) {
    auto oldest = pending_.begin();
    for (auto it = pending_.begin(); it != pending_.end(); ++it) {
      if (it->second.start < oldest->second.start) oldest = it;
    }
    if (!oldest->second.sent) emit_exec(oldest->second, std::nullopt, std::nullopt, e.ts, false, sink);
    pending_.erase(oldest);
  }
  Cmd c;
  c.e = e;
  c.start = e.ts;
  c.top = top(e);
  pending_.emplace(e.pid, std::move(c));
}

std::string Engine::budget_who(std::uint32_t auid, std::uint32_t uid) const {
  auto name = [this](std::uint32_t id) { return budget_user(id, user_ ? user_(id) : std::to_string(id)); };
  std::string who = auid == kNoAuid ? std::string("no login") : name(auid);
  if (uid != auid) who += " as " + name(uid);
  return who;
}

bool Engine::allow(const std::string& tamper, const std::string& who, std::int64_t ts) {
  const std::int64_t m = ts / 60000;
  if (m != minute_) {
    minute_ = m;
    minute_count_ = 0;
  }
  bool ok = true;
  if (tamper.empty()) {
    ok = minute_count_ < s_.max_per_minute;
    if (ok) ++minute_count_;
  } else {
    ok = tamper_.take(tamper + " by " + who, kTamperPerMinute, ts);
  }
  if (!ok) {
    if (suppressed_ == 0) suppressed_from_ = m;
    ++suppressed_;
    ++suppressed_total_;
  }
  return ok;
}

bool Engine::emit_exec(const Cmd& c, std::optional<int> code, std::optional<int> signal, std::int64_t ts, bool replaced,
                       Sink& sink) {
  const Exec& e = c.e;
  const std::string who = user_ ? user_(e.auid) : std::to_string(e.auid);
  const std::string tamper(tamper_kind(e));
  if (!allow(tamper, tamper.empty() ? std::string() : budget_who(e.auid, e.uid), ts)) return false;
  const std::string as = user_ ? user_(e.euid) : std::to_string(e.euid);
  const std::string args = edr::mask_args(e.argv, kMaxArgsText);
  json f = {{"session", session_key(e.ses)},
            {"user", who},
            {"run_as", as},
            {"uid", e.uid},
            {"euid", e.euid},
            {"auid", e.auid},
            {"pid", e.pid},
            {"ppid", e.ppid},
            {"tty", e.tty},
            {"cwd", printable(e.cwd, kMaxText)},
            {"path", printable(e.path, kMaxText)},
            {"args", args},
            {"parent", printable(e.parent, kMaxText)},
            {"top", c.top},
            {"source", e.source},
            {"duration_ms", std::max<std::int64_t>(0, ts - c.start)}};
  if (e.maint.is_object()) f["maint"] = e.maint;
  if (!tamper.empty()) f["tamper"] = tamper;
  std::string end;
  if (code) {
    f["exit"] = *code;
    end = "exit " + std::to_string(*code);
  } else if (signal) {
    f["signal"] = *signal;
    end = "signal " + std::to_string(*signal);
  } else if (replaced) {
    f["replaced"] = true;
    end = "replaced";
  } else {
    f["running"] = true;
    end = "running";
  }
  std::string raw = who;
  if (as != who) raw += " as " + as;
  if (!e.tty.empty()) raw += " " + e.tty;
  if (!e.cwd.empty()) raw += " " + printable(e.cwd, 256);
  raw += "$ " + printable(args, 1024) + " (" + end + ")";
  if (tamper.empty()) {
    emit(sink, c.start, "cmd.exec", e.euid == 0 ? 4 : 3, std::move(f), std::move(raw));
  } else {
    emit(sink, c.start, "cmd.exec", 7, std::move(f), std::move(raw), true);
  }
  ++sent_;
  return true;
}

void Engine::finish(Cmd& c, std::optional<int> code, std::optional<int> signal, std::int64_t ts, bool replaced,
                    Sink& sink) {
  if (!c.sent) {
    emit_exec(c, code, signal, ts, replaced, sink);
    return;
  }
  if (!code && !signal) return;
  json f = {{"session", session_key(c.e.ses)},
            {"pid", c.e.pid},
            {"path", printable(c.e.path, kMaxText)},
            {"duration_ms", std::max<std::int64_t>(0, ts - c.start)}};
  std::string end;
  if (code) {
    f["exit"] = *code;
    end = "exit " + std::to_string(*code);
  } else {
    f["signal"] = *signal;
    end = "signal " + std::to_string(*signal);
  }
  emit(sink, ts, "cmd.exit", 2, std::move(f), printable(c.e.path, 256) + " ended: " + end);
}

void Engine::ended(std::uint32_t pid, std::optional<int> code, std::optional<int> signal, std::int64_t ts, Sink& sink) {
  shells_.erase(pid);
  auto it = pending_.find(pid);
  if (it == pending_.end()) return;
  finish(it->second, code, signal, ts, false, sink);
  pending_.erase(it);
}

void Engine::exit_status(std::uint32_t pid, std::uint32_t status, std::int64_t ts, Sink& sink) {
  if ((status & 0x7f) == 0) {
    ended(pid, static_cast<int>((status >> 8) & 0xff), std::nullopt, ts, sink);
  } else {
    ended(pid, std::nullopt, static_cast<int>(status & 0x7f), ts, sink);
  }
}

void Engine::exit_code(std::uint32_t pid, int code, std::int64_t ts, Sink& sink) {
  ended(pid, code & 0xff, std::nullopt, ts, sink);
}

void Engine::elevation(const SudoCmd& c, const std::string& target, Sink& sink) {
  std::string tgt = target;
  if (tgt.empty() && (c.via == "sudo" || c.via == "sudo-rs" || c.via == "doas")) tgt = "root";
  const std::string who = c.auid == kNoAuid ? std::string() : (user_ ? user_(c.auid) : std::to_string(c.auid));
  const std::string command = edr::mask_args(split_command(c.command), kMaxArgsText);
  json f = {{"session", session_key(c.ses)}, {"user", who},   {"target", tgt},
            {"via", c.via},                  {"tty", c.tty},  {"cwd", printable(c.cwd, kMaxText)},
            {"command", command}};
  std::string raw = (who.empty() ? std::string("?") : who) + " became " + (tgt.empty() ? "?" : tgt) + " with " + c.via;
  if (!c.tty.empty()) raw += " on " + c.tty;
  if (!command.empty()) raw += ": " + printable(command, 1024);
  emit_elevate(c.ts, "session.elevate", tgt == "root" ? 5 : 4, c.auid, c.uid, std::move(f), std::move(raw), sink);
}

void Engine::emit_elevate(std::int64_t ts, const char* type, int severity, std::uint32_t auid, std::uint32_t uid,
                          json fields, std::string raw, Sink& sink) {
  /* Over the budget the event is sent like any other. */
  const bool keep = elevate_.take(std::string(type) + " " + budget_who(auid, uid), kElevatePerMinute, ts);
  if (!keep) (void)elevate_.take_over(0);
  emit(sink, ts, type, severity, std::move(fields), std::move(raw), keep);
}

void Engine::refused(const SudoCmd& c, Sink& sink) {
  const std::string who = c.auid == kNoAuid ? std::string() : (user_ ? user_(c.auid) : std::to_string(c.auid));
  json f = {{"session", session_key(c.ses)}, {"user", who}, {"via", c.via}, {"tty", c.tty},
            {"command", edr::mask_args(split_command(c.command), kMaxArgsText)},
            {"reason", "denied"}};
  std::string raw = (who.empty() ? std::string("?") : who) + " was not allowed to run a command with " + c.via;
  if (c.cut) {
    f["cut"] = true;
    raw += " (no session followed; the kernel cut the record before its result)";
  }
  emit_elevate(c.ts, "session.elevate.failure", 6, c.auid, c.uid, std::move(f), std::move(raw), sink);
}

void Engine::unpaired(const SudoCmd& c, Sink& sink) {
  if (c.cut) {
    refused(c, sink);
  } else {
    elevation(c, {}, sink);
  }
}

void Engine::user_record(int type, std::string_view rest, std::int64_t ts, Sink& sink) {
  if (!s_.enabled) return;
  const auto f = parse_audit_fields(rest);
  auto mi = f.find("msg");
  if (mi == f.end()) return;
  const std::string& msg = mi->second;
  const std::uint32_t pid = id_of(f, "pid");
  const std::uint32_t auid = id_of(f, "auid");
  const std::uint32_t uid = id_of(f, "uid");
  const std::uint32_t ses = id_of(f, "ses");
  const std::string exe = inner(msg, "exe");
  std::string b = base_name(exe);
  const std::string res = inner(msg, "res");
  const bool ok = res == "success" || res == "yes";
  const std::string acct = printable(inner(msg, "acct"), 64);
  const std::string tty = tty_of(inner(msg, "terminal"));
  const std::string addr = addr_of(std::string(audit::raw_field(msg, "addr")));
  const std::string who = auid == kNoAuid ? std::string() : (user_ ? user_(auid) : std::to_string(auid));

  if (type == kUserLogin) {
    if (!ok || ses == kNoAuid || auid == kNoAuid || !kLogins.count(b)) return;
    Session& s = session(ses, auid, ts);
    s.opened = ts;
    s.open = true;
    s.ignored = false;
    s.service = b;
    if (!tty.empty() && tty != "ssh") s.tty = tty;
    s.addr = addr;
    json fl = {{"session", session_key(ses)}, {"user", s.user}, {"auid", auid}, {"tty", s.tty},
               {"addr", addr},                {"service", b}};
    std::string raw = s.user + " logged in with " + b;
    if (!addr.empty()) raw += " from " + addr;
    if (!s.tty.empty()) raw += " on " + s.tty;
    emit(sink, ts, "session.open", auid == 0 ? 5 : 3, std::move(fl), std::move(raw));
    return;
  }

  if (type == kUserStart) {
    if (!ok) return;
    /* A daemon's sudo has no login session: only the pair of its USER_CMD. */
    if (ses == kNoAuid && !sudo_.count(pid)) return;
    for (const auto& svc : s_.ignore_services) {
      if (b == svc) {
        session(ses, auid, ts).ignored = true;
        return;
      }
    }
    /* sudo and doas send USER_CMD first: pair it with this record. */
    if (b == "sudo" || b == "sudo-rs" || b == "doas") {
      SudoCmd c;
      if (auto it = sudo_.find(pid); it != sudo_.end()) {
        c = std::move(it->second);
        sudo_.erase(it);
      } else {
        c.ts = ts;
        c.auid = auid;
        c.uid = uid;
        c.ses = ses;
        c.via = b;
        c.tty = tty;
      }
      if (ses != kNoAuid) session(ses, auid, ts);
      elevation(c, acct, sink);
      return;
    }
    if (ses == kNoAuid) return;
    if (kElevators.count(b)) {
      SudoCmd c;
      c.ts = ts;
      c.auid = auid;
      c.uid = uid;
      c.ses = ses;
      c.via = b;
      c.tty = tty;
      session(ses, auid, ts);
      elevation(c, acct, sink);
      return;
    }
    if (b == "systemd" && tty.rfind("pts/", 0) == 0 && auid != kNoAuid) {
      /* machinectl shell, run0: a session on a new terminal. */
      Session& s = session(ses, auid, ts);
      s.opened = ts;
      s.open = true;
      s.service = "systemd";
      s.tty = tty;
      json fl = {{"session", session_key(ses)}, {"user", s.user}, {"auid", auid}, {"tty", tty},
                 {"addr", addr},                {"service", "systemd"}};
      emit(sink, ts, "session.open", auid == 0 ? 5 : 3, std::move(fl), s.user + " opened a shell on " + tty + " with systemd");
    }
    return;
  }

  if (type == kUserEnd) {
    if (ses == kNoAuid || !(kLogins.count(b) || b == "systemd")) return;
    auto it = sessions_.find(ses);
    if (it == sessions_.end() || !it->second.open || it->second.ignored) return;
    Session& s = it->second;
    if (b == "systemd" && s.service != "systemd") return;
    s.open = false;
    s.last = std::max(s.last, ts);
    json fl = {{"session", session_key(ses)}, {"user", s.user}, {"tty", s.tty},
               {"service", s.service},        {"commands", s.commands}};
    if (s.opened > 0) fl["duration_ms"] = std::max<std::int64_t>(0, ts - s.opened);
    emit(sink, ts, "session.close", 2, std::move(fl),
         s.user + " logged out" + (s.tty.empty() ? std::string() : " of " + s.tty) + " after " +
             std::to_string(s.commands) + " commands");
    return;
  }

  if (type == kUserCmd) {
    /* The kernel cuts a very long record, and with it the program and the
       result behind the command. */
    const bool cut = !ok && res != "failed" && res != "no";
    std::string_view cmd = audit::raw_field(msg, "cmd");
    if (cut) {
      /* Only sudo writes records this long; exe may be cut in its middle. */
      if (b != "sudo-rs" && b != "doas") b = "sudo";
      if (cmd.size() % 2 != 0 && audit::is_hex(cmd.substr(0, cmd.size() - 1))) cmd.remove_suffix(1);
    }
    if (b != "sudo" && b != "sudo-rs" && b != "doas") return;
    SudoCmd c;
    c.ts = ts;
    c.auid = auid;
    c.uid = uid;
    c.ses = ses;
    c.via = b;
    c.tty = tty;
    c.cwd = inner(msg, "cwd");
    c.command = audit::decode_value(cmd);
    c.cut = cut;
    if (!ok && !cut) {
      refused(c, sink);
      return;
    }
    if (sudo_.size() >= kMaxSudo) {
      auto oldest = std::min_element(sudo_.begin(), sudo_.end(),
                                     [](const auto& x, const auto& y) { return x.second.ts < y.second.ts; });
      unpaired(oldest->second, sink);
      sudo_.erase(oldest);
    }
    sudo_[pid] = std::move(c);
    return;
  }

  if (type == kUserAuth) {
    if (ok || !kElevators.count(b)) return;
    json fl = {{"session", session_key(ses)}, {"user", who}, {"via", b}, {"tty", tty}, {"account", acct},
               {"reason", "authentication"}};
    if (b == "su" || b == "su-rs") fl["target"] = acct;
    emit_elevate(ts, "session.elevate.failure", 6, auid, uid, std::move(fl),
                 (who.empty() ? std::string("?") : who) + " failed to authenticate to " + b +
                     (acct.empty() ? std::string() : " as " + acct),
                 sink);
    return;
  }
}

void Engine::tick(std::int64_t wall_ms, Sink& sink) {
  for (auto it = pending_.begin(); it != pending_.end();) {
    Cmd& c = it->second;
    if (!c.sent && wall_ms - c.start >= kRunningMs) {
      if (!emit_exec(c, std::nullopt, std::nullopt, wall_ms, false, sink)) {
        it = pending_.erase(it);
        continue;
      }
      c.sent = true;
    } else if (c.sent && wall_ms - c.start >= kForgetMs && alive_ && !alive_(c.e.pid)) {
      it = pending_.erase(it);
      continue;
    }
    ++it;
  }
  for (auto it = sudo_.begin(); it != sudo_.end();) {
    if (wall_ms - it->second.ts >= kSudoWaitMs) {
      unpaired(it->second, sink);
      it = sudo_.erase(it);
    } else {
      ++it;
    }
  }
  if (suppressed_ > 0 && wall_ms / 60000 != suppressed_from_) {
    json f = {{"count", suppressed_}, {"limit_per_minute", s_.max_per_minute}};
    std::string raw = std::to_string(suppressed_) + " commands over the per-minute limit were not reported";
    const std::uint64_t guarded = tamper_.over();
    if (guarded > 0) {
      f["guarded"] = guarded;
      f["over"] = tamper_.take_over();
      raw += "; " + std::to_string(guarded) + " of them remove shell history or turn audit off";
    }
    emit(sink, wall_ms, "cmd.suppressed", guarded > 0 ? 6 : 4, std::move(f), std::move(raw), guarded > 0);
    suppressed_ = 0;
  }
  if (wall_ms - last_prune_ >= 60000) {
    prune(wall_ms);
    last_prune_ = wall_ms;
  }
}

void Engine::prune(std::int64_t now) {
  for (auto it = sessions_.begin(); it != sessions_.end();) {
    const Session& s = it->second;
    const bool closed = !s.open && now - s.last >= kClosedKeepMs;
    const bool idle = now - s.last >= kSessionIdleMs;
    if (closed || idle) {
      it = sessions_.erase(it);
    } else {
      ++it;
    }
  }
  while (sessions_.size() > kMaxSessions) {
    auto oldest = sessions_.begin();
    for (auto it = sessions_.begin(); it != sessions_.end(); ++it) {
      if (it->second.last < oldest->second.last) oldest = it;
    }
    sessions_.erase(oldest);
  }
  if (alive_) {
    for (auto it = shells_.begin(); it != shells_.end();) {
      it = alive_(it->first) ? std::next(it) : shells_.erase(it);
    }
  }
  if (shells_.size() >= kMaxShells) shells_.clear();
}

json Engine::sessions_json() const {
  std::vector<const Session*> open;
  for (const auto& [ses, s] : sessions_) {
    if (s.open && !s.ignored) open.push_back(&s);
  }
  std::sort(open.begin(), open.end(), [](const Session* a, const Session* b) { return a->last > b->last; });
  if (open.size() > kMaxShownSessions) open.resize(kMaxShownSessions);
  json out = json::array();
  for (const Session* s : open) {
    json j = {{"session", session_key(s->ses)}, {"user", s->user},   {"tty", s->tty},
              {"addr", s->addr},                {"service", s->service}, {"first", s->first},
              {"last", s->last},                {"commands", s->commands}};
    if (s->opened > 0) j["opened"] = s->opened;
    out.push_back(std::move(j));
  }
  return out;
}

/* ---- audit command records ---- */

void AuditExecs::record(int type, std::string_view rest, std::int64_t ts, std::uint64_t serial, std::vector<Done>& out) {
  if (type == kSyscall) {
    const auto f = parse_audit_fields(rest);
    std::uint64_t arch = 0, nr = 0;
    const std::string a = get(f, "arch");
    if (a.empty() || !parse_u64(get(f, "syscall"), nr)) return;
    try {
      arch = std::stoull(a, nullptr, 16);
    } catch (...) {
      return;
    }
    const auto calls = arch_calls(static_cast<std::uint32_t>(arch));
    if (!calls) return;
    const bool is_exec = nr == calls->execve || nr == calls->execveat;
    const bool is_exit = nr == calls->exit_group;
    if (!is_exec && !is_exit) return;
    const std::uint32_t auid = id_of(f, "auid");
    if (auid == kNoAuid) return;
    if (is_exec && get(f, "success") != "yes") return;
    if (parts_.size() >= kMaxParts) {
      auto oldest = parts_.begin();
      finish(oldest->second, out);
      parts_.erase(oldest);
    }
    Part& p = parts_[serial];
    p.ts = ts;
    p.created = mono_now_ms();
    p.syscall = true;
    p.is_exec = is_exec;
    p.is_exit = is_exit;
    p.e.ts = ts;
    p.e.pid = id_of(f, "pid");
    p.e.ppid = id_of(f, "ppid");
    p.e.uid = id_of(f, "uid");
    p.e.euid = id_of(f, "euid");
    p.e.auid = auid;
    p.e.ses = id_of(f, "ses");
    p.e.tty = tty_of(get(f, "tty"));
    p.e.path = get(f, "exe");
    p.e.source = "audit";
    if (is_exit) {
      try {
        p.code = static_cast<int>(std::stoull(get(f, "a0"), nullptr, 16) & 0xff);
      } catch (...) {
        p.code = 0;
      }
    }
    return;
  }
  auto it = parts_.find(serial);
  if (it == parts_.end()) return;
  Part& p = it->second;
  if (type == kExecve) {
    std::uint64_t argc = 0;
    if (!parse_u64(audit::raw_field(rest, "argc"), argc)) return;
    p.e.argv.clear();
    for (std::uint64_t i = 0; i < argc && i < kMaxArgs; ++i) {
      const std::string key = "a" + std::to_string(i);
      auto raw = audit::raw_field(rest, key);
      if (!raw.empty()) {
        p.e.argv.push_back(audit::decode_value(raw));
        continue;
      }
      /* A long argument comes in pieces: aN_len=... aN[0]=... aN[1]=... */
      std::string arg;
      for (std::size_t j = 0; j < 1024; ++j) {
        auto piece = audit::raw_field(rest, key + "[" + std::to_string(j) + "]");
        if (piece.empty()) break;
        arg += audit::decode_value(piece);
        if (arg.size() > 65536) break;
      }
      p.e.argv.push_back(std::move(arg));
    }
    return;
  }
  if (type == kCwd) {
    p.e.cwd = audit::decode_value(audit::raw_field(rest, "cwd"));
    return;
  }
  if (type == kEoe) {
    finish(p, out);
    parts_.erase(it);
  }
}

void AuditExecs::finish(Part& p, std::vector<Done>& out) {
  if (!p.syscall) return;
  Done d;
  d.exec = p.is_exec;
  d.e = std::move(p.e);
  d.code = p.code;
  out.push_back(std::move(d));
}

void AuditExecs::flush(std::int64_t now_ms, std::vector<Done>& out) {
  for (auto it = parts_.begin(); it != parts_.end();) {
    if (now_ms - it->second.created >= kPartMs) {
      finish(it->second, out);
      it = parts_.erase(it);
    } else {
      ++it;
    }
  }
}

/* ---- collector ---- */

CommandCollector::CommandCollector(std::shared_ptr<CommandControl> control, std::shared_ptr<Engine> engine)
    : control_(std::move(control)), engine_(std::move(engine)) {}

CommandCollector::~CommandCollector() { close_audit(); }

void CommandCollector::open_audit() {
  std::string err;
  if (!audit::open(sk_, err)) {
    audit_status_ = "unavailable: " + err;
    log::warn("commands: audit unavailable: ", err);
    return;
  }
  audit_status_ = sk_.locked ? "locked" : "on";
  if (sk_.enabled_now) log::info("commands: kernel audit turned on");
  /* Rules a crashed agent left behind. */
  if (!sk_.locked) {
    for (auto arch : audit::native_arches()) {
      if (const auto calls = arch_calls(arch)) {
        audit::exit_rule(sk_.ctl, true, arch, {calls->execve, calls->execveat, calls->exit_group},
                         {{AUDIT_LOGINUID, AUDIT_NOT_EQUAL, kNoAuid}}, kRuleKey);
      }
    }
  }
}

void CommandCollector::close_audit() {
  if (rules_ && sk_.ctl >= 0) set_rules(false);
  audit::close(sk_);
  rules_ = false;
}

void CommandCollector::set_rules(bool want) {
  int first_error = 0;
  int added = 0;
  for (auto arch : audit::native_arches()) {
    const auto calls = arch_calls(arch);
    if (!calls) continue;
    const int rc = audit::exit_rule(sk_.ctl, !want, arch, {calls->execve, calls->execveat, calls->exit_group},
                                    {{AUDIT_LOGINUID, AUDIT_NOT_EQUAL, kNoAuid}}, kRuleKey);
    if (rc == 0) {
      ++added;
    } else if (first_error == 0) {
      first_error = rc;
    }
  }
  if (want) {
    rules_ = added > 0;
    rules_error_ = first_error ? std::strerror(first_error) : std::string();
    if (rules_) {
      log::info("commands: audit exec rules added");
    } else {
      log::warn("commands: cannot add audit exec rules: ", rules_error_);
    }
  } else {
    if (rules_ && added > 0) log::info("commands: audit exec rules removed");
    rules_ = false;
    rules_error_.clear();
  }
}

void CommandCollector::tick(std::int64_t wall_ms, Sink& sink) {
  if (started_ == 0) started_ = wall_ms;
  if (control_ && gen_ != control_->generation()) {
    gen_ = control_->generation();
    engine_->configure(control_->get());
  }
  const bool on = engine_->enabled();
  if (on && sk_.mcast < 0 && (last_open_ == 0 || wall_ms - last_open_ >= kAuditRetryMs)) {
    last_open_ = wall_ms;
    open_audit();
  }
  if (!on && sk_.mcast >= 0) {
    close_audit();
    audit_status_ = "off";
    last_open_ = 0;
  }
  bool want = false;
  if (on && sk_.ctl >= 0 && !sk_.locked) {
    const auto eb = engine_->ebpf();
    want = eb ? !*eb : wall_ms - started_ >= kEbpfWaitMs;
  }
  if (want && (rules_at_ == 0 || wall_ms - rules_at_ >= kAuditRetryMs)) {
    /* Also when they are in: auditctl -D deletes them, adding again is
       harmless (EEXIST counts as success). */
    const bool had = rules_;
    rules_at_ = wall_ms;
    if (had) {
      int ok = 0;
      for (auto arch : audit::native_arches()) {
        if (const auto calls = arch_calls(arch)) {
          if (audit::exit_rule(sk_.ctl, false, arch, {calls->execve, calls->execveat, calls->exit_group},
                               {{AUDIT_LOGINUID, AUDIT_NOT_EQUAL, kNoAuid}}, kRuleKey) == 0) {
            ++ok;
          }
        }
      }
      if (ok == 0) rules_ = false;
    } else {
      set_rules(true);
    }
  } else if (!want && rules_) {
    set_rules(false);
    rules_at_ = 0;
  }
  if (sk_.mcast >= 0) {
    if (rules_) maint::registry().refresh(mono_now_ms());
    std::vector<AuditExecs::Done> done;
    execs_.flush(mono_now_ms(), done);
    deliver(done, sink);
  }
  engine_->tick(wall_ms, sink);
  publish(sink);
}

void CommandCollector::on_readable(std::int64_t wall_ms, Sink& sink) {
  (void)wall_ms;
  if (sk_.mcast < 0) return;
  std::string err;
  const bool ok = audit::read(sk_.mcast, [&](int type, std::string_view text) { handle(type, text, sink); }, err);
  if (!ok) {
    log::warn("commands: audit read failed: ", err);
    close_audit();
    audit_status_ = "unavailable: " + err;
  }
}

void CommandCollector::handle(int type, std::string_view text, Sink& sink) {
  std::int64_t ts = 0;
  std::uint64_t serial = 0;
  std::string_view rest;
  if (!parse_audit_header(text, ts, serial, rest)) return;
  if (type >= 1100 && type < 1200) {
    engine_->user_record(type, rest, ts, sink);
    return;
  }
  if (type < 1300 || !engine_->enabled() || engine_->ebpf().value_or(false)) return;
  std::vector<AuditExecs::Done> done;
  execs_.record(type, rest, ts, serial, done);
  deliver(done, sink);
}

void CommandCollector::deliver(std::vector<AuditExecs::Done>& done, Sink& sink) {
  for (auto& d : done) {
    if (!d.exec) {
      engine_->exit_code(d.e.pid, d.code, d.e.ts, sink);
      continue;
    }
    if (d.e.ppid != 0 && d.e.ppid != kNoAuid) {
      /* Another user's parent comes from the broker in collect (D314). */
      d.e.parent = privops::proc_link("/proc", static_cast<int>(d.e.ppid), "exe");
      if (d.e.parent.empty()) {
        if (auto c = fs::read_file("/proc/" + std::to_string(d.e.ppid) + "/comm", 256)) {
          std::string comm = *c;
          while (!comm.empty() && comm.back() == '\n') comm.pop_back();
          if (!comm.empty()) d.e.parent = "[" + printable(comm, 32) + "]";
        }
      }
    }
    /* No kernel tag here (Phase 27a): /proc, from the parent when the
       command has already ended. */
    auto& reg = maint::registry();
    auto m = reg.lineage(d.e.pid);
    if (m.id == 0 && d.e.ppid != kNoAuid) m = reg.lineage(d.e.ppid);
    if (m.id != 0) d.e.maint = reg.describe(m, "proc");
    engine_->exec(d.e, sink);
  }
}

void CommandCollector::publish(Sink& sink) {
  std::string source = "none";
  std::string reason;
  if (!engine_->enabled()) {
    source = "off";
  } else if (engine_->ebpf().value_or(false)) {
    source = "ebpf";
  } else if (rules_) {
    source = "audit";
  } else {
    if (!engine_->ebpf_reason().empty()) reason = "eBPF: " + engine_->ebpf_reason() + "; ";
    if (sk_.locked) {
      reason += "audit: rules are locked (auditctl -e 2)";
    } else if (!rules_error_.empty()) {
      reason += "audit: " + rules_error_;
    } else {
      reason += "audit: " + audit_status_;
    }
  }
  const Settings& s = engine_->settings();
  json j = {{"enabled", s.enabled},
            {"scope", s.scope},
            {"max_per_minute", s.max_per_minute},
            {"source", source},
            {"reason", reason},
            {"audit", audit_status_},
            {"rules", rules_},
            {"sent", engine_->sent()},
            {"suppressed", engine_->suppressed_total()},
            {"pending", engine_->pending()},
            {"sessions", engine_->sessions_json()}};
  const std::string key = std::string(s.enabled ? "1" : "0") + "|" + s.scope + "|" + std::to_string(s.max_per_minute) +
                          "|" + source + "|" + audit_status_;
  const bool notify = key != notified_;
  notified_ = key;
  sink.set_section("commands", std::move(j), notify);
}

}
