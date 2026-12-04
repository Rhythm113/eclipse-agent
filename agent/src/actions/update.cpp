/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Host actions: approved package updates (Phase 21, D92). The update runs
 * in a transient systemd unit, eclipse-update-ID, outside the agent's
 * sandbox (on a host without systemd, Alpine with OpenRC, as a detached
 * process in its own process group instead; Phase 22d), so the package manager can write /etc and /usr and an update
 * of the agent itself does not stop it. The unit's output goes to
 * state_dir/updates/ID.log; the script writes "RC REBOOT" to ID.exit when
 * it is done. The agent tails the log into update.output events and sends
 * update.finished, also after it was restarted in the middle of a run.
 *
 * The script is fixed. The only values from the server are the scope, one
 * of three words, and for the package scope a package name checked by
 * valid_package, passed as an argument, never as script text.
 */

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include "actions/actions.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "core/process.hpp"

namespace eclipse::actions {

namespace {

using nlohmann::json;

std::string str(const json& j, const char* key) {
  auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

/* Printable ASCII, newlines and tabs; other bytes become '?'. */
std::string output_text(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    const auto u = static_cast<unsigned char>(c);
    if (c == '\r') continue;
    out.push_back(c == '\n' || c == '\t' || (u >= 0x20 && u < 0x7f) ? c : '?');
  }
  return out;
}

collectors::Event update_event(const char* type, int severity, json fields, std::string raw) {
  collectors::Event e;
  e.ts = collectors::wall_now_ms();
  e.category = "updates";
  e.type = type;
  e.severity = severity;
  e.fields = std::move(fields);
  e.raw = std::move(raw);
  return e;
}

}

/* $1 manager, $2 scope (all, security, package), $3 exit file, $4 the
   package. Exit codes 100 to 106 of zypper are information, not errors;
   102 asks for a reboot. Alpine has no security metadata, so apk refuses
   the security scope (start() refuses it first). */
const char* const kUpdateScript = R"SH(set -u
mgr=$1; scope=$2; exitf=$3; pkg=${4:-}
rc=0; reboot=unknown
say() { printf '[eclipse] %s\n' "$*"; }
say "update: $mgr, $scope $pkg"
case "$mgr" in
apt)
  export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
  o="-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
  say 'apt-get update'
  apt-get update || say 'apt-get update failed; using the package lists already on the host'
  case "$scope" in
  all) say 'apt-get upgrade --with-new-pkgs'; apt-get $o upgrade --with-new-pkgs || rc=$? ;;
  security)
    list=$(apt-get -s dist-upgrade | awk '/^Inst / && /-[Ss]ecurity/ {print $2}' | sort -u)
    if [ -n "$list" ]; then
      say "security updates: $(echo $list)"
      apt-get $o install --only-upgrade $list || rc=$?
    else
      say 'no security updates are pending'
    fi ;;
  package) say "apt-get install --only-upgrade $pkg"; apt-get $o install --only-upgrade -- "$pkg" || rc=$? ;;
  esac
  if [ -e /var/run/reboot-required ]; then reboot=yes; else reboot=no; fi ;;
dnf|yum)
  case "$scope" in
  all) $mgr -y upgrade || rc=$? ;;
  security) $mgr -y --security upgrade || rc=$? ;;
  package) $mgr -y upgrade -- "$pkg" || rc=$? ;;
  esac
  if command -v needs-restarting >/dev/null 2>&1; then
    if needs-restarting -r >/dev/null 2>&1; then reboot=no; else reboot=yes; fi
  fi ;;
zypper)
  z="zypper --non-interactive --no-color"
  $z refresh || say 'zypper refresh failed; using the repositories already on the host'
  case "$scope" in
  all) $z update || rc=$? ;;
  security) $z patch --category security || rc=$? ;;
  package) $z update -- "$pkg" || rc=$? ;;
  esac
  case "$rc" in 102) reboot=yes; rc=0 ;; 100|101|103|104|106) rc=0 ;; esac
  if [ "$reboot" = unknown ]; then
    $z needs-rebooting >/dev/null 2>&1; nr=$?
    case "$nr" in 0) reboot=no ;; 102) reboot=yes ;; esac
  fi ;;
apk)
  say 'apk update'
  apk update || say 'apk update failed; using the indexes already on the host'
  case "$scope" in
  all) say 'apk upgrade'; apk upgrade || rc=$? ;;
  security) say 'Alpine publishes no security metadata; choose all or one package'; rc=2 ;;
  package)
    if apk info -e "$pkg" >/dev/null 2>&1; then
      say "apk add --upgrade $pkg"; apk add --upgrade "$pkg" || rc=$?
    else
      say "$pkg is not installed"; rc=1
    fi ;;
  esac ;;
*) say "unknown package manager $mgr"; rc=2 ;;
esac
say "finished: exit code $rc, reboot needed: $reboot"
printf '%s %s\n' "$rc" "$reboot" > "$exitf.tmp" && mv -f "$exitf.tmp" "$exitf"
)SH";

std::string detect_manager(const std::string& root) {
  if (fs::exists(root + "/usr/bin/apt-get")) return "apt";
  if (fs::exists(root + "/usr/bin/dnf")) return "dnf";
  if (fs::exists(root + "/usr/bin/yum")) return "yum";
  if (fs::exists(root + "/usr/bin/zypper")) return "zypper";
  if (fs::exists(root + "/sbin/apk") || fs::exists(root + "/usr/sbin/apk") || fs::exists(root + "/usr/bin/apk")) return "apk";
  return "";
}

bool valid_package(std::string_view name) {
  if (name.empty() || name.size() > 128) return false;
  auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'); };
  if (!alnum(name.front())) return false;
  return std::all_of(name.begin(), name.end(), [&](char c) {
    return alnum(c) || c == '.' || c == '+' || c == '_' || c == ':' || c == '-';
  });
}

bool valid_run_id(std::string_view id) {
  if (id.empty() || id.size() > 40) return false;
  return std::all_of(id.begin(), id.end(),
                     [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; });
}

std::vector<std::string> update_argv(const Tools& tools, const std::string& id, const std::string& manager,
                                     const std::string& scope, const std::string& package, const std::string& log,
                                     const std::string& exit_file) {
  std::vector<std::string> a = {tools.systemd_run,
                                "--quiet",
                                "--collect",
                                "--unit=eclipse-update-" + id,
                                "--description=Eclipse package update " + id,
                                "--property=StandardOutput=file:" + log,
                                "--property=StandardError=inherit",
                                "--property=RuntimeMaxSec=7200",
                                "/bin/sh",
                                "-c",
                                kUpdateScript,
                                "eclipse-update",
                                manager,
                                scope,
                                exit_file};
  if (scope == "package") a.push_back(package);
  return a;
}

std::vector<std::string> update_script_argv(const std::string& manager, const std::string& scope,
                                            const std::string& package, const std::string& exit_file) {
  std::vector<std::string> a = {"/bin/sh", "-c", kUpdateScript, "eclipse-update", manager, scope, exit_file};
  if (scope == "package") a.push_back(package);
  return a;
}

bool parse_exit_file(std::string_view text, int& rc, std::string& reboot) {
  const auto ls = collectors::lines(text);
  if (ls.empty()) return false;
  auto w = collectors::words(ls[0]);
  std::int64_t v = 0;
  if (w.size() != 2 || !collectors::parse_i64(w[0], v)) return false;
  if (w[1] != "yes" && w[1] != "no" && w[1] != "unknown") return false;
  rc = static_cast<int>(v);
  reboot = std::string(w[1]);
  return true;
}

void Updates::save_run() const {
  if (!run_) return;
  json j = {{"id", run_->id},           {"scope", run_->scope}, {"package", run_->package},
            {"manager", run_->manager}, {"by", run_->by},       {"started", run_->started_ms},
            {"offset", run_->offset},   {"seq", run_->seq},     {"pid", run_->pid}};
  try {
    fs::write_file_atomic(dir_ + "/current.json", j.dump(), 0600);
  } catch (const std::exception& e) {
    log::warn("updates: cannot save the current run: ", e.what());
  }
}

void Updates::load() {
  auto text = fs::read_file(dir_ + "/current.json", 1u << 16);
  if (!text) return;
  json j = json::parse(*text, nullptr, false);
  if (!j.is_object() || !valid_run_id(str(j, "id"))) return;
  auto r = std::make_unique<UpdateRun>();
  r->id = str(j, "id");
  r->scope = str(j, "scope");
  r->package = str(j, "package");
  r->manager = str(j, "manager");
  r->by = str(j, "by");
  r->started_ms = j.value("started", std::int64_t{0});
  r->offset = j.value("offset", std::uint64_t{0});
  r->seq = j.value("seq", std::uint64_t{0});
  r->pid = j.value("pid", 0L);
  run_ = std::move(r);
  log::info("updates: following run ", run_->id, " started before the agent restarted");
}

bool Updates::still_running(const UpdateRun& r) const {
  if (r.pid > 0) return proc::alive(static_cast<pid_t>(r.pid), "eclipse-update");
  return unit_running(r.id);
}

bool Updates::unit_running(const std::string& id) const {
  auto r = proc::run({tools_.systemctl, "is-active", "--quiet", "eclipse-update-" + id + ".service"}, 10000, 4096);
  return r.started && r.exit_code == 0;
}

json Updates::start(const json& args, std::int64_t now_ms, collectors::Sink& sink, std::string& err) {
  const std::string id = str(args, "run");
  const std::string scope = str(args, "scope");
  const std::string package = str(args, "package");
  if (!valid_run_id(id)) {
    err = "bad run id";
    return {};
  }
  if (scope != "all" && scope != "security" && scope != "package") {
    err = "scope must be all, security or package";
    return {};
  }
  if (scope == "package" && !valid_package(package)) {
    err = "bad package name";
    return {};
  }
  if (run_) {
    err = "update " + run_->id + " is still running on this host";
    return {};
  }
  const std::string manager = detect_manager(root_);
  if (manager.empty()) {
    err = "no supported package manager (apt, dnf, yum, zypper, apk) was found";
    return {};
  }
  if (manager == "apk" && scope == "security") {
    err = "Alpine publishes no security metadata; choose all or one package";
    return {};
  }
  /* systemd-run only works with systemd as init; a host without it runs
     the script detached. */
  const bool systemd = fs::exists(tools_.systemd_run) && fs::exists(root_ + "/run/systemd/system");
  try {
    fs::ensure_dir(dir_, 0700);
  } catch (const std::exception& e) {
    err = std::string("cannot create the update folder: ") + e.what();
    return {};
  }
  const std::string log_path = dir_ + "/" + id + ".log";
  const std::string exit_path = dir_ + "/" + id + ".exit";
  ::unlink(log_path.c_str());
  ::unlink(exit_path.c_str());
  long pid = 0;
  if (systemd) {
    auto r = proc::run(update_argv(tools_, id, manager, scope, package, log_path, exit_path), 30000, 1u << 16);
    if (!r.started || r.exit_code != 0) {
      err = "systemd-run failed: " + collectors::printable(fs::trim(r.out.empty() ? r.error : r.out), 300);
      return {};
    }
  } else {
    std::string serr;
    pid = proc::spawn_detached(update_script_argv(manager, scope, package, exit_path), log_path, serr);
    if (pid <= 0) {
      err = "cannot start the update: " + collectors::printable(serr, 300);
      return {};
    }
  }
  auto run = std::make_unique<UpdateRun>();
  run->pid = pid;
  run->id = id;
  run->scope = scope;
  run->package = scope == "package" ? package : "";
  run->manager = manager;
  run->by = collectors::printable(str(args, "by"), 64);
  run->started_ms = now_ms;
  run_ = std::move(run);
  save_run();
  const std::string unit = systemd ? "eclipse-update-" + id : "pid " + std::to_string(pid);
  json fields = {{"run", id}, {"scope", scope}, {"manager", manager}, {"unit", unit}};
  if (scope == "package") fields["package"] = package;
  if (!run_->by.empty()) fields["by"] = run_->by;
  sink.event(update_event("update.started", 4, fields,
                          "package update started (" + scope + (scope == "package" ? " " + package : "") + ")"));
  return {{"run", id}, {"manager", manager}, {"unit", unit}};
}

void Updates::tick(std::int64_t now_ms, collectors::Sink& sink) {
  if (!run_) return;
  auto& r = *run_;
  const std::string log_path = dir_ + "/" + r.id + ".log";
  const std::string exit_path = dir_ + "/" + r.id + ".exit";
  /* The exit file is read before the log so the last output is never
     missed: it is written after the script's last line. */
  auto exit_text = fs::read_file(exit_path, 256);
  std::size_t sent = 0;
  bool moved = false;
  while (sent < kPerTick) {
    auto slice = collectors::read_slice(log_path, r.offset, kChunk);
    if (!slice.ok || slice.data.empty()) break;
    std::string text = std::move(slice.data);
    /* Whole lines only while the unit is running. */
    if (!exit_text && text.size() == kChunk) {
      const auto nl = text.rfind('\n');
      if (nl != std::string::npos) text.resize(nl + 1);
    }
    r.offset += text.size();
    sent += text.size();
    moved = true;
    collectors::Event e = update_event("update.output", 1, {{"run", r.id}, {"seq", ++r.seq}}, "");
    e.fields["text"] = output_text(text);
    e.ts = now_ms;
    sink.event(std::move(e));
    if (text.size() < kChunk) break;
  }
  if (moved) save_run();

  int rc = -1;
  std::string reboot = "unknown";
  bool done = false;
  std::string note;
  if (exit_text && parse_exit_file(*exit_text, rc, reboot)) {
    if (sent >= kPerTick) return; /* more output first */
    done = true;
  } else if (now_ms - r.started_ms > 30000 && !still_running(r)) {
    /* No exit file and no unit: killed, timed out or the host rebooted. */
    if (++r.gone >= 2) {
      done = true;
      note = "the update unit stopped without reporting a result";
    }
  } else {
    r.gone = 0;
  }
  if (!done) return;
  const bool ok = rc == 0;
  json fields = {{"run", r.id},
                 {"scope", r.scope},
                 {"manager", r.manager},
                 {"ok", ok},
                 {"exit_code", rc},
                 {"reboot_required", reboot},
                 {"duration_sec", (now_ms - r.started_ms) / 1000}};
  if (!r.package.empty()) fields["package"] = r.package;
  if (!note.empty()) fields["error"] = note;
  sink.event(update_event("update.finished", ok ? 3 : 7, fields,
                          ok ? "package update finished" : "package update failed"));
  log::info("updates: run ", r.id, " finished, exit code ", rc, ", reboot ", reboot);
  ::unlink((dir_ + "/current.json").c_str());
  ::unlink(exit_path.c_str());
  ::unlink((exit_path + ".tmp").c_str());
  /* The log stays for the admin on the host; older ones are removed. */
  run_.reset();
  std::vector<std::pair<std::int64_t, std::string>> logs;
  if (DIR* d = ::opendir(dir_.c_str())) {
    while (auto* ent = ::readdir(d)) {
      std::string n = ent->d_name;
      if (n.size() < 5 || n.substr(n.size() - 4) != ".log") continue;
      logs.emplace_back(collectors::mtime_ms(dir_ + "/" + n), n);
    }
    ::closedir(d);
  }
  std::sort(logs.begin(), logs.end());
  for (std::size_t i = 0; i + 20 < logs.size(); ++i) ::unlink((dir_ + "/" + logs[i].second).c_str());
}

json Updates::current() const {
  if (!run_) return nullptr;
  json j = {{"run", run_->id}, {"scope", run_->scope}, {"manager", run_->manager}, {"started", run_->started_ms}};
  if (!run_->package.empty()) j["package"] = run_->package;
  return j;
}

}
