/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Custom scripts collector (Phase 11). See scripts.hpp for the rules and
 * docs/SCRIPTS.md for the user side.
 *
 * Children are started with fork and execveat on the checked descriptor.
 * Everything the child needs (argv, environment, ids, groups) is built
 * before fork; between fork and exec the child makes raw system calls
 * only, because the agent is multi-threaded.
 */

#include "collectors/scripts.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/evp.h>

/* The universal glibc build uses Linux 3.10 headers, older than execveat. */
#ifndef SYS_execveat
#if defined(__x86_64__)
#define SYS_execveat 322
#elif defined(__aarch64__)
#define SYS_execveat 281
#endif
#endif

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstring>
#include <set>

#include "core/log.hpp"
#include "core/privops.hpp"

namespace eclipse::collectors::scripts {

using nlohmann::json;

namespace {

bool lower_alnum_us(char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'; }

bool ends_with(std::string_view s, std::string_view suffix) {
  return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

/* Cuts s to at most max bytes without splitting a UTF-8 sequence. */
std::string cut_utf8(std::string s, std::size_t max) {
  if (s.size() <= max) return s;
  std::size_t n = max;
  while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xC0) == 0x80) --n;
  s.resize(n);
  return s;
}

std::string errno_text(int e) { return std::strerror(e); }

std::int64_t ns_of(const timespec& t) { return static_cast<std::int64_t>(t.tv_sec) * 1000000000 + t.tv_nsec; }

/* Owner and mode rules shared by the directories and files. */
std::string check_owner_mode(const struct stat& st, uid_t owner, const std::string& what) {
  if (st.st_uid != owner && st.st_uid != 0) return what + " is not owned by root";
  if (st.st_uid != owner) return what + " is not owned by the trusted owner";
  if ((st.st_mode & 022) != 0) return what + " is writable by group or others";
  return {};
}

/* Reads at most max bytes; false when the file is larger. */
bool read_fd(int fd, std::size_t max, std::string& out) {
  out.clear();
  char buf[16384];
  for (;;) {
    const ssize_t n = ::pread(fd, buf, sizeof buf, static_cast<off_t>(out.size()));
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return true;
    if (out.size() + static_cast<std::size_t>(n) > max) return false;
    out.append(buf, static_cast<std::size_t>(n));
  }
}

bool valid_user_name(const std::string& u) {
  if (u.empty() || u.size() > 32) return false;
  if (!((u[0] >= 'a' && u[0] <= 'z') || u[0] == '_')) return false;
  for (char c : u) {
    if (!lower_alnum_us(c) && c != '-') return false;
  }
  return true;
}

bool valid_suffix(std::string_view s) {
  if (s.empty() || s.front() == '.' || s.back() == '.') return false;
  for (std::size_t i = 0; i < s.size(); ++i) {
    const char c = s[i];
    if (c == '.') {
      if (s[i + 1] == '.') return false;
      continue;
    }
    if (!lower_alnum_us(c)) return false;
  }
  return true;
}

class Fd {
 public:
  explicit Fd(int fd = -1) : fd_(fd) {}
  ~Fd() { reset(); }
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
  Fd(Fd&& o) noexcept : fd_(o.release()) {}
  Fd& operator=(Fd&& o) noexcept {
    if (this != &o) {
      reset();
      fd_ = o.release();
    }
    return *this;
  }
  int get() const { return fd_; }
  int release() {
    int f = fd_;
    fd_ = -1;
    return f;
  }
  void reset(int fd = -1) {
    if (fd_ >= 0) ::close(fd_);
    fd_ = fd;
  }

 private:
  int fd_;
};

/* Moves fd to a number of at least 10, close-on-exec, so the child's
   dup2 calls onto 0 to 4 never clobber one another. */
bool lift(Fd& f) {
  if (f.get() >= 10) return true;
  const int n = ::fcntl(f.get(), F_DUPFD_CLOEXEC, 10);
  if (n < 0) return false;
  f.reset(n);
  return true;
}

}

std::string sha256_hex(std::string_view data) {
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int n = 0;
  if (EVP_Digest(data.data(), data.size(), md, &n, EVP_sha256(), nullptr) != 1) return {};
  static const char* hex = "0123456789abcdef";
  std::string s;
  s.reserve(static_cast<std::size_t>(n) * 2);
  for (unsigned int i = 0; i < n; ++i) {
    s.push_back(hex[md[i] >> 4]);
    s.push_back(hex[md[i] & 15]);
  }
  return s;
}

bool script_file_name(std::string_view file, std::string& name) {
  const auto dot = file.find('.');
  const std::string_view base = file.substr(0, dot);
  if (base.empty() || base.size() > 32) return false;
  for (char c : base) {
    if (!lower_alnum_us(c)) return false;
  }
  if (dot != std::string_view::npos) {
    const std::string_view ext = file.substr(dot + 1);
    if (ext.empty() || ext.size() > 8 || ext == "json") return false;
    for (char c : ext) {
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) return false;
    }
  }
  name.assign(base);
  return true;
}

bool skipped_file_name(std::string_view file) {
  if (file.empty() || file.front() == '.' || file.back() == '~') return true;
  if (file.find(".dpkg-") != std::string_view::npos || file.find(".ucf-") != std::string_view::npos) return true;
  if (ends_with(file, ".swp") || ends_with(file, ".bak") || ends_with(file, ".orig") || ends_with(file, ".tmp")) {
    return true;
  }
  return ends_with(file, ".json");
}

bool reserved_name(std::string_view name) { return name == "error" || name == "refused" || name == "changed"; }

bool parse_sidecar(std::string_view text, Spec& out, std::string& err) {
  json j;
  try {
    j = json::parse(text, nullptr, true, true);
  } catch (const std::exception&) {
    err = "not valid JSON";
    return false;
  }
  if (!j.is_object()) {
    err = "must be a JSON object";
    return false;
  }
  Spec s;
  for (auto it = j.begin(); it != j.end(); ++it) {
    const std::string& k = it.key();
    const json& v = it.value();
    if (k == "enabled") {
      if (!v.is_boolean()) return err = "enabled must be true or false", false;
      s.enabled = v.get<bool>();
    } else if (k == "interval_sec" || k == "timeout_sec") {
      const bool interval = k == "interval_sec";
      const long long lo = interval ? 10 : 1, hi = interval ? 86400 : 600;
      if (!v.is_number_integer() || v.get<long long>() < lo || v.get<long long>() > hi) {
        err = k + " must be an integer between " + std::to_string(lo) + " and " + std::to_string(hi);
        return false;
      }
      (interval ? s.interval_sec : s.timeout_sec) = static_cast<int>(v.get<long long>());
    } else if (k == "user") {
      if (!v.is_string() || !valid_user_name(v.get<std::string>())) {
        err = "user must be a user name";
        return false;
      }
      s.user = v.get<std::string>();
    } else if (k == "args") {
      if (!v.is_array() || v.size() > 16) return err = "args must be a list of at most 16 strings", false;
      for (const auto& a : v) {
        if (!a.is_string() || a.get<std::string>().size() > 256 ||
            a.get<std::string>().find('\0') != std::string::npos) {
          err = "args must be strings of at most 256 bytes";
          return false;
        }
        s.args.push_back(a.get<std::string>());
      }
    } else if (k == "description") {
      if (!v.is_string() || v.get<std::string>().size() > 200) {
        err = "description must be a string of at most 200 bytes";
        return false;
      }
      s.description = v.get<std::string>();
    } else {
      err = "unknown key \"" + printable(k, 40) + "\"";
      return false;
    }
  }
  if (s.timeout_sec > s.interval_sec) {
    err = "timeout_sec must not be longer than interval_sec";
    return false;
  }
  out = std::move(s);
  return true;
}

bool parse_line(std::string_view line, const std::string& script, Line& out, std::string& err) {
  json j;
  try {
    j = json::parse(line);
  } catch (const std::exception&) {
    err = "not a JSON object";
    return false;
  }
  if (!j.is_object()) {
    err = "not a JSON object";
    return false;
  }
  const bool ev = j.contains("event");
  const bool me = j.contains("metric");
  if (ev == me) {
    err = "a line needs either \"event\" or \"metric\"";
    return false;
  }
  Line l;
  l.is_event = ev;
  const std::string prefix = "script." + script + ".";
  for (auto it = j.begin(); it != j.end(); ++it) {
    const std::string& k = it.key();
    const json& v = it.value();
    if (k == "event" || k == "metric") {
      if (!v.is_string() || !valid_suffix(v.get_ref<const std::string&>())) {
        err = k + " must be lower case a-z, 0-9, _ and inner dots";
        return false;
      }
      l.name = prefix + v.get<std::string>();
      if (l.name.size() > kMaxNameTotal) {
        err = k + " \"" + l.name.substr(0, 40) + "...\" is longer than 64 characters with the script. prefix";
        return false;
      }
    } else if (ev && k == "severity") {
      if (!v.is_number_integer() || v.get<long long>() < 0 || v.get<long long>() > 15) {
        err = "severity must be an integer from 0 to 15";
        return false;
      }
      l.severity = static_cast<int>(v.get<long long>());
    } else if (ev && k == "message") {
      if (!v.is_string()) return err = "message must be a string", false;
      l.message = cut_utf8(v.get<std::string>(), kMaxMessage);
    } else if (ev && k == "fields") {
      if (!v.is_object()) return err = "fields must be an object", false;
      if (v.size() > kMaxFields) return err = "more than 32 fields", false;
      for (auto f = v.begin(); f != v.end(); ++f) {
        const std::string& fk = f.key();
        if (fk.empty() || fk.size() > kMaxFieldKey ||
            !std::all_of(fk.begin(), fk.end(), [](char c) { return lower_alnum_us(c); })) {
          err = "field names must be 1 to 40 characters of a-z, 0-9 and _";
          return false;
        }
        const json& fv = f.value();
        if (fv.is_string()) {
          l.fields[fk] = cut_utf8(fv.get<std::string>(), kMaxFieldString);
        } else if (fv.is_boolean() || fv.is_number_integer() || fv.is_number_unsigned()) {
          l.fields[fk] = fv;
        } else if (fv.is_number_float() && std::isfinite(fv.get<double>())) {
          l.fields[fk] = fv;
        } else {
          err = "field \"" + fk + "\" must be a string, number or true/false";
          return false;
        }
      }
    } else if (me && k == "value") {
      if (!v.is_number() || !std::isfinite(v.get<double>())) return err = "value must be a number", false;
      l.value = v.get<double>();
    } else {
      err = "unknown key \"" + printable(k, 40) + "\"";
      return false;
    }
  }
  if (me && !j.contains("value")) {
    err = "a metric needs a value";
    return false;
  }
  l.fields["script"] = script;
  out = std::move(l);
  return true;
}

bool RunOutput::feed(std::string_view chunk, Sink& sink) {
  if (over_) return false;
  bytes_ += chunk.size();
  if (bytes_ > kMaxOutputBytes) {
    chunk = chunk.substr(0, chunk.size() - (bytes_ - kMaxOutputBytes));
    bytes_ = kMaxOutputBytes;
    over_ = true;
  }
  std::size_t pos = 0;
  while (pos < chunk.size()) {
    const auto nl = chunk.find('\n', pos);
    if (nl == std::string_view::npos) {
      if (!discarding_) {
        pending_.append(chunk.substr(pos));
        if (pending_.size() > kMaxLineBytes) {
          ++lines_;
          error(sink, "invalid_line", "line " + std::to_string(lines_) + " is longer than 16384 bytes",
                {{"line", lines_}});
          pending_.clear();
          discarding_ = true;
        }
      }
      break;
    }
    if (discarding_) {
      discarding_ = false;
    } else {
      pending_.append(chunk.substr(pos, nl - pos));
      if (pending_.size() > kMaxLineBytes) {
        ++lines_;
        error(sink, "invalid_line", "line " + std::to_string(lines_) + " is longer than 16384 bytes",
              {{"line", lines_}});
      } else {
        handle_line(pending_, sink);
      }
      pending_.clear();
    }
    pos = nl + 1;
    if (lines_ > kMaxLines) {
      over_ = true;
      break;
    }
  }
  return !over_;
}

void RunOutput::handle_line(std::string_view line, Sink& sink) {
  if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
  if (line.find_first_not_of(" \t") == std::string_view::npos) return;
  ++lines_;
  if (lines_ > kMaxLines) return;
  Line l;
  std::string err;
  if (!parse_line(line, script_, l, err)) {
    error(sink, "invalid_line", "line " + std::to_string(lines_) + ": " + err,
          {{"line", lines_}, {"text", printable(line, 200)}});
    return;
  }
  const std::int64_t now = wall_now_ms();
  if (l.is_event) {
    if (events_ >= kMaxEventsPerRun) {
      if (!events_full_reported_) {
        events_full_reported_ = true;
        error(sink, "too_many_events", "more than 100 events in one run; the rest were dropped");
      }
      return;
    }
    ++events_;
    Event e;
    e.ts = now;
    e.category = "script";
    e.type = l.name;
    e.severity = l.severity;
    e.fields = std::move(l.fields);
    e.raw = std::move(l.message);
    sink.event(std::move(e));
  } else {
    if (metrics_ >= kMaxMetricsPerRun) {
      if (!metrics_full_reported_) {
        metrics_full_reported_ = true;
        error(sink, "too_many_metrics", "more than 100 metrics in one run; the rest were dropped");
      }
      return;
    }
    ++metrics_;
    sink.sample(now, l.name, l.value);
  }
}

void RunOutput::finish(Sink& sink) {
  if (!over_ && !discarding_ && !pending_.empty()) handle_line(pending_, sink);
  pending_.clear();
  if (suppressed_ > 0) {
    Event e;
    e.ts = wall_now_ms();
    e.category = "script";
    e.type = "script.error";
    e.severity = 4;
    e.fields = {{"script", script_},
                {"reason", "more_errors"},
                {"detail", std::to_string(suppressed_) + " more errors in this run were not reported"},
                {"count", suppressed_}};
    if (!sha256_.empty()) e.fields["sha256"] = sha256_;
    sink.event(std::move(e));
    suppressed_ = 0;
  }
}

void RunOutput::error(Sink& sink, const std::string& reason, const std::string& detail, json extra) {
  last_error_ = reason + ": " + printable(detail, 300);
  if (errors_ >= kMaxErrorsPerRun) {
    ++suppressed_;
    return;
  }
  ++errors_;
  Event e;
  e.ts = wall_now_ms();
  e.category = "script";
  e.type = "script.error";
  e.severity = 4;
  e.fields = {{"script", script_}, {"reason", reason}, {"detail", cut_utf8(detail, 1024)}};
  if (!sha256_.empty()) e.fields["sha256"] = sha256_;
  if (extra.is_object()) {
    for (auto it = extra.begin(); it != extra.end(); ++it) e.fields[it.key()] = it.value();
  }
  sink.event(std::move(e));
}

/* One running child. */
struct ScriptsCollector::Run {
  std::string name;
  pid_t pid = -1;
  std::uint64_t remote = 0; /* the broker's handle in the collect process (D314) */
  Fd out;
  Fd err;
  std::int64_t started_mono = 0;
  std::int64_t started_wall = 0;
  std::int64_t deadline = 0;
  RunOutput output;
  std::string stderr_tail;
  bool killed = false;
  std::string kill_reason;
  bool out_eof = false;
  bool exited = false;
  int status = 0;

  Run(std::string n, std::string sha) : name(n), output(std::move(n), std::move(sha)) {}
};

ScriptsCollector::ScriptsCollector(const ScriptsOptions& opt, StateStore* state, Policy policy)
    : opt_(opt), state_(state), policy_(policy) {}

void ScriptsCollector::kill_run(Run& r) {
  if (r.remote != 0) {
    if (privops::Broker* b = privops::broker()) b->run_kill(r.remote);
    return;
  }
  ::kill(-r.pid, SIGKILL);
  ::kill(r.pid, SIGKILL);
}

ScriptsCollector::~ScriptsCollector() {
  for (auto& r : runs_) {
    if (r->remote != 0 && !r->exited) kill_run(*r);
    if (r->pid > 0 && !r->exited) {
      ::kill(-r->pid, SIGKILL);
      ::kill(r->pid, SIGKILL);
      int st = 0;
      while (::waitpid(r->pid, &st, 0) < 0 && errno == EINTR) {
      }
    }
  }
}

std::int64_t ScriptsCollector::interval_ms() const {
  if (!runs_.empty()) return 100;
  std::int64_t wait = 1000;
  const std::int64_t now = mono_now_ms();
  for (const auto& [n, s] : scripts_) {
    if (s.status == "ok" && s.next_run > 0) wait = std::min(wait, std::max<std::int64_t>(s.next_run - now, 20));
  }
  return wait;
}

void ScriptsCollector::tick(std::int64_t wall_ms, Sink& sink) {
  (void)wall_ms;
  if (!hashes_loaded_) {
    hashes_loaded_ = true;
    if (state_) {
      json h = state_->get("scripts.hashes");
      if (h.is_object()) hashes_ = std::move(h);
    }
  }
  std::int64_t mono = mono_now_ms();
  if (!runs_.empty()) poll_runs(sink, mono);
  mono = mono_now_ms();
  if (mono >= next_scan_) {
    if (privops::Broker* b = privops::broker()) {
      /* The collect process: scripts.d is root-only; the broker checks it
         and says what it found (D314). */
      json snap;
      std::string err;
      if (b->script_list(snap, err)) {
        apply_snapshot(snap, mono);
      } else {
        log::debug("scripts: the broker's list: ", err);
      }
    } else {
      scan(sink, mono);
    }
    next_scan_ = mono + policy_.scan_interval_ms;
  }
  start_due(sink, mono_now_ms());
  if (dirty_) publish(sink);
}

void ScriptsCollector::refuse(Script& s, const std::string& reason) {
  s.status = "refused";
  s.reason = reason;
}

void ScriptsCollector::note_change(Sink& sink, Script& s, const std::string& action, const std::string& previous) {
  Event e;
  e.ts = wall_now_ms();
  e.category = "script";
  e.type = "script.changed";
  e.severity = 4;
  e.fields = {{"script", s.name}, {"file", s.file}, {"action", action}};
  if (!s.sha256.empty()) e.fields["sha256"] = s.sha256;
  if (!previous.empty()) e.fields["previous_sha256"] = previous;
  if (!s.config_sha256.empty()) e.fields["config_sha256"] = s.config_sha256;
  if (action != "removed") e.fields["user"] = s.spec.user;
  sink.event(std::move(e));
}

void ScriptsCollector::scan(Sink& sink, std::int64_t mono) {
  const std::string& dir = opt_.dir;
  std::string problem;

  /* The directory and, in production, every directory above it. */
  struct stat st {};
  if (::lstat(dir.c_str(), &st) != 0) {
    if (errno == ENOENT) {
      if (dir_present_ || !scripts_.empty()) dirty_ = notify_ = true;
      dir_present_ = false;
      dir_problem_.clear();
      reported_dir_problem_.clear();
      for (auto& [n, s] : scripts_) {
        if (hashes_.contains(n)) note_change(sink, s, "removed", hashes_[n].value("sha256", ""));
        hashes_.erase(n);
      }
      if (!scripts_.empty() && state_) state_->set("scripts.hashes", hashes_);
      scripts_.clear();
      return;
    }
    problem = dir + ": " + errno_text(errno);
  }
  if (!dir_present_) dirty_ = notify_ = true;
  dir_present_ = true;
  if (problem.empty()) {
    std::vector<std::string> chain;
    if (policy_.check_ancestors) {
      for (std::size_t p = dir.find('/', 1); p != std::string::npos; p = dir.find('/', p + 1)) {
        chain.push_back(dir.substr(0, p));
      }
      chain.insert(chain.begin(), "/");
    }
    chain.push_back(dir);
    for (const auto& d : chain) {
      struct stat ds {};
      if (::lstat(d.c_str(), &ds) != 0) {
        problem = d + ": " + errno_text(errno);
        break;
      }
      if (S_ISLNK(ds.st_mode)) {
        problem = d + " is a symbolic link";
        break;
      }
      if (!S_ISDIR(ds.st_mode)) {
        problem = d + " is not a directory";
        break;
      }
      const uid_t owner = d == dir ? policy_.owner : 0;
      if (ds.st_uid != owner) {
        problem = d + " is not owned by root";
        break;
      }
      if ((ds.st_mode & 022) != 0) {
        problem = d + " is writable by group or others";
        break;
      }
    }
  }
  Fd dfd;
  if (problem.empty()) {
    dfd.reset(::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct stat fs {};
    if (dfd.get() < 0) {
      problem = dir + ": " + errno_text(errno);
    } else if (::fstat(dfd.get(), &fs) != 0 || fs.st_dev != st.st_dev || fs.st_ino != st.st_ino) {
      problem = dir + " changed while it was checked";
    }
  }

  if (problem != dir_problem_) dirty_ = notify_ = true;
  dir_problem_ = problem;
  if (!problem.empty()) {
    if (problem != reported_dir_problem_) {
      reported_dir_problem_ = problem;
      Event e;
      e.ts = wall_now_ms();
      e.category = "script";
      e.type = "script.refused";
      e.severity = 6;
      e.fields = {{"script", ""}, {"path", dir}, {"reason", "unsafe directory: " + problem}};
      sink.event(std::move(e));
      log::warn("scripts: not running anything: ", problem);
    }
    for (auto& [n, s] : scripts_) {
      if (s.status == "ok" || s.status == "disabled") {
        s.status = "refused";
        s.reason = "unsafe directory";
        s.next_run = 0;
      }
    }
    return;
  }
  reported_dir_problem_.clear();

  /* List the directory. */
  std::vector<std::string> files;
  {
    const int dup = ::fcntl(dfd.get(), F_DUPFD_CLOEXEC, 0);
    DIR* d = dup >= 0 ? ::fdopendir(dup) : nullptr;
    if (!d) {
      if (dup >= 0) ::close(dup);
      return;
    }
    while (dirent* de = ::readdir(d)) {
      std::string f = de->d_name;
      if (f == "." || f == "..") continue;
      if (files.size() >= 4 * kMaxScripts) break;
      files.push_back(std::move(f));
    }
    ::closedir(d);
  }
  std::sort(files.begin(), files.end());

  std::map<std::string, std::vector<std::string>> by_name;
  std::vector<std::string> ignored;
  for (const auto& f : files) {
    if (skipped_file_name(f)) continue;
    std::string n;
    if (script_file_name(f, n)) by_name[n].push_back(f);
    else ignored.push_back(f);
  }

  std::map<std::string, Script> next;
  std::size_t count = 0;
  for (const auto& [n, list] : by_name) {
    Script s;
    auto old = scripts_.find(n);
    if (old != scripts_.end()) s = old->second;
    s.name = n;
    s.file = list.front();
    s.status = "ok";
    s.reason.clear();
    if (++count > kMaxScripts) {
      refuse(s, "more than 64 scripts in the directory");
    } else if (list.size() > 1) {
      std::string all;
      for (const auto& f : list) all += (all.empty() ? "" : ", ") + f;
      refuse(s, "several files share the name " + n + ": " + all);
    } else if (reserved_name(n)) {
      refuse(s, "the name " + n + " is reserved");
    }

    /* The script file. */
    Fd sfd;
    struct stat ss {};
    if (s.status == "ok") {
      sfd.reset(::openat(dfd.get(), s.file.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
      if (sfd.get() < 0) {
        refuse(s, errno == ELOOP ? s.file + " is a symbolic link" : s.file + ": " + errno_text(errno));
      } else if (::fstat(sfd.get(), &ss) != 0 || !S_ISREG(ss.st_mode)) {
        refuse(s, s.file + " is not a regular file");
      } else if (auto why = check_owner_mode(ss, policy_.owner, s.file); !why.empty()) {
        refuse(s, why);
      } else if ((ss.st_mode & 06000) != 0) {
        refuse(s, s.file + " has the setuid or setgid bit");
      } else if (static_cast<std::size_t>(ss.st_size) > kMaxScriptBytes) {
        refuse(s, s.file + " is larger than 1 MiB");
      }
    }
    if (s.status == "ok") {
      FileId id{ss.st_dev, ss.st_ino, ss.st_size, ns_of(ss.st_mtim), ns_of(ss.st_ctim)};
      if (!(id == s.script_id) || s.sha256.empty()) {
        std::string body;
        if (!read_fd(sfd.get(), kMaxScriptBytes, body)) {
          refuse(s, s.file + " could not be read");
        } else {
          s.sha256 = sha256_hex(body);
          s.script_id = id;
        }
      }
    }

    /* The sidecar. */
    Spec spec;
    if (s.status == "ok") {
      const std::string side = n + ".json";
      Fd cfd(::openat(dfd.get(), side.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
      struct stat cs {};
      std::string text, err;
      if (cfd.get() < 0) {
        refuse(s, errno == ENOENT ? side + " is missing (an empty {} is enough)"
                                  : errno == ELOOP ? side + " is a symbolic link" : side + ": " + errno_text(errno));
      } else if (::fstat(cfd.get(), &cs) != 0 || !S_ISREG(cs.st_mode)) {
        refuse(s, side + " is not a regular file");
      } else if (auto why = check_owner_mode(cs, policy_.owner, side); !why.empty()) {
        refuse(s, why);
      } else if (!read_fd(cfd.get(), kMaxSidecarBytes, text)) {
        refuse(s, side + " is larger than 64 KiB or unreadable");
      } else if (!parse_sidecar(text, spec, err)) {
        s.config_sha256 = sha256_hex(text);
        refuse(s, side + ": " + err);
      } else {
        s.config_sha256 = sha256_hex(text);
        s.spec = spec;
      }
    }

    /* The user it runs as. A disabled script never runs, so its user is not
       looked up: it shows as disabled, not refused. */
    if (s.status == "ok" && s.spec.enabled) {
      std::vector<char> buf(16384);
      passwd pw {};
      passwd* res = nullptr;
      const int rc = ::getpwnam_r(s.spec.user.c_str(), &pw, buf.data(), buf.size(), &res);
      if (rc != 0 || !res) {
        refuse(s, "user " + s.spec.user + " does not exist" +
                      (s.spec.user == kDefaultUser ? " (it is created when the agent package is installed)" : ""));
      } else if (res->pw_uid == 0 && s.spec.user != "root") {
        refuse(s, "user " + s.spec.user + " has uid 0; write \"user\": \"root\" to run as root");
      } else {
        s.uid = res->pw_uid;
        s.gid = res->pw_gid;
        int ng = 64;
        std::vector<gid_t> groups(static_cast<std::size_t>(ng));
        if (::getgrouplist(res->pw_name, res->pw_gid, groups.data(), &ng) < 0) {
          groups.resize(static_cast<std::size_t>(std::min(ng, 1024)));
          ng = static_cast<int>(groups.size());
          if (::getgrouplist(res->pw_name, res->pw_gid, groups.data(), &ng) < 0) ng = 0;
        }
        groups.resize(static_cast<std::size_t>(std::max(ng, 0)));
        if (groups.empty()) groups.push_back(res->pw_gid);
        s.groups = std::move(groups);
        /* The run-as user must be able to read and execute the file. */
        const mode_t m = ss.st_mode;
        bool ok;
        if (s.uid == 0) {
          ok = (m & 0500) == 0500;
        } else if (s.uid == ss.st_uid) {
          ok = (m & 0500) == 0500;
        } else if (std::find(s.groups.begin(), s.groups.end(), ss.st_gid) != s.groups.end()) {
          ok = (m & 0050) == 0050;
        } else {
          ok = (m & 0005) == 0005;
        }
        if (!ok) {
          refuse(s, s.file + " is not readable and executable by " + s.spec.user + " (chmod 0755)");
        }
      }
    }
    if (s.status == "ok" && !s.spec.enabled) {
      s.status = "disabled";
      s.reason = "enabled is false in " + n + ".json";
    }

    /* Changes, against the hashes kept across restarts. */
    if (!s.sha256.empty() && s.status != "refused") {
      const json& h = hashes_.contains(n) ? hashes_[n] : json();
      const std::string prev = h.is_object() ? h.value("sha256", "") : "";
      const std::string prev_cfg = h.is_object() ? h.value("config", "") : "";
      if (prev.empty()) {
        note_change(sink, s, "added", "");
      } else if (prev != s.sha256 || prev_cfg != s.config_sha256) {
        note_change(sink, s, "modified", prev);
      }
      if (prev != s.sha256 || prev_cfg != s.config_sha256) {
        hashes_[n] = {{"sha256", s.sha256}, {"config", s.config_sha256}};
        if (state_) state_->set("scripts.hashes", hashes_);
      }
    }

    /* Status changes and scheduling. */
    const bool was = old != scripts_.end();
    if (!was || old->second.status != s.status || old->second.reason != s.reason) dirty_ = notify_ = true;
    if (s.status == "refused") {
      s.next_run = 0;
      if (s.reported_reason != s.reason) {
        s.reported_reason = s.reason;
        Event e;
        e.ts = wall_now_ms();
        e.category = "script";
        e.type = "script.refused";
        e.severity = 6;
        e.fields = {{"script", n}, {"file", s.file}, {"reason", s.reason}};
        sink.event(std::move(e));
      }
    } else {
      s.reported_reason.clear();
      if (s.status != "ok") {
        s.next_run = 0;
      } else if (s.next_run == 0) {
        const auto stagger = static_cast<std::int64_t>((count - 1) % 30) * 1000;
        s.next_run = mono + (was || policy_.first_delay_ms == 0 ? policy_.first_delay_ms : policy_.first_delay_ms + stagger);
      } else if (was && old->second.spec.interval_sec != s.spec.interval_sec) {
        s.next_run = std::min(s.next_run, mono + static_cast<std::int64_t>(s.spec.interval_sec) * 1000);
      }
    }
    next[n] = std::move(s);
  }
  for (const auto& f : ignored) {
    Script s;
    s.name = f;
    s.file = f;
    s.status = "ignored";
    s.reason = "file name must be NAME or NAME.EXT with NAME of a-z, 0-9 and _ (at most 32)";
    if (!scripts_.count("~" + f)) dirty_ = notify_ = true;
    next["~" + f] = std::move(s);
  }

  /* Removed scripts. */
  for (auto& [n, s] : scripts_) {
    if (next.count(n)) continue;
    dirty_ = notify_ = true;
    if (s.status == "ignored") continue;
    if (hashes_.contains(n)) {
      note_change(sink, s, "removed", hashes_[n].value("sha256", ""));
      hashes_.erase(n);
      if (state_) state_->set("scripts.hashes", hashes_);
    }
  }
  /* A script that is running keeps its record until the run ends. */
  for (const auto& r : runs_) {
    if (!next.count(r->name) && scripts_.count(r->name)) {
      Script s = scripts_[r->name];
      s.status = "refused";
      s.reason = "removed";
      s.next_run = 0;
      next[r->name] = std::move(s);
    }
  }
  scripts_ = std::move(next);
}

json ScriptsCollector::snapshot(Sink& sink) {
  const std::int64_t mono = mono_now_ms();
  if (!hashes_loaded_) {
    hashes_loaded_ = true;
    if (state_) {
      json h = state_->get("scripts.hashes");
      if (h.is_object()) hashes_ = std::move(h);
    }
  }
  if (mono >= next_scan_) {
    scan(sink, mono);
    next_scan_ = mono + policy_.scan_interval_ms;
  }
  json list = json::array();
  for (const auto& [key, sc] : scripts_) {
    list.push_back({{"key", key},
                    {"name", sc.name},
                    {"file", sc.file},
                    {"status", sc.status},
                    {"reason", sc.reason},
                    {"sha256", sc.sha256},
                    {"config_sha256", sc.config_sha256},
                    {"enabled", sc.spec.enabled},
                    {"interval_sec", sc.spec.interval_sec},
                    {"timeout_sec", sc.spec.timeout_sec},
                    {"user", sc.spec.user},
                    {"description", sc.spec.description}});
  }
  json out = {{"present", dir_present_}, {"scripts", std::move(list)}};
  if (!dir_problem_.empty()) out["problem"] = dir_problem_;
  return out;
}

bool ScriptsCollector::spawn(const std::string& name, Sink& sink, pid_t& pid, int& out_fd, int& err_fd,
                             std::string& err) {
  auto it = scripts_.find(name);
  if (it == scripts_.end() || it->second.status != "ok") {
    err = "no script " + name + " is ready to run";
    return false;
  }
  std::string reason, detail;
  if (!launch(it->second, sink, pid, out_fd, err_fd, reason, detail)) {
    err = detail.empty() ? reason : detail;
    return false;
  }
  return true;
}

void ScriptsCollector::apply_snapshot(const json& snap, std::int64_t mono) {
  if (!snap.is_object()) return;
  const bool present = snap.value("present", false);
  const std::string problem = snap.value("problem", std::string());
  if (present != dir_present_ || problem != dir_problem_) dirty_ = notify_ = true;
  dir_present_ = present;
  dir_problem_ = problem;
  std::map<std::string, Script> next;
  std::size_t count = 0;
  const json empty = json::array();
  const json& list = snap.contains("scripts") && snap.at("scripts").is_array() ? snap.at("scripts") : empty;
  for (const auto& e : list) {
    if (!e.is_object() || next.size() >= 4 * kMaxScripts) continue;
    const std::string key = e.value("key", std::string());
    if (key.empty()) continue;
    Script s;
    auto old = scripts_.find(key);
    const bool was = old != scripts_.end();
    if (was) s = old->second;
    s.name = e.value("name", key);
    s.file = e.value("file", std::string());
    s.status = e.value("status", std::string("refused"));
    s.reason = e.value("reason", std::string());
    s.sha256 = e.value("sha256", std::string());
    s.config_sha256 = e.value("config_sha256", std::string());
    s.spec.enabled = e.value("enabled", true);
    s.spec.interval_sec = std::max(1, e.value("interval_sec", 300));
    s.spec.timeout_sec = std::max(1, e.value("timeout_sec", 30));
    s.spec.user = e.value("user", std::string(kDefaultUser));
    s.spec.description = e.value("description", std::string());
    if (s.status != "ignored") ++count;
    if (!was || old->second.status != s.status || old->second.reason != s.reason) dirty_ = notify_ = true;
    if (s.status != "ok") {
      s.next_run = 0;
    } else if (s.next_run == 0) {
      const auto stagger = static_cast<std::int64_t>((count - 1) % 30) * 1000;
      s.next_run = mono + (was || policy_.first_delay_ms == 0 ? policy_.first_delay_ms : policy_.first_delay_ms + stagger);
    } else if (was && old->second.spec.interval_sec != s.spec.interval_sec) {
      s.next_run = std::min(s.next_run, mono + static_cast<std::int64_t>(s.spec.interval_sec) * 1000);
    }
    next[key] = std::move(s);
  }
  for (const auto& [n, sc] : scripts_) {
    if (!next.count(n)) dirty_ = notify_ = true;
  }
  /* A script that is running keeps its record until the run ends. */
  for (const auto& r : runs_) {
    if (!next.count(r->name) && scripts_.count(r->name)) {
      Script sc = scripts_[r->name];
      sc.status = "refused";
      sc.reason = "removed";
      sc.next_run = 0;
      next[r->name] = std::move(sc);
    }
  }
  scripts_ = std::move(next);
}

void ScriptsCollector::start_due(Sink& sink, std::int64_t mono) {
  std::vector<Script*> due;
  for (auto& [n, s] : scripts_) {
    if (s.status == "ok" && !s.running && s.next_run > 0 && s.next_run <= mono) due.push_back(&s);
  }
  std::sort(due.begin(), due.end(), [](const Script* a, const Script* b) { return a->next_run < b->next_run; });
  for (Script* s : due) {
    if (runs_.size() >= static_cast<std::size_t>(opt_.max_parallel)) break;
    s->next_run = mono + static_cast<std::int64_t>(s->spec.interval_sec) * 1000;
    start(*s, sink);
    dirty_ = true;
  }
}

bool ScriptsCollector::start(Script& s, Sink& sink) {
  const std::int64_t started_mono = mono_now_ms();
  const std::int64_t started_wall = wall_now_ms();
  auto fail = [&](const std::string& reason, const std::string& detail) {
    Run failed(s.name, s.sha256);
    failed.output.error(sink, reason, detail);
    s.last_run = started_wall;
    s.duration_ms = 0;
    s.exit_code = -1;
    s.result = reason;
    s.events = s.metrics = 0;
    s.errors = failed.output.errors();
    s.last_error = failed.output.last_error();
    dirty_ = true;
    return false;
  };
  pid_t pid = -1;
  std::uint64_t remote = 0;
  int out_fd = -1, err_fd = -1;
  if (privops::Broker* b = privops::broker()) {
    /* The collect process: the broker checks the file again and starts
       the script as its user (D314); the output is read here. */
    privops::RunHandle h;
    std::string err;
    if (!b->script_run(s.name, h, err)) {
      next_scan_ = 0;
      return fail("exec_failed", err);
    }
    remote = h.id;
    out_fd = h.fd;
    err_fd = h.err_fd;
  } else {
    std::string reason, detail;
    if (!launch(s, sink, pid, out_fd, err_fd, reason, detail)) return fail(reason, detail);
  }
  auto run = std::make_unique<Run>(s.name, s.sha256);
  run->started_mono = started_mono;
  run->started_wall = started_wall;
  run->pid = pid;
  run->remote = remote;
  run->out.reset(out_fd);
  run->err.reset(err_fd);
  if (run->out.get() >= 0) ::fcntl(run->out.get(), F_SETFL, O_NONBLOCK);
  if (run->err.get() >= 0) ::fcntl(run->err.get(), F_SETFL, O_NONBLOCK);
  run->deadline = run->started_mono + static_cast<std::int64_t>(s.spec.timeout_sec) * 1000;
  s.running = true;
  runs_.push_back(std::move(run));
  return true;
}

bool ScriptsCollector::launch(Script& s, Sink& sink, pid_t& pid_out, int& out_fd, int& err_fd, std::string& reason,
                              std::string& detail) {
  auto fail = [&](const std::string& r, const std::string& d) {
    reason = r;
    detail = d;
    return false;
  };

  /* Re-open and re-check the file just before it runs. */
  Fd dfd(::open(opt_.dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (dfd.get() < 0) return fail("exec_failed", opt_.dir + ": " + errno_text(errno));
  Fd sfd(::openat(dfd.get(), s.file.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
  struct stat ss {};
  if (sfd.get() < 0 || ::fstat(sfd.get(), &ss) != 0 || !S_ISREG(ss.st_mode) ||
      !check_owner_mode(ss, policy_.owner, s.file).empty() || (ss.st_mode & 06000) != 0 ||
      static_cast<std::size_t>(ss.st_size) > kMaxScriptBytes) {
    next_scan_ = 0;
    return fail("exec_failed", s.file + " changed since the last check; it is checked again");
  }
  FileId id{ss.st_dev, ss.st_ino, ss.st_size, ns_of(ss.st_mtim), ns_of(ss.st_ctim)};
  if (!(id == s.script_id)) {
    std::string body;
    if (!read_fd(sfd.get(), kMaxScriptBytes, body)) return fail("exec_failed", s.file + " could not be read");
    const std::string sum = sha256_hex(body);
    if (sum != s.sha256) {
      const std::string prev = s.sha256;
      s.sha256 = sum;
      note_change(sink, s, "modified", prev);
      hashes_[s.name] = {{"sha256", s.sha256}, {"config", s.config_sha256}};
      if (state_) state_->set("scripts.hashes", hashes_);
    }
    s.script_id = id;
  }

  /* Everything the child needs, built before fork. */
  std::vector<std::string> argv_s;
  argv_s.push_back(s.file);
  for (const auto& a : s.spec.args) argv_s.push_back(a);
  std::vector<std::string> env_s = {
      "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
      "LC_ALL=C",
      "LANG=C",
      "TERM=dumb",
      "HOME=/",
      "USER=" + s.spec.user,
      "LOGNAME=" + s.spec.user,
      "ECLIPSE_SCRIPT=" + s.name,
      "ECLIPSE_SCRIPT_FILE=" + opt_.dir + "/" + s.file,
      "ECLIPSE_SCRIPT_TIMEOUT=" + std::to_string(s.spec.timeout_sec),
      "PYTHONDONTWRITEBYTECODE=1",
  };
  std::vector<char*> argv, envp;
  for (auto& a : argv_s) argv.push_back(a.data());
  argv.push_back(nullptr);
  for (auto& e : env_s) envp.push_back(e.data());
  envp.push_back(nullptr);
  const bool switch_user = ::geteuid() == 0 && s.uid != 0;
  if (::geteuid() != 0 && s.uid != ::geteuid()) {
    return fail("exec_failed", "the agent is not running as root and cannot switch to " + s.spec.user);
  }
  const uid_t uid = s.uid;
  const gid_t gid = s.gid;
  const std::vector<gid_t> groups = s.groups;

  int p_out[2], p_err[2], p_exec[2];
  if (::pipe2(p_out, O_CLOEXEC) != 0) return fail("exec_failed", "pipe: " + errno_text(errno));
  Fd out_r(p_out[0]), out_w(p_out[1]);
  if (::pipe2(p_err, O_CLOEXEC) != 0) return fail("exec_failed", "pipe: " + errno_text(errno));
  Fd err_r(p_err[0]), err_w(p_err[1]);
  if (::pipe2(p_exec, O_CLOEXEC) != 0) return fail("exec_failed", "pipe: " + errno_text(errno));
  Fd exec_r(p_exec[0]), exec_w(p_exec[1]);
  Fd null_in(::open("/dev/null", O_RDONLY | O_CLOEXEC));
  if (null_in.get() < 0) return fail("exec_failed", "/dev/null: " + errno_text(errno));
  if (!lift(out_w) || !lift(err_w) || !lift(exec_w) || !lift(null_in) || !lift(sfd)) {
    return fail("exec_failed", "fcntl: " + errno_text(errno));
  }
  rlimit nofile {};
  int max_fd = 1024;
  if (::getrlimit(RLIMIT_NOFILE, &nofile) == 0 && nofile.rlim_cur != RLIM_INFINITY) {
    max_fd = static_cast<int>(std::min<rlim_t>(nofile.rlim_cur, 65536));
  }
  const pid_t parent = ::getpid();
  const int fd_out = out_w.get(), fd_err = err_w.get(), fd_exec = exec_w.get(), fd_in = null_in.get(),
            fd_script = sfd.get();

  const pid_t pid = ::fork();
  if (pid < 0) return fail("exec_failed", "fork: " + errno_text(errno));
  if (pid == 0) {
    /* Child: raw system calls only from here to exec. */
    int stage = 0;
    auto die = [&](int st) {
      const int e = errno;
      const int msg[2] = {st, e};
      (void)!::write(4, msg, sizeof msg);
      ::_exit(127);
    };
    sigset_t all;
    sigemptyset(&all);
    ::sigprocmask(SIG_SETMASK, &all, nullptr);
    struct sigaction dfl {};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    ::sigaction(SIGPIPE, &dfl, nullptr);
    ::setpgid(0, 0);
    ::prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (::getppid() != parent) ::_exit(127);
    if (::dup2(fd_in, 0) < 0 || ::dup2(fd_out, 1) < 0 || ::dup2(fd_err, 2) < 0 || ::dup2(fd_script, 3) < 0 ||
        ::dup2(fd_exec, 4) < 0) {
      ::_exit(127);
    }
    ::fcntl(4, F_SETFD, FD_CLOEXEC);
#ifdef SYS_close_range
    if (::syscall(SYS_close_range, 5U, ~0U, 0U) != 0) {
      for (int fd = 5; fd < max_fd; ++fd) ::close(fd);
    }
#else
    for (int fd = 5; fd < max_fd; ++fd) ::close(fd);
#endif
    ++stage;
    if (::chdir("/") != 0) die(stage);
    ::umask(077);
    rlimit core {0, 0};
    ::setrlimit(RLIMIT_CORE, &core);
    ++stage;
    if (switch_user) {
      if (::syscall(SYS_setgroups, groups.size(), groups.data()) != 0) die(stage);
      ++stage;
      if (::syscall(SYS_setresgid, gid, gid, gid) != 0) die(stage);
      ++stage;
      if (::syscall(SYS_setresuid, uid, uid, uid) != 0) die(stage);
    }
    /* No set-user-ID program or file capability lifts a script again: the
       unit no longer sets NoNewPrivileges for the whole agent (PLAN 14.23
       D287), so each child sets it for itself. */
    (void)::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    stage = 6;
    ::syscall(SYS_execveat, 3, "", argv.data(), envp.data(), AT_EMPTY_PATH);
    /* Kernels before 3.19 (CentOS 7) have no execveat: run the same checked
       descriptor through /proc, as fexecve does. */
    if (errno == ENOSYS) ::execve("/proc/self/fd/3", argv.data(), envp.data());
    die(stage);
  }

  /* Parent. */
  out_w.reset();
  err_w.reset();
  exec_w.reset();
  int msg[2] = {0, 0};
  ssize_t n;
  do {
    n = ::read(exec_r.get(), msg, sizeof msg);
  } while (n < 0 && errno == EINTR);
  if (n > 0) {
    int st = 0;
    while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {
    }
    static const char* stages[] = {"start", "chdir", "setgroups", "setresgid", "setresuid", "", "exec"};
    const char* what = msg[0] >= 0 && msg[0] <= 6 ? stages[msg[0]] : "start";
    return fail("exec_failed", std::string(what) + ": " + errno_text(msg[1]) +
                                   (msg[0] == 6 && msg[1] == ENOENT ? " (is the interpreter in the #! line installed?)" : ""));
  }
  pid_out = pid;
  out_fd = out_r.release();
  err_fd = err_r.release();
  return true;
}

void ScriptsCollector::poll_runs(Sink& sink, std::int64_t mono) {
  char buf[16384];
  for (std::size_t i = 0; i < runs_.size();) {
    Run& r = *runs_[i];
    /* stdout */
    while (!r.out_eof && r.out.get() >= 0) {
      const ssize_t n = ::read(r.out.get(), buf, sizeof buf);
      if (n > 0) {
        if (!r.killed && !r.output.feed(std::string_view(buf, static_cast<std::size_t>(n)), sink)) {
          r.killed = true;
          r.kill_reason = "too_much_output";
          kill_run(r);
        }
        continue;
      }
      if (n == 0) r.out_eof = true;
      else if (errno == EINTR) continue;
      else if (errno != EAGAIN) r.out_eof = true;
      break;
    }
    /* stderr, only the tail is kept */
    while (r.err.get() >= 0) {
      const ssize_t n = ::read(r.err.get(), buf, sizeof buf);
      if (n > 0) {
        r.stderr_tail.append(buf, static_cast<std::size_t>(n));
        if (r.stderr_tail.size() > 2 * kStderrTail) r.stderr_tail.erase(0, r.stderr_tail.size() - kStderrTail);
        continue;
      }
      if (n == 0 || (errno != EINTR && errno != EAGAIN)) r.err.reset();
      if (n < 0 && errno == EINTR) continue;
      break;
    }
    if (!r.exited) {
      if (r.remote != 0) {
        bool done = false;
        int st = 0;
        privops::Broker* b = privops::broker();
        if (!b || !b->run_wait(r.remote, done, st)) {
          done = true;
          st = SIGKILL; /* the broker lost it: counted as killed */
        }
        if (done) {
          r.exited = true;
          r.status = st;
        }
      } else {
        int st = 0;
        const pid_t w = ::waitpid(r.pid, &st, WNOHANG);
        if (w == r.pid) {
          r.exited = true;
          r.status = st;
        }
      }
    }
    if (!r.exited && !r.killed && mono >= r.deadline) {
      r.killed = true;
      r.kill_reason = "timeout";
      kill_run(r);
    }
    if (r.exited) {
      /* Whatever the script left in the pipe is read above; children it
         left behind are killed so they cannot hold the pipes open. */
      if (r.remote == 0) ::kill(-r.pid, SIGKILL);
      for (;;) {
        const ssize_t n = r.out_eof || r.out.get() < 0 ? 0 : ::read(r.out.get(), buf, sizeof buf);
        if (n <= 0) break;
        if (!r.killed && !r.output.feed(std::string_view(buf, static_cast<std::size_t>(n)), sink)) {
          r.killed = true;
          r.kill_reason = "too_much_output";
        }
      }
      finish_run(r, sink, mono);
      runs_.erase(runs_.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    ++i;
  }
}

void ScriptsCollector::finish_run(Run& r, Sink& sink, std::int64_t mono) {
  const std::int64_t dur = std::max<std::int64_t>(0, mono - r.started_mono);
  std::string tail = r.stderr_tail.size() > kStderrTail ? r.stderr_tail.substr(r.stderr_tail.size() - kStderrTail)
                                                         : r.stderr_tail;
  while (!tail.empty() && (tail.back() == '\n' || tail.back() == '\r')) tail.pop_back();
  const auto last_lines = [&]() {
    const auto ls = lines(tail);
    std::string out;
    for (std::size_t k = ls.size() > 5 ? ls.size() - 5 : 0; k < ls.size(); ++k) {
      out += (out.empty() ? "" : " | ") + std::string(ls[k]);
    }
    return printable(out, 600);
  };
  int code = -1;
  std::string result = "ok";
  if (!r.killed) r.output.finish(sink);
  if (r.killed && r.kill_reason == "timeout") {
    result = "timeout";
    r.output.error(sink, "timeout", "killed after " + std::to_string(dur / 1000) + " s",
                   {{"stderr", last_lines()}});
  } else if (r.killed) {
    result = "too_much_output";
    r.output.error(sink, "too_much_output",
                   "stopped after " + std::to_string(r.output.bytes()) + " bytes or " +
                       std::to_string(r.output.lines()) + " lines of output; what came before is kept");
  } else if (WIFEXITED(r.status)) {
    code = WEXITSTATUS(r.status);
    if (code != 0) {
      result = "exit";
      r.output.error(sink, "exit", "exit code " + std::to_string(code) + (tail.empty() ? "" : ": " + last_lines()),
                     {{"exit_code", code}});
    }
  } else if (WIFSIGNALED(r.status)) {
    result = "killed";
    r.output.error(sink, "killed", std::string("killed by signal ") + std::to_string(WTERMSIG(r.status)) +
                                       (tail.empty() ? "" : ": " + last_lines()),
                   {{"signal", WTERMSIG(r.status)}});
  }
  if (r.killed) r.output.finish(sink);

  auto it = scripts_.find(r.name);
  if (it != scripts_.end()) {
    Script& s = it->second;
    s.running = false;
    s.last_run = r.started_wall;
    s.duration_ms = dur;
    s.exit_code = code;
    s.result = result;
    s.events = r.output.events();
    s.metrics = r.output.metrics();
    s.errors = r.output.errors();
    s.last_error = r.output.last_error();
    if (s.status == "refused" && s.reason == "removed") scripts_.erase(it);
  }
  dirty_ = true;
}

void ScriptsCollector::publish(Sink& sink) {
  json list = json::array();
  int ok = 0, refused = 0;
  for (const auto& [k, s] : scripts_) {
    json j = {{"name", s.name}, {"file", s.file}, {"status", s.status}};
    if (!s.reason.empty()) j["reason"] = s.reason;
    if (s.status == "ok") ++ok;
    if (s.status == "refused") ++refused;
    if (s.status != "ignored") {
      j["user"] = s.spec.user;
      j["interval_sec"] = s.spec.interval_sec;
      j["timeout_sec"] = s.spec.timeout_sec;
      if (!s.spec.description.empty()) j["description"] = s.spec.description;
      if (!s.sha256.empty()) j["sha256"] = s.sha256;
      j["running"] = s.running;
    }
    if (s.last_run > 0) {
      j["last_run"] = s.last_run;
      j["duration_ms"] = s.duration_ms;
      j["exit_code"] = s.exit_code;
      j["result"] = s.result;
      j["events"] = s.events;
      j["metrics"] = s.metrics;
      j["errors"] = s.errors;
      if (!s.last_error.empty()) j["last_error"] = s.last_error;
    }
    list.push_back(std::move(j));
  }
  json sec = {{"dir", opt_.dir}, {"present", dir_present_}, {"ok", ok}, {"refused", refused}, {"scripts", list}};
  if (!dir_problem_.empty()) sec["problem"] = dir_problem_;
  sink.set_section("scripts", std::move(sec), notify_);
  dirty_ = false;
  notify_ = false;
}

}
