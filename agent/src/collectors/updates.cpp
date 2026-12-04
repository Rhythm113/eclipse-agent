/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Updates collector implementation.
 */

#include "collectors/updates.hpp"

#include <unistd.h>

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <ctime>
#include <set>

#include "core/fsutil.hpp"
#include "core/process.hpp"

namespace eclipse::collectors {

namespace {

using nlohmann::json;

constexpr std::size_t kHistoryChunk = 4u << 20;
constexpr std::size_t kMaxEventPackages = 100;
constexpr std::size_t kMaxSectionPackages = 200;
constexpr int kSimulateTimeoutMs = 120000;

bool starts_with(std::string_view s, std::string_view p) { return s.substr(0, p.size()) == p; }

std::string_view trim_sv(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return s;
}

/* An unsigned number of 1 to 9 digits at s[i], after optional blanks.
   (sscanf "%d" would be undefined for a number that overflows int.) */
bool read_num(std::string_view s, std::size_t& i, int& out) {
  while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
  std::size_t j = i;
  while (j < s.size() && j - i < 10 && s[j] >= '0' && s[j] <= '9') ++j;
  if (j == i || j - i > 9) return false;
  if (std::from_chars(s.data() + i, s.data() + j, out).ec != std::errc()) return false;
  i = j;
  return true;
}

bool read_sep(std::string_view s, std::size_t& i, char c) {
  if (i >= s.size() || s[i] != c) return false;
  ++i;
  return true;
}

std::int64_t parse_local_time(std::string_view s) {
  std::tm tm{};
  const std::string_view text = trim_sv(s);
  std::size_t i = 0;
  if (!(read_num(text, i, tm.tm_year) && read_sep(text, i, '-') && read_num(text, i, tm.tm_mon) &&
        read_sep(text, i, '-') && read_num(text, i, tm.tm_mday) && read_num(text, i, tm.tm_hour) &&
        read_sep(text, i, ':') && read_num(text, i, tm.tm_min) && read_sep(text, i, ':') &&
        read_num(text, i, tm.tm_sec))) {
    return 0;
  }
  /* apt writes real dates; anything else would overflow mktime or the
     millisecond product (found by fuzz_logs). */
  if (tm.tm_year < 1970 || tm.tm_year > 9999 || tm.tm_mon < 1 || tm.tm_mon > 12 || tm.tm_mday < 1 ||
      tm.tm_mday > 31 || tm.tm_hour < 0 || tm.tm_hour > 23 || tm.tm_min < 0 || tm.tm_min > 59 || tm.tm_sec < 0 ||
      tm.tm_sec > 60) {
    return 0;
  }
  tm.tm_year -= 1900;
  tm.tm_mon -= 1;
  tm.tm_isdst = -1;
  const std::time_t t = std::mktime(&tm);
  return t == static_cast<std::time_t>(-1) ? 0 : static_cast<std::int64_t>(t) * 1000;
}

const char* action_of(std::string_view key) {
  if (key == "Install") return "install";
  if (key == "Upgrade") return "upgrade";
  if (key == "Remove") return "remove";
  if (key == "Purge") return "purge";
  if (key == "Downgrade") return "downgrade";
  if (key == "Reinstall") return "reinstall";
  return nullptr;
}

int severity_of(const std::string& action) {
  if (action == "upgrade") return 2;
  if (action == "remove" || action == "purge") return 5;
  if (action == "downgrade") return 6;
  return 3;
}

}

std::vector<PkgChange> parse_apt_packages(std::string_view action, std::string_view list) {
  std::vector<PkgChange> out;
  std::size_t i = 0;
  while (i < list.size()) {
    int depth = 0;
    std::size_t j = i;
    for (; j < list.size(); ++j) {
      if (list[j] == '(') ++depth;
      if (list[j] == ')' && depth > 0) --depth;
      if (list[j] == ',' && depth == 0) break;
    }
    auto item = trim_sv(list.substr(i, j - i));
    i = j + 1;
    if (item.empty()) continue;
    PkgChange c;
    auto paren = item.find('(');
    c.name = printable(trim_sv(item.substr(0, paren)), 128);
    std::vector<std::string> versions;
    if (paren != std::string_view::npos) {
      auto close = item.rfind(')');
      auto inner = item.substr(paren + 1, close == std::string_view::npos || close < paren ? std::string_view::npos
                                                                                            : close - paren - 1);
      std::size_t k = 0;
      while (k <= inner.size()) {
        auto comma = inner.find(',', k);
        auto v = trim_sv(inner.substr(k, comma == std::string_view::npos ? std::string_view::npos : comma - k));
        if (!v.empty() && v != "automatic") versions.push_back(printable(v, 128));
        if (comma == std::string_view::npos) break;
        k = comma + 1;
      }
    }
    if (action == "upgrade" || action == "downgrade") {
      if (!versions.empty()) c.from = versions[0];
      if (versions.size() > 1) c.to = versions[1];
    } else if (action == "remove" || action == "purge") {
      if (!versions.empty()) c.from = versions[0];
    } else if (!versions.empty()) {
      c.to = versions[0];
    }
    if (!c.name.empty()) out.push_back(std::move(c));
  }
  return out;
}

AptHistory parse_apt_history(std::string_view text) {
  AptHistory h;
  AptTransaction cur;
  bool open = false;
  std::size_t pos = 0;
  while (pos < text.size()) {
    auto nl = text.find('\n', pos);
    if (nl == std::string_view::npos) break; /* incomplete last line */
    auto line = text.substr(pos, nl - pos);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    pos = nl + 1;

    auto colon = line.find(": ");
    if (colon == std::string_view::npos) continue;
    auto key = line.substr(0, colon);
    auto val = line.substr(colon + 2);
    if (key == "Start-Date") {
      cur = AptTransaction{};
      cur.start_ms = parse_local_time(val);
      open = true;
    } else if (!open) {
      continue;
    } else if (key == "End-Date") {
      cur.end_ms = parse_local_time(val);
      h.transactions.push_back(std::move(cur));
      cur = AptTransaction{};
      open = false;
      h.consumed = pos;
    } else if (key == "Commandline") {
      cur.commandline = printable(val, 1024);
    } else if (key == "Requested-By") {
      cur.requested_by = printable(val, 128);
    } else if (const char* a = action_of(key)) {
      cur.actions.push_back({a, parse_apt_packages(a, val)});
    }
  }
  return h;
}

std::vector<PendingUpdate> parse_apt_simulation(std::string_view text) {
  std::vector<PendingUpdate> out;
  for (auto line : lines(text)) {
    if (!starts_with(line, "Inst ")) continue;
    auto rest = line.substr(5);
    PendingUpdate u;
    auto sp = rest.find(' ');
    u.name = printable(rest.substr(0, sp), 128);
    rest = sp == std::string_view::npos ? std::string_view() : rest.substr(sp + 1);
    if (starts_with(rest, "[")) {
      auto close = rest.find(']');
      if (close != std::string_view::npos) {
        u.from = printable(rest.substr(1, close - 1), 128);
        rest = trim_sv(rest.substr(close + 1));
      }
    }
    if (starts_with(rest, "(")) {
      auto close = rest.rfind(')');
      auto inner = rest.substr(1, close == std::string_view::npos ? std::string_view::npos : close - 1);
      auto vs = inner.find(' ');
      u.to = printable(inner.substr(0, vs), 128);
      u.security = inner.find("-security") != std::string_view::npos;
    }
    if (!u.name.empty()) out.push_back(std::move(u));
  }
  return out;
}

namespace {

bool is_arch(std::string_view a) {
  static const char* kArch[] = {"x86_64", "noarch", "aarch64", "i686", "i586", "i386", "armv7hl", "armv7l",
                                "ppc64le", "s390x", "src", "riscv64", "x86"};
  for (const char* k : kArch) {
    if (a == k) return true;
  }
  return false;
}

/* The text before the second-to-last '-', "" when there are fewer than
   two. Works for NEVR ("name-ver-rel") and apk ("name-ver-rN"). */
std::string_view before_version(std::string_view s, std::string_view* rest = nullptr) {
  auto last = s.rfind('-');
  if (last == std::string_view::npos || last == 0) return {};
  auto prev = s.rfind('-', last - 1);
  if (prev == std::string_view::npos || prev == 0) return {};
  if (rest) *rest = s.substr(prev + 1);
  return s.substr(0, prev);
}

std::vector<std::string_view> split_bars(std::string_view line) {
  std::vector<std::string_view> f;
  std::size_t start = 0;
  while (true) {
    auto bar = line.find('|', start);
    f.push_back(trim_sv(line.substr(start, bar == std::string_view::npos ? std::string_view::npos : bar - start)));
    if (bar == std::string_view::npos) break;
    start = bar + 1;
  }
  return f;
}

bool separator_row(std::string_view line) {
  line = trim_sv(line);
  if (line.empty()) return false;
  for (char c : line) {
    if (c != '-' && c != '+' && c != '=' && c != '|') return false;
  }
  return true;
}

}

std::string nevra_name(std::string_view nevra) {
  auto dot = nevra.rfind('.');
  if (dot != std::string_view::npos && is_arch(nevra.substr(dot + 1))) nevra = nevra.substr(0, dot);
  return printable(before_version(nevra), 128);
}

std::vector<PendingUpdate> parse_dnf_check_update(std::string_view text) {
  std::vector<PendingUpdate> out;
  std::string carry;
  for (auto raw : lines(text)) {
    if (starts_with(raw, "Obsoleting Packages")) break;
    std::string joined;
    std::string_view line = raw;
    if (!carry.empty()) {
      joined = carry + " " + std::string(trim_sv(raw));
      line = joined;
      carry.clear();
    }
    auto w = words(line);
    if (w.size() == 1 && w[0].find('.') != std::string_view::npos && line.front() != ' ') {
      carry = std::string(w[0]); /* a long name; the rest is on the next line */
      continue;
    }
    if (w.size() < 3) continue;
    auto dot = w[0].rfind('.');
    if (dot == std::string_view::npos || dot == 0 || !is_arch(w[0].substr(dot + 1))) continue;
    PendingUpdate u;
    u.name = printable(w[0].substr(0, dot), 128);
    u.to = printable(w[1], 128);
    if (!u.name.empty() && !u.to.empty() && out.size() < 20000) out.push_back(std::move(u));
  }
  return out;
}

std::vector<std::string> parse_dnf_updateinfo(std::string_view text) {
  std::set<std::string> names;
  for (auto line : lines(text)) {
    for (auto w : words(line)) {
      auto dot = w.rfind('.');
      if (dot == std::string_view::npos || !is_arch(w.substr(dot + 1))) continue;
      auto n = nevra_name(w);
      if (!n.empty()) names.insert(n);
      break;
    }
    if (names.size() >= 20000) break;
  }
  return {names.begin(), names.end()};
}

std::vector<PendingUpdate> parse_zypper_updates(std::string_view text) {
  std::vector<PendingUpdate> out;
  int name = -1, cur = -1, avail = -1;
  bool header = false;
  for (auto line : lines(text)) {
    if (line.find('|') == std::string_view::npos || separator_row(line)) continue;
    auto f = split_bars(line);
    if (!header) {
      for (std::size_t i = 0; i < f.size(); ++i) {
        if (f[i] == "Name") name = static_cast<int>(i);
        else if (f[i] == "Current Version") cur = static_cast<int>(i);
        else if (f[i] == "Available Version") avail = static_cast<int>(i);
      }
      header = name >= 0 && avail >= 0;
      continue;
    }
    if (static_cast<int>(f.size()) <= std::max({name, cur, avail})) continue;
    PendingUpdate u;
    u.name = printable(f[name], 128);
    if (cur >= 0) u.from = printable(f[cur], 128);
    u.to = printable(f[avail], 128);
    if (!u.name.empty() && out.size() < 20000) out.push_back(std::move(u));
  }
  return out;
}

std::size_t count_zypper_rows(std::string_view text) {
  std::size_t n = 0;
  bool header = false;
  for (auto line : lines(text)) {
    if (line.find('|') == std::string_view::npos || separator_row(line)) continue;
    if (!header) {
      header = true;
      continue;
    }
    ++n;
  }
  return n;
}

std::vector<PendingUpdate> parse_apk_version(std::string_view text) {
  std::vector<PendingUpdate> out;
  for (auto line : lines(text)) {
    auto w = words(line);
    if (w.size() < 3 || w[1] != "<") continue;
    std::string_view from;
    auto name = before_version(w[0], &from);
    if (name.empty()) continue;
    PendingUpdate u;
    u.name = printable(name, 128);
    u.from = printable(from, 128);
    u.to = printable(w[2], 128);
    if (out.size() < 20000) out.push_back(std::move(u));
  }
  return out;
}

std::vector<Event> apt_events(const AptTransaction& t) {
  std::vector<Event> out;
  for (const auto& a : t.actions) {
    if (a.packages.empty()) continue;
    Event e;
    e.ts = t.end_ms ? t.end_ms : t.start_ms;
    e.category = "package";
    e.type = "package." + a.action;
    e.severity = severity_of(a.action);
    json pkgs = json::array();
    for (std::size_t i = 0; i < a.packages.size() && i < kMaxEventPackages; ++i) {
      const auto& p = a.packages[i];
      pkgs.push_back({{"name", p.name}, {"from", p.from}, {"to", p.to}});
    }
    e.fields = {{"packages", std::move(pkgs)},
                {"count", a.packages.size()},
                {"commandline", t.commandline},
                {"requested_by", t.requested_by},
                {"start", t.start_ms},
                {"end", t.end_ms}};
    out.push_back(std::move(e));
  }
  return out;
}

UpdatesCollector::UpdatesCollector(UpdatesOptions opt, StateStore* state, std::string root)
    : opt_(opt), state_(state), root_(std::move(root)) {}

void UpdatesCollector::read_history(std::int64_t wall_ms, Sink& sink) {
  (void)wall_ms;
  const std::string path = p("/var/log/apt/history.log");
  json cursor = state_ ? state_->get("apt_history") : json();
  const bool have_cursor = cursor.is_object() && cursor.contains("inode") && cursor.contains("offset") &&
                           cursor["inode"].is_number_unsigned() && cursor["offset"].is_number_unsigned();

  auto probe = read_slice(path, ~0ull, 0);
  if (!probe.ok) return;

  std::uint64_t offset = 0;
  bool emit = true;
  if (have_cursor && cursor["inode"].get<std::uint64_t>() == probe.inode &&
      cursor["offset"].get<std::uint64_t>() <= probe.size) {
    offset = cursor["offset"].get<std::uint64_t>();
  } else if (!have_cursor) {
    /* First run: learn the last change without reporting old history. */
    offset = probe.size > kHistoryChunk ? probe.size - kHistoryChunk : 0;
    emit = false;
  }

  if (!history_loaded_ && emit && offset > 0) {
    /* Restart: recover last_change from the tail before reading on. */
    const std::uint64_t from = offset > kHistoryChunk ? offset - kHistoryChunk : 0;
    auto old = read_slice(path, from, static_cast<std::size_t>(offset - from));
    auto h = parse_apt_history(old.data);
    for (const auto& t : h.transactions) {
      if (!t.actions.empty()) {
        last_change_ = {{"ts", t.end_ms ? t.end_ms : t.start_ms},
                        {"action", t.actions.back().action},
                        {"count", t.actions.back().packages.size()},
                        {"commandline", t.commandline}};
      }
    }
  }
  history_loaded_ = true;

  for (int round = 0; round < 8 && offset < probe.size; ++round) {
    auto slice = read_slice(path, offset, kHistoryChunk);
    if (!slice.ok || slice.data.empty()) break;
    auto h = parse_apt_history(slice.data);
    for (const auto& t : h.transactions) {
      if (t.actions.empty()) continue;
      last_change_ = {{"ts", t.end_ms ? t.end_ms : t.start_ms},
                      {"action", t.actions.back().action},
                      {"count", t.actions.back().packages.size()},
                      {"commandline", t.commandline}};
      if (emit) {
        for (auto& e : apt_events(t)) sink.event(std::move(e));
      }
    }
    if (h.consumed == 0) {
      /* A stanza larger than a chunk, or one still being written. */
      if (slice.data.size() >= kHistoryChunk) offset += slice.data.size();
      break;
    }
    offset += h.consumed;
  }
  if (state_) state_->set("apt_history", {{"inode", probe.inode}, {"offset", offset}});
}

void UpdatesCollector::detect_manager() {
  detected_ = true;
  struct Tool {
    const char* manager;
    const char* path;
  };
  static const Tool kTools[] = {{"apt", "/usr/bin/apt-get"}, {"dnf", "/usr/bin/dnf"},     {"yum", "/usr/bin/yum"},
                                {"zypper", "/usr/bin/zypper"}, {"apk", "/sbin/apk"},     {"apk", "/usr/sbin/apk"},
                                {"apk", "/usr/bin/apk"}};
  for (const auto& t : kTools) {
    if (::access(p(t.path).c_str(), X_OK) == 0) {
      manager_ = t.manager;
      tool_ = p(t.path);
      break;
    }
  }
  if (manager_ == "apt") tool_ = apt_get_;
  security_known_ = manager_ == "apt" || manager_ == "dnf" || manager_ == "yum" || manager_ == "zypper";
}

void UpdatesCollector::check_pending(std::int64_t wall_ms) {
  checked_at_ = wall_ms;
  if (manager_ == "apt") check_apt();
  else if (manager_ == "dnf" || manager_ == "yum") check_dnf();
  else if (manager_ == "zypper") check_zypper();
  else if (manager_ == "apk") check_apk();
  else {
    pending_.clear();
    error_ = "no supported package manager (apt, dnf, yum, zypper or apk)";
  }
}

void UpdatesCollector::check_apt() {
  if (::access(apt_get_.c_str(), X_OK) != 0) {
    error_ = "apt-get not found";
    pending_.clear();
    return;
  }
  /* No locking and no cache files: the simulation must not write under
     /var, which is read-only under the agent unit (ProtectSystem=strict). */
  auto r = proc::run({apt_get_, "-s", "-q", "-o", "Debug::NoLocking=1", "-o", "Dir::Cache::pkgcache=", "-o",
                      "Dir::Cache::srcpkgcache=", "dist-upgrade"},
                     kSimulateTimeoutMs, 8u << 20);
  if (!r.started) {
    error_ = r.error;
    return;
  }
  if (r.timed_out) {
    error_ = "apt-get simulation timed out";
    return;
  }
  if (r.exit_code != 0) {
    error_ = "apt-get simulation exited with " + std::to_string(r.exit_code);
    return;
  }
  error_.clear();
  pending_ = parse_apt_simulation(r.out);
}

/* -C: the cached metadata only. The agent never refreshes it; the host's
   own timer (dnf-makecache) or an update action does. */
void UpdatesCollector::check_dnf() {
  auto r = proc::run({tool_, "-C", "-q", "check-update"}, kSimulateTimeoutMs, 8u << 20);
  if (!r.started) {
    error_ = r.error;
    return;
  }
  if (r.timed_out) {
    error_ = manager_ + " check-update timed out";
    return;
  }
  if (r.exit_code != 0 && r.exit_code != 100) {
    error_ = manager_ + " check-update exited with " + std::to_string(r.exit_code) +
             " (no cached metadata? run " + manager_ + " makecache)";
    return;
  }
  auto pending = r.exit_code == 100 ? parse_dnf_check_update(r.out) : std::vector<PendingUpdate>{};
  std::vector<std::string> info_argv = manager_ == "dnf"
                                           ? std::vector<std::string>{tool_, "-C", "-q", "updateinfo", "list", "--security"}
                                           : std::vector<std::string>{tool_, "-C", "-q", "updateinfo", "list", "security"};
  auto s = proc::run(info_argv, kSimulateTimeoutMs, 8u << 20);
  security_known_ = s.started && !s.timed_out && s.exit_code == 0;
  if (security_known_) {
    auto sec = parse_dnf_updateinfo(s.out);
    for (auto& u : pending) u.security = std::binary_search(sec.begin(), sec.end(), u.name);
  }
  /* needs-restarting -r: exit 1 when a reboot is needed. */
  reboot_checked_ = false;
  for (const char* nr : {"/usr/bin/needs-restarting", "/bin/needs-restarting"}) {
    if (::access(p(nr).c_str(), X_OK) != 0) continue;
    auto n = proc::run({p(nr), "-r"}, 60000, 1u << 16);
    if (n.started && !n.timed_out && (n.exit_code == 0 || n.exit_code == 1)) {
      reboot_checked_ = true;
      reboot_ = n.exit_code == 1;
    }
    break;
  }
  error_.clear();
  pending_ = std::move(pending);
}

void UpdatesCollector::check_zypper() {
  auto r = proc::run({tool_, "--non-interactive", "--no-refresh", "-q", "list-updates"}, kSimulateTimeoutMs, 8u << 20);
  if (!r.started) {
    error_ = r.error;
    return;
  }
  if (r.timed_out) {
    error_ = "zypper list-updates timed out";
    return;
  }
  /* 100 and above are informational (updates or patches pending, repos
     skipped); below are errors (a held lock is 7). */
  if (r.exit_code != 0 && r.exit_code < 100) {
    error_ = "zypper list-updates exited with " + std::to_string(r.exit_code);
    return;
  }
  auto pending = parse_zypper_updates(r.out);
  auto s = proc::run({tool_, "--non-interactive", "--no-refresh", "-q", "list-patches", "--category", "security"},
                     kSimulateTimeoutMs, 8u << 20);
  security_known_ = s.started && !s.timed_out && (s.exit_code == 0 || s.exit_code >= 100);
  security_patches_ = security_known_ ? count_zypper_rows(s.out) : 0;
  error_.clear();
  pending_ = std::move(pending);
}

void UpdatesCollector::check_apk() {
  auto r = proc::run({tool_, "version", "-l", "<"}, kSimulateTimeoutMs, 8u << 20);
  if (!r.started) {
    error_ = r.error;
    return;
  }
  if (r.timed_out) {
    error_ = "apk version timed out";
    return;
  }
  if (r.exit_code != 0) {
    error_ = "apk version exited with " + std::to_string(r.exit_code);
    return;
  }
  security_known_ = false;
  error_.clear();
  pending_ = parse_apk_version(r.out);
}

/* When the package lists were last refreshed. */
std::int64_t UpdatesCollector::metadata_mtime() const {
  if (manager_ == "apt") {
    const std::int64_t stamp = mtime_ms(p("/var/lib/apt/periodic/update-success-stamp"));
    return stamp ? stamp : mtime_ms(p("/var/lib/apt/lists"));
  }
  const char* dir = manager_ == "dnf"      ? "/var/cache/dnf"
                    : manager_ == "yum"    ? "/var/cache/yum"
                    : manager_ == "zypper" ? "/var/cache/zypp/raw"
                    : manager_ == "apk"    ? "/var/cache/apk"
                                           : nullptr;
  if (!dir) return 0;
  std::int64_t t = mtime_ms(p(dir));
  if (manager_ == "apk") t = std::max(t, mtime_ms(p("/lib/apk/db/installed")));
  return t;
}

std::string UpdatesCollector::db_signature() const {
  if (manager_ == "apt") return std::to_string(mtime_ms(p("/var/lib/dpkg/status")));
  if (manager_ == "apk") return std::to_string(mtime_ms(p("/lib/apk/db/installed")));
  std::string s;
  for (const char* f : {"/var/lib/rpm", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages",
                        "/usr/lib/sysimage/rpm", "/usr/lib/sysimage/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/Packages.db"}) {
    s += std::to_string(mtime_ms(p(f))) + ",";
  }
  return s;
}

void UpdatesCollector::tick(std::int64_t wall_ms, Sink& sink) {
  if (!detected_) detect_manager();
  read_history(wall_ms, sink);

  const std::int64_t last_update = metadata_mtime();
  const std::string sig = db_signature() + ":" + std::to_string(last_update) + ":" +
                          std::to_string(mtime_ms(p("/var/lib/apt/lists")));
  const auto now = mono_now_ms();
  if (sig != signature_ || last_check_ == 0 || now - last_check_ >= opt_.interval_sec * 1000LL) {
    signature_ = sig;
    last_check_ = now;
    check_pending(wall_ms);
  }

  const bool reboot = fs::exists(p("/var/run/reboot-required")) || fs::exists(p("/run/reboot-required")) ||
                     fs::exists(p("/run/reboot-needed")) || (reboot_checked_ && reboot_);
  json reboot_pkgs = json::array();
  if (reboot) {
    if (auto t = fs::read_file(p("/var/run/reboot-required.pkgs"), 1u << 16)) {
      for (auto l : lines(*t)) {
        if (!l.empty() && reboot_pkgs.size() < 100) reboot_pkgs.push_back(printable(l, 128));
      }
    }
  }
  const bool was_reboot = state_ && state_->get("reboot_required").is_boolean() && state_->get("reboot_required");
  if (reboot && !was_reboot) {
    Event e;
    e.ts = wall_ms;
    e.category = "package";
    e.type = "updates.reboot_required";
    e.severity = 4;
    e.fields = {{"packages", reboot_pkgs}};
    sink.event(std::move(e));
  }
  if (state_) state_->set("reboot_required", reboot);

  std::size_t security = manager_ == "zypper" ? security_patches_ : 0;
  json pkgs = json::array();
  for (const auto& u : pending_) {
    if (u.security && manager_ != "zypper") ++security;
    if (pkgs.size() < kMaxSectionPackages) {
      pkgs.push_back({{"name", u.name}, {"from", u.from}, {"to", u.to}, {"security", u.security}});
    }
  }
  sink.sample(wall_ms, "updates.pending", static_cast<double>(pending_.size()));
  if (security_known_) sink.sample(wall_ms, "updates.security", static_cast<double>(security));
  sink.sample(wall_ms, "updates.reboot_required", reboot ? 1 : 0);

  json section = {{"checked_at", checked_at_},
                  {"last_apt_update", last_update},
                  {"last_change", last_change_.is_null() ? json(nullptr) : last_change_},
                  {"pending", pending_.size()},
                  {"security", security},
                  {"packages", std::move(pkgs)},
                  {"reboot_required", reboot},
                  {"reboot_packages", std::move(reboot_pkgs)},
                  {"manager", manager_},
                  {"security_known", security_known_},
                  {"error", error_}};
  const std::string ssig = std::to_string(pending_.size()) + ":" + std::to_string(security) + ":" +
                           (reboot ? "1" : "0") + ":" + last_change_.dump() + ":" + error_;
  const bool notify = ssig != last_section_sig_;
  last_section_sig_ = ssig;
  sink.set_section("updates", std::move(section), notify);
}

}
