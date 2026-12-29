/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Maintenance lineage, see maint.hpp.
 */

#include "core/maint.hpp"

#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <charconv>

#include "core/fsutil.hpp"
#include "core/privops.hpp"
#include "memf/procfs.hpp"

namespace eclipse::maint {

namespace {

std::string proc_file(const std::string& root, int pid, const char* what) {
  return root + "/" + std::to_string(pid) + "/" + what;
}

/* The folders and links on the way to path, all owner's and closed to
   everyone else; the file itself is the caller's to check. */
bool trusted_way(const std::string& path, uid_t owner, const std::string& base) {
  const bool below = !base.empty() && path.rfind(base + "/", 0) == 0;
  for (std::size_t at = path.find('/', below ? base.size() + 1 : 1); at != std::string::npos; at = path.find('/', at + 1)) {
    struct stat st {};
    if (::lstat(path.substr(0, at).c_str(), &st) != 0 || st.st_uid != owner) return false;
    if (!S_ISLNK(st.st_mode) && (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return false;
  }
  return true;
}

/* A process's name is the first 15 bytes of the file it was started from. */
bool comm_fits(const std::string& comm, std::string_view path) {
  const auto slash = path.rfind('/');
  if (slash != std::string_view::npos) path.remove_prefix(slash + 1);
  return !comm.empty() && path.substr(0, 15) == comm;
}

std::string_view next_word(std::string_view& s);

/* The interpreter of a script and its one argument, as the kernel reads
   them; both stay empty for a binary. */
void first_line(const std::string& file, std::string& interp, std::string& arg) {
  const int fd = ::open(file.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return;
  char buf[256];
  const auto n = ::read(fd, buf, sizeof(buf));
  ::close(fd);
  std::string_view s(buf, n > 0 ? static_cast<std::size_t>(n) : 0);
  if (s.substr(0, 2) != "#!") return;
  s = s.substr(2, s.find('\n') == std::string_view::npos ? s.size() : s.find('\n') - 2);
  interp = std::string(next_word(s));
  const auto a = s.find_first_not_of(" \t");
  if (a != std::string_view::npos) arg = std::string(s.substr(a, s.find_last_not_of(" \t") + 1 - a));
}

/* The systemd unit's folder in /proc/PID/cgroup: the unified hierarchy's,
   or systemd's own one on older hosts. "" when the process is in none. */
std::string unit_of(std::string_view text) {
  std::string out;
  while (!text.empty()) {
    const auto nl = std::min(text.find('\n'), text.size());
    const std::string_view line = text.substr(0, nl);
    text.remove_prefix(std::min(nl + 1, text.size()));
    const auto named = line.find(":name=systemd:");
    if (named != std::string_view::npos) return std::string(line.substr(named + 14)) == "/" ? "" : std::string(line.substr(named + 14));
    if (line.substr(0, 3) == "0::" && line != "0::/") out = std::string(line.substr(3));
  }
  return out;
}

std::string_view next_word(std::string_view& s) {
  const auto a = s.find_first_not_of(' ');
  if (a == std::string_view::npos) {
    s = {};
    return {};
  }
  s.remove_prefix(a);
  const auto b = std::min(s.find(' '), s.size());
  const auto w = s.substr(0, b);
  s.remove_prefix(b);
  return w;
}

/* mountinfo writes blanks and backslashes as three octal digits. */
std::string unescape(std::string_view s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 3 < s.size() && s[i + 1] >= '0' && s[i + 1] <= '3' && s[i + 2] >= '0' && s[i + 2] <= '7' &&
        s[i + 3] >= '0' && s[i + 3] <= '7') {
      out.push_back(static_cast<char>((s[i + 1] - '0') * 64 + (s[i + 2] - '0') * 8 + (s[i + 3] - '0')));
      i += 3;
    } else {
      out.push_back(s[i]);
    }
  }
  return out;
}

}

const std::vector<Known>& known() {
  /* Only add at the end: a running kernel map may hold the old numbers. */
  static const std::vector<Known> k = {
      {"dpkg", "/usr/bin/dpkg"},
      {"dpkg", "/usr/sbin/dpkg-reconfigure"},
      {"apt", "/usr/bin/apt"},
      {"apt", "/usr/bin/apt-get"},
      {"apt", "/usr/bin/aptitude"},
      {"apt", "/usr/bin/aptitude-curses"},
      {"apt", "/usr/lib/apt/apt.systemd.daily"},
      {"unattended-upgrades", "/usr/bin/unattended-upgrade"},
      {"unattended-upgrades", "/usr/bin/unattended-upgrades"},
      {"needrestart", "/usr/sbin/needrestart"},
      {"rpm", "/usr/bin/rpm"},
      {"dnf", "/usr/bin/dnf"},
      {"dnf", "/usr/bin/dnf-3"},
      {"dnf", "/usr/bin/dnf5"},
      {"dnf", "/usr/bin/microdnf"},
      {"dnf", "/usr/bin/dnf-automatic"},
      {"dnf", "/usr/bin/dnf-automatic-3"},
      {"yum", "/usr/bin/yum"},
      {"zypper", "/usr/bin/zypper"},
      {"apk", "/sbin/apk"},
      {"apk", "/usr/sbin/apk"},
      {"snapd", "/usr/lib/snapd/snapd"},
      {"snapd", "/usr/libexec/snapd/snapd"},
      {"snapd", "/snap/snapd/current/usr/lib/snapd/snapd"},
      {"packagekitd", "/usr/libexec/packagekitd"},
      {"packagekitd", "/usr/lib/packagekit/packagekitd"},
      {"packagekitd", "/usr/lib/packagekitd"},
  };
  return k;
}

const Known* known(std::uint32_t id) { return id >= 1 && id <= known().size() ? &known()[id - 1] : nullptr; }

bool trusted_file(const std::string& path, uid_t owner, std::string& resolved, struct stat& st,
                  const std::string& base) {
  if (path.empty() || path[0] != '/') return false;
  char buf[PATH_MAX];
  if (!::realpath(path.c_str(), buf)) return false;
  resolved = buf;
  if (::lstat(resolved.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
  if (st.st_uid != owner || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return false;
  struct stat own {};
  if (::lstat(path.c_str(), &own) != 0 || own.st_uid != owner) return false;
  return trusted_way(path, owner, base) && trusted_way(resolved, owner, base);
}

std::uint32_t mount_dev(std::string_view text, std::string_view path) {
  /* ID PARENT MAJOR:MINOR ROOT MOUNTPOINT ...; of two mounts on the same
     point the later one is on top. */
  std::uint32_t dev = 0;
  std::size_t best = 0;
  while (!text.empty()) {
    const auto nl = std::min(text.find('\n'), text.size());
    std::string_view line = text.substr(0, nl);
    text.remove_prefix(std::min(nl + 1, text.size()));
    (void)next_word(line);
    (void)next_word(line);
    const auto mm = next_word(line);
    (void)next_word(line);
    const std::string at = unescape(next_word(line));
    const bool holds = at == "/" || path == at ||
                       (path.size() > at.size() && path.substr(0, at.size()) == at && path[at.size()] == '/');
    if (at.empty() || !holds || at.size() < best) continue;
    unsigned ma = 0, mi = 0;
    const auto a = std::from_chars(mm.data(), mm.data() + mm.size(), ma);
    if (a.ec != std::errc() || a.ptr == mm.data() + mm.size() || *a.ptr != ':') continue;
    const auto b = std::from_chars(a.ptr + 1, mm.data() + mm.size(), mi);
    if (b.ec != std::errc() || ma > 0xfff || mi > 0xfffff) continue;
    best = at.size();
    dev = (ma << 20) | mi;
  }
  return dev;
}

void Registry::refresh(std::int64_t mono_ms) {
  std::lock_guard<std::mutex> lk(mu_);
  if (gen_ != 0 && mono_ms - at_ < kRefreshMs) return;
  at_ = mono_ms;
  std::vector<Tool> found;
  for (std::uint32_t id = 1; id <= known().size(); ++id) {
    Tool t;
    struct stat st {};
    if (!trusted_file(root_ + known()[id - 1].path, owner_, t.file, st, root_)) continue;
    /* One file under several names (dnf and yum) is one tool. */
    if (std::any_of(found.begin(), found.end(), [&](const Tool& f) { return f.file == t.file; })) continue;
    t.ino = st.st_ino;
    t.id = id;
    const auto old = std::find_if(tools_.begin(), tools_.end(),
                                  [&](const Tool& o) { return o.file == t.file && o.ino == t.ino; });
    if (old != tools_.end()) {
      t.interp = old->interp;
      t.interp_arg = old->interp_arg;
    } else {
      first_line(t.file, t.interp, t.interp_arg);
    }
    found.push_back(std::move(t));
  }
  if (!found.empty()) {
    const std::string mounts = fs::read_file("/proc/self/mountinfo").value_or("");
    for (auto& t : found) t.dev = mount_dev(mounts, t.file);
    found.erase(std::remove_if(found.begin(), found.end(), [](const Tool& t) { return t.dev == 0; }), found.end());
  }
  if (gen_ != 0 && found == tools_) return;
  tools_ = std::move(found);
  ++gen_;
}

std::uint64_t Registry::generation() const {
  std::lock_guard<std::mutex> lk(mu_);
  return gen_;
}

std::vector<Tool> Registry::tools() const {
  std::lock_guard<std::mutex> lk(mu_);
  return tools_;
}

/* The tool a process is, 0 for none (mu_ held). */
std::uint32_t Registry::tool_of(int pid, const std::string& comm) const {
  bool maybe = false;
  for (const auto& t : tools_) maybe = maybe || comm_fits(comm, t.file) || comm_fits(comm, known()[t.id - 1].path);
  if (!maybe) return 0;
  /* Only root's package managers change the system. */
  memf::Status ps;
  const auto status = fs::read_file(proc_file(proc_root_, pid, "status"), 16384);
  if (!status || !memf::parse_status(*status, ps) || !ps.has_uid || ps.uid[1] != owner_) return 0;
  /* The file itself, by inode and device: a path is only a name, and in a
     container it names another file. */
  const int fd = privops::proc_open(proc_root_, pid, "exe");
  struct stat exe {};
  const bool read = fd >= 0 && ::fstat(fd, &exe) == 0;
  if (fd >= 0) ::close(fd);
  if (!read) return 0;
  const auto runs = [&](const std::string& file) {
    struct stat st {};
    return ::stat(file.c_str(), &st) == 0 && st.st_ino == exe.st_ino && st.st_dev == exe.st_dev;
  };
  bool script = false;
  for (const auto& t : tools_) {
    if (!t.interp.empty())
      script = true;
    else if (runs(t.file))
      return t.id;
  }
  if (!script) return 0;
  /* A script: the kernel starts the interpreter of its first line, with the
     argument given there, if any, and then the script's path. */
  const auto cmd = fs::read_file(proc_file(proc_root_, pid, "cmdline"), 65536);
  if (!cmd) return 0;
  std::array<std::string, 3> arg;
  std::size_t at = 0;
  for (std::size_t i = 0; i < arg.size() && at < cmd->size(); ++i) {
    const auto end = std::min(cmd->find('\0', at), cmd->size());
    arg[i] = cmd->substr(at, end - at);
    at = end + 1;
  }
  for (const auto& t : tools_) {
    if (t.interp.empty() || !runs(t.interp)) continue;
    if (!t.interp_arg.empty() && arg[1] != t.interp_arg) continue;
    std::string file;
    struct stat st {};
    if (trusted_file(arg[t.interp_arg.empty() ? 1 : 2], owner_, file, st, root_) && file == t.file) return t.id;
  }
  return 0;
}

Lineage Registry::lineage(std::uint32_t pid) const {
  std::lock_guard<std::mutex> lk(mu_);
  Lineage out;
  if (tools_.empty()) return out;
  int cur = static_cast<int>(pid);
  for (int i = 0; i < kDepth && cur > 1; ++i) {
    const auto text = fs::read_file(proc_file(proc_root_, cur, "stat"), 4096);
    memf::Stat st;
    if (!text || !memf::parse_stat(*text, st)) break;
    /* The outermost one names the lineage, as in the kernel. */
    if (const auto id = tool_of(cur, st.comm)) out = {id, static_cast<std::uint32_t>(cur)};
    if (st.ppid == cur) break;
    cur = st.ppid;
  }
  return out;
}

std::vector<Seed> Registry::running() const {
  std::vector<Seed> out;
  std::vector<privops::DirEntry> dir;
  if (!privops::list_dir(proc_root_, dir)) return out;
  for (const auto& e : dir) {
    int pid = 0;
    const auto r = std::from_chars(e.name.data(), e.name.data() + e.name.size(), pid);
    if (r.ec != std::errc() || r.ptr != e.name.data() + e.name.size() || pid <= 1) continue;
    const auto text = fs::read_file(proc_file(proc_root_, pid, "stat"), 4096);
    memf::Stat st;
    if (!text || !memf::parse_stat(*text, st)) continue;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (tool_of(pid, st.comm) == 0) continue;
    }
    const Lineage l = lineage(static_cast<std::uint32_t>(pid));
    if (l.pid != static_cast<std::uint32_t>(pid)) continue; /* below another one */
    out.push_back({l.pid, st.start_time, l.id});
    if (out.size() >= kMaxSeeds) break;
  }
  return out;
}

/*
 * A process adopted by pid 1 says nothing about who started it: a web shell
 * that puts apt in the background and ends leaves it like that. Its systemd
 * unit still does, since only root can leave it. Returns the program of the
 * unit's oldest process, "" when that is pid itself (the unit was started for
 * it), "?" when it cannot be told (no systemd, or not readable). mu_ held.
 */
std::string Registry::unit_main(int pid, std::uint64_t start) {
  if (const auto it = tops_.find(pid); it != tops_.end() && it->second.start == start) return it->second.main;
  const auto unit_at = [&](int p) { return unit_of(fs::read_file(proc_file(proc_root_, p, "cgroup"), 16384).value_or("")); };
  std::string main = "?";
  const std::string unit = unit_at(pid);
  std::vector<privops::DirEntry> dir;
  if (!unit.empty() && start != 0 && privops::list_dir(proc_root_, dir)) {
    int oldest = pid;
    std::uint64_t oldest_start = start;
    for (const auto& e : dir) {
      int p = 0;
      const auto r = std::from_chars(e.name.data(), e.name.data() + e.name.size(), p);
      if (r.ec != std::errc() || r.ptr != e.name.data() + e.name.size() || p <= 1 || p == pid) continue;
      if (unit_at(p) != unit) continue;
      const auto s = privops::proc_start(proc_root_, p);
      if (s == 0 || s > oldest_start || (s == oldest_start && p > oldest)) continue;
      oldest = p;
      oldest_start = s;
    }
    main = oldest == pid ? "" : privops::proc_link(proc_root_, oldest, "exe");
    if (oldest != pid && main.empty()) main = "?";
  }
  if (tops_.size() >= 64) tops_.clear();
  tops_[pid] = Top{start, main};
  return main;
}

nlohmann::json Registry::describe(const Lineage& l, const char* via) {
  const Known* k = known(l.id);
  if (!k || l.pid <= 1) return nullptr;
  std::lock_guard<std::mutex> lk(mu_);
  const std::uint64_t start = privops::proc_start(proc_root_, static_cast<int>(l.pid));
  auto it = described_.find(l.pid);
  /* A package manager that has ended keeps what was read while it ran. */
  if (it != described_.end() && it->second.id == l.id && (start == 0 || start == it->second.start)) {
    it->second.used = ++clock_;
    return it->second.j;
  }
  nlohmann::json j = {{"tool", k->tool}, {"path", k->path}, {"pid", l.pid}, {"via", via}};
  if (start == 0) return j; /* gone before it was looked at: nothing on what started it */
  nlohmann::json by = nlohmann::json::array();
  int cur = static_cast<int>(l.pid);
  bool whole = false;
  while (by.size() < kMaxStartedBy) {
    const auto text = fs::read_file(proc_file(proc_root_, cur, "stat"), 4096);
    memf::Stat st;
    if (!text || !memf::parse_stat(*text, st)) break;
    if (st.ppid <= 1) {
      const std::string main = unit_main(cur, st.start_time);
      if (!main.empty()) by.push_back(memf::printable(main, memf::procfs_limits::kMaxPath));
      whole = main != "?";
      break;
    }
    cur = st.ppid;
    const std::string exe = privops::proc_link(proc_root_, cur, "exe");
    by.push_back(exe.empty() ? "?" : memf::printable(exe, memf::procfs_limits::kMaxPath));
  }
  j["started_by"] = std::move(by);
  j["started_by_complete"] = whole;
  if (described_.size() >= kMaxDescribed) {
    described_.erase(std::min_element(described_.begin(), described_.end(), [](const auto& a, const auto& b) {
      return a.second.used < b.second.used;
    }));
  }
  described_[l.pid] = Described{l.id, start, ++clock_, j};
  return j;
}

Registry& registry() {
  static Registry r;
  return r;
}

}
