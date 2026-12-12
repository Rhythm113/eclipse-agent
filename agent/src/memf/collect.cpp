/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Freeze, collect, resume. See collect.hpp.
 */

#include "memf/collect.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>

#include "actions/actions.hpp"
#include "collectors/collector.hpp"
#include "collectors/scripts.hpp"
#include "core/fsutil.hpp"
#include "edr/edr.hpp"
#include "memf/enforce.hpp"
#include "memf_events.h"

namespace eclipse::memf {

namespace {

using collectors::mono_now_ms;

std::string proc_path(const std::string& root, int pid, const char* leaf) {
  return root + "/" + std::to_string(pid) + "/" + leaf;
}

std::string read_link(const std::string& path) {
  char buf[4096];
  ssize_t n = ::readlink(path.c_str(), buf, sizeof buf - 1);
  if (n <= 0) return {};
  return std::string(buf, static_cast<std::size_t>(n));
}

bool ends_with(std::string_view s, std::string_view suf) {
  return s.size() >= suf.size() && s.substr(s.size() - suf.size()) == suf;
}

/* Reads [addr, addr + len) of a process's memory, stopping at the first
   page that cannot be read. */
std::string read_mem(int fd, std::uint64_t addr, std::size_t len) {
  std::string out;
  out.resize(len);
  std::size_t got = 0;
  while (got < len) {
    std::size_t chunk = std::min<std::size_t>(len - got, 4096 - ((addr + got) & 4095));
    ssize_t n = ::pread(fd, out.data() + got, chunk, static_cast<off_t>(addr + got));
    if (n <= 0) break;
    got += static_cast<std::size_t>(n);
  }
  out.resize(got);
  return out;
}

/* The window of at most max bytes around addr inside [lo, hi). */
void window(std::uint64_t addr, std::uint64_t lo, std::uint64_t hi, std::size_t max, std::uint64_t& base,
            std::size_t& len) {
  base = 0;
  len = 0;
  if (hi <= lo || max == 0) return;
  if (addr < lo || addr >= hi) addr = lo;
  std::uint64_t half = max / 2;
  std::uint64_t b = addr - lo > half ? addr - half : lo;
  std::uint64_t e = std::min<std::uint64_t>(hi, b + max);
  if (e - b < max && b > lo) b = e - std::min<std::uint64_t>(max, e - lo);
  base = b;
  len = static_cast<std::size_t>(e - b);
}

}

long clock_ticks() {
  long hz = ::sysconf(_SC_CLK_TCK);
  return hz > 0 ? hz : 100;
}

std::uint64_t ns_to_ticks(std::uint64_t ns, long hz) {
  if (hz <= 0) hz = 100;
  std::uint64_t per = 1000000000ull / static_cast<std::uint64_t>(hz);
  return per ? ns / per : 0;
}

bool ticks_match(std::uint64_t a, std::uint64_t b) { return a == b || a + 1 == b || b + 1 == a; }

std::uint64_t proc_start(const std::string& proc_root, int pid) {
  if (pid <= 0) return 0;
  auto t = fs::read_file(proc_path(proc_root, pid, "stat"), 4096);
  if (!t) return 0;
  Stat st;
  if (!parse_stat(*t, st) || st.pid != pid) return 0;
  return st.start_time;
}

bool same_process(const std::string& proc_root, int pid, std::uint64_t start_ticks) {
  auto s = proc_start(proc_root, pid);
  return s != 0 && ticks_match(s, start_ticks);
}

/* pidfd_open and pidfd_send_signal have the same numbers on every
   architecture (the unified syscall table, 5.1 and 5.3). */
constexpr long kPidfdOpen = 434;
constexpr long kPidfdSendSignal = 424;

bool signal_checked(const std::string& proc_root, int pid, std::uint64_t start_ticks, int sig) {
  if (pid <= 1) return false;
  /* D170: with a pidfd the start-time check and the signal name the same
     process, because the pidfd cannot follow a reused pid. A fake proc
     root (the tests) keeps the old check and kill. */
  if (proc_root == "/proc") {
    long fd = ::syscall(kPidfdOpen, static_cast<pid_t>(pid), 0u);
    if (fd >= 0) {
      if (!same_process(proc_root, pid, start_ticks)) {
        ::close(static_cast<int>(fd));
        return false;
      }
      const long r = ::syscall(kPidfdSendSignal, static_cast<int>(fd), sig, nullptr, 0u);
      const int err = errno;
      ::close(static_cast<int>(fd));
      if (r == 0) return true;
      if (err != ENOSYS && err != EPERM) return false;
      /* pidfd_send_signal refused while pidfd_open was not (a seccomp
         profile, valgrind): the check and kill below. */
    } else if (errno == ESRCH) {
      return false;
    }
    /* ENOSYS (before 5.3) or a seccomp refusal: the check and kill below. */
  }
  if (!same_process(proc_root, pid, start_ticks)) return false;
  return ::kill(pid, sig) == 0;
}

int parent_pid(const std::string& proc_root, int pid) {
  if (pid <= 1) return 0;
  auto t = fs::read_file(proc_path(proc_root, pid, "stat"), 4096);
  if (!t) return 0;
  Stat st;
  if (!parse_stat(*t, st) || st.pid != pid) return 0;
  return st.ppid;
}

bool is_stopped(const std::string& proc_root, int pid, std::uint64_t start_ticks) {
  if (pid <= 1 || !start_ticks) return false;
  auto t = fs::read_file(proc_path(proc_root, pid, "stat"), 4096);
  if (!t) return false;
  Stat st;
  if (!parse_stat(*t, st) || st.pid != pid) return false;
  if (st.state != 'T' && st.state != 't') return false;
  return ticks_match(st.start_time, start_ticks);
}

nlohmann::json process_tree(const std::string& proc_root, int pid) {
  nlohmann::json out = nlohmann::json::array();
  for (int depth = 0; depth < collect_limits::kTreeDepth && pid > 0; ++depth) {
    auto t = fs::read_file(proc_path(proc_root, pid, "stat"), 4096);
    Stat st;
    if (!t || !parse_stat(*t, st)) break;
    nlohmann::json n = {{"pid", pid}, {"comm", st.comm}};
    if (auto s = fs::read_file(proc_path(proc_root, pid, "status"), 16384)) {
      Status ps;
      if (parse_status(*s, ps) && ps.has_uid) n["uid"] = ps.uid[0];
    }
    auto exe = read_link(proc_path(proc_root, pid, "exe"));
    if (!exe.empty()) n["exe"] = printable(exe, procfs_limits::kMaxPath);
    out.push_back(std::move(n));
    if (pid == 1) break;
    pid = st.ppid;
  }
  return out;
}

Collected collect(const CollectRequest& req) {
  Collected c;
  const auto& h = req.hit;
  const int pid = static_cast<int>(h.pid);
  const std::string& root = req.proc_root;
  auto& meta = c.meta;
  auto late = [&]() {
    if (!c.deadline_hit && mono_now_ms() > req.deadline_ms) c.deadline_hit = true;
    return c.deadline_hit;
  };

  /* The executable first: it is the one thing that can vanish for good. */
  c.exe_path = read_link(proc_path(root, pid, "exe"));
  c.exe_fd = ::open(proc_path(root, pid, "exe").c_str(), O_RDONLY | O_CLOEXEC);
  {
    std::string_view p = c.exe_path;
    c.copy_exe = ends_with(p, " (deleted)") || p.substr(0, 7) == "/memfd:" || temp_path(p);
    meta["exe"] = {{"path", printable(p, procfs_limits::kMaxPath)}, {"held", c.exe_fd >= 0}};
  }

  if (auto t = fs::read_file(proc_path(root, pid, "stat"), 4096)) {
    Stat st;
    if (parse_stat(*t, st))
      meta["stat"] = {{"comm", st.comm}, {"state", std::string(1, st.state ? st.state : '?')}, {"ppid", st.ppid},
                      {"pgrp", st.pgrp}, {"session", st.session}, {"start", st.start_time}};
  }
  if (auto t = fs::read_file(proc_path(root, pid, "status"), 16384)) {
    Status s;
    if (parse_status(*t, s))
      meta["status"] = {{"name", s.name},
                        {"state", s.state},
                        {"uid", {s.uid[0], s.uid[1], s.uid[2], s.uid[3]}},
                        {"gid", {s.gid[0], s.gid[1], s.gid[2], s.gid[3]}},
                        {"cap_eff", hex64(s.cap_eff)},
                        {"cap_prm", hex64(s.cap_prm)},
                        {"tracer_pid", s.tracer_pid},
                        {"no_new_privs", s.no_new_privs},
                        {"seccomp", s.seccomp},
                        {"threads", s.threads}};
  }
  if (auto t = fs::read_file(proc_path(root, pid, "cmdline"), 64u << 10)) {
    std::string cl = *t;
    while (!cl.empty() && cl.back() == '\0') cl.pop_back();
    std::replace(cl.begin(), cl.end(), '\0', ' ');
    meta["cmdline"] = edr::mask_text(cl, 4096);
  }
  meta["cwd"] = printable(read_link(proc_path(root, pid, "cwd")), procfs_limits::kMaxPath);

  /* Maps, then the region and the stack from /proc/PID/mem. */
  std::vector<MapEntry> maps;
  if (!late()) {
    if (auto t = fs::read_file(proc_path(root, pid, "maps"), 8u << 20)) {
      bool trunc = false;
      maps = parse_maps(*t, &trunc);
      c.bundle.maps = t->size() > bundle_limits::kMaxMaps ? t->substr(0, bundle_limits::kMaxMaps) : *t;
      if (trunc || t->size() > bundle_limits::kMaxMaps) c.bundle.truncated = true;
      meta["maps"] = {{"count", maps.size()}, {"truncated", trunc}};
    }
  }

  if (!late() && !maps.empty()) {
    int mem = ::open(proc_path(root, pid, "mem").c_str(), O_RDONLY | O_CLOEXEC);
    if (mem >= 0) {
      std::uint64_t lo = 0, hi = 0, at = 0;
      std::string why;
      if (h.hook == MF_HOOK_MPROTECT && h.a1 > h.a0) {
        lo = h.a0;
        hi = h.a1;
        at = h.a0;
        why = "mprotect";
      } else {
        const Origin* bad = nullptr;
        for (const auto& o : h.origins)
          if (o.addr && (o.what == MF_W_ANON || o.what == MF_W_WX || o.what == MF_W_MEMFD)) {
            bad = &o;
            break;
          }
        std::uint64_t addr = bad ? bad->addr : h.ip;
        if (const auto* m = addr ? find_map(maps, addr) : nullptr) {
          lo = m->start;
          hi = m->end;
          at = addr;
          why = bad ? origin_kind_name(bad->kind) : "ip";
        }
      }
      std::uint64_t base = 0;
      std::size_t len = 0;
      window(at, lo, hi, req.max_dump_bytes, base, len);
      if (len) {
        c.bundle.region_base = base;
        c.bundle.region = read_mem(mem, base, len);
        if (hi - lo > len) c.bundle.truncated = true;
        meta["region"] = {{"base", hex64(base)}, {"size", c.bundle.region.size()}, {"of", why},
                          {"map_start", hex64(lo)}, {"map_end", hex64(hi)}};
      }
      if (!late() && h.sp) {
        if (const auto* m = find_map(maps, h.sp)) {
          std::uint64_t b = h.sp > m->start + collect_limits::kStackBelow ? h.sp - collect_limits::kStackBelow
                                                                          : m->start;
          std::uint64_t e = std::min<std::uint64_t>(m->end, h.sp + collect_limits::kStackAbove);
          if (e > b) {
            c.bundle.stack_base = b;
            c.bundle.stack = read_mem(mem, b, static_cast<std::size_t>(e - b));
            meta["stack"] = {{"base", hex64(b)}, {"size", c.bundle.stack.size()}, {"sp", hex64(h.sp)}};
            /* D177: bearer tokens, JWTs and secret key=value pairs on the
               stack are zeroed before the bundle is stored. */
            auto red = redact_stack(c.bundle.stack, req.redact_names, b);
            if (red.words) meta["stack"]["redacted"] = {{"words", red.words}, {"kinds", red.kinds}};
          }
        }
      }
      ::close(mem);
    } else {
      meta["mem_error"] = std::strerror(errno);
    }
  }
  c.bundle.regs = h.regs;

  /* Descriptors; TCP peers through sock_diag. Skipped under load level 2
     (PLAN 14.13), except the socket inodes enforce needs. */
  if (!late() && req.want_fds) {
    nlohmann::json fds = nlohmann::json::array();
    std::vector<std::pair<std::size_t, std::uint64_t>> socks;
    std::string dir = root + "/" + std::to_string(pid) + "/fd";
    if (DIR* d = ::opendir(dir.c_str())) {
      std::vector<int> nums;
      while (auto* ent = ::readdir(d)) {
        std::uint64_t n = 0;
        if (collectors::parse_u64(ent->d_name, n) && n < 1u << 30) nums.push_back(static_cast<int>(n));
        if (nums.size() > collect_limits::kMaxFds * 4) break;
      }
      ::closedir(d);
      std::sort(nums.begin(), nums.end());
      if (nums.size() > collect_limits::kMaxFds) {
        nums.resize(collect_limits::kMaxFds);
        meta["fds_truncated"] = true;
      }
      for (int n : nums) {
        auto link = read_link(dir + "/" + std::to_string(n));
        if (link.empty()) continue;
        auto t = parse_fd_link(link);
        nlohmann::json j = {{"fd", n}, {"kind", t.kind}};
        if (t.inode) j["inode"] = t.inode;
        if (!t.path.empty()) j["path"] = t.path;
        if (t.deleted) j["deleted"] = true;
        if (t.kind == "socket") socks.emplace_back(fds.size(), t.inode);
        fds.push_back(std::move(j));
      }
    }
    if (!socks.empty() && req.want_tcp && !late()) {
      std::vector<actions::TcpConn> conns;
      std::string err;
      if (actions::tcp_dump(conns, err)) {
        for (auto& [idx, ino] : socks) {
          for (const auto& t : conns) {
            if (t.inode != ino) continue;
            fds[idx]["tcp"] = {{"local", t.local},   {"lport", t.lport}, {"remote", t.remote},
                               {"rport", t.rport},   {"state", actions::tcp_state_name(t.state)}};
            c.sockets.push_back(ino);
            c.has_tcp = true;
            break;
          }
        }
      } else {
        meta["tcp_error"] = err;
      }
    }
    meta["fds"] = std::move(fds);
  }

  if (!late() && req.want_env) {
    if (auto t = fs::read_file(proc_path(root, pid, "environ"), 256u << 10)) {
      bool trunc = false;
      meta["environ"] = parse_environ(*t, &trunc);
      if (trunc) meta["environ_truncated"] = true;
    }
  }
  if (!late()) meta["tree"] = process_tree(root, pid);

  late();
  meta["deadline_hit"] = c.deadline_hit;
  if (c.deadline_hit) c.bundle.truncated = true;
  return c;
}

void finish_exe(Collected& c, std::string& sha256, std::string& out_copy) {
  sha256.clear();
  out_copy.clear();
  if (c.exe_fd < 0) return;
  std::string data;
  char buf[65536];
  while (data.size() < collect_limits::kMaxExeHash) {
    std::size_t want = std::min<std::size_t>(sizeof buf, collect_limits::kMaxExeHash - data.size());
    ssize_t n = ::read(c.exe_fd, buf, want);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    data.append(buf, static_cast<std::size_t>(n));
  }
  ::close(c.exe_fd);
  c.exe_fd = -1;
  if (data.empty()) return;
  sha256 = collectors::scripts::sha256_hex(data);
  if (c.copy_exe) out_copy = std::move(data);
}

/* ---- ledger ---- */

void Ledger::load(bool& clean, std::vector<Entry>& stopped) const {
  clean = true;
  stopped.clear();
  auto t = fs::read_file(path_, 1u << 20);
  if (!t) return;
  auto j = nlohmann::json::parse(*t, nullptr, false);
  if (!j.is_object()) {
    clean = false;
    return;
  }
  clean = j.value("clean", false);
  auto it = j.find("stopped");
  if (it == j.end() || !it->is_array()) return;
  for (const auto& e : *it) {
    if (!e.is_object() || stopped.size() >= 4096) continue;
    Entry x;
    try {
      x.pid = e.value("pid", 0);
      x.start = e.value("start", std::uint64_t{0});
      x.ts = e.value("ts", std::int64_t{0});
      x.owner_pid = e.value("owner_pid", 0);
      x.owner_start = e.value("owner_start", std::uint64_t{0});
      x.until = e.value("until", std::int64_t{0});
    } catch (...) {
      continue;
    }
    if (x.pid > 1 && x.start && (!x.owner_pid || x.owner_start)) stopped.push_back(x);
  }
}

bool Ledger::save(bool clean) {
  nlohmann::json j = {{"clean", clean}, {"stopped", nlohmann::json::array()}};
  for (const auto& e : entries_)
    j["stopped"].push_back({{"pid", e.pid},
                            {"start", e.start},
                            {"ts", e.ts},
                            {"owner_pid", e.owner_pid},
                            {"owner_start", e.owner_start},
                            {"until", e.until}});
  try {
    fs::write_file_atomic(path_, j.dump(), 0600);
    return true;
  } catch (...) {
    return false;
  }
}

bool Ledger::begin() {
  entries_.clear();
  return save(false);
}

bool Ledger::add(const Entry& e) {
  for (const auto& x : entries_)
    if (x.pid == e.pid && x.start == e.start && x.owner_pid == e.owner_pid && x.owner_start == e.owner_start)
      return save(false);
  entries_.push_back(e);
  return save(false);
}

bool Ledger::remove(int pid, std::uint64_t start) {
  entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                [&](const Entry& x) { return !x.owner_pid && x.pid == pid && x.start == start; }),
                 entries_.end());
  return save(false);
}

bool Ledger::remove_owned(int pid, std::uint64_t start) {
  entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                [&](const Entry& x) { return x.owner_pid == pid && x.owner_start == start; }),
                 entries_.end());
  return save(false);
}

bool Ledger::set_entries(const std::vector<Entry>& list) {
  entries_ = list;
  return save(entries_.empty());
}

bool Ledger::holds(int pid, std::uint64_t start) const {
  for (const auto& x : entries_)
    if (x.pid == pid && x.start == start) return true;
  return false;
}

bool Ledger::close_clean() { return entries_.empty() ? save(true) : save(false); }

/* ---- bundle store ---- */

std::string BundleStore::put(const std::string& data, const std::string& ext, std::int64_t wall_ms, int pid,
                             std::string& err) {
  try {
    fs::ensure_dir(dir_, 0700);
  } catch (const std::exception& e) {
    err = e.what();
    return {};
  }
  char ts[32];
  (void)std::snprintf(ts, sizeof ts, "%013lld", static_cast<long long>(wall_ms < 0 ? 0 : wall_ms));
  std::string id = std::string(ts) + "-" + std::to_string(pid) + "-" + std::to_string(counter_++ % 1000000);
  try {
    fs::write_file_atomic(fs::join(dir_, id + "." + ext), data, 0600);
  } catch (const std::exception& e) {
    err = e.what();
    return {};
  }
  prune();
  return id;
}

void BundleStore::prune() {
  struct F {
    std::string name;
    std::uint64_t size;
  };
  std::vector<F> files;
  if (DIR* d = ::opendir(dir_.c_str())) {
    while (auto* ent = ::readdir(d)) {
      std::string n = ent->d_name;
      if (n.size() < 15 || n[13] != '-' || !(ends_with(n, ".emfb") || ends_with(n, ".exe"))) continue;
      struct stat st {};
      if (::lstat(fs::join(dir_, n).c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;
      files.push_back({n, static_cast<std::uint64_t>(st.st_size)});
    }
    ::closedir(d);
  }
  std::sort(files.begin(), files.end(), [](const F& a, const F& b) { return a.name < b.name; });
  std::uint64_t total = 0;
  for (const auto& f : files) total += f.size;
  std::size_t i = 0;
  /* Never removes the newest file, even when it alone is over the cap. */
  while (i + 1 < files.size() && (files.size() - i > max_files_ || total > max_bytes_)) {
    ::unlink(fs::join(dir_, files[i].name).c_str());
    total -= files[i].size;
    ++i;
  }
}

}
