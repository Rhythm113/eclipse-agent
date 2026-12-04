/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The tier C /proc scanner. See scanner.hpp.
 */

#include "memf/scanner.hpp"

#include <dirent.h>
#include <unistd.h>

#include <algorithm>

#include "collectors/collector.hpp"
#include "core/fsutil.hpp"
#include "memf/engine.hpp"
#include "memf/procfs.hpp"
#include "memf_events.h"

namespace eclipse::memf {

namespace {

std::string read_link(const std::string& path) {
  char buf[4096];
  ssize_t n = ::readlink(path.c_str(), buf, sizeof buf - 1);
  if (n <= 0) return {};
  return std::string(buf, static_cast<std::size_t>(n));
}

bool bracketed(std::string_view s) { return s.size() >= 3 && s.front() == '[' && s.back() == ']'; }

}

bool web_lineage(const std::map<int, ScanProc>& procs, int pid, const std::set<std::uint32_t>& web, bool self) {
  auto it = procs.find(pid);
  if (it == procs.end()) return false;
  if (self && web.count(it->second.uid)) return true;
  int p = it->second.ppid;
  for (int i = 0; i < scan_limits::kLineage && p > 1; ++i) {
    auto a = procs.find(p);
    if (a == procs.end()) return false;
    if (web.count(a->second.uid)) return true;
    p = a->second.ppid;
  }
  return false;
}

std::vector<Finding> scan_signals(const std::map<int, ScanProc>& procs, const ScanContext& ctx,
                                  const std::function<std::optional<std::string>(int pid)>& read_maps) {
  std::vector<Finding> out;
  for (const auto& [pid, p] : procs) {
    if (p.kernel || p.zombie || ctx.skip.count(pid)) continue;
    auto add = [&](std::uint32_t sig, std::string detail) {
      Finding f;
      f.pid = pid;
      f.start = p.start;
      f.signal = sig;
      f.detail = std::move(detail);
      out.push_back(std::move(f));
    };
    if (kthread_name(p.comm))
      add(MF_S4, p.comm);
    else if (bracketed(p.argv0))
      add(MF_S4, printable(p.argv0, 64));
    if (temp_path(p.exe)) add(MF_S5, p.exe);

    const bool web_self = web_lineage(procs, pid, ctx.web_uids, true);
    if (p.euid == 0 && web_lineage(procs, pid, ctx.web_uids, false)) {
      add(MF_S9, p.comm);
      out.back().flags |= MF_F_WEB;
    }
    if (!web_self) continue;
    if (std::find(ctx.jit.begin(), ctx.jit.end(), p.exe) != ctx.jit.end()) continue;
    auto text = read_maps(pid);
    if (!text) continue;
    for (const auto& m : parse_maps(*text)) {
      if (!m.x) continue;
      std::uint32_t flags = MF_F_WEB;
      if (m.stack())
        flags |= MF_F_STACK;
      else if (m.heap())
        flags |= MF_F_HEAP;
      else if (!m.anonymous() && !m.memfd())
        continue;
      Finding f;
      f.pid = pid;
      f.start = p.start;
      f.signal = MF_S1;
      f.flags = flags;
      f.detail = m.path.empty() ? "anon" : m.path;
      f.addr = m.start;
      f.end = m.end;
      out.push_back(std::move(f));
      break; /* one per process */
    }
  }
  return out;
}

std::map<int, ScanProc> Scanner::read() const {
  std::map<int, ScanProc> out;
  DIR* d = ::opendir(root_.c_str());
  if (!d) return out;
  std::vector<int> pids;
  while (auto* ent = ::readdir(d)) {
    std::uint64_t n = 0;
    if (collectors::parse_u64(ent->d_name, n) && n > 0 && n < (1u << 30)) pids.push_back(static_cast<int>(n));
  }
  ::closedir(d);
  std::sort(pids.begin(), pids.end());
  for (int pid : pids) {
    if (out.size() >= scan_limits::kMaxProcs) break;
    std::string base = root_ + "/" + std::to_string(pid);
    auto st_text = fs::read_file(base + "/stat", 4096);
    Stat st;
    if (!st_text || !parse_stat(*st_text, st)) continue;
    ScanProc p;
    p.pid = pid;
    p.ppid = st.ppid;
    p.start = st.start_time;
    p.comm = st.comm;
    p.zombie = st.state == 'Z' || st.state == 'X';
    if (auto s = fs::read_file(base + "/status", 16384)) {
      Status ps;
      if (parse_status(*s, ps) && ps.has_uid) {
        p.uid = ps.uid[0];
        p.euid = ps.uid[1];
      }
    }
    p.exe = printable(read_link(base + "/exe"), procfs_limits::kMaxPath);
    if (auto cl = fs::read_file(base + "/cmdline", 4096)) {
      auto nul = cl->find('\0');
      p.argv0 = printable(cl->substr(0, nul), 256);
      p.kernel = p.exe.empty() && cl->empty();
    } else {
      p.kernel = p.exe.empty();
    }
    out.emplace(pid, std::move(p));
  }
  return out;
}

std::vector<Finding> Scanner::scan(const ScanContext& ctx) {
  auto procs = read();
  auto all = scan_signals(procs, ctx, [&](int pid) -> std::optional<std::string> {
    return fs::read_file(root_ + "/" + std::to_string(pid) + "/maps", 8u << 20);
  });
  std::vector<Finding> fresh;
  for (auto& f : all) {
    if (seen_.emplace(f.pid, f.start, f.signal).second) fresh.push_back(std::move(f));
  }
  /* Forget processes that are gone (only when the walk saw every one). */
  for (auto it = seen_.begin(); procs.size() < scan_limits::kMaxProcs && it != seen_.end();) {
    auto p = procs.find(std::get<0>(*it));
    if (p == procs.end() || p->second.start != std::get<1>(*it))
      it = seen_.erase(it);
    else
      ++it;
  }
  return fresh;
}

}
