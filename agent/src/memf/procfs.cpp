/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Parsers for /proc/PID/{maps,stat,status,environ} and fd link targets.
 * See procfs.hpp.
 */

#include "memf/procfs.hpp"

#include <algorithm>
#include <cctype>

#include "edr/edr.hpp"
#include "memf_events.h"

namespace eclipse::memf {

namespace {

/* Splits off the next token ended by a space (several spaces count as one). */
std::string_view token(std::string_view& s) {
  std::size_t i = 0;
  while (i < s.size() && s[i] == ' ') ++i;
  std::size_t j = i;
  while (j < s.size() && s[j] != ' ') ++j;
  auto t = s.substr(i, j - i);
  s.remove_prefix(j);
  return t;
}

bool hex64(std::string_view s, std::uint64_t& out) {
  if (s.empty() || s.size() > 16) return false;
  std::uint64_t v = 0;
  for (char c : s) {
    int d;
    if (c >= '0' && c <= '9')
      d = c - '0';
    else if (c >= 'a' && c <= 'f')
      d = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F')
      d = c - 'A' + 10;
    else
      return false;
    v = (v << 4) | static_cast<std::uint64_t>(d);
  }
  out = v;
  return true;
}

bool dec64(std::string_view s, std::uint64_t& out) {
  if (s.empty() || s.size() > 20) return false;
  std::uint64_t v = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    std::uint64_t n = v * 10 + static_cast<std::uint64_t>(c - '0');
    if (n / 10 != v) return false;
    v = n;
  }
  out = v;
  return true;
}

bool dec_int(std::string_view s, int& out) {
  bool neg = false;
  if (!s.empty() && s.front() == '-') {
    neg = true;
    s.remove_prefix(1);
  }
  std::uint64_t v = 0;
  if (!dec64(s, v) || v > 0x7fffffffULL) return false;
  out = neg ? -static_cast<int>(v) : static_cast<int>(v);
  return true;
}

std::string_view trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
  return s;
}

bool ends_with(std::string_view s, std::string_view suf) {
  return s.size() >= suf.size() && s.substr(s.size() - suf.size()) == suf;
}

bool starts_with(std::string_view s, std::string_view pre) { return s.substr(0, pre.size()) == pre; }

bool parse_map_line(std::string_view line, MapEntry& e) {
  auto range = token(line);
  auto dash = range.find('-');
  if (dash == std::string_view::npos) return false;
  if (!hex64(range.substr(0, dash), e.start) || !hex64(range.substr(dash + 1), e.end)) return false;
  if (e.end < e.start) return false;
  auto perms = token(line);
  if (perms.size() != 4) return false;
  e.r = perms[0] == 'r';
  e.w = perms[1] == 'w';
  e.x = perms[2] == 'x';
  e.shared = perms[3] == 's';
  if (!hex64(token(line), e.offset)) return false;
  auto dev = token(line);
  auto colon = dev.find(':');
  std::uint64_t ma = 0, mi = 0;
  if (colon == std::string_view::npos || !hex64(dev.substr(0, colon), ma) || !hex64(dev.substr(colon + 1), mi) ||
      ma > 0xffffffffULL || mi > 0xffffffffULL)
    return false;
  e.dev_major = static_cast<std::uint32_t>(ma);
  e.dev_minor = static_cast<std::uint32_t>(mi);
  if (!dec64(token(line), e.inode)) return false;
  /* The path is the rest after the padding; it may hold spaces. */
  auto p = line;
  while (!p.empty() && p.front() == ' ') p.remove_prefix(1);
  if (p.size() > procfs_limits::kMaxPath) p = p.substr(0, procfs_limits::kMaxPath);
  e.path.assign(p.data(), p.size());
  return true;
}

}

bool MapEntry::deleted() const { return ends_with(path, " (deleted)"); }

bool MapEntry::memfd() const { return starts_with(path, "/memfd:") || starts_with(path, "memfd:"); }

bool MapEntry::special() const {
  return path == "[vdso]" || path == "[vsyscall]" || path == "[vvar]" || path == "[vvar_vclock]" || path == "[uprobes]" ||
         path == "[sigpage]" || path == "[vectors]";
}

bool MapEntry::stack() const { return path == "[stack]" || starts_with(path, "[stack:"); }

std::vector<MapEntry> parse_maps(std::string_view text, bool* truncated) {
  std::vector<MapEntry> out;
  if (truncated) *truncated = false;
  while (!text.empty()) {
    auto nl = text.find('\n');
    auto line = text.substr(0, nl);
    text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
    if (line.empty()) continue;
    if (out.size() >= procfs_limits::kMaxMaps) {
      if (truncated) *truncated = true;
      break;
    }
    MapEntry e;
    if (parse_map_line(line, e)) out.push_back(std::move(e));
  }
  return out;
}

const MapEntry* find_map(const std::vector<MapEntry>& maps, std::uint64_t addr) {
  bool sorted = std::is_sorted(maps.begin(), maps.end(),
                               [](const MapEntry& a, const MapEntry& b) { return a.start < b.start; });
  if (sorted) {
    auto it = std::upper_bound(maps.begin(), maps.end(), addr,
                               [](std::uint64_t a, const MapEntry& m) { return a < m.start; });
    if (it == maps.begin()) return nullptr;
    --it;
    return it->contains(addr) ? &*it : nullptr;
  }
  for (const auto& m : maps)
    if (m.contains(addr)) return &m;
  return nullptr;
}

std::uint32_t classify_addr(const std::vector<MapEntry>& maps, std::uint64_t addr, std::uint64_t* start,
                            std::uint64_t* end) {
  const MapEntry* m = find_map(maps, addr);
  if (!m) return MF_W_NONE;
  if (start) *start = m->start;
  if (end) *end = m->end;
  if (!m->x) return MF_W_NOEXEC;
  if (m->w) return MF_W_WX;
  if (m->memfd()) return MF_W_MEMFD;
  if (m->special()) return MF_W_SPECIAL;
  /* Anonymous, [heap], [stack] and other bracketed names without a file. */
  if (m->anonymous() || (m->inode == 0 && !m->path.empty() && m->path.front() == '[')) return MF_W_ANON;
  return MF_W_FILE;
}

bool parse_stat(std::string_view text, Stat& out) {
  auto open = text.find('(');
  auto close = text.rfind(')');
  if (open == std::string_view::npos || close == std::string_view::npos || close < open) return false;
  if (!dec_int(trim(text.substr(0, open)), out.pid)) return false;
  out.comm = printable(text.substr(open + 1, close - open - 1), 64);
  auto rest = text.substr(close + 1);
  /* Fields from 3 (state) on. */
  std::string_view f[20];
  for (auto& x : f) x = token(rest);
  if (f[0].size() != 1) return false;
  out.state = f[0][0];
  if (!dec_int(f[1], out.ppid)) return false;
  (void)dec_int(f[2], out.pgrp);
  (void)dec_int(f[3], out.session);
  /* starttime is field 22, the 20th after the comm. */
  if (!dec64(f[19], out.start_time)) return false;
  return true;
}

bool parse_status(std::string_view text, Status& out) {
  bool any = false;
  while (!text.empty()) {
    auto nl = text.find('\n');
    auto line = text.substr(0, nl);
    text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
    auto colon = line.find(':');
    if (colon == std::string_view::npos) continue;
    auto key = line.substr(0, colon);
    auto val = trim(line.substr(colon + 1));
    any = true;
    if (key == "Name") {
      out.name = printable(val, 64);
    } else if (key == "State") {
      out.state = printable(val, 32);
    } else if (key == "Pid") {
      (void)dec_int(val, out.pid);
    } else if (key == "PPid") {
      (void)dec_int(val, out.ppid);
    } else if (key == "TracerPid") {
      (void)dec_int(val, out.tracer_pid);
    } else if (key == "Threads") {
      (void)dec_int(val, out.threads);
    } else if (key == "NoNewPrivs") {
      (void)dec_int(val, out.no_new_privs);
    } else if (key == "Seccomp") {
      (void)dec_int(val, out.seccomp);
    } else if (key == "Uid" || key == "Gid") {
      auto* dst = key == "Uid" ? out.uid : out.gid;
      std::string_view v = val;
      for (int i = 0; i < 4; ++i) {
        while (!v.empty() && (v.front() == '\t' || v.front() == ' ')) v.remove_prefix(1);
        std::size_t j = 0;
        while (j < v.size() && v[j] != '\t' && v[j] != ' ') ++j;
        std::uint64_t n = 0;
        if (dec64(v.substr(0, j), n) && n <= 0xffffffffULL) dst[i] = static_cast<std::uint32_t>(n);
        v.remove_prefix(j);
      }
      if (key == "Uid") out.has_uid = true;
    } else if (key == "CapEff") {
      (void)hex64(val, out.cap_eff);
    } else if (key == "CapPrm") {
      (void)hex64(val, out.cap_prm);
    }
  }
  return any;
}

FdTarget parse_fd_link(std::string_view link) {
  FdTarget t;
  auto bracket = [&](std::string_view pre) -> bool {
    if (!starts_with(link, pre) || link.size() < pre.size() + 1 || link.back() != ']') return false;
    std::uint64_t n = 0;
    if (!dec64(link.substr(pre.size(), link.size() - pre.size() - 1), n)) return false;
    t.inode = n;
    return true;
  };
  if (bracket("socket:[")) {
    t.kind = "socket";
  } else if (bracket("pipe:[")) {
    t.kind = "pipe";
  } else if (starts_with(link, "anon_inode:")) {
    t.kind = "anon";
    t.path = printable(link.substr(11), 64);
  } else if (!link.empty() && link.front() == '/') {
    t.kind = "file";
    t.deleted = ends_with(link, " (deleted)");
    t.path = printable(link, procfs_limits::kMaxPath);
  } else {
    t.kind = "other";
    t.path = printable(link, 64);
  }
  return t;
}

bool secret_env_name(std::string_view name) {
  std::string n;
  n.reserve(name.size());
  for (char c : name) n.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  static const char* parts[] = {"password", "passwd", "secret", "token", "apikey",  "api_key",  "private",
                                "credential", "auth",  "cookie", "session", "_pwd",   "_pass",    "_key",
                                "dsn",       "database_url"};
  for (const char* p : parts)
    if (n.find(p) != std::string::npos) return true;
  return n == "pwd_hash" || n == "key" || n == "pass";
}

std::vector<std::string> parse_environ(std::string_view raw, bool* truncated) {
  std::vector<std::string> out;
  if (truncated) *truncated = false;
  while (!raw.empty()) {
    auto z = raw.find('\0');
    auto e = raw.substr(0, z);
    raw.remove_prefix(z == std::string_view::npos ? raw.size() : z + 1);
    if (e.empty()) continue;
    if (out.size() >= procfs_limits::kMaxEnv) {
      if (truncated) *truncated = true;
      break;
    }
    auto eq = e.find('=');
    if (eq != std::string_view::npos && eq > 0 && secret_env_name(e.substr(0, eq))) {
      out.push_back(printable(e.substr(0, std::min<std::size_t>(eq, 128)), 128) + "=***");
      continue;
    }
    out.push_back(edr::mask_text(e.substr(0, procfs_limits::kMaxEnvValue * 2), procfs_limits::kMaxEnvValue));
  }
  return out;
}

std::string printable(std::string_view s, std::size_t max) {
  std::string r;
  r.reserve(std::min(s.size(), max));
  for (char c : s) {
    if (r.size() >= max) break;
    auto u = static_cast<unsigned char>(c);
    r.push_back(u >= 0x20 && u < 0x7f ? c : '?');
  }
  return r;
}

}
