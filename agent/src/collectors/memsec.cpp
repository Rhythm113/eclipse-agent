/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Memory safety posture collector. The process walk opens /proc/PID/exe
 * once per process: the same descriptor gives the identity of the file
 * (fstat) and, for a binary not seen before, its ELF headers, so a
 * process that exits or execs mid-scan cannot make the agent inspect a
 * different file than the one it names.
 */

#include "collectors/memsec.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <optional>

#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "core/privops.hpp"

namespace eclipse::collectors {

namespace {

using nlohmann::json;

constexpr std::size_t kMaxReported = 2000;
constexpr std::size_t kMaxFdsPerProcess = 65536;
constexpr std::size_t kMaxProcesses = 65536;

std::optional<std::string> read_trim(const std::string& path, std::size_t max = 4096) {
  auto t = fs::read_file(path, max);
  if (!t) return std::nullopt;
  return fs::trim(*t);
}

std::optional<long long> as_num(const std::optional<std::string>& v) {
  if (!v || v->empty()) return std::nullopt;
  std::int64_t n = 0;
  if (!parse_i64(*v, n)) return std::nullopt;
  return n;
}

std::vector<std::string> list_dir(const std::string& path) {
  std::vector<std::string> out;
  DIR* d = ::opendir(path.c_str());
  if (!d) return out;
  while (auto* e = ::readdir(d)) {
    if (e->d_name[0] == '.') continue;
    out.emplace_back(e->d_name);
    if (out.size() >= kMaxProcesses) break;
  }
  ::closedir(d);
  std::sort(out.begin(), out.end());
  return out;
}

bool all_digits(std::string_view s) {
  if (s.empty()) return false;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
  }
  return true;
}

std::string join(const std::vector<std::string>& v, const char* sep) {
  std::string out;
  for (const auto& s : v) {
    if (!out.empty()) out += sep;
    out += s;
  }
  return out;
}

template <typename C>
std::string join_set(const C& c, const char* sep, std::size_t max) {
  std::string out;
  std::size_t n = 0;
  for (const auto& s : c) {
    if (n++ >= max) {
      out += sep;
      out += "...";
      break;
    }
    if (!out.empty()) out += sep;
    out += s;
  }
  return out;
}

json report_json(const ElfReport& r) {
  if (!r.ok) return {{"error", r.error}};
  json j = {{"bits", r.bits},
            {"static", r.is_static},
            {"pie", r.pie},
            {"relro", r.relro},
            {"nx", r.nx},
            {"execstack", r.execstack},
            {"rwx", r.rwx},
            {"fortify", r.fortify},
            {"fortified", r.fortified},
            {"fortifiable", r.fortifiable},
            {"weak", r.weaknesses()}};
  j["canary"] = r.symbols_read ? json(r.canary) : json("unknown");
  if (!r.rpath.empty()) j["rpath"] = printable(r.rpath, 512);
  if (!r.runpath.empty()) j["runpath"] = printable(r.runpath, 512);
  return j;
}

}

std::set<std::string> parse_cpu_flags(std::string_view cpuinfo) {
  std::set<std::string> out;
  for (auto line : lines(cpuinfo)) {
    if (line.substr(0, 5) != "flags" && line.substr(0, 8) != "Features") continue;
    auto colon = line.find(':');
    if (colon == std::string_view::npos) continue;
    for (auto w : words(line.substr(colon + 1))) out.emplace(w);
    break;
  }
  return out;
}

std::vector<KernelCheck> kernel_checks(const std::string& root) {
  std::vector<KernelCheck> out;
  auto sysctl = [&](const char* id) {
    std::string path = "/proc/sys/";
    for (const char* c = id; *c; ++c) path.push_back(*c == '.' ? '/' : *c);
    return read_trim(root + path, 256);
  };
  struct Min {
    const char* id;
    long long min;
    int sev;
    const char* note;
  };
  static const Min kMins[] = {
      {"kernel.kptr_restrict", 1, 4, "kernel addresses are visible to users, which helps defeat KASLR"},
      {"kernel.dmesg_restrict", 1, 3, "users can read the kernel log, which can leak addresses"},
      {"kernel.unprivileged_bpf_disabled", 1, 5, "unprivileged users can load BPF programs"},
      {"kernel.yama.ptrace_scope", 1, 4, "any process can ptrace other processes of the same user"},
      {"kernel.perf_event_paranoid", 2, 3, "unprivileged users can use kernel perf events"},
      {"vm.mmap_min_addr", 4096, 6, "low memory can be mapped, so NULL dereferences become exploitable"},
      {"fs.protected_symlinks", 1, 4, "symlink races in sticky directories are not blocked"},
      {"fs.protected_hardlinks", 1, 4, "hard links to files the user does not own are allowed"},
  };

  if (auto v = as_num(sysctl("kernel.randomize_va_space"))) {
    KernelCheck c{"kernel.randomize_va_space", std::to_string(*v), "2", *v >= 2, 0, ""};
    if (*v == 1) {
      c.severity = 6;
      c.note = "partial ASLR: the heap (brk) is not randomized";
    } else if (*v <= 0) {
      c.severity = 9;
      c.note = "ASLR is disabled: stack, heap and library addresses are predictable";
    }
    out.push_back(c);
  }
  for (const auto& m : kMins) {
    auto v = as_num(sysctl(m.id));
    if (!v) continue;
    KernelCheck c{m.id, std::to_string(*v), ">= " + std::to_string(m.min), *v >= m.min, 0, ""};
    if (!c.ok) {
      c.severity = m.sev;
      c.note = m.note;
    }
    out.push_back(c);
  }
  if (auto v = as_num(sysctl("fs.suid_dumpable"))) {
    /* 2 (suidsafe) is what apport sets on Ubuntu: dumps of setuid programs
       are readable by root only. 1 lets users read them. */
    KernelCheck c{"fs.suid_dumpable", std::to_string(*v), "0 or 2", *v != 1, 0, ""};
    if (!c.ok) {
      c.severity = 5;
      c.note = "core dumps of setuid programs are readable by the user";
    }
    out.push_back(c);
  }

  std::set<std::string> cmdline;
  if (auto t = read_trim(root + "/proc/cmdline", 65536)) {
    for (auto w : words(*t)) cmdline.emplace(w);
  }
  auto boot = [&](const char* id, std::initializer_list<const char*> bad, int sev, const char* note) {
    std::string hit;
    for (const char* b : bad) {
      if (cmdline.count(b)) hit = b;
    }
    KernelCheck c{id, hit.empty() ? "default" : hit, "not set", hit.empty(), 0, ""};
    if (!c.ok) {
      c.severity = sev;
      c.note = note;
    }
    out.push_back(c);
  };
  if (!cmdline.empty()) {
    boot("boot.kaslr", {"nokaslr"}, 6, "kernel address randomization is turned off at boot");
    boot("boot.mitigations", {"mitigations=off"}, 6, "CPU vulnerability mitigations are turned off at boot");
    boot("boot.pti", {"nopti", "pti=off"}, 5, "kernel page table isolation is turned off at boot");
    boot("boot.noexec", {"noexec=off", "noexec32=off"}, 8, "non-executable memory is turned off at boot");
  }

  if (auto info = fs::read_file(root + "/proc/cpuinfo", 8u << 20)) {
    auto flags = parse_cpu_flags(*info);
    if (!flags.empty()) {
      auto cpu = [&](const char* id, const char* flag, const char* off, int sev, const char* note) {
        const bool present = flags.count(flag) > 0;
        KernelCheck c{id, present ? "present" : "absent", "present", present, 0, ""};
        if (!present) {
          const bool disabled = off && cmdline.count(off);
          c.severity = disabled ? sev + 2 : sev;
          c.note = std::string(note) + (disabled ? " (disabled with " + std::string(off) + ")" : " (not offered by the CPU or hypervisor)");
        }
        out.push_back(c);
      };
      cpu("cpu.nx", "nx", "noexec=off", 8, "no-execute pages are not available");
      cpu("cpu.smep", "smep", "nosmep", 3, "the kernel can execute user memory");
      cpu("cpu.smap", "smap", "nosmap", 3, "the kernel can read user memory unchecked");
    }
  }

  const std::string vdir = root + "/sys/devices/system/cpu/vulnerabilities";
  for (const auto& name : list_dir(vdir)) {
    auto v = read_trim(vdir + "/" + name, 1024);
    if (!v) continue;
    KernelCheck c{"cpu.vuln." + slug(name, 40), printable(*v, 200), "Not affected or Mitigation", true, 0, ""};
    if (v->compare(0, 10, "Vulnerable") == 0) {
      c.ok = false;
      c.severity = 5;
      c.note = "the kernel reports this CPU vulnerability as not mitigated";
    }
    out.push_back(c);
  }
  return out;
}

void parse_listen_table(std::string_view text, const std::string& proto, std::map<std::uint64_t, ListenSocket>& out) {
  const bool tcp = proto.compare(0, 3, "tcp") == 0;
  bool first = true;
  for (auto line : lines(text)) {
    if (first) {
      first = false;
      continue;
    }
    auto w = words(line);
    if (w.size() < 10) continue;
    auto local = w[1];
    auto st = w[3];
    if (tcp ? st != "0A" : st != "07") continue;
    auto colon = local.rfind(':');
    if (colon == std::string_view::npos) continue;
    auto addr = local.substr(0, colon);
    int port = 0;
    try {
      port = std::stoi(std::string(local.substr(colon + 1)), nullptr, 16);
    } catch (...) {
      continue;
    }
    if (port <= 0 || port > 65535) continue;
    std::uint64_t ino = 0;
    if (!parse_u64(w[9], ino) || ino == 0) continue;
    ListenSocket s;
    s.proto = proto;
    s.port = port;
    if (addr.size() == 8) {
      s.loopback = addr.substr(6) == "7F";
    } else if (addr.size() == 32) {
      s.loopback = addr == "00000000000000000000000001000000" ||
                   (addr.substr(0, 24) == "0000000000000000FFFF0000" && addr.substr(30) == "7F");
    }
    out[ino] = s;
  }
}

int binary_event_severity(const ElfReport& r, bool listening, bool root) {
  if (!r.ok) return 0;
  const bool serious = r.execstack || !r.nx || r.rwx;
  if (serious) return std::min(9, 7 + (listening ? 1 : 0) + (listening && root ? 1 : 0));
  if (!listening) return 0;
  const bool weak = !r.pie || (r.symbols_read && !r.canary) || r.relro == "none";
  if (!weak) return 0;
  return root ? 6 : 5;
}

MemsecCollector::MemsecCollector(MemsecOptions opt, StateStore* state, std::string root)
    : opt_(opt), state_(state), root_(std::move(root)) {}

void MemsecCollector::scan_kernel(std::int64_t wall_ms, Sink& sink, json& section, std::string& sig) {
  auto checks = kernel_checks(root_);
  json arr = json::array();
  json weak_now = json::object();
  int weak = 0;
  for (const auto& c : checks) {
    json j = {{"id", c.id}, {"value", c.value}, {"want", c.want}, {"ok", c.ok}};
    if (!c.ok) {
      j["severity"] = c.severity;
      j["note"] = c.note;
      weak_now[c.id] = c.value;
      ++weak;
      sig += c.id + "=" + c.value + ";";
    }
    arr.push_back(std::move(j));
  }
  section["kernel"] = std::move(arr);
  section["kernel_weak"] = weak;

  json before = state_ ? state_->get("memsec_kernel") : json();
  if (!before.is_object()) before = json::object();
  for (const auto& c : checks) {
    if (c.ok) {
      if (before.contains(c.id)) {
        Event e;
        e.ts = wall_ms;
        e.category = "memsec";
        e.type = "memsec.kernel.fixed";
        e.severity = 2;
        e.fields = {{"setting", c.id}, {"value", c.value}, {"was", before[c.id]}};
        e.raw = c.id + " is now " + c.value;
        sink.event(std::move(e));
      }
      continue;
    }
    if (before.contains(c.id) && before[c.id] == c.value) continue;
    Event e;
    e.ts = wall_ms;
    e.category = "memsec";
    e.type = "memsec.kernel.weak";
    e.severity = c.severity;
    e.fields = {{"setting", c.id}, {"value", c.value}, {"expected", c.want}, {"note", c.note}};
    e.raw = c.id + " = " + c.value + " (expected " + c.want + "): " + c.note;
    sink.event(std::move(e));
  }
  if (state_) state_->set("memsec_kernel", std::move(weak_now));
}

const ElfReport& MemsecCollector::inspect(int fd, const Key& key) {
  auto it = cache_.find(key);
  if (it == cache_.end()) {
    Cached c;
    c.report = check_elf_fd(fd, key.size);
    it = cache_.emplace(key, std::move(c)).first;
  }
  it->second.seen_scan = scan_;
  return it->second.report;
}

void MemsecCollector::scan_binaries(std::int64_t wall_ms, Sink& sink, json& section, std::string& sig) {
  std::map<std::uint64_t, ListenSocket> sockets;
  for (const char* proto : {"tcp", "tcp6", "udp", "udp6"}) {
    if (auto t = fs::read_file(p(std::string("/proc/net/") + proto), 16u << 20)) parse_listen_table(*t, proto, sockets);
  }

  /* The listening sockets among a process's fds (exe and fd links of
     another user come from the broker in collect, D314). */
  auto walk_fds = [&](int pid, PidSeen& cur) {
    cur.listen_inodes.clear();
    cur.socks_known = false;
    ++fd_walks_;
    std::vector<std::pair<int, std::string>> links;
    if (!privops::proc_fd_links(p("/proc"), pid, links)) return;
    cur.socks_known = true;
    std::size_t n = 0;
    for (const auto& link : links) {
      if (++n > kMaxFdsPerProcess) break;
      const std::string& target = link.second;
      if (target.size() < 9 || target.compare(0, 8, "socket:[") != 0 || target.back() != ']') continue;
      std::uint64_t ino = 0;
      if (!parse_u64(std::string_view(target).substr(8, target.size() - 9), ino)) continue;
      if (sockets.count(ino)) cur.listen_inodes.push_back(ino);
    }
  };
  auto add_listen = [&](Binary& b, const PidSeen& cur) {
    for (const auto ino : cur.listen_inodes) {
      auto s = sockets.find(ino);
      if (s == sockets.end()) continue;
      b.listen.insert(s->second.proto + "/" + std::to_string(s->second.port));
      if (!s->second.loopback) b.exposed = true;
    }
  };

  std::map<Key, Binary> bins;
  std::map<int, PidSeen> seen;
  std::vector<int> kept; /* reused processes whose fds were not walked */
  /* A full look walks every process (kFullLookMs; a clock that went back
     also forces one). */
  const bool full = !full_done_ || wall_ms < full_at_ || wall_ms - full_at_ >= kFullLookMs;
  /* A new listening socket held by a new process: its creator may be a
     kept process that forked it (socket activation, a pre-fork server). */
  bool new_by_new = false;
  const pid_t self = ::getpid();
  for (const auto& name : list_dir(p("/proc"))) {
    if (!all_digits(name)) continue;
    const std::string dir = p("/proc/" + name);
    if (root_.empty() && std::to_string(self) == name) continue;
    const int pid = std::stoi(name.size() > 9 ? std::string("0") : name);
    PidSeen cur;
    cur.start = privops::proc_start(p("/proc"), pid);
    if (auto c = read_trim(dir + "/comm", 64)) cur.comm = *c;
    auto old = pid_seen_.find(pid);
    bool reuse = cur.start != 0 && old != pid_seen_.end() && old->second.start == cur.start &&
                 old->second.comm == cur.comm && cache_.count(old->second.key) != 0;
    if (reuse) {
      /* The file at the path must still be the one running: an upgrade
         that replaced it shows as "(deleted)" only after a fresh look. */
      struct stat ps {};
      reuse = ::stat(p(old->second.path).c_str(), &ps) == 0 && static_cast<std::uint64_t>(ps.st_ino) == old->second.key.ino &&
              static_cast<std::uint64_t>(ps.st_dev) == old->second.key.dev;
    }
    Key key{};
    if (reuse) {
      cur = old->second;
      key = cur.key;
      cache_[key].seen_scan = scan_;
    } else {
      /* Another user's exe and fd links come from the broker in the
         collect process (D314). */
      const int fd = privops::proc_open(p("/proc"), pid, "exe");
      if (fd < 0) continue; /* kernel threads, races, other namespaces */
      struct stat st {};
      if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        continue;
      }
      key = Key{static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino),
                static_cast<std::uint64_t>(st.st_size), static_cast<std::int64_t>(st.st_mtime)};
      inspect(fd, key);
      ::close(fd);
      cur.key = key;
      cur.path = privops::proc_link(p("/proc"), pid, "exe");
    }

    auto& b = bins[key];
    if (b.path.empty()) {
      b.key = key;
      b.path = cur.path;
      const std::string del = " (deleted)";
      if (b.path.size() > del.size() && b.path.compare(b.path.size() - del.size(), del.size(), del) == 0) {
        b.deleted = true;
        b.path.resize(b.path.size() - del.size());
      }
      b.path = printable(b.path, 1024);
    }
    ++b.pids;
    if (auto c = read_trim(dir + "/comm", 64)) {
      if (b.comms.size() < 8) b.comms.insert(printable(*c, 32));
    }
    if (auto status = fs::read_file(dir + "/status", 65536)) {
      for (auto line : lines(*status)) {
        if (line.substr(0, 4) != "Uid:") continue;
        auto w = words(line.substr(4));
        std::int64_t uid = -1;
        if (w.size() >= 2 && parse_i64(w[1], uid)) {
          if (b.uid < 0 || uid == 0) b.uid = static_cast<long>(uid);
        }
        break;
      }
    }
    if (!sockets.empty()) {
      bool walk = full || !(reuse && cur.socks_known);
      for (const auto ino : cur.listen_inodes) {
        if (!sockets.count(ino)) walk = true; /* one it held went: recreated, or closed */
      }
      if (walk) {
        walk_fds(pid, cur);
        if (!reuse) {
          for (const auto ino : cur.listen_inodes) {
            if (!prev_listen_.count(ino)) new_by_new = true;
          }
        }
      } else {
        kept.push_back(pid);
      }
    }
    add_listen(b, cur);
    if (seen.size() < 65536) seen.emplace(pid, std::move(cur));
  }
  /* A listening socket no known process holds is new (or moved to a
     process that was kept): every kept process is walked once more. */
  auto held = [&] {
    std::set<std::uint64_t> h;
    for (const auto& [pid, s] : seen) h.insert(s.listen_inodes.begin(), s.listen_inodes.end());
    return h;
  };
  std::set<std::uint64_t> holders = held();
  bool unknown = false;
  for (const auto& [ino, s] : sockets) {
    if (!holders.count(ino) && !unowned_.count(ino)) {
      unknown = true;
      break;
    }
  }
  if ((unknown || new_by_new) && !kept.empty()) {
    for (const int pid : kept) {
      auto it = seen.find(pid);
      if (it == seen.end()) continue;
      walk_fds(pid, it->second);
    }
    kept.clear();
    /* The first pass added what the kept processes held before: build
       every binary's listening set again from what was walked. */
    for (auto& [k, b] : bins) {
      b.listen.clear();
      b.exposed = false;
    }
    for (const auto& [pid, s] : seen) {
      auto bin = bins.find(s.key);
      if (bin != bins.end()) add_listen(bin->second, s);
    }
    holders = held();
  }
  if (kept.empty()) {
    /* Every process was looked at: what is still unowned stays so. */
    full_at_ = wall_ms;
    full_done_ = true;
    unowned_.clear();
    for (const auto& [ino, s] : sockets) {
      if (!holders.count(ino)) unowned_.insert(ino);
    }
  } else {
    for (auto it = unowned_.begin(); it != unowned_.end();) {
      if (sockets.count(*it)) ++it;
      else it = unowned_.erase(it);
    }
  }
  prev_listen_.clear();
  for (const auto& [ino, s] : sockets) prev_listen_.insert(ino);
  pid_seen_ = std::move(seen);

  /* Forget binaries not seen for a few scans. */
  for (auto it = cache_.begin(); it != cache_.end();) {
    if (it->second.seen_scan + 3 < scan_) it = cache_.erase(it);
    else ++it;
  }

  struct Row {
    const Binary* b;
    const ElfReport* r;
    std::size_t weak;
  };
  std::vector<Row> rows;
  int weak_bins = 0, listening = 0, weak_listening = 0, errors = 0;
  for (const auto& [k, b] : bins) {
    const auto& r = cache_[k].report;
    const auto w = r.weaknesses().size();
    if (!r.ok) ++errors;
    if (w) ++weak_bins;
    if (!b.listen.empty()) {
      ++listening;
      if (w) ++weak_listening;
    }
    rows.push_back({&b, &r, w});
  }
  std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) {
    const bool la = !a.b->listen.empty(), lb = !b.b->listen.empty();
    if (la != lb) return la;
    if (a.weak != b.weak) return a.weak > b.weak;
    return a.b->path < b.b->path;
  });

  json reported = state_ ? state_->get("memsec_reported") : json();
  if (!reported.is_object()) reported = json::object();
  bool reported_changed = false;

  json arr = json::array();
  for (const auto& row : rows) {
    const Binary& b = *row.b;
    const ElfReport& r = *row.r;
    if (arr.size() < static_cast<std::size_t>(opt_.max_binaries)) {
      json j = report_json(r);
      j["path"] = b.path;
      j["comm"] = join_set(b.comms, ",", 5);
      j["pids"] = b.pids;
      j["uid"] = b.uid;
      if (b.deleted) j["deleted"] = true;
      if (!b.listen.empty()) {
        j["listen"] = std::vector<std::string>(b.listen.begin(), b.listen.end());
        j["exposed"] = b.exposed;
      }
      arr.push_back(std::move(j));
    }
    if (row.weak) sig += b.path + ":" + join(r.weaknesses(), ",") + (b.listen.empty() ? "" : ":L") + ";";

    const int sev = binary_event_severity(r, !b.listen.empty(), b.uid == 0);
    if (sev == 0) continue;
    const std::string id = std::to_string(b.key.dev) + ":" + std::to_string(b.key.ino) + ":" +
                           std::to_string(b.key.size) + ":" + std::to_string(b.key.mtime);
    if (reported.contains(id)) continue;
    reported[id] = wall_ms;
    reported_changed = true;
    Event e;
    e.ts = wall_ms;
    e.category = "memsec";
    e.type = "memsec.binary.weak";
    e.severity = sev;
    const auto weak = join(r.weaknesses(), ",");
    e.fields = {{"path", b.path},
                {"comm", join_set(b.comms, ",", 5)},
                {"pids", b.pids},
                {"uid", b.uid},
                {"listen", join_set(b.listen, " ", 16)},
                {"listening", !b.listen.empty()},
                {"exposed", b.exposed},
                {"weaknesses", weak},
                {"pie", r.pie},
                {"relro", r.relro},
                {"nx", r.nx},
                {"execstack", r.execstack},
                {"rwx", r.rwx},
                {"fortify", r.fortify}};
    e.fields["canary"] = r.symbols_read ? json(r.canary) : json("unknown");
    e.raw = b.path + ": missing memory protections: " + weak +
            (b.listen.empty() ? std::string() : " (listening on " + join_set(b.listen, " ", 16) + ")");
    sink.event(std::move(e));
  }
  if (reported_changed && state_) {
    while (reported.size() > kMaxReported) {
      auto when = [](const json& v) -> std::int64_t { return v.is_number_integer() ? v.get<std::int64_t>() : 0; };
      auto oldest = reported.begin();
      for (auto it = reported.begin(); it != reported.end(); ++it) {
        if (when(it.value()) < when(oldest.value())) oldest = it;
      }
      reported.erase(oldest);
    }
    state_->set("memsec_reported", std::move(reported));
  }

  section["binaries"] = std::move(arr);
  section["summary"] = {{"binaries", bins.size()},
                        {"weak", weak_bins},
                        {"listening", listening},
                        {"weak_listening", weak_listening},
                        {"unreadable", errors}};
}

void MemsecCollector::tick(std::int64_t wall_ms, Sink& sink) {
  if (!opt_.enabled) return;
  ++scan_;
  json section = {{"scanned_at", wall_ms}};
  std::string sig;
  scan_kernel(wall_ms, sink, section, sig);
  scan_binaries(wall_ms, sink, section, sig);
  sink.sample(wall_ms, "memsec.kernel_weak", section["kernel_weak"].get<double>());
  sink.sample(wall_ms, "memsec.weak_binaries", section["summary"]["weak"].get<double>());
  sink.sample(wall_ms, "memsec.weak_listening", section["summary"]["weak_listening"].get<double>());
  const bool notify = sig != last_sig_;
  last_sig_ = sig;
  sink.set_section("memsec", std::move(section), notify);
}

}
