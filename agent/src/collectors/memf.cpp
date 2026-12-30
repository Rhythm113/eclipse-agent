/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Memory forensics collector. See memf.hpp and docs/PLAN.md section 14.
 */

#include "collectors/memf.hpp"

#include <dirent.h>
#include <linux/audit.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pwd.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <sstream>

#include "actions/actions.hpp"
#include "collectors/scripts.hpp"
#include "core/fsutil.hpp"
#include "core/load.hpp"
#include "core/log.hpp"
#include "core/maint.hpp"
#include "core/privops.hpp"
#include "memf/bundle.hpp"
#include "memf/deadman.hpp"
#include "memf/procfs.hpp"
#include "memf_events.h"

namespace eclipse::collectors {

namespace L = memf_limits;

namespace {

constexpr const char* kRuleKey = "eclipse_memf";
constexpr std::uint32_t kWeak = MF_S1 | MF_S2 | MF_S5 | MF_S6 | MF_S8 | MF_S10;
constexpr std::int64_t kEinprogress = -115;
constexpr const char* kCgroupRoot = "/sys/fs/cgroup";

/* Syscall numbers of one audit arch; -1 where the arch has none. */
struct MemfCalls {
  int execve, execveat, connect, dup2, dup3;
};

std::optional<MemfCalls> memf_calls(std::uint32_t arch) {
  switch (arch) {
    case audit::kArchX86_64: return MemfCalls{59, 322, 42, 33, 292};
    case audit::kArchI386: return MemfCalls{11, 358, 362, 63, 330};
    case audit::kArchAarch64: return MemfCalls{221, 281, 203, -1, 24};
    default: return std::nullopt;
  }
}

std::vector<std::uint64_t> calls_of(std::initializer_list<int> nrs) {
  std::vector<std::uint64_t> out;
  for (int n : nrs)
    if (n >= 0) out.push_back(static_cast<std::uint64_t>(n));
  return out;
}

/* Another user's /proc links come from the broker in the collect
   process (D314). */
std::string read_link(const std::string& path) { return privops::readlink_path(path); }

std::string proc_file(const std::string& root, std::uint32_t pid, const char* name) {
  return root + "/" + std::to_string(pid) + "/" + name;
}

std::string base_of(const std::string& p) {
  auto i = p.rfind('/');
  return i == std::string::npos ? p : p.substr(i + 1);
}

std::string strip_deleted(std::string p) {
  static const std::string kDel = " (deleted)";
  if (p.size() > kDel.size() && p.compare(p.size() - kDel.size(), kDel.size(), kDel) == 0)
    p.resize(p.size() - kDel.size());
  return p;
}

const char* mode_name(std::uint32_t m) {
  switch (m) {
    case MF_MODE_SHADOW: return "shadow";
    case MF_MODE_ENFORCE: return "enforce";
    default: return "off";
  }
}

std::string join(const std::vector<std::string>& v, const char* sep) {
  std::string out;
  for (const auto& s : v) {
    if (!out.empty()) out += sep;
    out += s;
  }
  return out;
}

std::int64_t mono_ns_now() { return mono_now_ms() * 1000000; }

std::uint64_t clock_ns(clockid_t id) {
  struct timespec ts {};
  ::clock_gettime(id, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<std::uint64_t>(ts.tv_nsec);
}

/* The kernel's dev_t encoding (new_encode_dev). */
std::uint32_t kdev(dev_t d) { return static_cast<std::uint32_t>((major(d) << 20) | minor(d)); }

std::vector<std::string> words_of(const std::string& line) {
  std::vector<std::string> out;
  std::istringstream in(line);
  std::string w;
  while (in >> w) out.push_back(w);
  return out;
}

using Addrs = std::map<std::string, std::vector<std::array<std::uint8_t, 16>>>;

/* getaddrinfo for each host; IPv4 as mapped addresses. Runs off the
   collector's thread (std::async). */
Addrs resolve_hosts(std::set<std::string> hosts) {
  Addrs out;
  for (const auto& host : hosts) {
    if (privops::Broker* b = privops::broker()) {
      /* The collect process has no network: the broker resolves (D314). */
      std::string err;
      auto& v = out[host];
      for (const auto& text : b->resolve(host, err)) {
        if (v.size() >= 16) break;
        std::array<std::uint8_t, 16> a{};
        in_addr v4{};
        in6_addr v6{};
        if (::inet_pton(AF_INET, text.c_str(), &v4) == 1) {
          a[10] = a[11] = 0xff;
          std::memcpy(a.data() + 12, &v4, 4);
        } else if (::inet_pton(AF_INET6, text.c_str(), &v6) == 1) {
          std::memcpy(a.data(), &v6, 16);
        } else {
          continue;
        }
        v.push_back(a);
      }
      if (v.empty()) out.erase(host);
      continue;
    }
    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) continue;
    auto& v = out[host];
    for (auto* ai = res; ai && v.size() < 16; ai = ai->ai_next) {
      std::array<std::uint8_t, 16> a{};
      if (ai->ai_family == AF_INET) {
        const auto* sin = reinterpret_cast<const struct sockaddr_in*>(ai->ai_addr);
        a[10] = a[11] = 0xff;
        std::memcpy(a.data() + 12, &sin->sin_addr, 4);
      } else if (ai->ai_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(ai->ai_addr);
        std::memcpy(a.data(), &sin6->sin6_addr, 16);
      } else {
        continue;
      }
      if (std::find(v.begin(), v.end(), a) == v.end()) v.push_back(a);
    }
    ::freeaddrinfo(res);
  }
  return out;
}

/* The service name of a cgroup path: its last part without ".service". */
std::string service_name(const std::string& cg) {
  std::string b = base_of(cg);
  static const std::string kSvc = ".service";
  if (b.size() > kSvc.size() && b.compare(b.size() - kSvc.size(), kSvc.size(), kSvc) == 0) b.resize(b.size() - kSvc.size());
  return b;
}

/* The unified cgroup path in /proc/PID/cgroup text ("0::/x.slice/y"). */
std::string unified_cgroup(const std::string& text) {
  std::size_t pos = 0;
  while (pos < text.size()) {
    std::size_t end = text.find('\n', pos);
    if (end == std::string::npos) end = text.size();
    const std::string_view line = std::string_view(text).substr(pos, end - pos);
    if (line.rfind("0::", 0) == 0) return std::string(line.substr(3));
    pos = end + 1;
  }
  return {};
}

void put_addr(std::ostringstream& k, const std::uint8_t a[16]) {
  for (int i = 0; i < 16; ++i) {
    if (i) k << '.';
    k << static_cast<unsigned>(a[i]);
  }
}

}

MemfCollector::MemfCollector(const MemforensicsOptions& opt, std::string state_dir, std::string proc_root)
    : opt_(opt),
      state_dir_(std::move(state_dir)),
      proc_root_(std::move(proc_root)),
      ledger_(fs::join(state_dir_, "memforensics.json")),
      store_(fs::join(fs::join(state_dir_, "memforensics"), "bundles")),
      enforcer_(proc_root_, state_dir_),
      scanner_(proc_root_) {
  if (opt_.mode == "enforce")
    mode_ = MF_MODE_ENFORCE;
  else if (opt_.mode == "off")
    mode_ = MF_MODE_OFF;
  else
    mode_ = MF_MODE_SHADOW;
  base_mode_ = opt_.mode;
  base_egress_ = opt_.egress_allow;
  hz_ = memf::clock_ticks();
  kill_threaded_names_.insert(opt_.kill_threaded.begin(), opt_.kill_threaded.end());
  learned_.set_learn_ms(static_cast<std::int64_t>(std::max(0, opt_.learn_days)) * 86400 * 1000);
}

MemfCollector::~MemfCollector() {
  close_audit();
  if (armed_)
    save_learned(std::chrono::duration_cast<std::chrono::milliseconds>(
                     std::chrono::system_clock::now().time_since_epoch()).count(), true);
  /* A clean stop: the kernel side resumes what it froze and unpins. */
  if (probe_) probe_->shutdown();
  probe_.reset();
  if (armed_) {
    /* Anything still in the ledger is resumed before saying clean. */
    for (const auto& e : std::vector<memf::Ledger::Entry>(ledger_.entries())) {
      if (!e.owner_pid || memf::is_stopped(proc_root_, e.pid, e.start)) memf::signal_checked(proc_root_, e.pid, e.start, SIGCONT);
    }
    ledger_.begin(); /* clears the list */
    ledger_.close_clean();
  }
}

void MemfCollector::set_probe(std::unique_ptr<memf::Probe> p) {
  probe_ = std::move(p);
  probe_set_ = true;
  no_audit_ = true;
}

void MemfCollector::set_enforcer_for_tests(std::string nft, std::vector<std::string> own_peers) {
  enforcer_ = memf::Enforcer(proc_root_, state_dir_, std::move(nft));
  enforcer_.set_own_peers_for_tests(std::move(own_peers));
  enforcer_.configure(opt_);
}

char MemfCollector::tier() const { return probe_ ? info_.tier : 'C'; }

int MemfCollector::fd() const {
  if (probe_) return probe_->fd();
  return sk_.mcast;
}

bool MemfCollector::enforce_withdrawn() const { return !memf::kAutoEnforce && mode_ == MF_MODE_ENFORCE; }

std::uint32_t MemfCollector::effective_mode() const {
  /* D234: until the approval flow exists, enforce runs as shadow, in the
     kernel too. The heavy-load rule (D158) only matters when enforce is on. */
  if (mode_ == MF_MODE_ENFORCE && (!memf::kAutoEnforce || load::memf_shadow())) return MF_MODE_SHADOW;
  return mode_;
}

void MemfCollector::apply_mode() {
  const std::uint32_t eff = effective_mode();
  const bool was = load_shadow_;
  load_shadow_ = memf::kAutoEnforce && mode_ == MF_MODE_ENFORCE && eff != MF_MODE_ENFORCE;
  if (load_shadow_ != was) {
    if (load_shadow_)
      log::warn("memforensics: heavy load: enforce behaves as shadow (", load::reason(), ")");
    else
      log::info("memforensics: load is normal again: enforcing");
  }
  if (!probe_ || eff == applied_mode_) return;
  std::vector<std::uint32_t> uids(web_uids_.begin(), web_uids_.end());
  if (uids.size() > MF_WEB_UIDS) uids.resize(MF_WEB_UIDS);
  if (!probe_->configure(eff, static_cast<std::uint32_t>(std::max(0, opt_.max_actions_per_minute)), uids))
    log::warn("memforensics: cannot write the sensor configuration");
  applied_mode_ = eff;
}

/* ---- start ---- */

bool MemfCollector::apply_control(std::int64_t wall_ms) {
  if (!control_) return false;
  const auto gen = control_->generation();
  if (gen == control_gen_) return false;
  control_gen_ = gen;
  const auto s = control_->get();
  const std::string want = s.mode.value_or(base_mode_);
  std::uint32_t m = MF_MODE_SHADOW;
  if (want == "enforce")
    m = MF_MODE_ENFORCE;
  else if (want == "off")
    m = MF_MODE_OFF;
  bool changed = false;
  if (m != mode_) {
    log::info("memforensics: mode ", mode_name(mode_), " -> ", mode_name(m), s.mode ? " (set by the server)" : " (agent.conf)");
    if (m == MF_MODE_ENFORCE && !memf::kAutoEnforce)
      log::warn("memforensics: enforce is withdrawn (PLAN 14.18, D234): it runs as shadow until the approval flow ships");
    if (armed_ && m == MF_MODE_ENFORCE && memf::kAutoEnforce) {
      enforcer_.configure(opt_);
      enforcer_.load(wall_ms);
    }
    mode_ = m;
    changed = true;
  }
  mode_source_ = s.mode ? "server (memf-control.json)" : "agent.conf";
  auto eg = s.egress ? *s.egress : base_egress_;
  if (eg != opt_.egress_allow) {
    log::info("memforensics: egress allowlist now ", eg.size(), " line(s)", s.egress ? " (set by the server)" : " (agent.conf)");
    opt_.egress_allow = std::move(eg);
    egress_at_ = 0;
    changed = true;
  }
  return changed;
}

void MemfCollector::start(std::int64_t wall_ms, Sink& sink) {
  started_ = true;
  if (mode_ == MF_MODE_OFF) {
    log::info("memforensics: mode off");
    return;
  }
  if (armed_) return;
  armed_ = true;

  for (const auto& name : opt_.web_users) {
    struct passwd pw {};
    struct passwd* res = nullptr;
    std::vector<char> buf(16384);
    if (::getpwnam_r(name.c_str(), &pw, buf.data(), buf.size(), &res) == 0 && res) {
      web_uids_.insert(res->pw_uid);
      web_users_found_.push_back(name);
    }
  }

  recover(wall_ms, sink);
  load_learned();
  enforcer_.configure(opt_);
  if (memf::kAutoEnforce && mode_ == MF_MODE_ENFORCE) {
    enforcer_.load(wall_ms);
  } else {
    /* D234: nothing stays blocked while enforce is withdrawn. */
    enforcer_.withdraw();
  }
  log::info("memforensics: mode ", mode_name(mode_), " (", mode_source_, "), effective ", mode_name(effective_mode()),
            enforce_withdrawn() ? "; enforce withdrawn (D234): no automatic block or kill" : "");
  if (auto t = fs::read_file(proc_root_ + "/sys/kernel/unprivileged_bpf_disabled", 64)) {
    std::uint64_t n = 0;
    if (parse_u64(fs::trim(*t), n)) unpriv_bpf_ = static_cast<int>(n);
  }

  if (!probe_set_) probe_ = memf::Probe::open(reason_);
  if (probe_) {
    info_ = probe_->info();
    probe_->set_freeze_max_ms(opt_.freeze_max_ms);
    /* The sshd exemption (PLAN 23d) is in place before enforce can start. */
    refresh_socket_exempt(wall_ms);
    apply_mode();
    refresh_jit(wall_ms);
    maint_gen_ = 0;
    refresh_maint();
    log::info("memforensics: tier ", std::string(1, info_.tier), " (", info_.flavour, ")");
  } else {
    log::warn("memforensics: no eBPF tier: ", reason_, "; tier C (audit and /proc scanner)");
    if (!no_audit_) open_audit();
    apply_mode();
  }
  refresh_protected(wall_ms);
}

void MemfCollector::freeze_record(int pid, std::uint64_t start, std::int64_t wall_ms) {
  /* D248: the dead-man switch may resume the entry after its deadline and the grace. */
  const std::int64_t until = wall_ms + opt_.freeze_max_ms + 1000LL * opt_.deadman_grace_sec;
  ledger_.add({pid, start, wall_ms, 0, 0, until});
  /* PLAN 23e: a wrapper that ran the child (runuser, su) stops itself when
     the child stops and stays stopped after the child resumes. Its entry
     lets a crash, or unledger_child, resume it. */
  const int pp = memf::parent_pid(proc_root_, pid);
  if (pp <= 1 || privops::is_agent_pid(pp)) return;
  const std::uint64_t ps = memf::proc_start(proc_root_, pp);
  if (ps) ledger_.add({pp, ps, wall_ms, pid, start, until});
}

void MemfCollector::unledger_child(int pid, std::uint64_t start) {
  std::vector<memf::Ledger::Entry> parents;
  for (const auto& e : ledger_.entries())
    if (e.owner_pid == pid && e.owner_start == start) parents.push_back(e);
  /* Resume the parents first, so a crash in between leaves them recorded. */
  for (const auto& p : parents) {
    bool wanted = false;
    for (const auto& e : ledger_.entries())
      if (e.pid == p.pid && e.start == p.start && !(e.owner_pid == pid && e.owner_start == start)) wanted = true;
    if (!wanted && memf::is_stopped(proc_root_, p.pid, p.start)) memf::signal_checked(proc_root_, p.pid, p.start, SIGCONT);
  }
  ledger_.remove(pid, start);
  ledger_.remove_owned(pid, start);
}

void MemfCollector::recover(std::int64_t wall_ms, Sink& sink) {
  bool clean = true;
  std::vector<memf::Ledger::Entry> stopped;
  ledger_.load(clean, stopped);
  unclean_stop_ = !clean;
  nlohmann::json resumed = nlohmann::json::array(), gone = nlohmann::json::array(), parents = nlohmann::json::array();
  for (const auto& e : stopped) {
    if (e.owner_pid) {
      /* A parent a frozen child's wrapper stopped. Only a stopped one is resumed. */
      if (memf::is_stopped(proc_root_, e.pid, e.start) && memf::signal_checked(proc_root_, e.pid, e.start, SIGCONT)) {
        parents.push_back(e.pid);
        ++counts_.recovered;
      }
      continue;
    }
    if (memf::signal_checked(proc_root_, e.pid, e.start, SIGCONT)) {
      resumed.push_back(e.pid);
      ++counts_.recovered;
    } else {
      gone.push_back(e.pid);
    }
  }
  /* D248: releases the dead-man switch made while the agent was down. */
  const nlohmann::json released = memf::take_deadman_log(state_dir_);
  if (!ledger_.begin()) log::warn("memforensics: cannot write the ledger");
  if (!released.empty()) {
    Event dm;
    dm.ts = wall_ms;
    dm.category = "memforensics";
    dm.type = "memf.deadman";
    dm.severity = 5;
    dm.fields = {{"count", released.size()}, {"entries", released}};
    dm.raw = "memory forensics: the dead-man switch resumed " + std::to_string(released.size()) +
             " process(es) while the agent was down (the agent had stopped heartbeating)";
    log::warn(dm.raw);
    sink.event(std::move(dm));
  }
  if (clean && stopped.empty()) return;
  Event ev;
  ev.ts = wall_ms;
  ev.category = "memforensics";
  ev.type = "memf.recovery";
  ev.severity = 5;
  ev.fields = {{"unclean_stop", !clean}, {"resumed", resumed}, {"gone", gone}, {"parents", parents}};
  ev.raw = std::string("memory forensics: the last run ") + (clean ? "stopped cleanly" : "did not stop cleanly") +
           "; resumed " + std::to_string(resumed.size()) + " process(es) it had stopped";
  log::warn(ev.raw);
  sink.event(std::move(ev));
}

void MemfCollector::refresh_jit(std::int64_t wall_ms) {
  /* D171: re-stat the runtimes, so an upgraded one (a new inode) keeps
     its exemption. */
  jit_at_ = wall_ms;
  if (!probe_) return;
  std::vector<std::pair<std::uint64_t, std::uint32_t>> ino;
  for (const auto& p : opt_.jit) {
    struct stat st {};
    if (::stat(p.c_str(), &st) == 0) ino.emplace_back(st.st_ino, kdev(st.st_dev));
  }
  std::sort(ino.begin(), ino.end());
  ino.erase(std::unique(ino.begin(), ino.end()), ino.end());
  if (ino == jit_ino_) return;
  std::vector<memf::JitInode> jit;
  for (const auto& [i, d] : ino) {
    memf::JitInode j;
    j.ino = i;
    j.dev = d;
    jit.push_back(j);
  }
  if (!probe_->set_jit(jit)) {
    log::warn("memforensics: cannot write the JIT runtimes");
    return;
  }
  jit_ino_ = std::move(ino);
}

void MemfCollector::refresh_maint() {
  auto& reg = maint::registry();
  reg.refresh(mono_now_ms());
  const auto gen = reg.generation();
  if (!probe_ || gen == maint_gen_) return;
  /* A new probe did not see what is already running start. */
  const auto seeds = maint_gen_ == 0 ? reg.running() : std::vector<maint::Seed>{};
  maint_gen_ = gen;
  /* Not tried again: a bpf process that was away gets them when it is back
     (privsep/bpfclient.cpp), and a kernel that refuses will refuse again. */
  maint_ok_ = probe_->set_maint(reg.tools(), seeds);
  if (!maint_ok_) log::warn("memforensics: the kernel did not take the package managers; events have no maintenance tag");
}

nlohmann::json MemfCollector::maint_of(std::uint32_t id, std::uint32_t root, std::uint32_t pid, std::uint32_t ppid,
                                       char tier) const {
  auto& reg = maint::registry();
  if (tier != 'C') return reg.describe({id, root}, "kernel");
  auto m = reg.lineage(pid);
  if (m.id == 0) m = reg.lineage(ppid);
  return reg.describe(m, "proc");
}

/* PLAN 23d: the S3 exemptions. Each program is re-stated like refresh_jit,
   so an upgraded binary (a new inode) keeps its exemption within
   kJitRefreshMs. A missing program drops out, which is the safe direction:
   its sockets are then reported again. */
void MemfCollector::refresh_socket_exempt(std::int64_t wall_ms) {
  sx_at_ = wall_ms;
  if (!probe_) return;
  std::vector<memf::SocketExempt> want;
  for (const auto& [path, ports] : opt_.socket_exempt) {
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) continue;
    for (const auto port : ports) {
      memf::SocketExempt s;
      s.ino = st.st_ino;
      s.dev = kdev(st.st_dev);
      s.port = port;
      want.push_back(s);
    }
  }
  std::sort(want.begin(), want.end());
  want.erase(std::unique(want.begin(), want.end()), want.end());
  if (want == socket_exempt_) return;
  if (!probe_->set_socket_exempt(want)) {
    log::warn("memforensics: cannot write the socket exemptions");
    return;
  }
  socket_exempt_ = std::move(want);
}

void MemfCollector::refresh_protected(std::int64_t wall_ms) {
  protect_at_ = wall_ms;
  /* pid 1 and every agent process (D314). */
  std::set<std::uint32_t> want{1};
  for (int ap : privops::agent_pids()) want.insert(static_cast<std::uint32_t>(ap));
  std::vector<std::pair<std::uint64_t, std::uint32_t>> kt;
  {
    /* D228 / PLAN 14.19 stage 2: the auth-chain programs are protected by
       name, always, on top of the configured list. */
    std::map<std::uint32_t, ProtectSeen> seen;
    if (DIR* d = ::opendir(proc_root_.c_str())) {
      while (auto* ent = ::readdir(d)) {
        std::uint64_t n = 0;
        if (!parse_u64(ent->d_name, n) || n == 0 || n >= (1u << 30)) continue;
        const auto pid = static_cast<std::uint32_t>(n);
        memf::Stat ps;
        auto st_text = fs::read_file(proc_file(proc_root_, pid, "stat"), 4096);
        if (!st_text || !memf::parse_stat(*st_text, ps)) continue;
        ProtectSeen cur;
        cur.start = ps.start_time;
        cur.comm = ps.comm;
        auto old = protect_seen_.find(pid);
        if (old != protect_seen_.end() && old->second.start == cur.start && old->second.comm == cur.comm) {
          cur = old->second;
        } else {
          cur.exe = base_of(strip_deleted(read_link(proc_file(proc_root_, pid, "exe"))));
        }
        const std::string& comm = cur.comm;
        const std::string exe = cur.exe;
        if (want.size() < L::kMaxProtected) {
          if (memf::auth_chain_name(comm)) want.insert(pid);
          for (const auto& name : opt_.protected_names) {
            if (name == comm || (!exe.empty() && name == exe)) {
              want.insert(pid);
              break;
            }
          }
        }
        /* D169: the programs whose threaded processes may be killed. */
        if (kt.size() < L::kMaxProtected &&
            (kill_threaded_names_.count(comm) || (!exe.empty() && kill_threaded_names_.count(exe)))) {
          if (!cur.kt_done) {
            struct stat st {};
            const int efd = privops::proc_open(proc_root_, pid, "exe");
            if (efd >= 0) {
              if (::fstat(efd, &st) == 0) {
                cur.kt_ino = st.st_ino;
                cur.kt_dev = kdev(st.st_dev);
                cur.kt_done = true;
              }
              ::close(efd);
            }
          }
          if (cur.kt_done) kt.emplace_back(cur.kt_ino, cur.kt_dev);
        }
        if (seen.size() < 65536) seen.emplace(pid, std::move(cur));
      }
      ::closedir(d);
    }
    protect_seen_ = std::move(seen); /* processes that went are dropped */
  }
  std::sort(kt.begin(), kt.end());
  kt.erase(std::unique(kt.begin(), kt.end()), kt.end());
  if (probe_ && kt != kill_threaded_ino_) {
    std::vector<memf::JitInode> v;
    for (const auto& [i, dv] : kt) {
      memf::JitInode j;
      j.ino = i;
      j.dev = dv;
      v.push_back(j);
    }
    if (probe_->set_kill_threaded(v))
      kill_threaded_ino_ = std::move(kt);
    else
      log::warn("memforensics: cannot write the kill_threaded programs");
  }
  if (want == protected_) return;
  protected_ = std::move(want);
  if (probe_ && !probe_->set_protected(std::vector<std::uint32_t>(protected_.begin(), protected_.end())))
    log::warn("memforensics: cannot write the protected processes");
}

bool MemfCollector::is_protected(std::uint32_t pid) const { return protected_.count(pid) > 0; }

/* ---- tier C: audit ---- */

void MemfCollector::open_audit() {
  std::string err;
  if (!audit::open(sk_, err)) {
    audit_status_ = "unavailable: " + err;
    log::warn("memforensics: audit unavailable: ", err);
    return;
  }
  audit_status_ = sk_.locked ? "locked" : "on";
  if (sk_.locked) return;
  set_rules(false); /* what a crashed run left */
  set_rules(true);
}

void MemfCollector::close_audit() {
  if (rules_ && sk_.ctl >= 0) set_rules(false);
  audit::close(sk_);
  rules_ = false;
}

void MemfCollector::set_rules(bool want) {
  int first_error = 0;
  int added = 0;
  auto apply = [&](std::uint32_t arch, const std::vector<std::uint64_t>& calls,
                   const std::vector<audit::RuleField>& fields) {
    if (calls.empty()) return;
    const int rc = audit::exit_rule(sk_.ctl, !want, arch, calls, fields, kRuleKey);
    if (rc == 0)
      ++added;
    else if (first_error == 0)
      first_error = rc;
  };
  for (auto arch : audit::native_arches()) {
    const auto found = memf_calls(arch);
    if (!found) continue;
    const auto& c = *found;
    /* execve and connect by each web user. */
    for (auto uid : web_uids_)
      apply(arch, calls_of({c.execve, c.execveat, c.connect}), {{AUDIT_UID, AUDIT_EQUAL, uid}});
    /* dup2 and dup3 onto fds 0 to 2 by anyone. */
    apply(arch, calls_of({c.dup2, c.dup3}),
          {{AUDIT_ARG1, AUDIT_LESS_THAN_OR_EQUAL, 2}, {AUDIT_SUCCESS, AUDIT_EQUAL, 1}});
  }
  if (want) {
    /* The minute's re-add (tick) succeeds whether the rules were there or
       not (an existing rule is EEXIST, taken as success), so only a change
       is logged (PLAN 16.2.3 F9: 123 lines in one tier C run). */
    const bool had = rules_;
    const std::string had_error = rules_error_;
    rules_ = added > 0;
    rules_error_ = first_error ? std::strerror(first_error) : std::string();
    if (rules_ && !had)
      log::info("memforensics: audit rules added (", added, ")");
    else if (!rules_ && (had || rules_error_ != had_error))
      log::warn("memforensics: cannot add audit rules: ", rules_error_);
  } else {
    rules_ = false;
  }
}

void MemfCollector::handle_audit(int type, std::string_view text, std::int64_t wall_ms, Sink& sink) {
  constexpr int kSyscall = 1300, kSockaddr = 1306, kEoe = 1320;
  if (type != kSyscall && type != kSockaddr && type != kEoe) return;
  const auto serial = memf::audit_serial(text);
  if (!serial) return;
  const std::int64_t mono = mono_now_ms();
  if (type == kSyscall) {
    memf::AuditSyscall s;
    if (!memf::parse_audit_syscall(text, s) || s.key != kRuleKey) return;
    if (groups_.size() >= L::kMaxAuditPending) groups_.erase(groups_.begin());
    auto& g = groups_[serial];
    g.mono = mono;
    g.sys = std::move(s);
    return;
  }
  auto it = groups_.find(serial);
  if (it == groups_.end()) return; /* not one of ours */
  if (type == kSockaddr) {
    memf::AuditSockaddr a;
    if (memf::parse_audit_sockaddr(text, a)) it->second.addr = a;
    return;
  }
  AuditGroup g = std::move(it->second);
  groups_.erase(it);
  if (g.sys) audit_event(g, wall_ms, sink);
}

void MemfCollector::flush_audit(std::int64_t mono) {
  for (auto it = groups_.begin(); it != groups_.end();) {
    if (mono - it->second.mono > L::kAuditGroupMs)
      it = groups_.erase(it);
    else
      ++it;
  }
}

bool MemfCollector::tcp_on_stdio(int pid, int fd) const {
  const std::string link = read_link(proc_root_ + "/" + std::to_string(pid) + "/fd/" + std::to_string(fd));
  const auto t = memf::parse_fd_link(link);
  if (t.kind != "socket" || t.inode == 0) return false;
  std::vector<actions::TcpConn> conns;
  std::string err;
  if (!actions::tcp_dump(conns, err)) return false;
  for (const auto& c : conns)
    if (c.inode == t.inode) return true;
  return false;
}

void MemfCollector::audit_event(const AuditGroup& g, std::int64_t wall_ms, Sink& sink) {
  if (!g.sys) return;
  const auto& s = *g.sys;
  const auto c = memf_calls(s.arch);
  if (!c || s.pid <= 0) return;
  ++counts_.audit_events;
  const std::int64_t mono = mono_now_ms();
  memf::Hit h;
  h.pid = h.tid = static_cast<std::uint32_t>(s.pid);
  h.ppid = static_cast<std::uint32_t>(std::max(0, s.ppid));
  h.uid = s.uid;
  h.euid = s.euid;
  h.comm = memf::printable(s.comm, MF_COMM_MAX);
  h.nr = s.syscall;
  h.a0 = s.a0;
  h.a1 = s.a1;
  h.a2 = s.a2;
  h.ts = static_cast<std::uint64_t>(mono_ns_now());
  if (web_uids_.count(s.uid)) h.flags |= MF_F_WEB;
  h.prior = prior_bits(h.pid, mono);

  if (s.syscall == c->execve || s.syscall == c->execveat) {
    if (!s.success) return;
    h.hook = MF_HOOK_EXEC;
    h.path = memf::printable(s.exe, MF_PATH_MAX);
    if (memf::temp_path(h.path)) h.signals |= MF_S5;
    if ((h.flags & MF_F_WEB) && memf::s8_program(h.path, opt_.s8_children)) h.signals |= MF_S8;
  } else if (s.syscall == c->connect) {
    if (!(s.success || s.exit == kEinprogress) || !g.addr) return;
    if (!(h.prior & kWeak)) return; /* a connect matters only after a weak signal */
    h.hook = MF_HOOK_CONNECT;
    h.family = g.addr->family;
    h.rport = g.addr->port;
    std::memcpy(h.raddr, g.addr->addr, sizeof h.raddr);
  } else if (s.syscall == c->dup2 || s.syscall == c->dup3) {
    if (!s.success || s.a1 > 2) return;
    if (!tcp_on_stdio(s.pid, static_cast<int>(s.a1))) return;
    h.hook = MF_HOOK_DUP;
    h.fd = static_cast<std::uint32_t>(s.a1);
    h.signals |= MF_S3;
  } else {
    return;
  }
  if (h.signals) add_prior(h.pid, h.signals, mono);
  handle_hit(std::move(h), 'C', wall_ms, sink);
}

std::uint32_t MemfCollector::prior_bits(std::uint32_t pid, std::int64_t mono) const {
  auto it = prior_.find(pid);
  if (it == prior_.end() || mono - it->second.mono > L::kPriorMs) return 0;
  return it->second.bits;
}

void MemfCollector::add_prior(std::uint32_t pid, std::uint32_t bits, std::int64_t mono) {
  if (prior_.size() >= L::kMaxPrior) {
    for (auto it = prior_.begin(); it != prior_.end();)
      it = mono - it->second.mono > L::kPriorMs ? prior_.erase(it) : std::next(it);
    if (prior_.size() >= L::kMaxPrior) prior_.clear();
  }
  auto& p = prior_[pid];
  if (mono - p.mono > L::kPriorMs) p.bits = 0;
  p.bits |= bits;
  p.mono = mono;
}

/* ---- scanner ---- */

void MemfCollector::scan(std::int64_t wall_ms, Sink& sink) {
  scan_at_ = wall_ms;
  ++counts_.scans;
  memf::ScanContext ctx;
  ctx.web_uids = web_uids_;
  ctx.jit = opt_.jit;
  for (auto p : protected_) ctx.skip.insert(static_cast<int>(p));
  for (const auto& f : scanner_.scan(ctx)) handle_finding(f, wall_ms, sink);
}

void MemfCollector::handle_finding(const memf::Finding& f, std::int64_t wall_ms, Sink& sink) {
  memf::Hit h;
  h.hook = 0; /* "scan" */
  h.pid = h.tid = static_cast<std::uint32_t>(f.pid);
  h.signals = f.signal;
  h.flags = f.flags;
  h.ts = static_cast<std::uint64_t>(mono_ns_now());
  h.path = memf::printable(f.detail, MF_PATH_MAX);
  const std::string stat = fs::read_file(proc_file(proc_root_, h.pid, "stat"), 4096).value_or("");
  memf::Stat st;
  if (memf::parse_stat(stat, st)) {
    h.ppid = static_cast<std::uint32_t>(std::max(0, st.ppid));
    h.comm = memf::printable(st.comm, MF_COMM_MAX);
    if (!memf::ticks_match(st.start_time, f.start)) return; /* gone, pid reused */
  } else {
    return;
  }
  if (auto t = fs::read_file(proc_file(proc_root_, h.pid, "status"), 16384)) {
    memf::Status ps;
    if (memf::parse_status(*t, ps) && ps.has_uid) {
      h.uid = ps.uid[0];
      h.euid = ps.uid[1];
    }
  }
  if (f.signal == MF_S1 && f.end > f.addr) {
    memf::Origin o;
    o.addr = f.addr;
    o.start = f.addr;
    o.end = f.end;
    o.kind = 0;
    o.what = MF_W_ANON;
    h.origins.push_back(o);
  }
  handle_hit(std::move(h), 'C', wall_ms, sink);
}

/* ---- hits ---- */

bool MemfCollector::take_budget(std::int64_t wall_ms) {
  const std::int64_t minute = wall_ms / 60000;
  if (minute != budget_minute_) {
    budget_minute_ = minute;
    budget_used_ = 0;
  }
  if (budget_used_ >= opt_.max_actions_per_minute) return false;
  ++budget_used_;
  return true;
}

void MemfCollector::handle_record(const void* data, std::size_t size, std::int64_t wall_ms, Sink& sink) {
  switch (memf::record_type(data, size)) {
    case MF_EV_HIT: {
      memf::Hit h;
      if (memf::decode_hit(data, size, h)) handle_hit(std::move(h), tier(), wall_ms, sink);
      break;
    }
    case MF_EV_TAMPER: {
      memf::Tamper t;
      if (memf::decode_tamper(data, size, t)) handle_tamper(t, wall_ms, sink);
      break;
    }
    default: break;
  }
}

void MemfCollector::count_net(const memf::Hit& h) {
  const bool denied = (h.flags & MF_F_DENIED) != 0;
  if (h.hook == MF_HOOK_EGRESS) {
    ++counts_.egress;
    if (denied) ++counts_.egress_denied;
  } else if (h.hook == MF_HOOK_PAYLOAD) {
    ++counts_.payload;
    if (denied) ++counts_.payload_dropped;
  }
}

/* ---- learned behaviour (PLAN 16.2.4, 27c.2) ---- */

void MemfCollector::load_learned() {
  const std::string path = fs::join(state_dir_, "learned.json");
  auto t = fs::read_file(path, 8u << 20);
  if (!t) return;
  std::string err;
  if (!learned_.parse(*t, err)) log::warn("memforensics: learned behaviour not read (", err, "); starting a new list");
}

void MemfCollector::save_learned(std::int64_t wall_ms, bool force) {
  if (!learned_.dirty() || (!force && wall_ms - learned_saved_at_ < L::kLearnedSaveMs)) return;
  learned_saved_at_ = wall_ms;
  try {
    fs::write_file_atomic(fs::join(state_dir_, "learned.json"), learned_.serialize(), 0600);
    learned_.clean();
  } catch (const std::exception& e) {
    log::warn("memforensics: cannot write the learned behaviour: ", e.what());
  }
}

std::string MemfCollector::web_service_of(std::uint32_t pid) const {
  /* The systemd unit of the process's cgroup (world readable). */
  auto t = fs::read_file(proc_file(proc_root_, pid, "cgroup"), 4096);
  if (!t) return {};
  const std::string cg = fs::trim(unified_cgroup(*t));
  if (cg.empty() || cg == "/") return {};
  return service_name(cg);
}

std::string MemfCollector::service_of(const memf::Hit& h) const {
  if (h.hook == MF_HOOK_EGRESS) {
    auto it = egress_names_.find(static_cast<std::uint32_t>(h.a2));
    if (it != egress_names_.end()) return it->second;
  }
  auto it = egress_cgroups_.find(h.a0);
  return it == egress_cgroups_.end() ? std::string() : it->second;
}

bool MemfCollector::rate_ok(const memf::Hit& h, std::int64_t wall_ms) {
  /* D175: a token bucket per program and signal set. An exec hit is keyed
     by the program it runs, not by the caller, and an S8 exec also by the
     shape of its command line (PLAN 16.2.3 F3, 16.2.4 AC27c.2): keyed by
     the caller, every command a web shell ran shared one bucket, so three
     harmless commands hid S8 for five minutes; and every web shell command
     starts the same /bin/sh, so the program alone is not enough. A command
     not seen in the window always gets its first events through; one
     command run again with other numbers (file names, ids) shares a
     bucket. */
  std::string who = h.comm;
  if (h.hook == MF_HOOK_EXEC && !h.path.empty()) {
    who = "exec:" + h.path;
    if (!h.cmdline.empty()) who += "|" + memf::command_shape(h.cmdline);
  }
  const std::string key = who + "/" + std::to_string(h.signals);
  auto it = buckets_.find(key);
  if (it == buckets_.end()) {
    if (buckets_.size() >= L::kMaxBuckets) {
      for (auto i = buckets_.begin(); i != buckets_.end();)
        i = wall_ms - i->second.at >= L::kRateWindowMs ? buckets_.erase(i) : std::next(i);
      if (buckets_.size() >= L::kMaxBuckets) return false;
    }
    it = buckets_.emplace(key, Bucket{static_cast<double>(L::kRateTokens), wall_ms}).first;
  } else {
    const double refill =
        static_cast<double>(std::max<std::int64_t>(0, wall_ms - it->second.at)) * L::kRateTokens / L::kRateWindowMs;
    it->second.tokens = std::min<double>(L::kRateTokens, it->second.tokens + refill);
    it->second.at = wall_ms;
  }
  if (it->second.tokens < 1.0) return false;
  it->second.tokens -= 1.0;
  return true;
}

void MemfCollector::net_hit(const memf::Hit& h, char tier, std::int64_t wall_ms, Sink& sink) {
  /* An S11 or S7 hit the kernel could not tie to a process (before Linux
     6.1). The kernel has already refused the connection or dropped the
     flow when it may; the agent only reports. */
  ++counts_.hits;
  count_net(h);
  const bool acts = (h.flags & MF_F_ACT) != 0;
  const bool denied = (h.flags & MF_F_DENIED) != 0;
  const auto kind = memf::event_kind(acts, false);
  if (acts)
    ++counts_.intercepted;
  else
    ++counts_.suspect;
  nlohmann::json f = memf::hit_fields(h, mode_name(effective_mode()), tier);
  const std::string svc = service_of(h);
  if (!svc.empty()) f["service_name"] = svc;
  f["pid_known"] = false;
  f["would"] = memf::would(h, tier, acts, false);
  if (denied) f["enforced"] = h.hook == MF_HOOK_EGRESS ? "denied" : "dropped";
  if (load_shadow_) {
    f["load_shadow"] = true;
    f["configured_mode"] = "enforce";
  }
  if (const int lvl = load::level()) f["load_level"] = lvl;

  std::string raw = "memory forensics: ";
  const std::string who = svc.empty() ? std::string("a web service") : svc;
  if (h.hook == MF_HOOK_EGRESS) {
    const auto& e = f["egress"];
    raw += "S11 connection from " + who + " to " + e["addr"].get<std::string>() + " port " +
           std::to_string(e["port"].get<std::uint64_t>()) + " outside its egress allowlist";
    raw += denied ? "; refused by the kernel" : "; not refused (shadow, or no accepted allowlist)";
  } else {
    raw += "S7 shell traffic from " + who + " (" + std::to_string(h.fd) + " bytes)";
    raw += denied ? "; the flow is dropped by the kernel" : "; not dropped (shadow)";
  }
  if (load_shadow_) raw += "; enforce is paused by heavy load";
  Event ev;
  ev.ts = wall_ms;
  ev.category = "memforensics";
  ev.type = kind.type;
  ev.severity = kind.severity;
  ev.raw = std::move(raw);
  ev.fields = std::move(f);
  sink.event(std::move(ev));
}

void MemfCollector::handle_hit(memf::Hit h, char tier, std::int64_t wall_ms, Sink& sink) {
  const bool net = h.hook == MF_HOOK_EGRESS || h.hook == MF_HOOK_PAYLOAD;
  if (net && h.pid == 0) {
    net_hit(h, tier, wall_ms, sink);
    return;
  }
  if (h.pid == 0 || privops::is_agent_pid(static_cast<int>(h.pid))) return;
  ++counts_.hits;
  if (net) count_net(h);
  const std::int64_t mono = mono_now_ms();
  const std::uint32_t kernel_signals = h.signals;

  /* What the kernel could not decide. */
  if (h.flags & (MF_F_UNCHECKED | MF_F_BUSY)) {
    if (auto t = privops::proc_read(proc_root_, static_cast<int>(h.pid), "maps", 8u << 20))
      memf::check_origins(h, memf::parse_maps(*t));
  }
  if (h.flags & MF_F_S5_CAND) {
    bool temp = false;
    if (!h.path.empty()) {
      const std::string full =
          h.path.front() == '/' ? h.path : memf::join_path(read_link(proc_file(proc_root_, h.pid, "cwd")), h.path);
      temp = memf::temp_path(full);
    }
    if (!temp) temp = memf::temp_path(strip_deleted(read_link(proc_file(proc_root_, h.pid, "exe"))));
    if (temp) h.signals |= MF_S5;
  }
  if ((h.flags & MF_F_S8_CAND) && memf::s8_program(h.path, opt_.s8_children)) {
    h.signals |= MF_S8;
    if (probe_ && tier != 'C') probe_->mark(h.pid, MF_S8);
  }
  if (h.hook == MF_HOOK_EXEC && (h.signals & MF_S8)) {
    /* What the web worker's shell runs (sh -c "ping -c 1 x;id"): for the
       analyst, and for the rate-limit key (PLAN 16.2.4 AC27c.2). World
       readable, so no broker call; "" when the process is already gone. */
    if (auto t = fs::read_file(proc_file(proc_root_, h.pid, "cmdline"), 4096))
      h.cmdline = memf::cmdline_text(*t, 512);
  }
  if (tier == 'C' && h.signals) add_prior(h.pid, h.signals, mono);

  const bool is_out = memf::outbound(h) || h.hook == MF_HOOK_EGRESS;

  /* PLAN 16.2.4 27c.2 (D394, D396 to D398): learned behaviour. A weak
     signal and then an outbound connection combine only when the
     destination is new for the program; the cloud metadata address and a
     program in a writable directory are always new (D377, D381). An S8
     exec combines when its service never ran one of the programs. A web
     service's egress (S11) teaches its destinations even with no weak
     signal before it. */
  nlohmann::json learned_f;
  bool out_new = is_out;
  bool child_new = false;
  if (is_out && ((h.prior & kWeak) || h.hook == MF_HOOK_EGRESS)) {
    std::uint8_t a[16] = {};
    if (h.family == AF_INET) {
      a[10] = a[11] = 0xff;
      std::memcpy(a + 12, h.raddr, 4);
    } else {
      std::memcpy(a, h.raddr, 16);
    }
    const std::string dest = memf::dest_key(a, h.rport);
    const std::string prog = strip_deleted(read_link(proc_file(proc_root_, h.pid, "exe")));
    memf::Seen seen = memf::Seen::New;
    std::string why;
    if (memf::metadata_addr(a))
      why = "metadata";
    else if (prog.empty())
      why = "program unknown";
    else if (memf::temp_path(prog))
      why = "writable directory";
    else
      seen = learned_.destination(prog, dest, wall_ms);
    out_new = memf::is_new(seen);
    learned_f = {{"destination", dest}, {"state", memf::seen_name(seen)}, {"new_destination", out_new}};
    if (!why.empty()) learned_f["reason"] = why;
  }
  if (h.hook == MF_HOOK_EXEC && (h.signals & MF_S8)) {
    std::vector<std::string> progs{base_of(h.path)};
    for (auto& p : memf::command_programs(h.cmdline))
      if (std::find(progs.begin(), progs.end(), p) == progs.end()) progs.push_back(std::move(p));
    std::string svc = web_service_of(h.pid);
    if (svc.empty()) svc = "uid:" + std::to_string(h.uid);
    std::vector<std::string> unknown;
    const memf::Seen seen = learned_.children(svc, progs, wall_ms, unknown);
    child_new = memf::is_new(seen);
    learned_f["web_service"] = svc;
    learned_f["children"] = progs;
    learned_f["children_state"] = memf::seen_name(seen);
    if (!unknown.empty()) learned_f["new_programs"] = unknown;
  }

  memf::Verdict v = memf::judge(h.signals, h.prior, h.flags, out_new);
  if (child_new && !v.high) {
    v.combo = true;
    v.act = true;
  }
  bool kernel_acts = (h.flags & MF_F_ACT) != 0;
  if (kernel_acts && (h.flags & MF_F_COMBO) && !v.act && is_out && !out_new &&
      (h.hook == MF_HOOK_CONNECT || h.hook == MF_HOOK_EGRESS)) {
    /* The kernel combines weak-then-connect without the learned lists; the
       destination is learned, so the agent takes it back. A process the
       kernel froze for it is resumed at once (shadow; before enforce
       returns the lists have to reach the kernel, 23d). */
    kernel_acts = false;
    ++learned_taken_back_;
    learned_f["kernel_combo_taken_back"] = true;
    if (h.flags & MF_F_FROZEN) {
      const std::uint64_t st =
          h.start_time ? memf::ns_to_ticks(h.start_time, hz_) : memf::proc_start(proc_root_, static_cast<int>(h.pid));
      if (st) memf::signal_checked(proc_root_, static_cast<int>(h.pid), st, SIGCONT);
      if (probe_) probe_->unfreeze(h.pid);
    }
    h.flags &= ~static_cast<std::uint32_t>(MF_F_ACT | MF_F_COMBO | MF_F_FROZEN | MF_F_DENIED);
  }
  /* D229 / PLAN 14.19 stage 2: an allowed JIT runtime is alert-only; it is
     never frozen, killed or blocked, whatever the signals say. */
  const bool jit = (h.flags & MF_F_JIT) != 0;
  const bool acts = (v.act || kernel_acts) && !jit;
  if (!h.signals && !acts) return; /* the candidates were fine */
  if (!acts && !rate_ok(h, wall_ms)) {
    /* D175: the same program and signals again; one summary a minute. */
    ++counts_.rate_limited;
    ++rate_pending_;
    return;
  }

  const std::uint32_t eff = effective_mode();
  const int lvl = load::level();
  const bool collect_ok = lvl < 3; /* PLAN 14.13: level 3 keeps no bundles */
  const bool kernel_frozen = (h.flags & MF_F_FROZEN) != 0;
  /* D228: the auth chain (the pid or an ancestor is sshd, sudo, su, ...) is
     never frozen, killed or blocked. The alert still goes out. */
  const bool auth = memf::in_auth_chain(proc_root_, static_cast<int>(h.pid));
  const bool prot = (h.flags & MF_F_PROTECTED) || is_protected(h.pid) || auth;
  bool storm = (h.flags & MF_F_STORM) != 0;
  std::uint64_t start =
      h.start_time ? memf::ns_to_ticks(h.start_time, hz_) : memf::proc_start(proc_root_, static_cast<int>(h.pid));
  if (!h.start_time && start && h.ts) {
    /* Tier C names no start time, so it is read now, after the hit. A
       process that started after the hit cannot have made it: the pid was
       reused, and nothing under it is frozen, killed or collected. */
    const std::uint64_t hit_ticks =
        memf::trigger_ticks_at(h.ts, clock_ns(CLOCK_MONOTONIC), clock_ns(CLOCK_BOOTTIME), hz_, 0);
    if (start > hit_ticks + 1) start = 0;
  }

  /* The agent freezes what the kernel left running, when it will collect
     or act on it. */
  bool agent_frozen = false;
  std::int64_t freeze_at = 0;
  if (acts && eff != MF_MODE_OFF && (collect_ok || eff == MF_MODE_ENFORCE) && !kernel_frozen && !prot && !storm &&
      start) {
    if (!kernel_acts && v.combo && !v.high && !take_budget(wall_ms)) storm = true;
    if (!storm) {
      freeze_record(static_cast<int>(h.pid), start, wall_ms);
      if (memf::signal_checked(proc_root_, static_cast<int>(h.pid), start, SIGSTOP)) {
        agent_frozen = true;
        freeze_at = mono_now_ms();
      } else {
        unledger_child(static_cast<int>(h.pid), start);
      }
    }
  }
  if (kernel_frozen && start) freeze_record(static_cast<int>(h.pid), start, wall_ms);
  const bool frozen = kernel_frozen || agent_frozen;
  if (kernel_frozen && !freeze_at) freeze_at = static_cast<std::int64_t>(h.ts / 1000000);

  const auto kind = memf::event_kind(acts && !storm, storm);
  if (storm) {
    const std::int64_t minute = wall_ms / 60000;
    ++counts_.storm;
    if (minute == storm_minute_) {
      ++counts_.storm_suppressed;
      if (frozen && start) {
        memf::signal_checked(proc_root_, static_cast<int>(h.pid), start, SIGCONT);
        unledger_child(static_cast<int>(h.pid), start);
      }
      if (kernel_frozen && probe_) probe_->unfreeze(h.pid);
      return;
    }
    storm_minute_ = minute;
  } else if (acts) {
    ++counts_.intercepted;
  } else {
    ++counts_.suspect;
  }

  /* Collect while frozen, then act (enforce), then resume. */
  bool want_bundle = acts && collect_ok;
  if (acts && !collect_ok) {
    load::count_shed("memforensics_bundle", 1);
    ++counts_.shed;
  }
  if (!acts) {
    if (lvl >= 1) {
      /* PLAN 14.13: under load only acting hits keep a bundle. */
      load::count_shed("memforensics_bundle", 1);
      ++counts_.shed;
    } else {
      const std::int64_t minute = wall_ms / 60000;
      if (minute != bundle_minute_) {
        bundle_minute_ = minute;
        bundle_used_ = 0;
      }
      if (bundle_used_ < L::kBundlesPerMinute) {
        ++bundle_used_;
        want_bundle = true;
      }
    }
  }
  const std::int64_t deadline = frozen ? freeze_at + opt_.freeze_max_ms : mono_now_ms() + opt_.freeze_max_ms;
  bool resumed = !frozen;
  bool deadline_hit = false;
  std::int64_t frozen_ms = 0;
  auto resume = [&]() {
    if (resumed) return;
    resumed = true;
    memf::signal_checked(proc_root_, static_cast<int>(h.pid), start, SIGCONT);
    if (kernel_frozen && probe_) probe_->unfreeze(h.pid);
    frozen_ms = mono_now_ms() - freeze_at;
    unledger_child(static_cast<int>(h.pid), start);
  };
  if (frozen && mono_now_ms() >= deadline) {
    deadline_hit = true;
    resume();
  }
  const bool alive = start && memf::same_process(proc_root_, static_cast<int>(h.pid), start);
  if (!alive) ++counts_.gone;
  std::optional<memf::Collected> col;
  if (alive && want_bundle) {
    memf::CollectRequest req;
    req.proc_root = proc_root_;
    req.hit = h;
    req.start_ticks = start;
    req.deadline_ms = resumed ? mono_now_ms() + opt_.freeze_max_ms : deadline;
    req.max_dump_bytes = static_cast<std::size_t>(std::max(0, opt_.max_dump_bytes));
    if (lvl >= 2) {
      /* PLAN 14.13 level 2: a thin bundle. */
      req.max_dump_bytes = std::min(req.max_dump_bytes, L::kLoadDumpBytes);
      req.want_fds = false;
      req.want_env = false;
    }
    req.redact_names = redact_names_;
    col = memf::collect(req);
    if (col->deadline_hit && !resumed) deadline_hit = true;
  }

  /* D169: a protected process, or a threaded one not in kill_threaded, is
     never killed itself. */
  bool soft = false;
  if (acts && !storm) {
    bool threaded_na = false;
    if (auto t = fs::read_file(proc_file(proc_root_, h.pid, "status"), 16384)) {
      memf::Status ps;
      if (memf::parse_status(*t, ps) && ps.threads > 1) {
        const std::string exe = base_of(strip_deleted(read_link(proc_file(proc_root_, h.pid, "exe"))));
        threaded_na = !kill_threaded_names_.count(h.comm) && !(exe.size() && kill_threaded_names_.count(exe));
      }
    }
    soft = memf::soft_target(h, prot, threaded_na);
  }

  std::optional<nlohmann::json> enforced;
  if (memf::kAutoEnforce && eff == MF_MODE_ENFORCE && acts && !storm && start) {
    memf::EnforceRequest er;
    er.hit = h;
    er.start_ticks = start;
    er.trigger_ticks = memf::trigger_ticks_at(h.ts ? h.ts : clock_ns(CLOCK_MONOTONIC), clock_ns(CLOCK_MONOTONIC),
                                              clock_ns(CLOCK_BOOTTIME), hz_, tier == 'C' ? L::kTierCSlackNs : 0);
    er.soft = soft;
    enforced = enforcer_.act(er, wall_ms);
    ++counts_.enforced;
    const auto& e = *enforced;
    if (e.contains("killed")) counts_.killed += e["killed"].size();
    if (e.contains("destroyed")) counts_.destroyed += e["destroyed"].get<std::uint64_t>();
    if (e.contains("blocked")) counts_.blocked += e["blocked"].size();
    if (e.contains("errors")) counts_.enforce_errors += e["errors"].size();
  }
  resume();
  if (frozen) ++counts_.frozen;
  if (agent_frozen) ++counts_.agent_frozen;
  if (deadline_hit) ++counts_.deadline_hit;

  /* The event. */
  nlohmann::json f = memf::hit_fields(h, mode_name(eff), tier);
  if (h.hook == 0) f["hook"] = "scan";
  /* The packet hooks do not run in the process, so /proc answers for them. */
  if (auto m = maint_of(h.maint_tool, h.maint_pid, h.pid, h.ppid, net ? 'C' : tier); m.is_object()) f["maint"] = std::move(m);
  if (!h.cmdline.empty()) f["cmdline"] = h.cmdline;
  if (!learned_f.empty()) f["learned"] = learned_f;
  if (net) {
    const std::string svc = service_of(h);
    if (!svc.empty()) f["service_name"] = svc;
  }
  f["verdict"] = {{"acts", acts},
                  {"combo", v.combo},
                  {"high", memf::signal_names(v.high)},
                  {"kernel_signals", memf::signal_names(kernel_signals)}};
  f["frozen"] = kernel_frozen ? "kernel" : agent_frozen ? "agent" : "no";
  if (frozen) f["frozen_ms"] = frozen_ms;
  f["protected"] = prot;
  f["auth_chain"] = auth;
  if (jit) f["alert_only"] = "jit";
  f["deadline_hit"] = deadline_hit;
  f["start_ticks"] = start;
  f["alive"] = alive;
  f["would"] = memf::would(h, tier, acts && !storm, col && col->has_tcp, soft);
  if (enforced) f["enforce"] = *enforced;
  if (load_shadow_) {
    f["load_shadow"] = true;
    f["configured_mode"] = "enforce";
  }
  if (enforce_withdrawn()) { /* D234: the event says enforce is configured but withdrawn */
    f["configured_mode"] = "enforce";
    f["enforce_withdrawn"] = true;
  }
  if (lvl) f["load_level"] = lvl;
  if (col) {
    std::string sha, copy;
    memf::finish_exe(*col, sha, copy);
    if (col->meta.contains("tree")) f["tree"] = col->meta["tree"];
    if (!col->exe_path.empty()) {
      f["exe"] = {{"path", memf::printable(col->exe_path, memf::procfs_limits::kMaxPath)}, {"sha256", sha}};
    }
    nlohmann::json meta = {{"hit", f}, {"process", col->meta}};
    col->bundle.meta_json = meta.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    const std::string data = memf::encode(col->bundle);
    std::string err;
    const std::string id = store_.put(data, "emfb", wall_ms, static_cast<int>(h.pid), err);
    if (id.empty()) {
      ++counts_.bundle_errors;
      f["bundle_error"] = err;
      log::warn("memforensics: cannot store a bundle: ", err);
    } else {
      ++counts_.bundles;
      f["bundle"] = {{"id", id},
                     {"sha256", scripts::sha256_hex(data)},
                     {"size", data.size()},
                     {"truncated", col->bundle.truncated}};
    }
    if (!copy.empty()) {
      const std::string xid = store_.put(copy, "exe", wall_ms, static_cast<int>(h.pid), err);
      if (!xid.empty() && f.contains("exe")) f["exe"]["copy"] = xid;
    }
  }

  Event ev;
  ev.ts = wall_ms;
  ev.category = "memforensics";
  ev.type = kind.type;
  ev.severity = kind.severity;
  std::string raw = "memory forensics: " + join(memf::signal_names(h.signals), ",") + " in pid " +
                    std::to_string(h.pid) + " (" + h.comm + ") at " + f["hook"].get<std::string>();
  if (kernel_frozen)
    raw += "; frozen by the kernel for " + std::to_string(frozen_ms) + " ms";
  else if (agent_frozen)
    raw += "; frozen by the agent for " + std::to_string(frozen_ms) + " ms";
  if (auth)
    raw += "; auth chain (sshd, sudo, su, login), not frozen";
  else if (prot)
    raw += "; protected process, not frozen";
  if (jit) raw += "; allowed JIT runtime, alert only";
  if (storm) raw += "; over the per-minute action limit, not frozen";
  if (enforced) {
    const auto& e = *enforced;
    raw += "; enforce killed " + std::to_string(e.value("killed", nlohmann::json::array()).size()) +
           " process(es), ended " + std::to_string(e.value("destroyed", 0)) + " connection(s), blocked " +
           std::to_string(e.value("blocked", nlohmann::json::array()).size()) + " address(es)";
    const auto errs = e.value("errors", nlohmann::json::array()).size();
    if (errs) raw += " (" + std::to_string(errs) + " error(s))";
  } else {
    std::vector<std::string> w;
    for (const auto& x : f["would"]) w.push_back(x.get<std::string>());
    if (!w.empty()) raw += "; enforce would " + join(w, ", ");
    if (load_shadow_ && acts) raw += "; enforce is paused by heavy load";
  }
  ev.raw = std::move(raw);
  ev.fields = std::move(f);
  sink.event(std::move(ev));
}

void MemfCollector::handle_tamper(const memf::Tamper& t, std::int64_t wall_ms, Sink& sink) {
  /* systemd stops and restarts the agent with signals: not tampering. */
  if (t.kind == MF_T_SIGNAL && t.pid == 1) return;
  ++counts_.tamper;
  const auto key = std::make_tuple(t.pid, t.kind, t.sig);
  auto it = tamper_seen_.find(key);
  if (it != tamper_seen_.end() && wall_ms - it->second < L::kTamperDedupeMs) return;
  if (tamper_seen_.size() >= L::kMaxDedupe) {
    for (auto i = tamper_seen_.begin(); i != tamper_seen_.end();)
      i = wall_ms - i->second >= L::kTamperDedupeMs ? tamper_seen_.erase(i) : std::next(i);
    if (tamper_seen_.size() >= L::kMaxDedupe) tamper_seen_.clear();
  }
  tamper_seen_[key] = wall_ms;
  Event ev;
  ev.ts = wall_ms;
  ev.category = "memforensics";
  ev.type = "agent.tamper";
  ev.severity = 9;
  ev.fields = {{"kind", memf::tamper_kind_name(t.kind)},
               {"pid", t.pid},
               {"uid", t.uid},
               {"comm", t.comm},
               {"target", t.target},
               {"tree", memf::process_tree(proc_root_, static_cast<int>(t.pid))}};
  if (auto m = maint_of(t.maint_tool, t.maint_pid, t.pid, 0, 'A'); m.is_object()) ev.fields["maint"] = std::move(m);
  if (t.kind == MF_T_SIGNAL) {
    ev.fields["signal"] = t.sig;
  } else if (t.kind == MF_T_PTRACE) {
    ev.fields["request"] = t.sig;
  } else if (t.kind == MF_T_BPF) {
    /* D178: a write to one of our maps, or a bpf command on our links. */
    const bool map_write = (t.sig & MF_BPF_MAP_WRITE) != 0;
    ev.fields["map_write"] = map_write;
    if (!map_write) ev.fields["command"] = t.sig;
    ev.fields["object_id"] = t.target;
  }
  ev.raw = std::string("memory forensics: ") + memf::tamper_kind_name(t.kind) + " on the agent by pid " +
           std::to_string(t.pid) + " (" + t.comm + ", uid " + std::to_string(t.uid) + ")";
  if (t.kind == MF_T_SIGNAL) ev.raw += ", signal " + std::to_string(t.sig);
  if (t.kind == MF_T_BPF)
    ev.raw += (t.sig & MF_BPF_MAP_WRITE) ? ", a map opened for writing" : ", bpf command " + std::to_string(t.sig);
  sink.event(std::move(ev));
}

/* ---- housekeeping ---- */

void MemfCollector::housekeeping(std::int64_t wall_ms, Sink& sink) {
  last_wall_ = wall_ms;
  apply_mode();
  /* Expired blocks leave the list and blocks.json in every mode, so a
     host that left enforce keeps no stale file (nft times them out). */
  enforcer_.expire(wall_ms);

  if (rate_pending_ && wall_ms - rate_report_at_ >= L::kRateReportMs) {
    Event ev;
    ev.ts = wall_ms;
    ev.category = "memforensics";
    ev.type = "memf.rate_limited";
    ev.severity = 4;
    ev.fields = {{"count", rate_pending_}, {"window_sec", L::kRateWindowMs / 1000}, {"per_key", L::kRateTokens}};
    ev.raw = "memory forensics: " + std::to_string(rate_pending_) +
             " repeated suspect hit(s) not reported (the same program and signals more than " +
             std::to_string(L::kRateTokens) + " times in " + std::to_string(L::kRateWindowMs / 60000) + " minutes)";
    sink.event(std::move(ev));
    rate_pending_ = 0;
    rate_report_at_ = wall_ms;
  }

  if (!probe_) return;
  probe_->heartbeat();

  /* What the kernel watchdog resumed because the agent was too slow. */
  for (const auto& r : probe_->take_resumed()) {
    ++counts_.watchdog;
    for (const auto& e : std::vector<memf::Ledger::Entry>(ledger_.entries()))
      if (!e.owner_pid && e.pid == static_cast<int>(r.pid)) unledger_child(e.pid, e.start);
    Event ev;
    ev.ts = wall_ms;
    ev.category = "memforensics";
    ev.type = "memf.watchdog";
    ev.severity = 6;
    ev.fields = {{"pid", r.pid}, {"reason", r.reason}, {"resumed", r.resumed}};
    ev.raw = "memory forensics: the kernel watchdog resumed pid " + std::to_string(r.pid) + " (" + r.reason + ")";
    sink.event(std::move(ev));
  }

  /* D177: the links still attached. */
  if (wall_ms - links_at_ >= L::kLinksMs) {
    links_at_ = wall_ms;
    for (const auto& name : probe_->check_links()) {
      ++counts_.detached;
      Event ev;
      ev.ts = wall_ms;
      ev.category = "memforensics";
      ev.type = "agent.tamper";
      ev.severity = 9;
      ev.fields = {{"kind", "bpf_detached"}, {"link", name}, {"reattached", true}};
      ev.raw = "memory forensics: the " + name + " program was detached; attached again";
      log::warn(ev.raw);
      sink.event(std::move(ev));
    }
  }

  /* D161: lost records mean the sensor was blind for a while. */
  const std::uint64_t drops = probe_->drops();
  load::note_ring_drops("memforensics", drops);
  if (drops > drops_reported_ && wall_ms - blind_at_ >= L::kBlindMs) {
    ++counts_.blind;
    Event ev;
    ev.ts = wall_ms;
    ev.category = "memforensics";
    ev.type = "memf.blind";
    ev.severity = 7;
    ev.fields = {{"lost", drops - drops_reported_}, {"total", drops}};
    ev.raw = "memory forensics: " + std::to_string(drops - drops_reported_) +
             " sensor record(s) lost (the ring buffer was full)";
    sink.event(std::move(ev));
    drops_reported_ = drops;
    blind_at_ = wall_ms;
  }

  if (wall_ms - jit_at_ >= L::kJitRefreshMs) refresh_jit(wall_ms);
  refresh_maint(); /* looks at the disk every maint::kRefreshMs */
  if (wall_ms - sx_at_ >= L::kJitRefreshMs) refresh_socket_exempt(wall_ms);
  if (wall_ms - egress_at_ >= L::kEgressRefreshMs) refresh_egress(wall_ms);
}

void MemfCollector::refresh_egress(std::int64_t wall_ms) {
  egress_at_ = wall_ms;
  if (!probe_ || web_uids_.empty()) return;

  if (resolving_.valid() && resolving_.wait_for(std::chrono::seconds(0)) == std::future_status::ready)
    resolved_ = resolving_.get();

  /* The allowlist lines: SERVICE DEST[/LEN] [PORT,PORT]. */
  struct Line {
    std::string svc, dest;
    std::vector<std::uint16_t> ports;
  };
  std::vector<Line> lines;
  std::set<std::string> hosts, bad;
  std::vector<std::string> notes;
  for (const auto& text : opt_.egress_allow) {
    const auto w = words_of(text);
    if (w.size() < 2 || w.size() > 3) {
      if (!w.empty()) bad.insert(w[0]);
      notes.push_back("bad egress_allow line: " + text);
      continue;
    }
    Line l{w[0], w[1], {}};
    bool ok = true;
    if (w.size() == 3) {
      std::stringstream ps(w[2]);
      std::string p;
      while (std::getline(ps, p, ',')) {
        std::uint64_t n = 0;
        if (!parse_u64(p, n) || n == 0 || n > 65535 || l.ports.size() >= 8) {
          ok = false;
          break;
        }
        l.ports.push_back(static_cast<std::uint16_t>(n));
      }
    }
    if (!ok) {
      bad.insert(l.svc);
      notes.push_back("bad egress_allow ports: " + text);
      continue;
    }
    memf::Cidr c;
    if (!memf::parse_cidr(l.dest, c)) {
      hosts.insert(l.dest);
    } else if (memf::cidr_covers_metadata(c)) {
      /* D381: never accepted into an allowlist. A network that holds it is
         kept; the kernel reports the metadata address whatever it says. */
      if (c.prefix == 128) {
        notes.push_back("egress_allow line refused, the cloud metadata address is never allowed: " + text);
        continue;
      }
      notes.push_back("egress_allow line holds the cloud metadata address, which stays reported: " + text);
    }
    lines.push_back(std::move(l));
  }
  if (!hosts.empty() && !resolving_.valid() && wall_ms - resolve_at_ >= L::kResolveMs) {
    resolve_at_ = wall_ms;
    resolving_ = std::async(std::launch::async, resolve_hosts, hosts);
  }

  /* The cgroups of the web users' processes. */
  std::set<std::pair<std::string, std::string>> found; /* name, cgroup path */
  if (DIR* d = ::opendir(proc_root_.c_str())) {
    while (auto* ent = ::readdir(d)) {
      std::uint64_t n = 0;
      if (!parse_u64(ent->d_name, n) || n == 0 || n >= (1u << 30)) continue;
      struct stat st {};
      const std::string dir = proc_root_ + "/" + ent->d_name;
      if (::stat(dir.c_str(), &st) != 0 || !web_uids_.count(st.st_uid)) continue;
      const auto t = fs::read_file(dir + "/cgroup", 4096);
      if (!t) continue;
      const std::string cg = fs::trim(unified_cgroup(*t));
      if (cg.empty() || cg == "/") continue;
      found.emplace(service_name(cg), cg);
    }
    ::closedir(d);
  }

  memf::EgressConfig cfg;
  std::map<std::uint32_t, std::string> names;
  std::map<std::uint64_t, std::string> cgroups;
  for (const auto& [name, cg] : found) {
    if (cfg.services.size() >= L::kMaxEgressServices) break;
    struct stat st {};
    const std::string path = std::string(kCgroupRoot) + cg;
    if (::stat(path.c_str(), &st) != 0) continue;
    memf::EgressService s;
    s.cgid = st.st_ino;
    s.id = static_cast<std::uint32_t>(cfg.services.size() + 1);
    s.path = path;
    bool has = false, complete = !bad.count(name);
    for (const auto& l : lines) {
      if (l.svc != name) continue;
      has = true;
      std::vector<memf::Cidr> dests;
      memf::Cidr c;
      if (memf::parse_cidr(l.dest, c)) {
        dests.push_back(c);
      } else {
        auto it = resolved_.find(l.dest);
        if (it == resolved_.end() || it->second.empty()) {
          complete = false;
          continue;
        }
        for (const auto& a : it->second) {
          if (memf::metadata_addr(reinterpret_cast<const std::uint8_t*>(a.data()))) continue; /* D381 */
          memf::Cidr x;
          std::memcpy(x.addr, a.data(), 16);
          x.prefix = 128;
          dests.push_back(x);
        }
      }
      for (const auto& dst : dests) {
        memf::EgressAllow a;
        a.cgid = s.cgid;
        std::memcpy(a.addr, dst.addr, 16);
        a.prefix = static_cast<std::uint32_t>(dst.prefix);
        a.ports = l.ports;
        cfg.allow.push_back(std::move(a));
      }
    }
    /* Refusing on a partial list would break the service: a service with
       an unresolved or bad line is only reported. */
    s.accepted = has && complete;
    if (has && !complete) notes.push_back(name + ": allowlist incomplete (unresolved or bad lines); report only");
    names[s.id] = name;
    cgroups[s.cgid] = name;
    cfg.services.push_back(std::move(s));
  }

  /* Always passing: the agent's server, allow_cidrs; payload_skip_cidrs
     are not inspected. */
  std::map<std::pair<int, std::array<std::uint8_t, 16>>, std::uint8_t> nets;
  for (const auto& p : memf::agent_peers(proc_root_)) {
    std::array<std::uint8_t, 16> a{};
    if (memf::parse_addr16(p, a.data())) nets[{128, a}] |= EG_NET_PASS;
  }
  auto add_cidrs = [&](const std::vector<std::string>& v, std::uint8_t flag) {
    for (const auto& text : v) {
      memf::Cidr c;
      if (!memf::parse_cidr(text, c)) continue;
      std::array<std::uint8_t, 16> a{};
      std::memcpy(a.data(), c.addr, 16);
      nets[{c.prefix, a}] |= flag;
    }
  };
  add_cidrs(opt_.allow_cidrs, EG_NET_PASS);
  add_cidrs(opt_.payload_skip_cidrs, EG_NET_NOPAYLOAD);
  for (const auto& [k, flags] : nets) {
    memf::EgressNet n;
    std::memcpy(n.addr, k.second.data(), 16);
    n.prefix = static_cast<std::uint32_t>(k.first);
    n.flags = flags;
    cfg.nets.push_back(n);
  }

  std::ostringstream k;
  for (const auto& s : cfg.services) k << 's' << s.cgid << ':' << s.id << ':' << s.accepted << ':' << s.path << ';';
  for (const auto& a : cfg.allow) {
    k << 'a' << a.cgid << ':';
    put_addr(k, a.addr);
    k << '/' << a.prefix << ':';
    for (auto p : a.ports) k << p << ',';
    k << ';';
  }
  for (const auto& n : cfg.nets) {
    k << 'n';
    put_addr(k, n.addr);
    k << '/' << n.prefix << ':' << static_cast<unsigned>(n.flags) << ';';
  }
  const std::string key = cfg.services.empty() ? std::string() : k.str();
  /* PLAN 16.2.3 F2: a line naming no attached service matched nothing and
     was dropped without a word ("php-fpm" for the unit php8.3-fpm). */
  std::set<std::string> attached, unknown;
  for (const auto& [name, cg] : found) attached.insert(name);
  for (const auto& l : lines)
    if (!attached.count(l.svc)) unknown.insert(l.svc);
  if (!unknown.empty()) {
    const std::vector<std::string> u(unknown.begin(), unknown.end()), a(attached.begin(), attached.end());
    notes.push_back("egress_allow names no attached service: " + join(u, ", ") +
                    " (attached: " + (a.empty() ? std::string("none") : join(a, ", ")) +
                    "; a service is named by its systemd unit, e.g. php8.3-fpm)");
  }
  egress_names_ = std::move(names);
  egress_cgroups_ = std::move(cgroups);
  const std::string note = join(notes, "; ");
  if (note != egress_note_logged_) {
    if (!note.empty()) log::warn("memforensics: egress: ", note);
    egress_note_logged_ = note;
  }
  if (key == egress_key_) {
    if (egress_error_.rfind("load: ", 0) != 0) egress_error_ = note;
    return;
  }
  std::string err;
  if (probe_->set_egress(cfg, err)) {
    egress_key_ = key;
    egress_error_ = note;
    log::info("memforensics: egress: ", cfg.services.size(), " service(s), ", cfg.allow.size(), " allowlist entries");
  } else {
    const std::string e = "load: " + (err.empty() ? std::string("cannot load the egress programs") : err);
    if (e != egress_error_) log::warn("memforensics: egress: ", e);
    egress_error_ = e;
  }
}

/* ---- loop ---- */

void MemfCollector::tick(std::int64_t wall_ms, Sink& sink) {
  if (!started_) {
    (void)apply_control(wall_ms);
    start(wall_ms, sink);
    if (mode_ != MF_MODE_OFF) scan(wall_ms, sink); /* what was there before the agent */
  } else if (apply_control(wall_ms)) {
    if (mode_ != MF_MODE_OFF && !armed_) {
      start(wall_ms, sink);
      scan(wall_ms, sink);
    }
    apply_mode();
    publish(sink, true);
  }
  if (mode_ == MF_MODE_OFF) {
    publish(sink, false);
    return;
  }
  /* D248: the dead-man switch releases the freezes once this stops being written. */
  if (armed_ && wall_ms - heartbeat_at_ >= memf::kHeartbeatEveryMs) {
    heartbeat_at_ = wall_ms;
    if (!memf::write_heartbeat(memf::heartbeat_file(state_dir_), wall_ms))
      log::warn("memforensics: cannot write the heartbeat file");
  }
  if (wall_ms - protect_at_ >= L::kProtectRefreshMs) refresh_protected(wall_ms);
  save_learned(wall_ms, false);
  housekeeping(wall_ms, sink);
  if (!probe_) {
    refresh_maint();
    if (!no_audit_) {
      if (sk_.mcast < 0 && wall_ms - audit_at_ >= L::kAuditRetryMs) {
        audit_at_ = wall_ms;
        open_audit();
      } else if (sk_.ctl >= 0 && !sk_.locked && wall_ms - audit_at_ >= L::kAuditRetryMs) {
        /* auditctl -D deletes them; adding again is harmless. */
        audit_at_ = wall_ms;
        set_rules(true);
      }
    }
    flush_audit(mono_now_ms());
    /* PLAN 14.13 shed load by pausing the /proc scanner from level 2, which
       switched tier C's only sensor for S1, S4 and S9 off on a busy host
       (PLAN 16.2.3 F8). It now slows down instead (AC27c.3). */
    scan_every_sec_ = memf::scan_interval_sec(opt_.scan_interval_sec, load::level());
    if (wall_ms - scan_at_ >= static_cast<std::int64_t>(scan_every_sec_) * 1000) scan(wall_ms, sink);
  }
  publish(sink, false);
}

void MemfCollector::on_readable(std::int64_t wall_ms, Sink& sink) {
  if (probe_) {
    probe_->heartbeat();
    probe_->consume([&](const void* data, std::size_t size) {
      /* As in edr.cpp: an error must not make the ring stand still. */
      try {
        handle_record(data, size, wall_ms, sink);
      } catch (const std::exception& ex) {
        if (bad_records_++ % 1000 == 0) log::warn("memforensics: a record was skipped: ", ex.what());
      }
    });
    return;
  }
  if (sk_.mcast < 0) return;
  std::string err;
  const bool ok =
      audit::read(sk_.mcast, [&](int type, std::string_view text) { handle_audit(type, text, wall_ms, sink); }, err);
  if (!ok) {
    log::warn("memforensics: audit read failed: ", err);
    close_audit();
    audit_status_ = "unavailable: " + err;
  }
}

void MemfCollector::publish(Sink& sink, bool notify) {
  nlohmann::json s;
  s["mode"] = mode_name(effective_mode());
  s["configured_mode"] = opt_.mode;
  s["enforce_withdrawn"] = enforce_withdrawn();
  s["mode_source"] = mode_source_;
  if (control_) s["control"] = control_->status();
  if (mode_ == MF_MODE_OFF) {
    s["tier"] = nullptr;
  } else {
    s["tier"] = std::string(1, tier());
    if (load_shadow_) {
      s["load_shadow"] = true;
      s["load_reason"] = load::reason();
    }
    if (mode_ == MF_MODE_ENFORCE) s["enforce"] = {{"block_ttl_sec", std::max(60, opt_.block_ttl_sec)}};
    if (probe_) {
      s["flavour"] = info_.flavour;
      s["creds"] = info_.creds;
      s["find_vma"] = info_.find_vma;
      if (!info_.fallback.empty()) s["fallback"] = info_.fallback;
      nlohmann::json hooks = nlohmann::json::array();
      for (const auto& hk : info_.hooks) {
        nlohmann::json j = {{"name", hk.name}, {"attached", hk.attached}};
        if (!hk.error.empty()) j["error"] = hk.error;
        if (!hk.via.empty()) j["via"] = hk.via;
        hooks.push_back(std::move(j));
      }
      s["hooks"] = std::move(hooks);
      const auto es = probe_->egress_status();
      nlohmann::json svc = nlohmann::json::array();
      for (const auto& [id, name] : egress_names_) svc.push_back(name);
      s["egress"] = {{"loaded", es.loaded}, {"with_pid", es.with_pid}, {"attached", es.attached}, {"services", svc}};
      if (!es.error.empty()) s["egress"]["error"] = es.error;
      if (!egress_error_.empty()) s["egress"]["config_error"] = egress_error_;
    } else {
      s["reason"] = reason_;
      s["audit"] = no_audit_ ? std::string("off") : audit_status_;
      s["audit_rules"] = rules_;
      if (!rules_error_.empty()) s["audit_rules_error"] = rules_error_;
      s["scan_interval_sec"] = opt_.scan_interval_sec;
      s["scan_every_sec"] = scan_every_sec_ ? scan_every_sec_ : opt_.scan_interval_sec;
    }
    s["web_users"] = web_users_found_;
    /* Phase 27a: who names the package manager in "maint", kernel or /proc. */
    s["maintenance"] = {{"kernel", probe_ && maint_ok_}, {"tools", maint::registry().tools().size()}};
    {
      /* 27c.2, D396: the learned lists, bounded, for review on the dashboard. */
      const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::system_clock::now().time_since_epoch()).count();
      auto l = learned_.summary(now, 64, 32);
      l["kernel_combos_taken_back"] = learned_taken_back_;
      s["learned"] = std::move(l);
    }
    s["protected"] = protected_.size();
    s["unclean_stop"] = unclean_stop_;
    if (unpriv_bpf_ >= 0) s["kernel"] = {{"unprivileged_bpf_disabled", unpriv_bpf_}};
  }
  s["counts"] = {{"hits", counts_.hits},
                 {"intercepted", counts_.intercepted},
                 {"suspect", counts_.suspect},
                 {"storm", counts_.storm},
                 {"tamper", counts_.tamper},
                 {"frozen", counts_.frozen},
                 {"agent_frozen", counts_.agent_frozen},
                 {"deadline_hit", counts_.deadline_hit},
                 {"bundles", counts_.bundles},
                 {"bundle_errors", counts_.bundle_errors},
                 {"recovered", counts_.recovered},
                 {"enforced", counts_.enforced},
                 {"killed", counts_.killed},
                 {"destroyed", counts_.destroyed},
                 {"blocked", counts_.blocked},
                 {"enforce_errors", counts_.enforce_errors},
                 {"egress", counts_.egress},
                 {"egress_denied", counts_.egress_denied},
                 {"payload", counts_.payload},
                 {"payload_dropped", counts_.payload_dropped},
                 {"shed", counts_.shed},
                 {"rate_limited", counts_.rate_limited},
                 {"watchdog", counts_.watchdog},
                 {"detached", counts_.detached},
                 {"blind", counts_.blind},
                 {"blocks", enforcer_.blocks()},
                 {"drops", probe_ ? probe_->drops() : 0}};
  /* Re-send the inventory when the state (not the counters) changes. */
  nlohmann::json state = s;
  state.erase("counts");
  state.erase("learned"); /* grows while learning; goes out with the regular inventory */
  const std::string key = state.dump();
  const bool changed = key != last_published_;
  last_published_ = key;
  sink.set_section("memforensics", std::move(s), notify || changed);
}

}
