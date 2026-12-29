/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Memory forensics probe on libbpf: opens the CO-RE object embedded at
 * build time and works down the load plan (plan.hpp) until one attempt
 * loads and attaches all five of its hooks. The tracepoints and raw
 * tracepoints load with every attempt; one that cannot be attached (no
 * tracefs, sys_exit_dup2 on arm64) is listed and the rest keep working.
 *
 * libbpf 0.5 cannot read the BTF of kernels from 5.16 on; there the agent
 * hands it a downgraded copy (edr/btf_fix.hpp) as the EDR probe does, and
 * only kprobes are tried.
 *
 * 23b adds:
 *   - the lease (D168): a watchdog thread writes CLOCK_MONOTONIC now to
 *     mf_lease every 250 ms while the collector's heartbeat is under 3 s
 *     old, and resumes every process left stopped longer than
 *     freeze_max_ms + 50 ms. The kernel freezes only under a fresh lease.
 *   - pins (D176, partial): mf_frozen and suspicious_pids are pinned under
 *     /sys/fs/bpf/eclipse/memf/<hash of the object> (seen as
 *     /run/eclipse-agent/bpf/memf in the hardened unit, D259), so a restarted agent
 *     finds what the last one stopped and resumes it; directories of other
 *     builds are resumed and removed. Links are not pinned: they are
 *     attached again at every start.
 *   - the self protection programs lsm/bpf and lsm/bpf_map (D178) on tier
 *     A, left out when they will not load.
 *   - egress (PLAN 14.5): a second instance of the object with only the
 *     eg_ programs, sharing the maps of the first, attached to the cgroup
 *     of each web service.
 *   - the link check (D177): a cgroup link detached or given another
 *     program is attached again.
 *
 * Stage 2 of the privilege separation (PLAN 14.23.2): the broker opens
 * this probe in the bpf child (edr/bpf_env.hpp). There it only loads,
 * attaches and serves the maps: the ring buffer, mf_frozen and mf_lease go
 * to the broker, which reads the events and runs the watchdog with its own
 * CAP_KILL (D302); the broker cleans up other builds' pins before the
 * child starts and hands it the pin folder as an fd (D299); tracepoints
 * attach with the ids the broker read from tracefs (D298). The kernel::
 * functions at the end are the broker's half.
 */

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "edr/bpf_compat.hpp"
#if __has_include(<bpf/libbpf_version.h>)
#include <bpf/libbpf_version.h>
#endif
#include <dirent.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <thread>

#include "core/log.hpp"
#include "edr/bpf_env.hpp"
#include "edr/btf_fix.hpp"
#include "edr/maint_maps.hpp"
#include "memf/collect.hpp"
#include "memf/plan.hpp"
#include "memf/probe.hpp"
#include "memf_bpf_object.hpp"
#include "memf_events.h"

/* Linux 3.14; the universal build's headers are older. */
#ifndef PERF_FLAG_FD_CLOEXEC
#define PERF_FLAG_FD_CLOEXEC (1UL << 3)
#endif

namespace eclipse::memf {

namespace {

#if defined(LIBBPF_MAJOR_VERSION) && LIBBPF_MAJOR_VERSION >= 1
constexpr bool kOldLibbpf = false;
#else
constexpr bool kOldLibbpf = true;
#endif

constexpr const char* kVmlinuxBtf = "/sys/kernel/btf/vmlinux";
constexpr const char* kLsmList = "/sys/kernel/security/lsm";
constexpr const char* kMainHooks[] = {"mprotect", "mmap", "connect", "exec", "creds"};
constexpr const char* kBpfFs = "/sys/fs/bpf";
constexpr const char* kPinRoot = "/sys/fs/bpf/eclipse/memf";
/* /sys/fs/bpf/eclipse as the hardened unit binds it (BindPaths, D259). */
constexpr const char* kUnitPins = "/run/eclipse-agent/bpf";
constexpr unsigned long kBpfFsMagic = 0xcafe4a11ul;
constexpr const char* kPinned[] = {"mf_frozen", "suspicious_pids"};
constexpr std::int64_t kHeartbeatMs = 3000;
constexpr std::int64_t kWatchMs = 250;

std::uint64_t mono_ns() {
  timespec ts{};
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<std::uint64_t>(ts.tv_nsec);
}

std::uint64_t boot_ns() {
  timespec ts{};
  ::clock_gettime(CLOCK_BOOTTIME, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<std::uint64_t>(ts.tv_nsec);
}

/* FNV-1a 64 of the embedded object, so pins of another build are never
   reused with a different layout. */
std::string object_hash() {
  std::uint64_t h = 0xcbf29ce484222325ULL;
  for (std::size_t i = 0; i < sizeof(kMemfBpfObject); ++i) {
    h ^= static_cast<std::uint8_t>(kMemfBpfObject[i]);
    h *= 0x100000001b3ULL;
  }
  char buf[17];
  (void)std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(h));
  return buf;
}

bool is_bpffs(const char* path) {
  struct statfs st {};
  return ::statfs(path, &st) == 0 && static_cast<unsigned long>(st.f_type) == kBpfFsMagic;
}

/* Resumes a stopped process when it is still the one that was stopped. */
bool resume(std::uint32_t pid, std::uint64_t start_time) {
  if (pid <= 1) return false;
  return signal_checked("/proc", static_cast<int>(pid), ns_to_ticks(start_time, clock_ticks()), SIGCONT);
}

/* Every entry of an mf_frozen map, resumed and deleted. */
void resume_all(int fd, const char* why, std::vector<ResumedEntry>* out) {
  if (fd < 0) return;
  std::uint32_t key = 0, next = 0;
  std::vector<std::uint32_t> keys;
  const std::uint32_t* prev = nullptr;
  while (keys.size() < 8192 && bpf_map_get_next_key(fd, prev, &next) == 0) {
    keys.push_back(next);
    key = next;
    prev = &key;
  }
  for (auto k : keys) {
    mf_frozen_v v{};
    if (bpf_map_lookup_elem(fd, &k, &v) != 0) continue;
    const bool ok = resume(k, v.start_time);
    bpf_map_delete_elem(fd, &k);
    if (out) out->push_back(ResumedEntry{k, why, ok});
  }
}

/* Keys equal by bytes. */
template <typename K>
bool same_key(const K& a, const K& b) {
  return std::memcmp(&a, &b, sizeof(K)) == 0;
}

/* Makes a map hold exactly these entries: the new ones are written first,
   then the stale ones removed, so a lookup never sees an empty map. */
template <typename K, typename V>
bool sync_map(int fd, const std::vector<std::pair<K, V>>& want) {
  if (fd < 0) return false;
  bool ok = true;
  for (const auto& kv : want) ok = bpf_map_update_elem(fd, &kv.first, &kv.second, BPF_ANY) == 0 && ok;
  std::vector<K> stale;
  K key{}, next{};
  const K* prev = nullptr;
  std::size_t guard = 0;
  while (guard++ < 70000 && bpf_map_get_next_key(fd, prev, &next) == 0) {
    bool keep = false;
    for (const auto& kv : want) {
      if (same_key(kv.first, next)) {
        keep = true;
        break;
      }
    }
    if (!keep) stale.push_back(next);
    key = next;
    prev = &key;
  }
  for (const auto& k : stale) bpf_map_delete_elem(fd, &k);
  return ok;
}

/* Clears the bits of addr past prefix. */
void mask_bits(std::uint8_t* addr, std::size_t bytes, std::uint32_t prefix) {
  for (std::size_t i = 0; i < bytes; ++i) {
    const std::uint32_t lo = static_cast<std::uint32_t>(i) * 8;
    if (prefix >= lo + 8) continue;
    if (prefix <= lo) {
      addr[i] = 0;
    } else {
      addr[i] &= static_cast<std::uint8_t>(0xff << (8 - (prefix - lo)));
    }
  }
}

bool failed(const void* p) {
  return p == nullptr || reinterpret_cast<std::uintptr_t>(p) >= static_cast<std::uintptr_t>(-4095);
}

std::mutex g_print_mu;
std::string g_last_warning;

int print_fn(enum libbpf_print_level level, const char* fmt, va_list ap) {
  if (level == LIBBPF_DEBUG) return 0;
  char buf[512];
  int n = std::vsnprintf(buf, sizeof(buf), fmt, ap);
  if (n <= 0) return 0;
  std::string line(buf);
  while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
  {
    std::lock_guard<std::mutex> lk(g_print_mu);
    if (!line.empty()) g_last_warning = line;
  }
  log::debug("libbpf: ", line);
  return 0;
}

std::string take_warning() {
  std::lock_guard<std::mutex> lk(g_print_mu);
  std::string s = g_last_warning;
  g_last_warning.clear();
  if (s.size() > 200) s.resize(200);
  return s;
}

std::string attach_error(const bpf_link* link) {
  const long code = link ? -reinterpret_cast<long>(link) : errno;
  std::string e = std::string("attach failed: ") + std::strerror(static_cast<int>(code ? code : EINVAL));
  const auto w = take_warning();
  if (!w.empty()) e += " (" + w + ")";
  return e;
}

/* The id of the cgroup at path (the inode of its folder), 0 when gone. */
std::uint64_t cgroup_id(const std::string& path) {
  struct stat st {};
  return ::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode) ? static_cast<std::uint64_t>(st.st_ino) : 0;
}

bool read_file(const char* path, std::string& out) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return false;
  out.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  return true;
}

/*
 * The folder that holds one folder of pins per build. D259: under the
 * hardened unit ProtectKernelTunables keeps /sys/fs/bpf read-only, and
 * systemd lets no ReadWritePaths or BindPaths undo that. The unit binds
 * only /sys/fs/bpf/eclipse to kUnitPins instead, so the agent pins there;
 * run outside the unit it uses /sys/fs/bpf/eclipse. Empty when /sys/fs/bpf
 * is not a bpf file system.
 */
std::string pin_root() {
  if (is_bpffs(kUnitPins)) {
    const std::string root = std::string(kUnitPins) + "/memf";
    ::mkdir(root.c_str(), 0700);
    return root;
  }
  if (is_bpffs(kBpfFs)) {
    ::mkdir("/sys/fs/bpf/eclipse", 0700);
    ::mkdir(kPinRoot, 0700);
    return kPinRoot;
  }
  log::debug("memf: ", kBpfFs, " is not a bpf file system; nothing is pinned");
  return {};
}

/* "category/name" of a tracepoint program, from its section; empty for
   other programs. */
std::string tracepoint_of(const bpf_program* prog) {
  const char* sec = bpf_program__section_name(prog);
  if (!sec) return {};
  const std::string s = sec;
  if (s.rfind("tracepoint/", 0) == 0) return s.substr(11);
  if (s.rfind("tp/", 0) == 0) return s.substr(3);
  return {};
}

/*
 * D298: in the bpf child a tracepoint attaches with the id the broker read
 * from tracefs (libbpf would read it there itself and fail); everything
 * else, and a tracepoint without an id, attaches as libbpf does.
 */
bpf_link* attach_prog(bpf_program* prog) {
  const auto& env = bpfenv::env();
  if (env.child) {
    const std::string tp = tracepoint_of(prog);
    const auto it = tp.empty() ? env.tracepoint_ids.end() : env.tracepoint_ids.find(tp);
    if (it != env.tracepoint_ids.end()) {
      perf_event_attr attr{};
      attr.type = PERF_TYPE_TRACEPOINT;
      attr.size = sizeof(attr);
      attr.config = static_cast<std::uint64_t>(it->second);
      attr.sample_period = 1;
      attr.wakeup_events = 1;
      const int pfd = static_cast<int>(::syscall(__NR_perf_event_open, &attr, -1, 0, -1, PERF_FLAG_FD_CLOEXEC));
      if (pfd < 0) return nullptr;
      bpf_link* link = bpf_program__attach_perf_event(prog, pfd);
      if (failed(link)) {
        const int e = errno;
        ::close(pfd);
        errno = e;
      }
      return link;
    }
  }
  return bpf_program__attach(prog);
}

class BpfProbe final : public Probe {
 public:
  ~BpfProbe() override {
    stop_watchdog();
    close_egress();
    close_all();
    if (btf_fd_ >= 0) ::close(btf_fd_);
  }

  bool init(std::string& reason) {
    libbpf_set_print(print_fn);
    rlimit rl{RLIM_INFINITY, RLIM_INFINITY};
    ::setrlimit(RLIMIT_MEMLOCK, &rl);

    bool fentry_ok = true;
    if (kOldLibbpf) {
      std::string raw;
      if (!read_file(kVmlinuxBtf, raw)) {
        reason = std::string("cannot read ") + kVmlinuxBtf;
        return false;
      }
      if (edr::btf_needs_downgrade(raw)) {
        if (!downgraded_btf(raw, reason)) return false;
        fentry_ok = false;
      }
    }
    std::string lsm;
    const bool lsm_active = read_file(kLsmList, lsm) && lsm_list_has_bpf(lsm);

    setup_pins();
    std::string first_error;
    for (const auto& a : load_plan(lsm_active, fentry_ok)) {
      std::string err;
      bool ok = false;
      /* Tier A tries the self protection programs too; they are left out
         when the attempt will not load with them. */
      if (a.flavour == "lsm") {
        ok = try_attempt(a, err, true);
        if (!ok) {
          log::debug("memf: lsm with self protection failed: ", err);
          close_all();
          self_error_ = err;
          err.clear();
        }
      }
      if (!ok) ok = try_attempt(a, err, false);
      if (ok) {
        info_.tier = a.tier();
        info_.flavour = a.flavour;
        info_.creds = a.creds;
        info_.find_vma = a.fv;
        info_.fallback = first_error;
        break;
      }
      log::debug("memf: attempt ", a.flavour, "/", a.creds, a.fv ? " fv" : "", " failed: ", err);
      if (first_error.empty()) first_error = a.flavour + (a.fv ? " with find_vma" : "") + ": " + err;
      close_all();
    }
    /* The downgraded BTF stays open for the egress instance. */
    if (!obj_) {
      reason = "eBPF load failed: " + first_error;
      return false;
    }
    if (!lsm_active) {
      const std::string why = "BPF LSM is not active (\"bpf\" missing from " + std::string(kLsmList) + ")";
      info_.fallback = info_.fallback.empty() ? why : why + "; " + info_.fallback;
    } else if (!fentry_ok) {
      info_.fallback = "libbpf " + libbpf_name() + " cannot read this kernel's BTF (kprobes only)";
    }

    frozen_fd_ = map_fd("mf_frozen");
    lease_fd_ = map_fd("mf_lease");
    ring_size_ = bpf_map__max_entries(events_);
    struct stat st {};
    if (::stat("/proc/self/exe", &st) == 0) {
      agent_ino_ = static_cast<std::uint64_t>(st.st_ino);
      agent_dev_ = (static_cast<std::uint32_t>(major(st.st_dev)) << 20) | static_cast<std::uint32_t>(minor(st.st_dev));
    }
    /* The bpf child stops here: the broker reads the ring buffer and runs
       the watchdog with the fds it is handed (D296, D302). */
    if (bpfenv::env().child) return true;
    errno = 0;
    rb_ = ring_buffer__new(bpf_map__fd(events_), &BpfProbe::on_sample, this, nullptr);
    if (failed(rb_)) {
      rb_ = nullptr;
      reason = "cannot open the eBPF ring buffer";
      return false;
    }
    /* D168: whatever an earlier agent left stopped is resumed now. */
    {
      std::lock_guard<std::mutex> lk(mu_);
      resume_all(frozen_fd_, "startup", &resumed_);
    }
    last_hb_ms_.store(static_cast<std::int64_t>(mono_ns() / 1000000ULL));
    watchdog_ = std::thread([this] {
      log::name_thread("ecl-memf-wd");
      watch();
    });
    return true;
  }

  int fd() const override { return rb_ ? ring_buffer__epoll_fd(rb_) : -1; }
  int ring_fd() const override { return bpfenv::env().child && events_ ? bpf_map__fd(events_) : -1; }
  std::uint32_t ring_size() const override { return bpfenv::env().child ? ring_size_ : 0; }
  int frozen_fd() const override { return bpfenv::env().child ? frozen_fd_ : -1; }
  int lease_fd() const override { return bpfenv::env().child ? lease_fd_ : -1; }

  int consume(const std::function<void(const void*, std::size_t)>& fn) override {
    if (!rb_) return 0;
    fn_ = &fn;
    int n = ring_buffer__consume(rb_);
    fn_ = nullptr;
    return n < 0 ? 0 : n;
  }

  bool configure(std::uint32_t mode, std::uint32_t combo_per_min, const std::vector<std::uint32_t>& web_uids) override {
    mf_cfg c{};
    c.self_tgid = bpfenv::agent_tgid();
    c.mode = mode;
    c.combo_per_min = combo_per_min;
    for (auto u : web_uids) {
      if (c.nweb >= MF_WEB_UIDS) break;
      c.web_uids[c.nweb++] = u;
    }
    c.agent_ino = agent_ino_;
    c.agent_dev = agent_dev_;
    /* D166: the executable ranges are complete only for processes started
       after the mode left off; the map starts empty from then. */
    if (mode != MF_MODE_OFF && (mode_ == MF_MODE_OFF || track_boot_ == 0)) {
      const int xr = map_fd("mf_xranges");
      if (xr >= 0) clear_map<std::uint32_t>(xr);
      track_boot_ = boot_ns();
    }
    if (mode == MF_MODE_OFF) track_boot_ = 0;
    c.track_boot = track_boot_;
    std::uint32_t key = 0;
    const bool ok = bpf_map_update_elem(map_fd("mf_config"), &key, &c, BPF_ANY) == 0;
    if (ok) mode_ = mode;
    return ok;
  }

  bool set_protected(const std::vector<std::uint32_t>& pids) override {
    const int fd = map_fd("mf_protected");
    if (fd < 0) return false;
    clear_map<std::uint32_t>(fd);
    bool ok = true;
    const std::uint8_t one = 1;
    for (auto p : pids) ok = bpf_map_update_elem(fd, &p, &one, BPF_ANY) == 0 && ok;
    return ok;
  }

  bool set_jit(const std::vector<JitInode>& inodes) override {
    const int fd = map_fd("mf_jit_inodes");
    if (fd < 0) return false;
    clear_map<mf_inode>(fd);
    bool ok = true;
    const std::uint8_t one = 1;
    for (const auto& j : inodes) {
      mf_inode k{};
      k.ino = j.ino;
      k.dev = j.dev;
      ok = bpf_map_update_elem(fd, &k, &one, BPF_ANY) == 0 && ok;
    }
    return ok;
  }

  bool mark(std::uint32_t pid, std::uint32_t bits) override {
    const int fd = map_fd("suspicious_pids");
    if (fd < 0) return false;
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    const std::uint64_t now = static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<std::uint64_t>(ts.tv_nsec);
    mf_susp v{};
    if (bpf_map_lookup_elem(fd, &pid, &v) == 0 && now - v.ts <= 30000000000ULL) bits |= v.bits;
    v.ts = now;
    v.bits = bits;
    return bpf_map_update_elem(fd, &pid, &v, BPF_ANY) == 0;
  }

  std::uint64_t drops() const override {
    const int ncpu = libbpf_num_possible_cpus();
    const int fd = map_fd("mf_drops");
    if (ncpu <= 0 || fd < 0) return 0;
    std::vector<std::uint64_t> v(static_cast<std::size_t>(ncpu), 0);
    std::uint32_t key = 0;
    if (bpf_map_lookup_elem(fd, &key, v.data()) != 0) return 0;
    std::uint64_t sum = 0;
    for (auto x : v) sum += x;
    return sum;
  }

  ProbeInfo info() const override { return info_; }

  bool set_kill_threaded(const std::vector<JitInode>& inodes) override {
    const int fd = map_fd("mf_kill_threaded");
    if (fd < 0) return false;
    std::vector<std::pair<mf_inode, std::uint8_t>> want;
    for (const auto& j : inodes) {
      mf_inode k{};
      k.ino = j.ino;
      k.dev = j.dev;
      want.emplace_back(k, 1);
    }
    return sync_map(fd, want);
  }

  bool set_socket_exempt(const std::vector<SocketExempt>& entries) override {
    const int fd = map_fd("mf_socket_exempt");
    if (fd < 0) return false;
    std::vector<std::pair<mf_exempt_key, std::uint8_t>> want;
    for (const auto& s : entries) {
      mf_exempt_key k{};
      k.ino = s.ino;
      k.dev = s.dev;
      k.port = s.port;
      want.emplace_back(k, 1);
    }
    return sync_map(fd, want);
  }

  bool set_maint(const std::vector<maint::Tool>& tools, const std::vector<maint::Seed>& seeds) override {
    return edr::write_maint(map_fd("mt_tools"), map_fd("mt_roots"), tools, seeds);
  }

  void set_freeze_max_ms(int ms) override { freeze_max_ms_.store(ms > 0 ? ms : 250); }

  void heartbeat() override { last_hb_ms_.store(static_cast<std::int64_t>(mono_ns() / 1000000ULL)); }

  std::vector<FrozenEntry> frozen() override {
    std::vector<FrozenEntry> out;
    if (frozen_fd_ < 0) return out;
    std::uint32_t key = 0, next = 0;
    const std::uint32_t* prev = nullptr;
    while (out.size() < 4096 && bpf_map_get_next_key(frozen_fd_, prev, &next) == 0) {
      mf_frozen_v v{};
      if (bpf_map_lookup_elem(frozen_fd_, &next, &v) == 0) out.push_back(FrozenEntry{next, v.start_time, v.ts});
      key = next;
      prev = &key;
    }
    return out;
  }

  void unfreeze(std::uint32_t pid) override {
    if (frozen_fd_ >= 0) bpf_map_delete_elem(frozen_fd_, &pid);
  }

  std::vector<ResumedEntry> take_resumed() override {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<ResumedEntry> out;
    out.swap(resumed_);
    return out;
  }

  bool set_egress(const EgressConfig& cfg, std::string& error) override {
    if (!eg_obj_ && !eg_tried_) {
      eg_tried_ = true;
      std::string e;
      if (!load_egress(e)) log::info("memf: egress programs unavailable: ", e);
      std::lock_guard<std::mutex> lk(eg_mu_);
      eg_status_.error = e;
    }
    if (!eg_obj_) {
      error = eg_status_.error.empty() ? "the egress programs did not load" : eg_status_.error;
      return false;
    }
    std::vector<std::pair<std::uint64_t, eg_svc>> svcs;
    for (const auto& sv : cfg.services) {
      eg_svc v{};
      v.id = sv.id;
      v.flags = sv.accepted ? EG_SVC_ACCEPTED : 0;
      svcs.emplace_back(sv.cgid, v);
    }
    std::vector<std::pair<eg_lpm_key, eg_ports>> allow;
    for (const auto& a : cfg.allow) {
      eg_lpm_key k{};
      const std::uint32_t pre = std::min<std::uint32_t>(a.prefix, 128);
      k.prefixlen = 64 + pre;
      std::memcpy(k.data, &a.cgid, 8);
      std::memcpy(k.data + 8, a.addr, 16);
      mask_bits(k.data + 8, 16, pre);
      eg_ports v{};
      for (auto port : a.ports) {
        if (v.n >= EG_PORTS) break;
        v.port[v.n++] = port;
      }
      allow.emplace_back(k, v);
    }
    std::vector<std::pair<eg_net_key, std::uint8_t>> nets;
    for (const auto& n : cfg.nets) {
      eg_net_key k{};
      k.prefixlen = std::min<std::uint32_t>(n.prefix, 128);
      std::memcpy(k.addr, n.addr, 16);
      mask_bits(k.addr, 16, k.prefixlen);
      bool merged = false;
      for (auto& kv : nets) {
        if (same_key(kv.first, k)) {
          kv.second = static_cast<std::uint8_t>(kv.second | n.flags);
          merged = true;
        }
      }
      if (!merged) nets.emplace_back(k, n.flags);
    }
    bool ok = sync_map(map_fd("eg_allow"), allow);
    ok = sync_map(map_fd("eg_nets"), nets) && ok;
    ok = sync_map(map_fd("eg_services"), svcs) && ok;
    /* Attach to the new cgroups, detach from the old. */
    std::map<std::string, bool> want;
    for (const auto& sv : cfg.services)
      if (!sv.path.empty()) want[sv.path] = true;
    std::lock_guard<std::mutex> lk(eg_mu_);
    for (auto it = eg_links_.begin(); it != eg_links_.end();) {
      if (!want.count(it->first)) {
        for (auto* l : it->second) bpf_link__destroy(l);
        eg_cgids_.erase(it->first);
        it = eg_links_.erase(it);
      } else {
        ++it;
      }
    }
    std::string first;
    for (const auto& w : want) {
      if (eg_links_.count(w.first)) continue;
      std::string e;
      if (!attach_cgroup(w.first, e) && first.empty()) first = w.first + ": " + e;
    }
    eg_status_.attached.clear();
    for (const auto& l : eg_links_) eg_status_.attached.push_back(l.first);
    if (!first.empty()) {
      error = "attach failed for " + first;
      ok = false;
    } else if (!ok) {
      error = "cannot write the egress maps";
    }
    return ok;
  }

  EgressStatus egress_status() const override {
    std::lock_guard<std::mutex> lk(eg_mu_);
    return eg_status_;
  }

  std::vector<std::string> check_links() override {
    std::vector<std::string> out;
    std::lock_guard<std::mutex> lk(eg_mu_);
    for (auto& kv : eg_links_) {
      bool bad = false;
      for (std::size_t i = 0; i < kv.second.size(); ++i) {
        bpf_link_info li{};
        std::uint32_t len = sizeof(li);
        if (bpf_obj_get_info_by_fd(bpf_link__fd(kv.second[i]), &li, &len) != 0 || li.cgroup.cgroup_id == 0 ||
            (i < eg_prog_ids_.size() && li.prog_id != eg_prog_ids_[i]))
          bad = true;
      }
      /* D310: a cgroup the kernel removed detaches its links itself;
         only the same live cgroup losing its link is tampering. */
      const auto it = eg_cgids_.find(kv.first);
      const LinkCheck verdict = link_check(!bad, it == eg_cgids_.end() ? 0 : it->second, cgroup_id(kv.first));
      if (verdict == LinkCheck::Ok) continue;
      for (auto* l : kv.second) bpf_link__destroy(l);
      kv.second.clear();
      if (verdict == LinkCheck::Gone) {
        log::info("memf: egress cgroup ", kv.first, " is gone; its links are dropped");
        eg_cgids_.erase(kv.first);
        continue;
      }
      if (verdict == LinkCheck::Tamper) out.push_back("egress " + kv.first);
      if (verdict == LinkCheck::Replaced) log::info("memf: egress cgroup ", kv.first, " was made again; attaching to it");
      std::string e;
      if (!attach_links(kv.first, kv.second, e)) log::warn("memf: cannot attach egress again to ", kv.first, ": ", e);
    }
    for (auto it = eg_links_.begin(); it != eg_links_.end();) {
      if (it->second.empty()) {
        it = eg_links_.erase(it);
      } else {
        ++it;
      }
    }
    eg_status_.attached.clear();
    for (const auto& l : eg_links_) eg_status_.attached.push_back(l.first);
    for (auto* link : links_) {
      bpf_link_info li{};
      std::uint32_t len = sizeof(li);
      const int fd = bpf_link__fd(link);
      /* Perf event links (kprobes on old kernels) are not bpf links. */
      if (fd < 0 || bpf_obj_get_info_by_fd(fd, &li, &len) != 0) continue;
      if (li.prog_id == 0) out.push_back("link " + std::to_string(li.id));
    }
    return out;
  }

  void shutdown() override {
    stop_watchdog();
    configure(MF_MODE_OFF, 0, {});
    /* In the bpf child the broker resumes, with its own fd of mf_frozen,
       and removes the emptied folder. */
    const bool child = bpfenv::env().child;
    if (!child) {
      std::lock_guard<std::mutex> lk(mu_);
      resume_all(frozen_fd_, "stop", nullptr);
    }
    close_egress();
    /* A clean stop leaves nothing pinned: suspicion does not outlive it. */
    if (obj_ && !pin_dir_.empty()) {
      for (const char* name : kPinned) {
        auto* m = bpf_object__find_map_by_name(obj_, name);
        if (m) bpf_map__unpin(m, nullptr);
      }
      if (!child) ::rmdir(pin_dir_.c_str());
    }
  }

 private:
  /* ---- lease and watchdog (D168) ---- */

  void watch() {
    std::unique_lock<std::mutex> lk(wd_mu_);
    while (!wd_stop_) {
      lk.unlock();
      const std::uint64_t now = mono_ns();
      const auto now_ms = static_cast<std::int64_t>(now / 1000000ULL);
      if (lease_fd_ >= 0 && now_ms - last_hb_ms_.load() < kHeartbeatMs) {
        std::uint32_t key = 0;
        std::uint64_t v = now;
        bpf_map_update_elem(lease_fd_, &key, &v, BPF_ANY);
      }
      const std::uint64_t limit = (static_cast<std::uint64_t>(freeze_max_ms_.load()) + 50) * 1000000ULL;
      for (const auto& f : frozen()) {
        if (f.ts > now || now - f.ts <= limit) continue;
        const bool ok = resume(f.pid, f.start_time);
        bpf_map_delete_elem(frozen_fd_, &f.pid);
        std::lock_guard<std::mutex> rl(mu_);
        if (resumed_.size() < 1024) resumed_.push_back(ResumedEntry{f.pid, "deadline", ok});
      }
      lk.lock();
      wd_cv_.wait_for(lk, std::chrono::milliseconds(kWatchMs), [this] { return wd_stop_; });
    }
  }

  void stop_watchdog() {
    {
      std::lock_guard<std::mutex> lk(wd_mu_);
      wd_stop_ = true;
    }
    wd_cv_.notify_all();
    if (watchdog_.joinable()) watchdog_.join();
  }

  /* ---- pins (D176) ---- */

  void setup_pins() {
    /* The bpf child pins in the folder the broker prepared (D299). */
    if (bpfenv::env().child) {
      const int dfd = bpfenv::env().pin_dir_fd;
      if (dfd >= 0) pin_dir_ = "/proc/self/fd/" + std::to_string(dfd);
      return;
    }
    const std::string root = pin_root();
    if (root.empty()) return;
    const std::string mine = object_hash();
    /* Directories of other builds: resume what they stopped, remove them. */
    if (DIR* d = ::opendir(root.c_str())) {
      while (dirent* e = ::readdir(d)) {
        const std::string n = e->d_name;
        if (n == "." || n == ".." || n == mine || n.size() != 16) continue;
        const std::string dir = root + "/" + n;
        const int fd = bpf_obj_get((dir + "/mf_frozen").c_str());
        if (fd >= 0) {
          std::lock_guard<std::mutex> lk(mu_);
          resume_all(fd, "startup", &resumed_);
          ::close(fd);
        }
        for (const char* f : kPinned) ::unlink((dir + "/" + f).c_str());
        ::rmdir(dir.c_str());
      }
      ::closedir(d);
    }
    pin_dir_ = root + "/" + mine;
    if (::mkdir(pin_dir_.c_str(), 0700) != 0 && errno != EEXIST) {
      log::warn("memf: cannot create ", pin_dir_, ": ", std::strerror(errno));
      pin_dir_.clear();
    }
  }

  /* ---- egress (PLAN 14.5) ---- */

  bool load_egress(std::string& err) {
    struct Variant {
      std::vector<std::string> progs;
      bool with_pid;
    };
    const Variant variants[] = {{{"eg_connect4_p", "eg_connect6_p", "eg_payload"}, true},
                                {{"eg_connect4", "eg_connect6", "eg_payload"}, false},
                                {{"eg_connect4", "eg_connect6"}, false}};
    std::string first;
    for (const auto& v : variants) {
      std::string e;
      if (load_egress_variant(v.progs, e)) {
        std::lock_guard<std::mutex> lk(eg_mu_);
        eg_status_.loaded = true;
        eg_status_.with_pid = v.with_pid;
        err = v.progs.size() < 3 ? "no payload check (S7): " + first : "";
        return true;
      }
      log::debug("memf: egress variant ", v.progs[0], v.progs.size() < 3 ? " without payload" : "", " failed: ", e);
      if (first.empty()) first = e;
      close_egress();
    }
    err = first;
    return false;
  }

  bool load_egress_variant(const std::vector<std::string>& progs, std::string& err) {
    errno = 0;
    eg_obj_ = bpfc::open_mem(kMemfBpfObject, sizeof(kMemfBpfObject), btf_path_);
    if (failed(eg_obj_)) {
      eg_obj_ = nullptr;
      err = "cannot open the embedded object: " + take_warning();
      return false;
    }
    bpf_program* p = nullptr;
    bpf_object__for_each_program(p, eg_obj_) {
      const std::string name = bpf_program__name(p);
      bpf_program__set_autoload(p, std::find(progs.begin(), progs.end(), name) != progs.end());
    }
    bpf_map* m = nullptr;
    bpf_object__for_each_map(m, eg_obj_) {
      const char* name = bpf_map__name(m);
      if (!name || std::strchr(name, '.')) continue;
      const int fd = map_fd(name);
      if (fd >= 0 && bpf_map__reuse_fd(m, fd) != 0) {
        err = std::string("cannot share map ") + name;
        return false;
      }
    }
    take_warning();
    const int rc = bpfc::load(eg_obj_, btf_path_);
    if (rc != 0) {
      const auto w = take_warning();
      err = std::string(std::strerror(rc < 0 ? -rc : rc)) + (w.empty() ? std::string() : " (" + w + ")");
      return false;
    }
    eg_progs_.clear();
    eg_prog_ids_.clear();
    for (const auto& name : progs) {
      auto* prog = bpf_object__find_program_by_name(eg_obj_, name.c_str());
      if (!prog) {
        err = name + " is missing from the object";
        return false;
      }
      eg_progs_.push_back(prog);
      bpf_prog_info pi{};
      std::uint32_t len = sizeof(pi);
      eg_prog_ids_.push_back(bpf_obj_get_info_by_fd(bpf_program__fd(prog), &pi, &len) == 0 ? pi.id : 0);
    }
    return true;
  }

  bool attach_links(const std::string& path, std::vector<bpf_link*>& out, std::string& err) {
    const int cfd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cfd < 0) {
      err = std::string("cannot open the cgroup: ") + std::strerror(errno);
      return false;
    }
    /* The cgroup id is the inode of its folder (cgroup v2). */
    struct stat cst {};
    eg_cgids_[path] = ::fstat(cfd, &cst) == 0 ? static_cast<std::uint64_t>(cst.st_ino) : 0;
    for (auto* prog : eg_progs_) {
      errno = 0;
      bpf_link* l = bpf_program__attach_cgroup(prog, cfd);
      if (failed(l)) {
        err = attach_error(l);
        for (auto* x : out) bpf_link__destroy(x);
        out.clear();
        ::close(cfd);
        return false;
      }
      out.push_back(l);
    }
    ::close(cfd);
    return true;
  }

  bool attach_cgroup(const std::string& path, std::string& err) {
    std::vector<bpf_link*> links;
    if (!attach_links(path, links, err)) return false;
    eg_links_[path] = std::move(links);
    return true;
  }

  void close_egress() {
    std::lock_guard<std::mutex> lk(eg_mu_);
    for (auto& kv : eg_links_)
      for (auto* l : kv.second) bpf_link__destroy(l);
    eg_links_.clear();
    eg_cgids_.clear();
    eg_progs_.clear();
    eg_prog_ids_.clear();
    if (eg_obj_) bpf_object__close(eg_obj_);
    eg_obj_ = nullptr;
    eg_status_.attached.clear();
  }

  int map_fd(const char* name) const {
    if (!obj_) return -1;
    auto* m = bpf_object__find_map_by_name(obj_, name);
    return m ? bpf_map__fd(m) : -1;
  }

  template <typename K>
  static void clear_map(int fd) {
    K key{}, next{};
    while (bpf_map_get_next_key(fd, nullptr, &next) == 0) {
      key = next;
      if (bpf_map_delete_elem(fd, &key) != 0) break;
    }
  }

  void close_all() {
    if (rb_) ring_buffer__free(rb_);
    rb_ = nullptr;
    for (auto* l : links_) bpf_link__destroy(l);
    links_.clear();
    if (obj_) bpf_object__close(obj_);
    obj_ = nullptr;
    events_ = nullptr;
    info_.hooks.clear();
  }

  /* Loads the attempt's programs and the always loaded ones, attaches
     them; false (err set, links kept for close_all) when a main hook
     will not load or attach. */
  bool try_attempt(const LoadAttempt& a, std::string& err, bool self) {
    errno = 0;
    obj_ = bpfc::open_mem(kMemfBpfObject, sizeof(kMemfBpfObject), btf_path_);
    if (failed(obj_)) {
      obj_ = nullptr;
      err = "cannot open the embedded object: " + take_warning();
      return false;
    }
    const auto want = a.programs();
    const auto selfp = lsm_self_programs();
    for (const auto& name : all_programs()) {
      auto* p = bpf_object__find_program_by_name(obj_, name.c_str());
      if (!p) continue;
      const bool always = std::any_of(std::begin(kAlwaysPrograms), std::end(kAlwaysPrograms),
                                      [&](const AlwaysProgram& ap) {
                                        return name == ap.prog || (ap.kprog && name == ap.kprog);
                                      });
      const bool is_self = self && std::find(selfp.begin(), selfp.end(), name) != selfp.end();
      bpf_program__set_autoload(p, always || is_self || std::find(want.begin(), want.end(), name) != want.end());
    }
    if (!pin_dir_.empty()) {
      for (const char* name : kPinned) {
        auto* m = bpf_object__find_map_by_name(obj_, name);
        if (m) bpf_map__set_pin_path(m, (pin_dir_ + "/" + name).c_str());
      }
    }
    take_warning();
    if (const auto rb = bpfenv::env().mf_ring_bytes; rb != 0) {
      if (auto* m = bpf_object__find_map_by_name(obj_, "mf_events")) (void)bpf_map__set_max_entries(m, rb);
    }
    const int rc = bpfc::load(obj_, btf_path_);
    if (rc != 0) {
      const auto w = take_warning();
      err = std::string(std::strerror(rc < 0 ? -rc : rc)) + (w.empty() ? std::string() : " (" + w + ")");
      return false;
    }
    events_ = bpf_object__find_map_by_name(obj_, "mf_events");
    if (!events_ || map_fd("mf_config") < 0) {
      err = "the object is missing its maps";
      return false;
    }
    /* Mode off until the engine configures it. */
    if (!configure(MF_MODE_OFF, 0, {})) {
      err = std::string("cannot write the config map: ") + std::strerror(errno);
      return false;
    }
    for (std::size_t i = 0; i < want.size(); ++i) {
      HookState st;
      st.name = kMainHooks[i];
      auto* prog = bpf_object__find_program_by_name(obj_, want[i].c_str());
      if (!prog) {
        err = want[i] + " is missing from the object";
        return false;
      }
      errno = 0;
      bpf_link* link = attach_prog(prog);
      if (failed(link)) {
        err = st.name + " " + attach_error(link);
        return false;
      }
      links_.push_back(link);
      st.attached = true;
      info_.hooks.push_back(std::move(st));
    }
    for (const auto& ap : kAlwaysPrograms) {
      HookState st;
      st.name = ap.hook;
      auto* prog = bpf_object__find_program_by_name(obj_, ap.prog);
      if (!prog) {
        st.error = "missing from the object";
      } else {
        errno = 0;
        bpf_link* link = attach_prog(prog);
        if (failed(link)) {
          st.error = attach_error(link);
        } else {
          links_.push_back(link);
          st.attached = true;
        }
      }
      /* No syscall tracepoints: the kprobe on the entry point instead. */
      if (!st.attached && ap.kprog) {
        auto* kp = bpf_object__find_program_by_name(obj_, ap.kprog);
        const std::string fn = std::string(kSyscallPrefix) + ap.syscall;
        if (kp) {
          errno = 0;
          bpf_link* link = bpf_program__attach_kprobe(kp, ap.ret, fn.c_str());
          if (failed(link)) {
            st.error += "; kprobe " + fn + ": " + attach_error(link);
          } else {
            links_.push_back(link);
            st.attached = true;
            st.error.clear();
            st.via = "kprobe " + fn;
          }
        }
      }
      if (!st.attached) log::debug("memf: hook ", st.name, " unavailable: ", st.error);
      info_.hooks.push_back(std::move(st));
    }
    if (self) {
      for (const auto& name : selfp) {
        HookState st;
        st.name = name == "mf_lsm_bpf" ? "bpf" : "bpf_map";
        auto* prog = bpf_object__find_program_by_name(obj_, name.c_str());
        errno = 0;
        bpf_link* link = prog ? bpf_program__attach(prog) : nullptr;
        if (!prog) {
          st.error = "missing from the object";
        } else if (failed(link)) {
          st.error = attach_error(link);
        } else {
          links_.push_back(link);
          st.attached = true;
        }
        info_.hooks.push_back(std::move(st));
      }
    } else if (a.flavour == "lsm" && !self_error_.empty()) {
      HookState st;
      st.name = "bpf";
      st.error = "self protection did not load: " + self_error_;
      info_.hooks.push_back(std::move(st));
    }
    return true;
  }

  bool downgraded_btf(const std::string& raw, std::string& reason) {
    const edr::BtfDowngrade d = edr::downgrade_btf(raw);
    if (!d.ok) {
      reason = "libbpf " + libbpf_name() + " cannot read this kernel's BTF and it cannot be downgraded: " + d.error;
      return false;
    }
    std::string tmpl = bpfenv::env().scratch_dir + "/eclipse-agent-memf-btf-XXXXXX";
    char* name = tmpl.data();
    const int fd = ::mkstemp(name);
    if (fd < 0) {
      reason = std::string("cannot write the downgraded kernel BTF: ") + std::strerror(errno);
      return false;
    }
    ::unlink(name);
    std::size_t off = 0;
    while (off < d.data.size()) {
      const ssize_t n = ::write(fd, d.data.data() + off, d.data.size() - off);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) {
        reason = std::string("cannot write the downgraded kernel BTF: ") + std::strerror(n < 0 ? errno : EIO);
        ::close(fd);
        return false;
      }
      off += static_cast<std::size_t>(n);
    }
    btf_fd_ = fd;
    btf_path_ = "/proc/self/fd/" + std::to_string(fd);
    return true;
  }

  static std::string libbpf_name() {
#if defined(LIBBPF_MAJOR_VERSION)
    return std::to_string(LIBBPF_MAJOR_VERSION) + "." + std::to_string(LIBBPF_MINOR_VERSION);
#else
    return "0.5";
#endif
  }

  static int on_sample(void* ctx, void* data, std::size_t size) {
    auto* self = static_cast<BpfProbe*>(ctx);
    if (self->fn_) (*self->fn_)(data, size);
    return 0;
  }

  bpf_object* obj_ = nullptr;
  bpf_map* events_ = nullptr;
  ring_buffer* rb_ = nullptr;
  std::vector<bpf_link*> links_;
  ProbeInfo info_;
  int btf_fd_ = -1;
  std::string btf_path_;
  const std::function<void(const void*, std::size_t)>* fn_ = nullptr;

  std::string self_error_;
  std::string pin_dir_;
  std::uint32_t ring_size_ = 0;
  int frozen_fd_ = -1;
  int lease_fd_ = -1;
  std::uint64_t agent_ino_ = 0;
  std::uint32_t agent_dev_ = 0;
  std::uint32_t mode_ = MF_MODE_OFF;
  std::uint64_t track_boot_ = 0;
  std::atomic<std::int64_t> last_hb_ms_{0};
  std::atomic<int> freeze_max_ms_{250};
  std::mutex mu_; /* resumed_ */
  std::vector<ResumedEntry> resumed_;
  std::thread watchdog_;
  std::mutex wd_mu_;
  std::condition_variable wd_cv_;
  bool wd_stop_ = false;

  mutable std::mutex eg_mu_;
  bpf_object* eg_obj_ = nullptr;
  bool eg_tried_ = false;
  std::vector<bpf_program*> eg_progs_;
  std::vector<std::uint32_t> eg_prog_ids_;
  std::map<std::string, std::vector<bpf_link*>> eg_links_;
  std::map<std::string, std::uint64_t> eg_cgids_; /* cgroup id at attach (D310) */
  EgressStatus eg_status_;
};

}

std::unique_ptr<Probe> Probe::open_local(std::string& reason) {
  if (::access(kVmlinuxBtf, R_OK) != 0) {
    reason = "the kernel has no BTF type information (/sys/kernel/btf/vmlinux)";
    return nullptr;
  }
  auto p = std::make_unique<BpfProbe>();
  if (!p->init(reason)) return nullptr;
  return p;
}

/* ---- the broker's half (D299, D302) ---- */

namespace kernel {

std::vector<FrozenEntry> frozen_entries(int fd) {
  std::vector<FrozenEntry> out;
  if (fd < 0) return out;
  std::uint32_t key = 0, next = 0;
  const std::uint32_t* prev = nullptr;
  while (out.size() < 4096 && bpf_map_get_next_key(fd, prev, &next) == 0) {
    mf_frozen_v v{};
    if (bpf_map_lookup_elem(fd, &next, &v) == 0) out.push_back(FrozenEntry{next, v.start_time, v.ts});
    key = next;
    prev = &key;
  }
  return out;
}

void frozen_delete(int fd, std::uint32_t pid) {
  if (fd >= 0) bpf_map_delete_elem(fd, &pid);
}

bool resume(std::uint32_t pid, std::uint64_t start_time) { return memf::resume(pid, start_time); }

void resume_all(int fd, const char* why, std::vector<ResumedEntry>* out) { memf::resume_all(fd, why, out); }

bool lease_write(int fd, std::uint64_t now_ns) {
  if (fd < 0) return false;
  std::uint32_t key = 0;
  return bpf_map_update_elem(fd, &key, &now_ns, BPF_ANY) == 0;
}

std::uint32_t map_id(int fd) {
  if (fd < 0) return 0;
  bpf_map_info mi{};
  std::uint32_t len = sizeof(mi);
  return bpf_obj_get_info_by_fd(fd, &mi, &len) == 0 ? mi.id : 0;
}

std::string prepare_pins(unsigned uid, unsigned gid, std::vector<ResumedEntry>& resumed) {
  const std::string root = pin_root();
  if (root.empty()) return {};
  const std::string mine = object_hash();
  /* Folders of other builds: resume what they stopped, remove them. */
  if (DIR* d = ::opendir(root.c_str())) {
    while (dirent* e = ::readdir(d)) {
      const std::string n = e->d_name;
      if (n == "." || n == ".." || n == mine || n.size() != 16) continue;
      const std::string dir = root + "/" + n;
      const int fd = bpf_obj_get((dir + "/mf_frozen").c_str());
      if (fd >= 0) {
        memf::resume_all(fd, "startup", &resumed);
        ::close(fd);
      }
      for (const char* f : kPinned) ::unlink((dir + "/" + f).c_str());
      ::rmdir(dir.c_str());
    }
    ::closedir(d);
  }
  const std::string dir = root + "/" + mine;
  if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {
    log::warn("memf: cannot create ", dir, ": ", std::strerror(errno));
    return {};
  }
  /* The folder and what an earlier run pinned there (root's, before this
     stage) become the child's; a pin that cannot be handed over is
     resumed and removed, and the child pins a new one. */
  for (const char* f : kPinned) {
    const std::string pin = dir + "/" + f;
    struct stat st {};
    if (::lstat(pin.c_str(), &st) != 0) continue;
    if (::chown(pin.c_str(), uid, gid) == 0) continue;
    log::warn("memf: cannot hand ", pin, " to the bpf process: ", std::strerror(errno), "; removing it");
    if (std::strcmp(f, "mf_frozen") == 0) {
      const int fd = bpf_obj_get(pin.c_str());
      if (fd >= 0) {
        memf::resume_all(fd, "startup", &resumed);
        ::close(fd);
      }
    }
    ::unlink(pin.c_str());
  }
  if (::chown(root.c_str(), uid, gid) != 0 || ::chown(dir.c_str(), uid, gid) != 0) {
    log::warn("memf: cannot hand the pin folder to the bpf process: ", std::strerror(errno), "; nothing is pinned");
    return {};
  }
  return dir;
}

std::map<std::string, int> tracepoint_ids() {
  std::map<std::string, int> out;
  libbpf_set_print(print_fn);
  errno = 0;
  bpf_object* obj = bpfc::open_mem(kMemfBpfObject, sizeof(kMemfBpfObject), std::string());
  if (failed(obj)) return out;
  bpf_program* p = nullptr;
  bpf_object__for_each_program(p, obj) {
    const std::string tp = tracepoint_of(p);
    if (tp.empty() || out.count(tp) || tp.find("..") != std::string::npos) continue;
    for (const char* base : {"/sys/kernel/tracing/events/", "/sys/kernel/debug/tracing/events/"}) {
      std::string text;
      if (!read_file((std::string(base) + tp + "/id").c_str(), text)) continue;
      try {
        const int id = std::stoi(text);
        if (id > 0) out[tp] = id;
      } catch (const std::exception& e) {
        log::debug("memf: tracepoint ", tp, " has no usable id: ", e.what());
      }
      break;
    }
  }
  bpf_object__close(obj);
  return out;
}

}

}
