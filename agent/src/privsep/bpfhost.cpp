/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The broker's side of the bpf process, see bpfhost.hpp.
 */

#include "privsep/bpfhost.hpp"

#include <fcntl.h>
#if defined(__GLIBC__)
#include <malloc.h>
#endif
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <thread>

#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "edr/probe.hpp"
#include "privsep/bpfproc.hpp"
#include "privsep/bpfwire.hpp"
#include "privsep/ringbuf.hpp"

namespace eclipse::privsep {

using json = nlohmann::json;

namespace {

/* A child that ran this long counts as healthy: its next restart starts
   the backoff from 1 s again. */
constexpr std::int64_t kStableMs = 60000;
/* Loading tries several plans of programs; it can take a while. */
constexpr int kOpenTimeoutMs = 60000;
/* D168: the lease is renewed while the collector's last heartbeat is
   under this old. */
constexpr std::int64_t kHeartbeatMs = 3000;
constexpr std::int64_t kWatchMs = 250;

std::int64_t mono_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::uint64_t mono_ns() {
  timespec ts{};
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<std::uint64_t>(ts.tv_nsec);
}

std::int64_t backoff(int failures) {
  if (failures <= 0) return 1000;
  return failures >= 6 ? 60000 : std::min<std::int64_t>(60000, 1000LL << failures);
}

void close_all(std::vector<int>& fds) {
  for (int f : fds) {
    if (f >= 0) ::close(f);
  }
  fds.clear();
}

std::string hex(std::uint64_t v) {
  char b[24];
  (void)std::snprintf(b, sizeof b, "%llx", static_cast<unsigned long long>(v));
  return b;
}

bool ok_of(const json& r) { return r.is_object() && r.contains("ok") && r.at("ok").is_boolean() && r.at("ok").get<bool>(); }

std::string text_of(const json& r, const char* k) {
  return r.is_object() && r.contains(k) && r.at(k).is_string() ? r.at(k).get<std::string>() : std::string();
}

std::uint64_t num_of(const json& r, const char* k) {
  return r.is_object() && r.contains(k) && r.at(k).is_number_unsigned() ? r.at(k).get<std::uint64_t>() : 0;
}

/* The startup resume of D168 happens once per broker, at the first open. */
std::atomic<bool> g_startup_done{false};

/* ---- the remote EDR probe ---- */

class RemoteEdrProbe final : public edr::Probe {
 public:
  explicit RemoteEdrProbe(BpfHost* h) : host_(h) {}

  bool start(std::string& reason) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return open_locked(reason);
  }

  int fd() const override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    refresh_locked();
    return ring_.fd();
  }

  int consume(const std::function<void(const void*, std::size_t)>& fn) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    refresh_locked();
    return ring_.consume(fn);
  }

  bool set_kinds(std::uint32_t kinds) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    kinds_ = kinds;
    have_kinds_ = true;
    refresh_locked();
    return send_kinds_locked();
  }

  std::uint64_t drops() const override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    host_->poll();
    refresh_locked();
    json r;
    std::string err;
    if (host_->call("edr_status", json::object(), r, nullptr, err) && ok_of(r)) {
      drops_ = num_of(r, "drops");
      probes_ = states_from_json(r.value("probes", json::array()));
      dns_probes_ = states_from_json(r.value("dns_probes", json::array()));
    }
    return drops_;
  }

  std::vector<edr::ProbeState> probes() const override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return probes_;
  }

  std::vector<edr::ProbeState> dns_probes() const override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return dns_probes_;
  }

 private:
  bool open_locked(std::string& reason) const {
    json r;
    std::vector<int> fds;
    std::string err;
    if (!host_->call("edr_open", json::object(), r, &fds, err, kOpenTimeoutMs)) {
      reason = "the bpf process: " + err;
      return false;
    }
    if (!ok_of(r) || fds.size() != 1) {
      close_all(fds);
      reason = text_of(r, "reason");
      if (reason.empty()) reason = text_of(r, "error");
      if (reason.empty()) reason = "the bpf process could not open the EDR probe";
      return false;
    }
    if (!ring_.open(fds[0], static_cast<std::uint32_t>(num_of(r, "ring_size")), err)) {
      reason = "EDR ring buffer: " + err;
      return false;
    }
    gen_ = host_->generation();
    probes_ = states_from_json(r.value("probes", json::array()));
    dns_probes_ = states_from_json(r.value("dns_probes", json::array()));
    if (have_kinds_) (void)send_kinds_locked();
    return true;
  }

  /* After a restart of the child: open again (at most once a second). */
  void refresh_locked() const {
    if (gen_ == host_->generation() && ring_.is_open()) return;
    const auto now = mono_ms();
    if (now < next_try_) return;
    next_try_ = now + 1000;
    ring_.close();
    std::string reason;
    if (open_locked(reason)) {
      log::info("edr: the eBPF probes are back (bpf process generation ", gen_, ")");
    } else {
      log::debug("edr: reopening the probes: ", reason);
    }
  }

  bool send_kinds_locked() const {
    json r;
    std::string err;
    if (!host_->call("edr_kinds", json{{"kinds", kinds_}}, r, nullptr, err)) {
      errno = EIO;
      return false;
    }
    if (r.contains("dns_probes")) dns_probes_ = states_from_json(r.at("dns_probes"));
    return ok_of(r);
  }

  BpfHost* host_;
  mutable std::recursive_mutex mu_;
  mutable RingReader ring_;
  mutable std::uint64_t gen_ = 0;
  mutable std::int64_t next_try_ = 0;
  mutable std::uint64_t drops_ = 0;
  mutable std::vector<edr::ProbeState> probes_;
  mutable std::vector<edr::ProbeState> dns_probes_;
  std::uint32_t kinds_ = 0;
  bool have_kinds_ = false;
};

/* ---- the remote memory forensics probe ---- */

class RemoteMemfProbe final : public memf::Probe {
 public:
  explicit RemoteMemfProbe(BpfHost* h) : host_(h) {}

  ~RemoteMemfProbe() override {
    stop_watchdog();
    std::lock_guard<std::mutex> lk(wd_mu_);
    if (frozen_fd_ >= 0) ::close(frozen_fd_);
    for (int f : old_frozen_) ::close(f);
    if (lease_fd_ >= 0) ::close(lease_fd_);
  }

  bool start(std::string& reason) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    if (!open_locked(reason)) return false;
    last_hb_ms_.store(mono_ms());
    watchdog_ = std::thread([this] { watch(); });
    return true;
  }

  int fd() const override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return ring_.fd();
  }

  int consume(const std::function<void(const void*, std::size_t)>& fn) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    refresh_locked();
    return ring_.consume(fn);
  }

  bool configure(std::uint32_t mode, std::uint32_t combo_per_min, const std::vector<std::uint32_t>& web_uids) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    mode_ = mode;
    combo_ = combo_per_min;
    uids_ = web_uids;
    have_cfg_ = true;
    refresh_locked();
    return send_config_locked();
  }

  bool set_protected(const std::vector<std::uint32_t>& pids) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    protected_ = pids;
    have_protected_ = true;
    refresh_locked();
    return simple_locked("mf_protected", json{{"pids", pids}});
  }

  bool set_jit(const std::vector<memf::JitInode>& inodes) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    jit_ = inodes;
    have_jit_ = true;
    refresh_locked();
    return simple_locked("mf_jit", json{{"inodes", inodes_to_json(inodes)}});
  }

  bool set_kill_threaded(const std::vector<memf::JitInode>& inodes) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    kill_threaded_ = inodes;
    have_kill_threaded_ = true;
    refresh_locked();
    return simple_locked("mf_kill_threaded", json{{"inodes", inodes_to_json(inodes)}});
  }

  bool set_socket_exempt(const std::vector<memf::SocketExempt>& entries) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    exempt_ = entries;
    have_exempt_ = true;
    refresh_locked();
    return simple_locked("mf_socket_exempt", json{{"entries", exempt_to_json(entries)}});
  }

  bool mark(std::uint32_t pid, std::uint32_t bits) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    if (pid <= 1) return false;
    return simple_locked("mf_mark", json{{"pid", pid}, {"bits", bits}});
  }

  std::uint64_t drops() const override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    status_locked();
    return drops_;
  }

  memf::ProbeInfo info() const override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return info_;
  }

  void set_freeze_max_ms(int ms) override { freeze_max_ms_.store(ms > 0 ? ms : 250); }

  void heartbeat() override {
    last_hb_ms_.store(mono_ms());
    std::lock_guard<std::recursive_mutex> lk(mu_);
    host_->poll();
    refresh_locked();
  }

  std::vector<memf::FrozenEntry> frozen() override {
    std::lock_guard<std::mutex> lk(wd_mu_);
    auto out = memf::kernel::frozen_entries(frozen_fd_);
    for (int f : old_frozen_) {
      for (const auto& e : memf::kernel::frozen_entries(f)) out.push_back(e);
    }
    return out;
  }

  void unfreeze(std::uint32_t pid) override {
    std::lock_guard<std::mutex> lk(wd_mu_);
    memf::kernel::frozen_delete(frozen_fd_, pid);
    for (int f : old_frozen_) memf::kernel::frozen_delete(f, pid);
  }

  std::vector<memf::ResumedEntry> take_resumed() override {
    std::lock_guard<std::mutex> lk(res_mu_);
    std::vector<memf::ResumedEntry> out;
    out.swap(resumed_);
    return out;
  }

  bool set_egress(const memf::EgressConfig& cfg, std::string& error) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    egress_ = cfg;
    have_egress_ = true;
    refresh_locked();
    return send_egress_locked(error);
  }

  memf::EgressStatus egress_status() const override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    status_locked();
    return egress_status_;
  }

  std::vector<std::string> check_links() override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    json r;
    std::string err;
    std::vector<std::string> out;
    if (!host_->call("mf_check_links", json::object(), r, nullptr, err) || !ok_of(r)) return out;
    if (r.contains("links") && r.at("links").is_array()) {
      for (const auto& l : r.at("links")) {
        if (l.is_string() && out.size() < 256) out.push_back(l.get<std::string>());
      }
    }
    return out;
  }

  void shutdown() override {
    stop_watchdog();
    {
      std::lock_guard<std::recursive_mutex> lk(mu_);
      json r;
      std::string err;
      (void)host_->call("mf_shutdown", json::object(), r, nullptr, err);
    }
    /* The child removed the pins; the broker resumes (its fds keep the
       maps alive) and removes the emptied folder. */
    std::lock_guard<std::mutex> lk(wd_mu_);
    memf::kernel::resume_all(frozen_fd_, "stop", nullptr);
    for (int f : old_frozen_) memf::kernel::resume_all(f, "stop", nullptr);
    const std::string dir = host_->pin_dir();
    if (!dir.empty()) (void)::rmdir(dir.c_str());
  }

 private:
  bool open_locked(std::string& reason) {
    json r;
    std::vector<int> fds;
    std::string err;
    if (!host_->call("mf_open", json::object(), r, &fds, err, kOpenTimeoutMs)) {
      reason = "the bpf process: " + err;
      return false;
    }
    if (!ok_of(r) || fds.size() != 3) {
      close_all(fds);
      reason = text_of(r, "reason");
      if (reason.empty()) reason = text_of(r, "error");
      if (reason.empty()) reason = "the bpf process could not open the memory forensics probe";
      return false;
    }
    if (!ring_.open(fds[0], static_cast<std::uint32_t>(num_of(r, "ring_size")), err)) {
      ::close(fds[1]);
      ::close(fds[2]);
      reason = "memory forensics ring buffer: " + err;
      return false;
    }
    {
      /* A new mf_frozen after a restart: the same pinned map, or a new one
         (no pins here). An old map keeps being watched until it is empty,
         so nothing it holds stays stopped. */
      std::lock_guard<std::mutex> lk(wd_mu_);
      const std::uint32_t id = memf::kernel::map_id(fds[1]);
      if (frozen_fd_ >= 0) {
        if (id != 0 && id == frozen_id_) {
          ::close(frozen_fd_);
        } else {
          old_frozen_.push_back(frozen_fd_);
        }
      }
      frozen_fd_ = fds[1];
      frozen_id_ = id;
      if (lease_fd_ >= 0) ::close(lease_fd_);
      lease_fd_ = fds[2];
      if (!g_startup_done.exchange(true)) {
        std::lock_guard<std::mutex> rl(res_mu_);
        memf::kernel::resume_all(frozen_fd_, "startup", &resumed_);
        for (auto& e : host_->take_startup_resumed()) resumed_.push_back(std::move(e));
      }
    }
    info_ = info_from_json(r.value("info", json::object()));
    gen_ = host_->generation();
    /* After a restart: the last settings again. */
    if (have_cfg_) (void)send_config_locked();
    if (have_protected_) (void)simple_locked("mf_protected", json{{"pids", protected_}});
    if (have_jit_) (void)simple_locked("mf_jit", json{{"inodes", inodes_to_json(jit_)}});
    if (have_kill_threaded_) (void)simple_locked("mf_kill_threaded", json{{"inodes", inodes_to_json(kill_threaded_)}});
    if (have_exempt_) (void)simple_locked("mf_socket_exempt", json{{"entries", exempt_to_json(exempt_)}});
    if (have_egress_) {
      std::string e;
      if (!send_egress_locked(e)) log::warn("memf: egress after the bpf restart: ", e);
    }
    return true;
  }

  void refresh_locked() {
    if (gen_ == host_->generation() && ring_.is_open()) return;
    const auto now = mono_ms();
    if (now < next_try_) return;
    next_try_ = now + 1000;
    ring_.close();
    std::string reason;
    if (open_locked(reason)) {
      log::info("memf: the eBPF probe is back (bpf process generation ", gen_, ", tier ", info_.tier, ")");
    } else {
      log::debug("memf: reopening the probe: ", reason);
    }
  }

  bool simple_locked(const char* op, const json& args) {
    json r;
    std::string err;
    if (!host_->call(op, args, r, nullptr, err)) {
      errno = EIO;
      return false;
    }
    return ok_of(r);
  }

  bool send_config_locked() {
    return simple_locked("mf_config", json{{"mode", mode_}, {"combo", combo_}, {"web_uids", uids_}});
  }

  bool send_egress_locked(std::string& error) {
    json r;
    std::string err;
    if (!host_->call("mf_egress", egress_to_json(egress_), r, nullptr, err, kOpenTimeoutMs)) {
      error = "the bpf process: " + err;
      return false;
    }
    error = text_of(r, "error");
    return ok_of(r);
  }

  void status_locked() const {
    json r;
    std::string err;
    if (!host_->call("mf_status", json::object(), r, nullptr, err) || !ok_of(r)) return;
    drops_ = num_of(r, "drops");
    egress_status_ = egress_status_from_json(r.value("egress", json::object()));
  }

  /* ---- the watchdog (D168, D302) ---- */

  void watch() {
    std::unique_lock<std::mutex> lk(cv_mu_);
    while (!wd_stop_) {
      lk.unlock();
      const std::uint64_t now = mono_ns();
      const auto now_ms = static_cast<std::int64_t>(now / 1000000ULL);
      {
        std::lock_guard<std::mutex> fl(wd_mu_);
        if (lease_fd_ >= 0 && now_ms - last_hb_ms_.load() < kHeartbeatMs) (void)memf::kernel::lease_write(lease_fd_, now);
        const std::uint64_t limit = (static_cast<std::uint64_t>(freeze_max_ms_.load()) + 50) * 1000000ULL;
        std::vector<int> fds{frozen_fd_};
        fds.insert(fds.end(), old_frozen_.begin(), old_frozen_.end());
        for (int fd : fds) {
          for (const auto& f : memf::kernel::frozen_entries(fd)) {
            if (f.ts > now || now - f.ts <= limit) continue;
            const bool ok = memf::kernel::resume(f.pid, f.start_time);
            memf::kernel::frozen_delete(fd, f.pid);
            std::lock_guard<std::mutex> rl(res_mu_);
            if (resumed_.size() < 1024) resumed_.push_back(memf::ResumedEntry{f.pid, "deadline", ok});
          }
        }
        /* An old map is dropped once nothing in it is left. */
        for (auto it = old_frozen_.begin(); it != old_frozen_.end();) {
          if (memf::kernel::frozen_entries(*it).empty()) {
            ::close(*it);
            it = old_frozen_.erase(it);
          } else {
            ++it;
          }
        }
      }
      lk.lock();
      cv_.wait_for(lk, std::chrono::milliseconds(kWatchMs), [this] { return wd_stop_; });
    }
  }

  void stop_watchdog() {
    {
      std::lock_guard<std::mutex> lk(cv_mu_);
      wd_stop_ = true;
    }
    cv_.notify_all();
    if (watchdog_.joinable()) watchdog_.join();
  }

  BpfHost* host_;
  mutable std::recursive_mutex mu_;
  RingReader ring_;
  std::uint64_t gen_ = 0;
  std::int64_t next_try_ = 0;
  memf::ProbeInfo info_;
  mutable std::uint64_t drops_ = 0;
  mutable memf::EgressStatus egress_status_;

  /* The last settings, sent again after a restart of the child. */
  bool have_cfg_ = false;
  std::uint32_t mode_ = 0;
  std::uint32_t combo_ = 0;
  std::vector<std::uint32_t> uids_;
  bool have_protected_ = false;
  std::vector<std::uint32_t> protected_;
  bool have_jit_ = false;
  std::vector<memf::JitInode> jit_;
  bool have_kill_threaded_ = false;
  std::vector<memf::JitInode> kill_threaded_;
  bool have_exempt_ = false;
  std::vector<memf::SocketExempt> exempt_;
  bool have_egress_ = false;
  memf::EgressConfig egress_;

  /* The maps the watchdog works on. */
  std::mutex wd_mu_;
  int frozen_fd_ = -1;
  std::uint32_t frozen_id_ = 0;
  std::vector<int> old_frozen_;
  int lease_fd_ = -1;
  std::atomic<std::int64_t> last_hb_ms_{0};
  std::atomic<int> freeze_max_ms_{250};
  std::mutex res_mu_;
  std::vector<memf::ResumedEntry> resumed_;
  std::thread watchdog_;
  std::mutex cv_mu_;
  std::condition_variable cv_;
  bool wd_stop_ = false;
};

BpfHost* g_host = nullptr;

std::unique_ptr<edr::Probe> remote_edr(std::string& reason) {
  if (!g_host) {
    reason = "no bpf process";
    return nullptr;
  }
  auto p = std::make_unique<RemoteEdrProbe>(g_host);
  if (!p->start(reason)) return nullptr;
  return p;
}

std::unique_ptr<memf::Probe> remote_memf(std::string& reason) {
  if (!g_host) {
    reason = "no bpf process";
    return nullptr;
  }
  auto p = std::make_unique<RemoteMemfProbe>(g_host);
  if (!p->start(reason)) return nullptr;
  return p;
}

}

/* ---- BpfHost ---- */

BpfHost::BpfHost(std::string state_dir, std::string log_level, bool pins)
    : state_dir_(std::move(state_dir)), log_level_(std::move(log_level)), use_pins_(pins) {}

BpfHost::~BpfHost() { stop(); }

bool BpfHost::reap_locked() {
  if (pid_ <= 0) return false;
  int status = 0;
  const pid_t r = ::waitpid(pid_, &status, WNOHANG);
  if (r != pid_) return false;
  std::string why = "exited";
  if (WIFEXITED(status)) why = "exited with code " + std::to_string(WEXITSTATUS(status));
  if (WIFSIGNALED(status)) why = "was killed by signal " + std::to_string(WTERMSIG(status));
  pid_ = -1;
  gone_locked(why, false);
  return true;
}

void BpfHost::gone_locked(const std::string& why, bool kill_it) {
  if (fd_ >= 0) ::close(fd_);
  fd_ = -1;
  if (pid_ > 0) {
    if (kill_it) (void)::kill(pid_, SIGKILL);
    int status = 0;
    (void)::waitpid(pid_, &status, 0);
  }
  pid_ = -1;
  const auto now = mono_ms();
  if (now - started_ >= kStableMs) failures_ = 0;
  const auto wait = backoff(failures_++);
  next_start_ = now + wait;
  ++restarts_;
  error_ = why;
  log::warn("privsep: bpf ", why, "; the eBPF probes are off until it is back (in ", wait / 1000, " s)");
  if (on_restart) on_restart(why);
}

bool BpfHost::start_locked(std::string& err) {
  const auto now = mono_ms();
  if (now < next_start_) {
    err = "restarting after: " + error_;
    return false;
  }
  Account account{::getuid(), ::getgid()};
  bool change_user = false;
  if (::geteuid() == 0) {
    auto a = ensure_account(kBpfUser, "Eclipse agent eBPF loader", err);
    if (!a) {
      error_ = err;
      next_start_ = now + 60000;
      return false;
    }
    account = *a;
    change_user = true;
  }
  caps_ = bpf_caps(caps_why_);
  if (caps_ == 0) {
    err = error_ = caps_why_;
    next_start_ = now + 60000;
    return false;
  }
  const std::string dir = state_dir_ + "/bpf";
  try {
    fs::ensure_dir(dir, 0700);
    (void)::chmod(dir.c_str(), 0700);
    if (change_user && ::chown(dir.c_str(), account.uid, account.gid) != 0) {
      throw std::runtime_error(std::string("chown: ") + std::strerror(errno));
    }
  } catch (const std::exception& e) {
    err = error_ = "preparing " + dir + ": " + e.what();
    next_start_ = now + backoff(failures_++);
    return false;
  }
  if (!pins_prepared_) {
    pins_prepared_ = true;
    if (change_user && use_pins_) pin_dir_ = memf::kernel::prepare_pins(account.uid, account.gid, startup_resumed_);
    if (pin_dir_.empty() && use_pins_) log::info("privsep: no eBPF pins on this host; a restarted agent cannot resume what it froze");
  }
  if (!tp_read_) {
    tp_read_ = true;
    tp_ids_ = memf::kernel::tracepoint_ids();
#if defined(__GLIBC__)
    (void)::malloc_trim(0); /* the object was opened to list them */
#endif
  }
  int pin_fd = -1;
  if (!pin_dir_.empty()) pin_fd = ::open(pin_dir_.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
  SpawnSpec spec;
  spec.args = {"child", "bpf", ".", hex(caps_), pin_fd >= 0 ? "pins" : "nopins"};
  spec.cwd = dir;
  spec.account = account;
  spec.change_user = change_user;
  spec.caps = caps_;
  spec.new_net = true;
  spec.seqpacket = true;
  spec.memlock = true;
  spec.extra_fd = pin_fd;
  auto child = spawn(spec, err);
  if (pin_fd >= 0) ::close(pin_fd);
  if (!child) {
    error_ = err;
    next_start_ = now + backoff(failures_++);
    return false;
  }
  pid_ = child->pid;
  fd_ = child->fd;
  started_ = now;
  json tps = json::object();
  for (const auto& [k, v] : tp_ids_) tps[k] = v;
  const json hello = {{"op", "hello"},
                      {"args", {{"self_tgid", static_cast<std::uint32_t>(::getpid())}, {"tracepoints", tps}, {"log_level", log_level_}}}};
  std::string msg;
  std::vector<int> fds;
  if (!send_packet(fd_, hello.dump(), {}) || recv_packet(fd_, msg, fds, 10000, err) != 1) {
    if (err.empty()) err = "no answer to hello";
    gone_locked("did not start: " + err, true);
    err = error_;
    return false;
  }
  close_all(fds);
  const json r = json::parse(msg, nullptr, false);
  if (!ok_of(r)) {
    gone_locked("did not start: " + (text_of(r, "error").empty() ? std::string("bad hello answer") : text_of(r, "error")), true);
    err = error_;
    return false;
  }
  landlock_abi_ = static_cast<int>(num_of(r, "landlock_abi"));
  error_.clear();
  gen_.fetch_add(1);
  log::info("privsep: bpf started as pid ", pid_, change_user ? " (user eclipse-bpf, " : " (same user, ", cap_names(caps_), ")");
  return true;
}

bool BpfHost::call(const std::string& op, const json& args, json& resp, std::vector<int>* fds, std::string& err,
                   int timeout_ms) {
  std::lock_guard<std::mutex> lk(mu_);
  (void)reap_locked();
  if (pid_ <= 0 && !start_locked(err)) return false;
  std::vector<int> got;
  std::string msg;
  if (!send_packet(fd_, json{{"op", op}, {"args", args}}.dump(-1, ' ', false, json::error_handler_t::replace), {})) {
    gone_locked("could not be written to", true);
    err = error_;
    return false;
  }
  const int r = recv_packet(fd_, msg, got, timeout_ms, err);
  if (r != 1) {
    gone_locked(r == 0 ? std::string("closed its channel") : "did not answer " + op + ": " + err, true);
    err = error_;
    return false;
  }
  resp = json::parse(msg, nullptr, false);
  if (!resp.is_object()) {
    close_all(got);
    gone_locked("sent a malformed answer", true);
    err = error_;
    return false;
  }
  if (fds) {
    *fds = std::move(got);
  } else {
    close_all(got);
  }
  return true;
}

void BpfHost::poll() {
  std::lock_guard<std::mutex> lk(mu_);
  (void)reap_locked();
  /* A child that ran before and died comes back as soon as its backoff
     allows (D303); the remote probes see the new generation and reopen. */
  if (pid_ <= 0 && gen_.load() > 0 && mono_ms() >= next_start_) {
    std::string err;
    if (!start_locked(err)) log::debug("privsep: bpf restart: ", err);
  }
}

json BpfHost::facts() {
  std::lock_guard<std::mutex> lk(mu_);
  (void)reap_locked();
  json j = {{"running", pid_ > 0},
            {"restarts", restarts_},
            {"caps", cap_names(caps_)},
            {"caps_why", caps_why_},
            {"landlock_abi", landlock_abi_},
            {"pins", !pin_dir_.empty()},
            {"tracepoint_ids", tp_ids_.size()}};
  if (pid_ > 0) {
    json f = process_facts(pid_);
    j["pid"] = pid_;
    j["uid"] = f.value("uid", -1L);
    j["cap_eff"] = f.value("cap_eff", std::string());
    j["no_new_privs"] = f.value("no_new_privs", false);
    j["seccomp"] = f.value("seccomp", std::string());
    j["namespaces"] = f.value("namespaces", json::array());
  }
  if (!error_.empty()) j["error"] = error_;
  return j;
}

std::vector<memf::ResumedEntry> BpfHost::take_startup_resumed() {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<memf::ResumedEntry> out;
  out.swap(startup_resumed_);
  return out;
}

std::string BpfHost::pin_dir() {
  std::lock_guard<std::mutex> lk(mu_);
  return pin_dir_;
}

void BpfHost::stop() {
  std::lock_guard<std::mutex> lk(mu_);
  if (pid_ <= 0) return;
  std::string msg, err;
  std::vector<int> fds;
  if (send_packet(fd_, R"({"op":"stop","args":{}})", {})) (void)recv_packet(fd_, msg, fds, 2000, err);
  close_all(fds);
  if (fd_ >= 0) ::close(fd_);
  fd_ = -1;
  for (int i = 0; i < 20; ++i) {
    int status = 0;
    if (::waitpid(pid_, &status, WNOHANG) == pid_) {
      pid_ = -1;
      return;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  (void)::kill(pid_, SIGKILL);
  int status = 0;
  (void)::waitpid(pid_, &status, 0);
  pid_ = -1;
}

void install_bpf_host(BpfHost* host) {
  g_host = host;
  edr::Probe::set_factory(host ? &remote_edr : nullptr);
  memf::Probe::set_factory(host ? &remote_memf : nullptr);
}

}
