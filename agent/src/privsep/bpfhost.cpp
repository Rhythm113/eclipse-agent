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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <thread>

#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "privsep/bpfproc.hpp"

namespace eclipse::privsep {

using json = nlohmann::json;

namespace {

/* A child that ran this long counts as healthy: its next restart starts
   the backoff from 1 s again. */
constexpr std::int64_t kStableMs = 60000;
/* D168: the lease is renewed while the collector's last heartbeat is
   under this old. */
constexpr std::int64_t kHeartbeatMs = 3000;
constexpr std::int64_t kWatchMs = 250;
/* Phase 26b: with no lease to renew (memory forensics is not in enforce,
   so collect sends no heartbeat) and nothing frozen, the watchdog sleeps
   this long; a heartbeat wakes it at once. The kernel freezes nothing
   while the lease is stale (D168), so a sleeping watchdog misses no
   deadline. For the first seconds after a start it looks every second
   for the pinned maps of a previous agent (D176). */
constexpr std::int64_t kIdleWatchMs = 10000;
constexpr std::int64_t kStartupWatchMs = 30000;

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

}

/* ---- BpfHost ---- */

BpfHost::BpfHost(std::string state_dir, std::string log_level, bool pins)
    : state_dir_(std::move(state_dir)), log_level_(std::move(log_level)), use_pins_(pins) {
  watchdog_ = std::thread([this] {
    log::name_thread("ecl-bpf-wd");
    watch();
  });
}

BpfHost::~BpfHost() {
  {
    std::lock_guard<std::mutex> lk(cv_mu_);
    wd_stop_ = true;
  }
  cv_.notify_all();
  if (watchdog_.joinable()) watchdog_.join();
  stop();
  std::lock_guard<std::mutex> lk(wd_mu_);
  if (frozen_fd_ >= 0) ::close(frozen_fd_);
  for (int f : old_frozen_) ::close(f);
  if (lease_fd_ >= 0) ::close(lease_fd_);
}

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
                   int timeout_ms, const std::vector<int>& send_fds) {
  std::lock_guard<std::mutex> lk(mu_);
  (void)reap_locked();
  if (pid_ <= 0 && !start_locked(err)) return false;
  std::vector<int> got;
  std::string msg;
  if (!send_packet(fd_, json{{"op", op}, {"args", args}}.dump(-1, ' ', false, json::error_handler_t::replace),
                   send_fds)) {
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

std::int64_t BpfHost::restart_due() {
  std::lock_guard<std::mutex> lk(mu_);
  return pid_ > 0 ? std::numeric_limits<std::int64_t>::max() : next_start_;
}

void BpfHost::poll() {
  std::lock_guard<std::mutex> lk(mu_);
  (void)reap_locked();
  /* A child that ran before and died comes back as soon as its backoff
     allows (D303); the remote probes see the new generation and reopen. */
  if (pid_ <= 0 && mono_ms() >= next_start_) {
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

pid_t BpfHost::pid() {
  std::lock_guard<std::mutex> lk(mu_);
  (void)reap_locked();
  return pid_;
}

int BpfHost::new_peer(std::string& err) {
  int sv[2];
  if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
    err = std::string("socketpair: ") + std::strerror(errno);
    return -1;
  }
  json r;
  const bool sent = call("peer", json::object(), r, nullptr, err, 5000, {sv[1]});
  ::close(sv[1]);
  if (!sent || !ok_of(r)) {
    if (sent) err = text_of(r, "error");
    ::close(sv[0]);
    return -1;
  }
  return sv[0];
}

/* ---- the watchdog (D168, D302) ---- */

void BpfHost::fetch_maps() {
  const auto now = mono_ms();
  {
    std::lock_guard<std::mutex> lk(wd_mu_);
    if ((maps_gen_ == gen_.load() && frozen_fd_ >= 0) || now < next_fetch_) return;
    next_fetch_ = now + 1000;
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    (void)reap_locked();
    if (pid_ <= 0) return;
  }
  json r;
  std::vector<int> fds;
  std::string err;
  if (!call("mf_fds", json::object(), r, &fds, err, 5000) || !ok_of(r) || fds.size() != 2) {
    close_all(fds);
    return; /* memory forensics is not open in bpf yet */
  }
  /* A new mf_frozen after a restart: the same pinned map, or a new one (no
     pins). An old map keeps being watched until it is empty, so nothing it
     holds stays stopped. */
  std::lock_guard<std::mutex> lk(wd_mu_);
  const std::uint32_t id = memf::kernel::map_id(fds[0]);
  if (frozen_fd_ >= 0) {
    if (id != 0 && id == frozen_id_) {
      ::close(frozen_fd_);
    } else {
      old_frozen_.push_back(frozen_fd_);
    }
  }
  frozen_fd_ = fds[0];
  frozen_id_ = id;
  if (lease_fd_ >= 0) ::close(lease_fd_);
  lease_fd_ = fds[1];
  maps_gen_ = gen_.load();
  if (!startup_done_) {
    startup_done_ = true;
    std::lock_guard<std::mutex> rl(res_mu_);
    memf::kernel::resume_all(frozen_fd_, "startup", &resumed_);
    std::lock_guard<std::mutex> ml(mu_);
    for (auto& e : startup_resumed_) resumed_.push_back(std::move(e));
    startup_resumed_.clear();
  }
}

void BpfHost::watch() {
  const std::int64_t started = mono_ms();
  std::unique_lock<std::mutex> lk(cv_mu_);
  while (!wd_stop_) {
    lk.unlock();
    fetch_maps();
    const std::uint64_t now = mono_ns();
    const auto now_ms = static_cast<std::int64_t>(now / 1000000ULL);
    bool busy = false;
    {
      std::lock_guard<std::mutex> fl(wd_mu_);
      if (lease_fd_ >= 0 && now_ms - last_hb_ms_.load() < kHeartbeatMs) {
        (void)memf::kernel::lease_write(lease_fd_, now);
        busy = true;
      }
      const std::uint64_t limit = (static_cast<std::uint64_t>(freeze_max_ms_.load()) + 50) * 1000000ULL;
      std::vector<int> fds;
      if (frozen_fd_ >= 0) fds.push_back(frozen_fd_);
      fds.insert(fds.end(), old_frozen_.begin(), old_frozen_.end());
      if (!old_frozen_.empty()) busy = true;
      for (int fd : fds) {
        for (const auto& f : memf::kernel::frozen_entries(fd)) {
          busy = true;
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
    std::int64_t wait = kWatchMs;
    if (!busy) wait = mono_ms() - started < kStartupWatchMs ? 1000 : kIdleWatchMs;
    lk.lock();
    if (wait == kWatchMs) {
      cv_.wait_for(lk, std::chrono::milliseconds(wait), [this] { return wd_stop_; });
    } else {
      /* Idle: a heartbeat (enforce began) or a stop wakes it early. */
      const std::int64_t hb = last_hb_ms_.load();
      cv_.wait_for(lk, std::chrono::milliseconds(wait), [this, hb] { return wd_stop_ || last_hb_ms_.load() != hb; });
    }
  }
}

void BpfHost::mf_heartbeat() {
  const std::int64_t now = mono_ms();
  const std::int64_t prev = last_hb_ms_.exchange(now);
  if (now - prev >= kHeartbeatMs) {
    /* The watchdog may be idle: the lease must be written now. */
    std::lock_guard<std::mutex> lk(cv_mu_);
    cv_.notify_all();
  }
}

void BpfHost::mf_freeze_max(int ms) { freeze_max_ms_.store(ms > 0 ? ms : 250); }

std::vector<memf::FrozenEntry> BpfHost::mf_frozen() {
  std::lock_guard<std::mutex> lk(wd_mu_);
  std::vector<memf::FrozenEntry> out;
  if (frozen_fd_ >= 0) out = memf::kernel::frozen_entries(frozen_fd_);
  for (int f : old_frozen_) {
    for (const auto& e : memf::kernel::frozen_entries(f)) out.push_back(e);
  }
  return out;
}

void BpfHost::mf_unfreeze(std::uint32_t pid) {
  std::lock_guard<std::mutex> lk(wd_mu_);
  if (frozen_fd_ >= 0) memf::kernel::frozen_delete(frozen_fd_, pid);
  for (int f : old_frozen_) memf::kernel::frozen_delete(f, pid);
}

std::vector<memf::ResumedEntry> BpfHost::mf_take_resumed() {
  std::lock_guard<std::mutex> lk(res_mu_);
  std::vector<memf::ResumedEntry> out;
  out.swap(resumed_);
  return out;
}

void BpfHost::mf_shutdown() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    (void)reap_locked();
  }
  json r;
  std::string err;
  if (pid() > 0) (void)call("mf_shutdown", json::object(), r, nullptr, err);
  /* bpf removed the pins; the broker resumes (its fds keep the maps
     alive) and removes the emptied folder. */
  std::lock_guard<std::mutex> lk(wd_mu_);
  if (frozen_fd_ >= 0) memf::kernel::resume_all(frozen_fd_, "stop", nullptr);
  for (int f : old_frozen_) memf::kernel::resume_all(f, "stop", nullptr);
  const std::string dir = pin_dir();
  if (!dir.empty()) (void)::rmdir(dir.c_str());
}

}
