/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The collect process's side of the bpf process, see bpfclient.hpp.
 */

#include "privsep/bpfclient.hpp"

#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <memory>

#include "core/log.hpp"
#include "core/maint.hpp"
#include "core/profile.hpp"
#include "edr/bpf_env.hpp"
#include "edr/probe.hpp"
#include "memf/probe.hpp"
#include "memf_events.h"
#include "privsep/bpfproc.hpp"
#include "privsep/bpfwire.hpp"
#include "privsep/ringbuf.hpp"

namespace eclipse::privsep {

using json = nlohmann::json;

namespace {

/* Loading tries several plans of programs; it can take a while. */
constexpr int kOpenTimeoutMs = 60000;
/* The open request's arguments: the profile's ring size (Phase 26c). */
json ring_args(std::uint32_t bytes) {
  json a = json::object();
  if (bpfenv::ring_bytes_ok(bytes)) a["ring_bytes"] = bytes;
  return a;
}

/* The broker renews the lease while heartbeats come at least every 3 s
   (D168); collect sends one at most every 500 ms, in enforce only. Off
   enforce it asks for what the watchdog resumed once a minute. */
constexpr std::int64_t kHeartbeatEveryMs = 500;
constexpr std::int64_t kResumedIdleMs = 60000;
/* Drop counters and probe states are fetched at most this often. */
constexpr std::int64_t kStatusEveryMs = 10000;

std::int64_t mono_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

void close_all(std::vector<int>& fds) {
  for (int f : fds) {
    if (f >= 0) ::close(f);
  }
  fds.clear();
}

bool ok_of(const json& r) { return r.is_object() && r.contains("ok") && r.at("ok").is_boolean() && r.at("ok").get<bool>(); }

std::string text_of(const json& r, const char* k) {
  return r.is_object() && r.contains(k) && r.at(k).is_string() ? r.at(k).get<std::string>() : std::string();
}

std::uint64_t num_of(const json& r, const char* k) {
  return r.is_object() && r.contains(k) && r.at(k).is_number_unsigned() ? r.at(k).get<std::uint64_t>() : 0;
}

BpfClient* g_client = nullptr;

/* ---- the remote EDR probe ---- */

class RemoteEdrProbe final : public edr::Probe {
 public:
  explicit RemoteEdrProbe(BpfClient* c) : client_(c) {}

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

  bool set_maint(const std::vector<maint::Tool>& tools, const std::vector<maint::Seed>& seeds) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    maint_ = tools;
    have_maint_ = true;
    refresh_locked();
    return send_maint_locked(seeds);
  }

  std::uint64_t drops() const override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    refresh_locked();
    /* Phase 26b: the counters at most every kStatusEveryMs. */
    const auto now = mono_ms();
    if (status_at_ != 0 && now - status_at_ < kStatusEveryMs) return drops_;
    status_at_ = now;
    json r;
    std::string err;
    if (client_->call("edr_status", json::object(), r, nullptr, err) && ok_of(r)) {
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
    const bool sent = client_->call("edr_open", ring_args(profile::current().edr_ring_bytes), r, &fds, err, kOpenTimeoutMs);
    gen_ = client_->generation();
    if (!sent) {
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
    probes_ = states_from_json(r.value("probes", json::array()));
    dns_probes_ = states_from_json(r.value("dns_probes", json::array()));
    if (have_kinds_) (void)send_kinds_locked();
    /* The new probe did not see what is running now start. */
    if (have_maint_) (void)send_maint_locked(maint::registry().running());
    return true;
  }

  /* After a new peer (bpf or collect restarted): open again, at most once
     a second. */
  void refresh_locked() const {
    if (gen_ == client_->generation() && ring_.is_open()) return;
    const auto now = mono_ms();
    if (now < next_try_) return;
    next_try_ = now + 1000;
    ring_.close();
    std::string reason;
    if (open_locked(reason)) {
      log::info("edr: the eBPF probes are back (bpf channel generation ", gen_, ")");
    } else {
      log::debug("edr: reopening the probes: ", reason);
    }
  }

  bool send_kinds_locked() const {
    json r;
    std::string err;
    if (!client_->call("edr_kinds", json{{"kinds", kinds_}}, r, nullptr, err)) {
      errno = EIO;
      return false;
    }
    if (r.contains("dns_probes")) dns_probes_ = states_from_json(r.at("dns_probes"));
    return ok_of(r);
  }

  bool send_maint_locked(const std::vector<maint::Seed>& seeds) const {
    json r;
    std::string err;
    return client_->call("edr_maint", maint_to_json(maint_, seeds), r, nullptr, err) && ok_of(r);
  }

  BpfClient* client_;
  mutable std::int64_t status_at_ = 0;
  mutable std::recursive_mutex mu_;
  mutable RingReader ring_;
  mutable std::uint64_t gen_ = 0;
  mutable std::int64_t next_try_ = 0;
  mutable std::uint64_t drops_ = 0;
  mutable std::vector<edr::ProbeState> probes_;
  mutable std::vector<edr::ProbeState> dns_probes_;
  std::uint32_t kinds_ = 0;
  bool have_kinds_ = false;
  std::vector<maint::Tool> maint_;
  bool have_maint_ = false;
};

/* ---- the remote memory forensics probe ---- */

class RemoteMemfProbe final : public memf::Probe {
 public:
  explicit RemoteMemfProbe(BpfClient* c) : client_(c) {}

  bool start(std::string& reason) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return open_locked(reason);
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

  bool set_maint(const std::vector<maint::Tool>& tools, const std::vector<maint::Seed>& seeds) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    maint_ = tools;
    have_maint_ = true;
    refresh_locked();
    return simple_locked("mf_maint", maint_to_json(tools, seeds));
  }

  bool mark(std::uint32_t pid, std::uint32_t bits) override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    if (pid <= 1) return false;
    return simple_locked("mf_mark", json{{"pid", pid}, {"bits", bits}});
  }

  std::uint64_t drops() const override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    /* Phase 26b: memforensics asks every second; the bpf process is
       asked at most every kStatusEveryMs. */
    const auto now = mono_ms();
    if (status_at_ == 0 || now - status_at_ >= kStatusEveryMs) {
      status_at_ = now;
      status_locked();
    }
    return drops_;
  }

  memf::ProbeInfo info() const override {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return info_;
  }

  void set_freeze_max_ms(int ms) override { (void)broker("mf_freeze_max", json{{"ms", ms > 0 ? ms : 250}}); }

  void heartbeat() override {
    const auto now = mono_ms();
    /* Phase 26b: the lease only matters in enforce, where the kernel
       freezes and refuses while it is fresh (D168); in shadow and off the
       broker is not asked twice a second for nothing. */
    if (enforce() && now - last_hb_ms_ >= kHeartbeatEveryMs) {
      last_hb_ms_ = now;
      (void)broker("mf_heartbeat", json::object());
    }
    std::lock_guard<std::recursive_mutex> lk(mu_);
    refresh_locked();
  }

  std::vector<memf::FrozenEntry> frozen() override {
    std::vector<memf::FrozenEntry> out;
    const json r = broker("mf_frozen", json::object());
    if (!ok_of(r) || !r.contains("entries") || !r.at("entries").is_array()) return out;
    for (const auto& e : r.at("entries")) {
      if (!e.is_object() || out.size() >= 4096) continue;
      memf::FrozenEntry f;
      f.pid = static_cast<std::uint32_t>(num_of(e, "pid"));
      f.start_time = num_of(e, "start_time");
      f.ts = num_of(e, "ts");
      if (f.pid > 1) out.push_back(f);
    }
    return out;
  }

  void unfreeze(std::uint32_t pid) override { (void)broker("mf_unfreeze", json{{"pid", pid}}); }

  std::vector<memf::ResumedEntry> take_resumed() override {
    std::vector<memf::ResumedEntry> out;
    /* Only the watchdog resumes processes: at a start (what a previous
       agent left frozen) and in enforce. Elsewhere once a minute is
       enough (Phase 26b). */
    const auto now = mono_ms();
    if (!enforce() && last_resumed_ms_ != 0 && now - last_resumed_ms_ < kResumedIdleMs) return out;
    last_resumed_ms_ = now;
    const json r = broker("mf_resumed", json::object());
    if (!ok_of(r) || !r.contains("entries") || !r.at("entries").is_array()) return out;
    for (const auto& e : r.at("entries")) {
      if (!e.is_object() || out.size() >= 1024) continue;
      memf::ResumedEntry x;
      x.pid = static_cast<std::uint32_t>(num_of(e, "pid"));
      x.reason = text_of(e, "reason");
      x.resumed = e.value("resumed", false);
      out.push_back(std::move(x));
    }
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
    if (!client_->call("mf_check_links", json::object(), r, nullptr, err) || !ok_of(r)) return out;
    if (r.contains("links") && r.at("links").is_array()) {
      for (const auto& l : r.at("links")) {
        if (l.is_string() && out.size() < 256) out.push_back(l.get<std::string>());
      }
    }
    return out;
  }

  /* A clean stop: the broker has bpf remove the pins, then resumes what
     is frozen with its own fds and removes the folder (D302). */
  void shutdown() override { (void)broker("mf_shutdown", json::object()); }

 private:
  json broker(const char* op, const json& args) const {
    if (!client_->broker) return json{{"ok", false}, {"error", "no broker"}};
    return client_->broker(op, args);
  }

  bool open_locked(std::string& reason) {
    json r;
    std::vector<int> fds;
    std::string err;
    const bool sent = client_->call("mf_open", ring_args(profile::current().mf_ring_bytes), r, &fds, err, kOpenTimeoutMs);
    gen_ = client_->generation();
    if (!sent) {
      reason = "the bpf process: " + err;
      return false;
    }
    if (!ok_of(r) || fds.size() != 1) {
      close_all(fds);
      reason = text_of(r, "reason");
      if (reason.empty()) reason = text_of(r, "error");
      if (reason.empty()) reason = "the bpf process could not open the memory forensics probe";
      return false;
    }
    if (!ring_.open(fds[0], static_cast<std::uint32_t>(num_of(r, "ring_size")), err)) {
      reason = "memory forensics ring buffer: " + err;
      return false;
    }
    info_ = info_from_json(r.value("info", json::object()));
    /* After a restart: the last settings again. */
    if (have_cfg_) (void)send_config_locked();
    if (have_protected_) (void)simple_locked("mf_protected", json{{"pids", protected_}});
    if (have_jit_) (void)simple_locked("mf_jit", json{{"inodes", inodes_to_json(jit_)}});
    if (have_kill_threaded_) (void)simple_locked("mf_kill_threaded", json{{"inodes", inodes_to_json(kill_threaded_)}});
    if (have_exempt_) (void)simple_locked("mf_socket_exempt", json{{"entries", exempt_to_json(exempt_)}});
    if (have_maint_) (void)simple_locked("mf_maint", maint_to_json(maint_, maint::registry().running()));
    if (have_egress_) {
      std::string e;
      if (!send_egress_locked(e)) log::warn("memf: egress after the bpf restart: ", e);
    }
    return true;
  }

  void refresh_locked() {
    if (gen_ == client_->generation() && ring_.is_open()) return;
    const auto now = mono_ms();
    if (now < next_try_) return;
    next_try_ = now + 1000;
    ring_.close();
    std::string reason;
    if (open_locked(reason)) {
      log::info("memf: the eBPF probe is back (bpf channel generation ", gen_, ", tier ", info_.tier, ")");
    } else {
      log::debug("memf: reopening the probe: ", reason);
    }
  }

  bool simple_locked(const char* op, const json& args) {
    json r;
    std::string err;
    if (!client_->call(op, args, r, nullptr, err)) {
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
    if (!client_->call("mf_egress", egress_to_json(egress_), r, nullptr, err, kOpenTimeoutMs)) {
      error = "the bpf process: " + err;
      return false;
    }
    error = text_of(r, "error");
    return ok_of(r);
  }

  void status_locked() const {
    json r;
    std::string err;
    if (!client_->call("mf_status", json::object(), r, nullptr, err) || !ok_of(r)) return;
    drops_ = num_of(r, "drops");
    egress_status_ = egress_status_from_json(r.value("egress", json::object()));
  }

  BpfClient* client_;
  mutable std::int64_t status_at_ = 0;
  mutable std::recursive_mutex mu_;
  RingReader ring_;
  std::uint64_t gen_ = 0;
  std::int64_t next_try_ = 0;
  std::int64_t last_hb_ms_ = 0;
  memf::ProbeInfo info_;
  mutable std::uint64_t drops_ = 0;
  mutable memf::EgressStatus egress_status_;

  /* The last settings, sent again after a new peer. */
  bool have_cfg_ = false;
  std::uint32_t mode_ = 0;
  bool enforce() const {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return mode_ == MF_MODE_ENFORCE;
  }
  std::int64_t last_resumed_ms_ = 0;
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
  bool have_maint_ = false;
  std::vector<maint::Tool> maint_;
  bool have_egress_ = false;
  memf::EgressConfig egress_;
};

std::unique_ptr<edr::Probe> remote_edr(std::string& reason) {
  if (!g_client) {
    reason = "no bpf channel";
    return nullptr;
  }
  auto p = std::make_unique<RemoteEdrProbe>(g_client);
  if (!p->start(reason)) return nullptr;
  return p;
}

std::unique_ptr<memf::Probe> remote_memf(std::string& reason) {
  if (!g_client) {
    reason = "no bpf channel";
    return nullptr;
  }
  auto p = std::make_unique<RemoteMemfProbe>(g_client);
  if (!p->start(reason)) return nullptr;
  return p;
}

}

BpfClient::~BpfClient() {
  std::lock_guard<std::mutex> lk(mu_);
  if (fd_ >= 0) ::close(fd_);
  fd_ = -1;
}

void BpfClient::set_peer(int fd) {
  std::lock_guard<std::mutex> lk(mu_);
  if (fd_ >= 0) ::close(fd_);
  fd_ = fd;
  gen_.fetch_add(1);
}

bool BpfClient::connected() {
  std::lock_guard<std::mutex> lk(mu_);
  return fd_ >= 0;
}


bool BpfClient::call(const std::string& op, const json& args, json& resp, std::vector<int>* fds, std::string& err,
                     int timeout_ms) {
  std::lock_guard<std::mutex> lk(mu_);
  if (fd_ < 0 && reconnect && mono_ms() >= next_reconnect_) {
    next_reconnect_ = mono_ms() + 1000;
    fd_ = reconnect(err);
    if (fd_ >= 0) gen_.fetch_add(1);
  }
  if (fd_ < 0) {
    if (err.empty()) err = "no bpf process";
    return false;
  }
  std::vector<int> got;
  std::string msg;
  if (!send_packet(fd_, json{{"op", op}, {"args", args}}.dump(-1, ' ', false, json::error_handler_t::replace), {})) {
    err = "the bpf channel could not be written to";
    ::close(fd_);
    fd_ = -1;
    return false;
  }
  const int r = recv_packet(fd_, msg, got, timeout_ms, err);
  if (r != 1) {
    if (r == 0) err = "the bpf process closed its channel";
    /* A late answer would be taken for the next request's: drop it. */
    ::close(fd_);
    fd_ = -1;
    return false;
  }
  resp = json::parse(msg, nullptr, false);
  if (!resp.is_object()) {
    close_all(got);
    err = "a malformed answer from the bpf process";
    return false;
  }
  if (fds) {
    *fds = std::move(got);
  } else {
    close_all(got);
  }
  return true;
}

void install_bpf_client(BpfClient* client) {
  g_client = client;
  edr::Probe::set_factory(client ? &remote_edr : nullptr);
  memf::Probe::set_factory(client ? &remote_memf : nullptr);
}

}
