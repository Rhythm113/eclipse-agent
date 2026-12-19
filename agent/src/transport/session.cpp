/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Agent session runtime implementation, run by the root broker; the link
 * itself is in privsep/netproc.cpp (PLAN 14.23 D279).
 */

#include "transport/session.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <pwd.h>
#include <signal.h>
#include <sodium.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <chrono>
#include <random>

#include <nlohmann/json.hpp>

#include "collectors/cmdmon.hpp"
#include "collectors/crash.hpp"
#include "collectors/disk.hpp"
#include "collectors/edr.hpp"
#include "collectors/memf.hpp"
#include "collectors/memsec.hpp"
#include "collectors/modules.hpp"
#include "collectors/mysql.hpp"
#include "collectors/postgres.hpp"
#include "collectors/scripts.hpp"
#include "collectors/net.hpp"
#include "collectors/packages.hpp"
#include "collectors/smart.hpp"
#include "collectors/ssh.hpp"
#include "collectors/syslog.hpp"
#include "collectors/updates.hpp"
#include "collectors/web.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "core/privops.hpp"
#include "core/process.hpp"
#include "privsep/netproc.hpp"
#include "transport/esc.hpp"
#include "version.hpp"

namespace eclipse {

namespace {

using nlohmann::json;

/* The broker's own events, action results, the master file; 2 s since
   Phase 26b. */
constexpr std::int64_t kDrainMs = kLoopMaxMs;
/* The status file, the agent pids and the broker's inventory keys (written
   only when they changed); 15 s since Phase 26b, 5 s before. */
constexpr std::int64_t kStatusMs = 15000;
constexpr std::size_t kChanReadChunk = std::size_t{32} * 1024;
constexpr std::size_t kChanMaxBacklog = 4u << 20;
constexpr std::size_t kConnHighWater = 1u << 20;
constexpr std::size_t kMaxCommandIdLen = 64;
/* Net that stays up this long resets the restart backoff. */
constexpr std::int64_t kNetStableMs = 60000;
/* Net that closed its channel is killed if it has not exited by then. */
constexpr std::int64_t kNetReapGraceMs = 5000;

std::int64_t mono_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::int64_t wall_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::int64_t wall_sec() { return wall_ms() / 1000; }

double jitter() {
  static std::mt19937_64 rng{std::random_device{}()};
  return std::uniform_real_distribution<double>(0.0, 1.0)(rng);
}

int int_field(const json& j, const char* key) {
  auto it = j.find(key);
  return it != j.end() && it->is_number_integer() ? it->get<int>() : 0;
}

std::string str_field(const json& j, const char* key) {
  auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

std::int64_t clamp_sec(int v, int lo, int hi, std::int64_t fallback_ms) {
  if (v <= 0) return fallback_ms;
  return static_cast<std::int64_t>(std::clamp(v, lo, hi)) * 1000;
}

collectors::Event ssh_event(const char* type, int severity, json fields, std::string raw) {
  collectors::Event e;
  e.ts = collectors::wall_now_ms();
  e.category = "ssh";
  e.type = type;
  e.severity = severity;
  e.fields = std::move(fields);
  e.raw = std::move(raw);
  return e;
}

collectors::Event agent_event(const char* type, int severity, json fields, std::string raw) {
  collectors::Event e = ssh_event(type, severity, std::move(fields), std::move(raw));
  e.category = "agent";
  return e;
}

/* Owner and mode of a file or folder of net's (D281). */
void hand_to(const std::string& path, const privsep::Account& a, bool change_user, mode_t mode) {
  /* The mode first, while root still owns it: changing the mode of a
     file root does not own needs CAP_FOWNER, which the unit drops. */
  (void)::chmod(path.c_str(), mode);
  if (change_user && ::chown(path.c_str(), a.uid, a.gid) != 0) {
    throw std::runtime_error("chown " + path + ": " + std::strerror(errno));
  }
}

}

std::int64_t backoff_ms(int attempt, double jitter01) {
  if (attempt < 0) attempt = 0;
  std::int64_t base = attempt >= 6 ? 60000 : std::min<std::int64_t>(60000, 1000LL << attempt);
  if (jitter01 < 0) jitter01 = 0;
  if (jitter01 >= 1) jitter01 = 0.999999;
  return base + static_cast<std::int64_t>(static_cast<double>(base) * 0.25 * jitter01);
}

Intervals clamp_intervals(int heartbeat_sec, int metrics_sec, int inventory_sec) {
  Intervals d;
  Intervals out;
  out.heartbeat_ms = clamp_sec(heartbeat_sec, 5, 300, d.heartbeat_ms);
  out.metrics_ms = clamp_sec(metrics_sec, 1, 3600, d.metrics_ms);
  out.inventory_ms = clamp_sec(inventory_sec, 60, 86400, d.inventory_ms);
  return out;
}

std::int64_t loop_wait(const LoopClock& c) {
  std::int64_t w = std::clamp<std::int64_t>(std::min(c.next_drain, c.next_status) - c.now, 0, kLoopMaxMs);
  if (!c.net_up) {
    w = c.net_alive ? std::min(w, kLoopReapMs) : std::min<std::int64_t>(w, std::max<std::int64_t>(0, c.net_next_start - c.now));
  }
  for (const std::int64_t due : {c.collect_due, c.bpf_due}) {
    if (due != std::numeric_limits<std::int64_t>::max()) w = std::min(w, std::max<std::int64_t>(due - c.now, kLoopRestartMinMs));
  }
  return w;
}

Session::Session(Config cfg, enroll::Identity id, std::string conf_text)
    : cfg_(std::move(cfg)),
      id_(std::move(id)),
      conf_text_(std::move(conf_text)),
      keys_(cfg_.state_dir + "/broker/keys.json"),
      ledger_(cfg_.state_dir + "/broker/ledger.json") {}

Session::~Session() {
  /* collect first (it ends memory forensics cleanly through bpf), then
     bpf, then net. */
  if (collect_) collect_->stop();
  if (bpf_) bpf_->mf_shutdown();
  collect_.reset();
  bpf_.reset();
  stop_net();
  if (actions_) actions_->stop();
  close_all_channels("agent stopping");
  dying_.clear();
  std::lock_guard<std::mutex> lk(peer_mu_);
  for (int f : peer_q_) ::close(f);
  if (wake_fd_ >= 0) ::close(wake_fd_);
  peer_q_.clear();
}

void Session::send(std::uint16_t channel, proto::Type type, const std::string& payload) {
  if (net_ && !net_->send(channel, static_cast<std::uint8_t>(type), payload)) {
    log::warn("privsep: the broker channel to net is full; dropped a frame of type ", static_cast<int>(type));
  }
}

void Session::send_private(privsep::Msg m, const std::string& payload) {
  if (net_ && !net_->send(m, payload)) log::warn("privsep: the broker channel to net is full; dropped a batch");
}

std::size_t Session::link_backlog() const { return net_queued_ + (net_ ? net_->queued() : 0); }

void Session::enqueue_events(const std::vector<collectors::Event>& events) {
  /* At most kMaxEventsPerFrame events and about half the payload limit per
     frame, so a burst of long raw lines never builds an oversized frame. */
  constexpr std::size_t kSoftBytes = proto::kMaxPayload / 2;
  json arr = json::array();
  std::size_t bytes = 0;
  int top = 0;
  auto flush = [&]() {
    if (arr.empty()) return;
    send_private(privsep::Msg::Batch,
                 privsep::batch_payload(true, top, arr.size(), arr.dump(-1, ' ', false, json::error_handler_t::replace)));
    arr = json::array();
    bytes = 0;
    top = 0;
  };
  for (const auto& e : events) {
    json j = {{"ts", e.ts}, {"category", e.category}, {"type", e.type}, {"severity", e.severity},
              {"fields", e.fields}, {"raw", e.raw}};
    const std::size_t size = j.dump(-1, ' ', false, json::error_handler_t::replace).size();
    if (size > kSoftBytes) {
      log::warn("dropping oversized event ", e.type, " (", size, " bytes)");
      continue;
    }
    if (arr.size() >= proto::kMaxEventsPerFrame || bytes + size > kSoftBytes) flush();
    arr.push_back(std::move(j));
    bytes += size;
    top = std::max(top, std::clamp(e.severity, 0, 15));
  }
  flush();
}

void Session::start_children() {
  /* PLAN 14.23.2: as root, the eBPF probes run in the bpf process. */
  if (::geteuid() == 0) {
    bpf_ = std::make_unique<privsep::BpfHost>(cfg_.state_dir, cfg_.log_level);
    bpf_->on_restart = [this](const std::string& why) {
      sink_.event(agent_event("agent.privsep.restart", 6, {{"process", "bpf"}, {"reason", why}},
                              "privilege separation: the bpf process " + why + "; it is started again"));
    };
    bpf_->poll();
  }
  /* PLAN 14.23.3: every collector runs in the collect process. */
  privsep::CollectHost::Deps d;
  d.cfg = cfg_;
  d.conf_text = conf_text_;
  d.log_level = cfg_.log_level;
  d.bpf = bpf_.get();
  d.sink = &sink_;
  d.net_peer = [this](std::string& err) {
    /* On collect's server thread: the socket goes to net on the broker's
       loop (service_peers), which owns net's channel. */
    if (!net_alive_.load()) {
      err = "the net process is not running";
      return -1;
    }
    int sv[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
      err = std::string("socketpair: ") + std::strerror(errno);
      return -1;
    }
    {
      std::lock_guard<std::mutex> lk(peer_mu_);
      peer_q_.push_back(sv[1]);
    }
    wake();
    return sv[0];
  };
  d.wake = [this] { wake(); };
  collect_ = std::make_unique<privsep::CollectHost>(std::move(d));
  /* The enforcer's nft table goes once at start; collect runs no program
     (D315). */
  if (::geteuid() == 0) {
    for (const char* nft : {"/usr/sbin/nft", "/sbin/nft"}) {
      if (!fs::exists(nft)) continue;
      (void)proc::run_input({nft, "-f", "-"}, "delete table inet eclipse_memf\n", 10000);
      break;
    }
  }
  actions::Options ao;
  ao.state_dir = cfg_.state_dir;
  ao.mode = cfg_.mode;
  ao.web = cfg_.web;
  actions_ = std::make_unique<actions::Runner>(std::move(ao), sink_);
  actions_->start();
}

void Session::wake() {
  if (wake_fd_ < 0) return;
  const std::uint64_t one = 1;
  (void)!::write(wake_fd_, &one, sizeof one);
}

void Session::drain_broker(std::int64_t now) {
  (void)now;
  /* The broker's own events (actions, privsep, emergency SSH). While net
     is down the Sink keeps them within its limits; a pending agent's are
     dropped as before the split. */
  if (net_) {
    std::vector<collectors::Sample> samples;
    std::vector<collectors::Event> events;
    sink_.drain(samples, events);
    if (net_phase_ != "pending" && !events.empty()) enqueue_events(events);
  }
  if (master_) {
    const auto mt = master_->mtime();
    if (mt != master_mtime_) {
      /* Changed on the host (eclipse-agent master set|clear), not by master.set. */
      master_mtime_ = mt;
      send_hello_info();
      send_broker_inv();
      const bool set = master_->is_set();
      sink_.event(ssh_event("ssh.emergency.master_changed", 6, {{"via", "host"}, {"set", set}},
                            set ? "emergency master password changed on the host"
                                : "emergency master password removed on the host"));
    }
  }
  reap_dying();
  if (actions_) {
    /* Results of host actions; the server drops an action after two
       minutes, so results made while disconnected are not kept. */
    for (auto& r : actions_->take_results()) {
      note_action_results(r);
      if (link_active()) send(proto::kChanControl, proto::Type::CommandResult, r);
    }
  }
  ledger_.flush();
}

/* ---- the collect process (PLAN 14.23.3) ---- */

void Session::service_collect(std::int64_t now) {
  if (bpf_) bpf_->poll();
  if (!collect_) return;
  collect_->poll(now);
  /* A child that came or went shows in the status file and the pids at
     once, not at the next beat (Phase 26b). */
  const std::pair<pid_t, pid_t> pids{collect_->pid(), bpf_ ? bpf_->pid() : -1};
  if (pids != child_pids_) {
    child_pids_ = pids;
    next_status_ = 0;
  }
  for (const auto& why : collect_->take_restarts()) {
    sink_.event(agent_event("agent.privsep.restart", 6, {{"process", "collect"}, {"reason", why}},
                            "privilege separation: the collect process " + why + "; it is started again"));
    pids_sent_.clear();
    next_status_ = 0; /* new pids and status at once, not at the next beat */
  }
  for (auto& [cid, result] : collect_->take_results()) finish_command(cid, result);
  /* A setter collect never answered (it died meanwhile). */
  std::vector<std::string> late;
  for (const auto& [cid, p] : pending_cmds_) {
    if (now >= p.second) late.push_back(cid);
  }
  for (const auto& cid : late) finish_command(cid, json{{"ok", false}, {"error", "the collect process did not answer"}});
}

void Session::finish_command(const std::string& id, const json& result) {
  auto it = pending_cmds_.find(id);
  if (it == pending_cmds_.end()) return;
  const bool signed_cmd = it->second.first;
  pending_cmds_.erase(it);
  const bool ok = result.is_object() && result.contains("ok") && result.at("ok").is_boolean() && result.at("ok").get<bool>();
  json res = {{"id", id}, {"ok", ok}};
  if (!ok) {
    const std::string e = result.is_object() ? str_field(result, "error") : std::string();
    res["error"] = collectors::printable(e.empty() ? std::string("failed") : e, 1000);
  } else if (result.contains("data") && !result.at("data").is_null()) {
    res["data"] = result.at("data");
  }
  std::string out = res.dump(-1, ' ', false, json::error_handler_t::replace);
  if (out.size() > proto::kMaxPayload / 4) {
    out = json{{"id", id}, {"ok", false}, {"error", "the answer from the collect process was too large"}}.dump();
  }
  if (signed_cmd) {
    ledger_.record(id, out, 0, wall_sec());
    ledger_.flush();
  }
  send(proto::kChanControl, proto::Type::CommandResult, out);
  log::info("command (", collectors::printable(id, 64), "): ", ok ? std::string("ok") : str_field(res, "error"));
}

void Session::service_peers() {
  std::vector<int> q;
  {
    std::lock_guard<std::mutex> lk(peer_mu_);
    q.swap(peer_q_);
  }
  for (int fd : q) {
    if (net_ && !net_->send_with_fd(privsep::Msg::Peer, "", fd, 2000)) {
      log::warn("privsep: could not hand collect's channel to net");
    }
    ::close(fd);
  }
}

void Session::send_broker_inv() {
  if (!net_) return;
  const json inv = {{"mode", cfg_.mode}, {"emergency_ssh", emergency_info()}, {"privsep", privsep_info()}};
  const std::string text = inv.dump(-1, ' ', false, json::error_handler_t::replace);
  if (text == broker_inv_sent_) return;
  /* A change worth a new inventory: emergency SSH, a restart, a process
     that came or went (not the link's own state). */
  auto sig = [](const json& j) {
    const json p = j.value("privsep", json::object());
    json out = {{"e", j.value("emergency_ssh", json())},
                {"net", p.value("net_running", false)},
                {"net_restarts", p.value("net_restarts", json(0))}};
    for (const char* k : {"bpf", "collect"}) {
      const json x = p.value(k, json::object());
      out[k] = json::array({x.value("running", false), x.value("restarts", json(0))});
    }
    return out.dump();
  };
  const json old = json::parse(broker_inv_sent_, nullptr, false);
  const bool notable = !old.is_object() || sig(old) != sig(inv);
  if (net_->send(privsep::Msg::BrokerInv, text)) broker_inv_sent_ = text;
  if (notable && collect_) (void)collect_->send_event(json{{"ev", "inv_dirty"}});
}

void Session::update_pids() {
  std::vector<int> pids{static_cast<int>(::getpid())};
  if (net_pid_ > 0) pids.push_back(net_pid_);
  if (bpf_ && bpf_->pid() > 0) pids.push_back(bpf_->pid());
  if (collect_ && collect_->pid() > 0) pids.push_back(collect_->pid());
  if (pids == pids_sent_) return;
  privops::set_agent_pids(pids);
  if (collect_ && collect_->send_event(json{{"ev", "pids"}, {"pids", pids}})) pids_sent_ = pids;
}

/* ---- the net process (PLAN 14.23 D276, D280, D281, D284) ---- */

void Session::prepare_net_dir() {
  net_dir_ = cfg_.state_dir + "/net";
  fs::ensure_dir(cfg_.state_dir + "/broker", 0700);
  fs::ensure_dir(net_dir_, 0700);
  hand_to(net_dir_, net_account_, net_change_user_, 0700);
  /* Net's copies of the identity. The root originals stay where they are
     (a downgrade finds them) and are copied again after a new enrollment;
     a link key net pinned lives only in its own copy (D281). */
  const char* files[] = {"ca.pem", "agent.crt", "agent.key", "link.key", "enrollment.json"};
  std::string all;
  for (const char* f : files) {
    auto text = fs::read_file(fs::join(cfg_.state_dir, f), 1u << 20);
    all += f;
    all.push_back('\0');
    if (text) all += *text;
    all.push_back('\0');
  }
  unsigned char h[crypto_generichash_BYTES];
  crypto_generichash(h, sizeof h, reinterpret_cast<const unsigned char*>(all.data()), all.size(), nullptr, 0);
  const std::string stamp = privsep::b64_encode(std::string(reinterpret_cast<const char*>(h), sizeof h));
  const std::string stamp_file = cfg_.state_dir + "/broker/net-seed";
  const auto old = fs::read_file(stamp_file, 256);
  bool missing = false;
  for (const char* f : files) {
    if (fs::exists(fs::join(cfg_.state_dir, f)) && !fs::exists(fs::join(net_dir_, f))) missing = true;
  }
  if (!old || *old != stamp || missing) {
    for (const char* f : files) {
      auto text = fs::read_file(fs::join(cfg_.state_dir, f), 1u << 20);
      if (!text) continue;
      const std::string to = fs::join(net_dir_, f);
      fs::write_file_atomic(to, *text, 0600);
      hand_to(to, net_account_, net_change_user_, 0600);
    }
    fs::write_file_atomic(stamp_file, stamp, 0600);
    log::info("privsep: copied the enrolled identity to ", net_dir_);
  }
  ws_ca_copy_.clear();
  if (!cfg_.ws_ca_file.empty()) {
    if (auto ca = fs::read_file(cfg_.ws_ca_file, 1u << 20)) {
      ws_ca_copy_ = net_dir_ + "/ws-ca.pem";
      fs::write_file_atomic(ws_ca_copy_, *ca, 0600);
      hand_to(ws_ca_copy_, net_account_, net_change_user_, 0600);
    } else {
      log::warn("privsep: cannot read ws_ca_file ", cfg_.ws_ca_file, "; the WebSocket uses the system store");
    }
  }
  /* The spool moves once from state_dir/spool; its files become net's. */
  const std::string spool = net_dir_ + "/spool";
  const std::string old_spool = cfg_.state_dir + "/spool";
  if (!fs::exists(spool) && fs::exists(old_spool) && ::rename(old_spool.c_str(), spool.c_str()) == 0) {
    log::info("privsep: moved the spool to ", spool);
  }
  fs::ensure_dir(spool, 0700);
  hand_to(spool, net_account_, net_change_user_, 0700);
  if (DIR* d = ::opendir(spool.c_str())) {
    while (dirent* e = ::readdir(d)) {
      const std::string n = e->d_name;
      if (n == "." || n == "..") continue;
      const std::string p = spool + "/" + n;
      struct stat st{};
      if (::lstat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode)) hand_to(p, net_account_, net_change_user_, 0600);
    }
    ::closedir(d);
  }
}

void Session::start_net(std::int64_t now) {
  net_error_.clear();
  std::string err;
  if (::geteuid() == 0) {
    auto a = privsep::ensure_account(privsep::kNetUser, "Eclipse agent network side", err);
    if (!a) {
      net_error_ = err;
      log::error("privsep: ", err, "; the link stays down (net is never run as root)");
      net_next_start_ = now + 60000;
      write_status();
      return;
    }
    net_account_ = *a;
    net_change_user_ = true;
  } else {
    /* Tests and development: net keeps this user, still sandboxed. */
    net_account_ = {::getuid(), ::getgid()};
    net_change_user_ = false;
  }
  try {
    prepare_net_dir();
  } catch (const std::exception& e) {
    net_error_ = std::string("preparing ") + net_dir_ + ": " + e.what();
    log::error("privsep: ", net_error_);
    net_next_start_ = now + backoff_ms(net_failures_++, jitter());
    write_status();
    return;
  }
  privsep::SpawnSpec spec;
  spec.args = {"child", "net", "."};
  spec.cwd = net_dir_;
  spec.account = net_account_;
  spec.change_user = net_change_user_;
  auto child = privsep::spawn(spec, err);
  if (!child) {
    net_error_ = err;
    log::error("privsep: cannot start net: ", err);
    net_next_start_ = now + backoff_ms(net_failures_++, jitter());
    write_status();
    return;
  }
  net_pid_ = child->pid;
  net_ = std::make_unique<privsep::Channel>(child->fd);
  net_alive_.store(true);
  broker_inv_sent_.clear();
  pids_sent_.clear();
  net_started_ = now;
  net_phase_ = "starting";
  net_queued_ = 0;
  (void)net_->send(privsep::Msg::Config, privsep::net_config(cfg_, ".", ws_ca_copy_.empty() ? std::string() : "./ws-ca.pem"));
  send_hello_info();
  log::info("privsep: net started as pid ", net_pid_, net_change_user_ ? " (user eclipse-net)" : " (same user)");
  write_status();
}

void Session::send_hello_info() {
  if (!net_) return;
  json j = {{"hostname", collectors::local_hostname()},
            {"boot_id", collectors::boot_id()},
            {"emergency_ssh", emergency_info()}};
  (void)net_->send(privsep::Msg::HelloInfo, j.dump());
}

void Session::link_lost() { close_all_channels("link lost"); }

void Session::net_gone(const std::string& why, std::int64_t now) {
  if (link_active()) link_lost();
  net_.reset();
  net_alive_.store(false);
  net_pid_ = -1;
  net_lost_at_ = 0;
  net_phase_ = "down";
  net_queued_ = 0;
  ++net_restarts_;
  if (now - net_started_ >= kNetStableMs) net_failures_ = 0;
  const auto wait = backoff_ms(net_failures_++, jitter());
  net_next_start_ = now + wait;
  log::warn("privsep: net ", why, "; restarting it in ", wait / 1000, " s");
  write_status();
}

void Session::check_net(std::int64_t now) {
  if (net_pid_ > 0) {
    int status = 0;
    const pid_t r = ::waitpid(net_pid_, &status, WNOHANG);
    if (r == net_pid_) {
      std::string why = "exited";
      if (WIFEXITED(status)) why = "exited with code " + std::to_string(WEXITSTATUS(status));
      if (WIFSIGNALED(status)) why = "was killed by signal " + std::to_string(WTERMSIG(status));
      if (!net_error_.empty()) why += " (" + net_error_ + ")";
      net_gone(why, now);
    }
  }
  /* A net that closed its channel but keeps running (hung, or not the
     agent any more) would keep the loop waking every kLoopReapMs. */
  if (!net_ && net_pid_ > 0 && net_lost_at_ != 0 && now - net_lost_at_ >= kNetReapGraceMs) {
    log::warn("privsep: net closed its channel but did not exit; killing it");
    ::kill(net_pid_, SIGKILL);
    net_lost_at_ = 0;
  }
  if (!net_ && net_pid_ < 0 && now >= net_next_start_) start_net(now);
}

void Session::stop_net() {
  if (net_pid_ <= 0) return;
  if (net_) {
    (void)net_->send(privsep::Msg::Stop, "");
    (void)net_->flush_blocking(2000);
  }
  /* Net flushes the link and spools what is unacked; then it exits. */
  const auto end = mono_ms() + 4000;
  int status = 0;
  while (mono_ms() < end) {
    if (::waitpid(net_pid_, &status, WNOHANG) == net_pid_) {
      net_pid_ = -1;
      break;
    }
    ::poll(nullptr, 0, 50);
  }
  if (net_pid_ > 0) {
    ::kill(net_pid_, SIGKILL);
    (void)::waitpid(net_pid_, &status, 0);
    net_pid_ = -1;
  }
  net_.reset();
  net_phase_ = "down";
}

void Session::on_link(const json& j) {
  const std::string phase = str_field(j, "phase");
  if (phase == "error") {
    net_error_ = collectors::printable(str_field(j, "error"), 300);
    log::error("privsep: net: ", net_error_);
    return;
  }
  const auto gen = j.value("gen", std::uint64_t{0});
  const bool was_active = link_active();
  if (was_active && (phase != "active" || gen != net_gen_)) link_lost();
  net_phase_ = phase.empty() ? "disconnected" : phase;
  net_gen_ = gen;
  net_transport_ = collectors::printable(str_field(j, "transport"), 8);
  net_queued_ = j.value("queued", std::size_t{0});
  load::note_outbox(j.value("outbox", std::size_t{0}));
  if (auto shed = j.find("shed"); shed != j.end() && shed->is_object()) {
    for (auto& [name, n] : shed->items()) {
      if (!n.is_number_unsigned()) continue;
      /* The load module keeps its own names; only net's known ones. */
      for (const char* k : {"outbox_dropped_samples", "outbox_dropped_warning", "outbox_dropped",
                            "spool_dropped_warning"}) {
        if (name == k) load::count_shed(k, n.get<std::uint64_t>());
      }
    }
  }
  if (net_phase_ != "starting") net_error_.clear();
  /* Phase 26b: the file follows a change of the link at once; the
     counters wait for the status beat. */
  const std::string link_key = net_phase_ + ";" + std::to_string(net_gen_) + ";" + net_transport_ + ";" + net_error_;
  if (link_key != link_written_) {
    link_written_ = link_key;
    write_status();
  }
}

void Session::on_server(const json& j, std::int64_t now) {
  iv_ = clamp_intervals(int_field(j, "heartbeat_sec"), int_field(j, "metrics_sec"), int_field(j, "inventory_sec"));
  server_version_ = collectors::printable(str_field(j, "server_version"), 64);
  const std::string key = str_field(j, "command_key");
  if (!key.empty()) {
    std::string why;
    const bool had = !keys_.key().empty();
    if (keys_.offer(id_.server_link_key, key, str_field(j, "command_key_sig"), why)) {
      if (!had) log::info("privsep: pinned the server command key ", key);
    } else {
      log::warn("privsep: server command key refused: ", why);
      sink_.event(agent_event("agent.command_key.rejected", 8, {{"reason", why}},
                              "server command key refused: " + why));
    }
  }
  if (str_field(j, "status") == "active") {
    /* collect sends the inventory on the same news from net (D318). */
    net_phase_ = "active";
    net_gen_ = j.value("gen", net_gen_);
  }
  (void)now;
  write_status();
}

void Session::handle_net_frame(const proto::Frame& f, std::int64_t now) {
  if (f.type >= 0x80) {
    json j = json::parse(f.payload, nullptr, false);
    if (!j.is_object()) return;
    switch (static_cast<privsep::Msg>(f.type)) {
      case privsep::Msg::Link: on_link(j); return;
      case privsep::Msg::Server: on_server(j, now); return;
      case privsep::Msg::Hint: {
        auto it = j.find("load");
        if (it != j.end() && it->is_number_integer()) load::server_hint(it->get<int>());
        return;
      }
      default: return;
    }
  }
  if (!privsep::forward_to_broker_ok(f.channel, f.type)) {
    log::warn("privsep: net sent frame type ", static_cast<int>(f.type), " that the broker does not take");
    return;
  }
  switch (static_cast<proto::Type>(f.type)) {
    case proto::Type::Command: {
      if (!link_active()) return;
      json j = json::parse(f.payload, nullptr, false);
      if (j.is_object()) handle_command(j);
      return;
    }
    case proto::Type::ChanOpen: {
      json j = json::parse(f.payload, nullptr, false);
      if (j.is_object()) open_channel(j);
      return;
    }
    case proto::Type::ChanData:
      channel_input(f.channel, f.payload);
      return;
    case proto::Type::ChanClose: {
      json j = json::parse(f.payload, nullptr, false);
      auto it = j.is_object() ? j.find("channel") : j.end();
      if (it != j.end() && it->is_number_unsigned() && it->get<std::uint64_t>() <= 0xffff) {
        close_channel(static_cast<std::uint16_t>(it->get<std::uint64_t>()), "closed by server", false);
      }
      return;
    }
    default:
      return;
  }
}

json Session::privsep_info() const {
  /* Phase 26b: the status file, the broker's inventory keys and link
     changes all ask; the facts are read at most once a second. */
  const auto now = mono_ms();
  if (!info_cache_.is_null() && now - info_at_ < 1000) return info_cache_;
  info_cache_ = privsep_info_now();
  info_at_ = now;
  return info_cache_;
}

json Session::privsep_info_now() const {
  json j = {{"net_running", net_pid_ > 0},
            {"net_restarts", net_restarts_},
            {"command_key", !keys_.key().empty()},
            {"link", net_phase_},
            {"transport", net_transport_}};
  if (net_pid_ > 0) {
    json f = privsep::process_facts(net_pid_);
    j["net"] = {{"uid", f.value("uid", -1L)},
                {"cap_eff", f.value("cap_eff", std::string())},
                {"no_new_privs", f.value("no_new_privs", false)},
                {"seccomp", f.value("seccomp", std::string())},
                {"namespaces", f.value("namespaces", json::array())}};
  }
  if (!net_error_.empty()) j["error"] = net_error_;
  if (bpf_) j["bpf"] = bpf_->facts();
  if (collect_) j["collect"] = collect_->facts();
  return j;
}

void Session::write_status() {
  json j = privsep_info();
  j["broker_pid"] = ::getpid();
  j["net_pid"] = net_pid_;
  j["server_version"] = server_version_;
  if (!keys_.key().empty()) j["command_key_text"] = esc::format_key(keys_.key());
  const std::string text = j.dump(2) + "\n";
  if (text == status_written_) return;
  /* Phase 26b: the request counters move all the time; alone they are
     written once a minute, anything else at once. */
  json core = j;
  if (core.contains("collect") && core["collect"].is_object()) {
    for (const char* k : {"requests", "refused", "limited"}) core["collect"].erase(k);
  }
  const std::string core_text = core.dump();
  const auto now = mono_ms();
  if (core_text == status_core_ && status_at_ != 0 && now - status_at_ < 60000) return;
  try {
    fs::write_file_atomic(cfg_.state_dir + "/broker/status.json", text, 0600);
    status_written_ = text;
    status_core_ = core_text;
    status_at_ = now;
  } catch (const std::exception& e) {
    log::debug("privsep: status file: ", e.what());
  }
}

/* ---- signed commands (D265, D277, D282) ---- */

void Session::reject_command(const std::string& id, const std::string& name, privsep::Verdict v) {
  const std::string why = privsep::verdict_text(v);
  json res = {{"id", id}, {"ok", false}, {"error", why}};
  send(proto::kChanControl, proto::Type::CommandResult, res.dump());
  const std::string n = collectors::printable(name, 64);
  sink_.event(agent_event("agent.command.rejected", v == privsep::Verdict::NoKey ? 6 : 8,
                          {{"command", n}, {"id", collectors::printable(id, 64)}, {"reason", why}},
                          "command " + n + " refused: " + why));
  log::warn("command ", n, " (", collectors::printable(id, 64), ") refused: ", why);
}

void Session::note_action_results(const std::string& result_json) {
  json r = json::parse(result_json, nullptr, false);
  if (!r.is_object()) return;
  const std::string id = str_field(r, "id");
  if (!id.empty() && ledger_.find(id)) ledger_.record(id, result_json, 0, wall_sec());
}

int Session::run(const std::atomic<bool>& stop) {
  std::string where;
  if (id_.has_server && cfg_.transport != "wss") where = id_.server.str();
  if (!id_.ws_url.empty() && cfg_.transport != "tls") where += (where.empty() ? "" : " or ") + id_.ws_url;
  log::info("eclipse-agent ", kAgentVersion, " starting, agent ", id_.agent_id, ", server ", where, " (transport ",
            cfg_.transport, "), mode ", cfg_.mode);
  if (sodium_init() < 0) log::warn("libsodium failed to initialise; signed commands cannot be checked");
  keys_.load(id_.server_link_key);
  ledger_.load(wall_sec());
  if (keys_.key().empty()) {
    log::info("privsep: no server command key yet; host actions and setters wait for a server that signs them");
  }
  if (wake_fd_ < 0) wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  start_children();
  start_emergency_ssh();
  start_net(mono_ms());

  while (!stop.load()) {
    std::int64_t now = mono_ms();

    if (now >= next_drain_) {
      drain_broker(now);
      next_drain_ = now + kDrainMs;
    }
    check_net(now);
    service_collect(now);
    service_peers();
    /* The status file follows the bpf and collect processes too; written
       only when something in it changed. The broker's inventory keys and
       the agent's pids follow on the same beat. */
    if (now >= next_status_) {
      next_status_ = now + kStatusMs;
      write_status();
      update_pids();
      send_broker_inv();
    }
    if (net_ && net_->want_write() && net_->flush() != privsep::Channel::Io::Ok) {
      ::kill(net_pid_, SIGKILL);
    }

    /* Phase 26b: the loop sleeps until its next beat; net, the SSH
       channels and collect's thread wake it when they have something. It
       used to wake every 250 ms, then (26b) at least every second. Since
       Phase 26 criterion 3 the beat (kDrainMs) is the longest sleep, and a
       child's restart time ends it sooner: collect's end wakes the loop
       through its server thread and net's shows on its socket, so only a
       restart waits for the clock. A net that closed its channel and has
       not exited is looked at every kLoopReapMs (check_net ends it). */
    LoopClock lc;
    lc.now = now;
    lc.next_drain = next_drain_;
    lc.next_status = next_status_;
    lc.net_up = net_ != nullptr;
    lc.net_alive = !net_ && net_pid_ > 0;
    lc.net_next_start = net_next_start_;
    if (collect_) lc.collect_due = collect_->restart_due();
    if (bpf_) lc.bpf_due = bpf_->restart_due();
    const std::int64_t wait = loop_wait(lc);

    std::vector<pollfd> pfds;
    std::vector<std::uint16_t> ids;
    std::size_t first_chan = 0;
    if (net_) {
      pfds.push_back({net_->fd(), static_cast<short>(POLLIN | (net_->want_write() ? POLLOUT : 0)), 0});
      first_chan = 1;
    }
    /* Terminal output is read only while the link keeps up; otherwise the
       SSH window and the socketpair buffer push back on the shell. */
    const bool room = link_backlog() < kConnHighWater;
    for (auto& [cid, ch] : chans_) {
      short ev = room ? POLLIN : 0;
      if (ch.woff < ch.wbuf.size()) ev |= POLLOUT;
      pfds.push_back({ch.fd, ev, 0});
      ids.push_back(cid);
    }
    if (wake_fd_ >= 0) pfds.push_back({wake_fd_, POLLIN, 0});
    const int r = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), static_cast<int>(wait));
    if (wake_fd_ >= 0 && r > 0 && (pfds.back().revents & POLLIN)) {
      std::uint64_t n = 0;
      (void)!::read(wake_fd_, &n, sizeof n);
    }
    if (r < 0) {
      if (errno == EINTR) continue;
      log::warn("poll failed: ", std::strerror(errno));
      ::poll(nullptr, 0, 100);
      continue;
    }
    if (r == 0) continue;
    now = mono_ms();
    if (net_ && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
      const auto io = net_->read_some();
      proto::Frame f;
      for (;;) {
        const auto st = net_->next(f);
        if (st == proto::FrameReader::Status::NeedMore) break;
        if (st == proto::FrameReader::Status::Error) {
          /* A broken stream from net is a broken net. */
          log::error("privsep: bad frame from net; ending it");
          ::kill(net_pid_, SIGKILL);
          break;
        }
        handle_net_frame(f, now);
        if (!net_) break;
      }
      if (io != privsep::Channel::Io::Ok && net_) {
        /* Its exit is reaped by check_net; until then nothing goes to it.
           A net still running kNetReapGraceMs later is killed. */
        if (link_active()) link_lost();
        net_.reset();
        net_lost_at_ = now;
        net_alive_.store(false);
        net_phase_ = "down";
      }
    }
    if (!ids.empty()) service_channels(pfds, first_chan, ids);
  }

  /* A clean stop is said before the link goes (D219): without it the
     server raises agent.silent when memforensics enforce was on. */
  if (link_active()) {
    json ev = {{"ts", wall_ms()},
               {"category", "agent"},
               {"type", "agent.stop"},
               {"severity", 1},
               {"fields", {{"reason", "service stop"}, {"agent_version", kAgentVersion}}},
               {"raw", "eclipse-agent stopping on request"}};
    send_private(privsep::Msg::Batch, privsep::batch_payload(true, 1, 1, json::array({ev}).dump()));
  }
  close_all_channels("agent stopping");
  dying_.clear();
  /* collect sends what it still holds and ends memory forensics cleanly,
     then bpf goes, then net flushes and spools (D319). */
  if (collect_) collect_->stop();
  if (bpf_) {
    bpf_->mf_shutdown();
    bpf_->stop();
  }
  if (net_) {
    std::vector<collectors::Sample> samples;
    std::vector<collectors::Event> events;
    sink_.drain(samples, events);
    if (!events.empty() && net_phase_ != "pending") enqueue_events(events);
  }
  stop_net();
  ledger_.flush();
  log::info("eclipse-agent stopped");
  return 0;
}

void Session::start_emergency_ssh() {
  const auto& o = cfg_.emergency_ssh;
  master_ = std::make_unique<ssh::MasterStore>(cfg_.state_dir + "/master.hash");
  lockout_ = std::make_unique<ssh::Lockout>(o.max_failures, o.failure_window_sec, o.lockout_sec);
  master_mtime_ = master_->mtime();
  shell_ctx_.opts = o;
  shell_ctx_.host_key_path = cfg_.state_dir + "/" + ssh::host_key_name();
  shell_ctx_.master = master_.get();
  shell_ctx_.lockout = lockout_.get();
  shell_ctx_.sink = &sink_;
  if (!o.enabled) {
    log::info("emergency ssh is disabled in the config");
    return;
  }
  if (!ssh::sodium_ready()) {
    log::warn("emergency ssh unavailable: libsodium failed to initialise");
    return;
  }
  std::string err;
  host_key_ = ssh::ensure_host_key(shell_ctx_.host_key_path, err);
  if (host_key_.empty()) {
    log::warn("emergency ssh unavailable: ", err);
    return;
  }
  if (!master_->is_set()) {
    log::info("emergency ssh ready but no master password is set yet "
              "(eclipse master rotate on the server, or eclipse-agent master set)");
  }
}

json Session::emergency_info() const {
  json master = master_ ? master_->info() : json{{"set", false}};
  return {{"enabled", cfg_.emergency_ssh.enabled && !host_key_.empty()},
          {"host_key", host_key_},
          {"initial_from_server", cfg_.emergency_ssh.initial_from_server},
          {"master", std::move(master)}};
}

void Session::open_channel(const json& req) {
  auto it = req.find("channel");
  if (it == req.end() || !it->is_number_unsigned() || it->get<std::uint64_t>() > 0xffff) return;
  const auto id = static_cast<std::uint16_t>(it->get<std::uint64_t>());
  auto reply = [&](bool ok, const std::string& err) {
    json r = {{"channel", id}, {"ok", ok}};
    if (!ok) r["error"] = err;
    send(proto::kChanControl, proto::Type::ChanOpen, r.dump());
    if (!ok) log::warn("refused channel ", id, ": ", err);
  };
  const auto& o = cfg_.emergency_ssh;
  if (!link_active()) return reply(false, "agent is not active");
  if (id <= proto::kChanTelemetry) return reply(false, "invalid channel number");
  if (str_field(req, "kind") != "ssh") return reply(false, "unsupported channel kind");
  if (!o.enabled) return reply(false, "emergency ssh is disabled on this agent");
  if (host_key_.empty()) return reply(false, "emergency ssh host key is unavailable");
  if (chans_.count(id) != 0) return reply(false, "channel already open");
  if (static_cast<int>(chans_.size()) >= o.max_sessions) return reply(false, "too many emergency sessions");

  int sv[2];
  if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sv) != 0) {
    return reply(false, "socketpair failed");
  }
  Chan ch;
  ch.fd = sv[0];
  try {
    ch.srv = std::make_unique<ssh::ShellServer>(shell_ctx_, sv[1], id);
  } catch (const std::exception&) {
    ::close(sv[0]);
    ::close(sv[1]);
    return reply(false, "cannot start the session thread");
  }
  chans_.emplace(id, std::move(ch));
  log::info("emergency ssh channel ", id, " opened");
  reply(true, {});
}

void Session::close_channel(std::uint16_t id, const std::string& reason, bool notify) {
  auto it = chans_.find(id);
  if (it == chans_.end()) return;
  Chan ch = std::move(it->second);
  chans_.erase(it);
  if (ch.fd >= 0) ::close(ch.fd);
  if (ch.srv) {
    ch.srv->request_stop();
    dying_.push_back(std::move(ch.srv));
  }
  if (notify && net_) {
    send(proto::kChanControl, proto::Type::ChanClose, json{{"channel", id}, {"reason", reason}}.dump());
  }
  log::info("emergency ssh channel ", id, " closed: ", reason);
}

void Session::close_all_channels(const std::string& reason) {
  std::vector<std::uint16_t> ids;
  for (const auto& kv : chans_) ids.push_back(kv.first);
  for (auto id : ids) close_channel(id, reason, false);
}

bool Session::flush_channel(Chan& ch) {
  while (ch.woff < ch.wbuf.size()) {
    const ssize_t n = ::send(ch.fd, ch.wbuf.data() + ch.woff, ch.wbuf.size() - ch.woff, MSG_NOSIGNAL);
    if (n > 0) {
      ch.woff += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
    return false;
  }
  if (ch.woff == ch.wbuf.size()) {
    ch.wbuf.clear();
    ch.woff = 0;
  } else if (ch.woff >= (1u << 20)) {
    ch.wbuf.erase(0, ch.woff);
    ch.woff = 0;
  }
  return true;
}

void Session::channel_input(std::uint16_t id, const std::string& data) {
  auto it = chans_.find(id);
  if (it == chans_.end()) return; /* data in flight when the channel closed */
  Chan& ch = it->second;
  if (ch.wbuf.size() - ch.woff + data.size() > kChanMaxBacklog) {
    close_channel(id, "input backlog over 4 MiB", true);
    return;
  }
  ch.wbuf += data;
  if (!flush_channel(ch)) close_channel(id, "session ended", true);
}

void Session::service_channels(const std::vector<pollfd>& pfds, std::size_t first,
                               const std::vector<std::uint16_t>& ids) {
  std::string buf;
  for (std::size_t i = 0; i < ids.size(); ++i) {
    const short rev = pfds[first + i].revents;
    if (rev == 0) continue;
    auto it = chans_.find(ids[i]);
    if (it == chans_.end()) continue;
    Chan& ch = it->second;
    if ((rev & POLLOUT) && !flush_channel(ch)) {
      close_channel(ids[i], "session ended", true);
      continue;
    }
    if (rev & (POLLIN | POLLHUP | POLLERR)) {
      buf.resize(kChanReadChunk);
      const ssize_t n = ::recv(ch.fd, buf.data(), buf.size(), 0);
      if (n > 0) {
        buf.resize(static_cast<std::size_t>(n));
        send(ids[i], proto::Type::ChanData, buf);
      } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
        close_channel(ids[i], "session ended", true);
      }
    }
  }
}

void Session::reap_dying() {
  dying_.erase(std::remove_if(dying_.begin(), dying_.end(),
                              [](const std::unique_ptr<ssh::ShellServer>& s) { return s->done(); }),
               dying_.end());
}

void Session::handle_command(const json& cmd) {
  const std::string outer_id = str_field(cmd, "id");
  const std::string outer_name = str_field(cmd, "name");
  if (outer_id.empty() || outer_id.size() > kMaxCommandIdLen) return;
  std::string id = outer_id;
  const std::string& name = outer_name;
  json args = json::object();
  const bool signed_cmd = privsep::needs_signature(outer_name);
  if (signed_cmd) {
    /* Net carried this frame and may have made it up: only the server's
       signature makes it a command (D265, D282). */
    auto c = privsep::check_command(cmd, keys_.key(), id_.agent_id, wall_sec());
    if (c.verdict == privsep::Verdict::Ok && c.env.id != outer_id) c.verdict = privsep::Verdict::Malformed;
    if (c.verdict != privsep::Verdict::Ok) {
      reject_command(outer_id, outer_name, c.verdict);
      return;
    }
    if (auto seen = ledger_.find(id)) {
      /* Sent again after a reconnect, or replayed: the stored answer, never
         a second run. A command still running answers when it ends. */
      if (!seen->empty()) send(proto::kChanControl, proto::Type::CommandResult, *seen);
      log::info("command ", collectors::printable(name, 64), " (", collectors::printable(id, 64),
                ") was already run; ", seen->empty() ? "still running" : "sent its result again");
      return;
    }
    args = std::move(c.env.args);
    ledger_.record(id, "", c.env.expires_at + privsep::kSkewSec, wall_sec());
    ledger_.flush();
  } else {
    auto a = cmd.find("args");
    if (a != cmd.end() && a->is_object()) args = *a;
  }
  std::string error;
  json data;
  if (actions::Runner::handles(name)) {
    if (actions_ && actions_->submit(id, name, args)) return;
    error = actions_ ? "busy: too many host actions are waiting" : "host actions are unavailable";
  } else if (name == "master.set") {
    data = master_set(args, error);
  } else if (name == "edr.set" || name == "dns.set" || name == "cmd.set" || name == "syslog.set" ||
             name == "memf.set" || name == "load.set" || name == "db.set" || name == "db.discover" ||
             name == "profile.set") {
    /* PLAN 14.23.3 (D318): the collectors' settings live in collect. The
       signature is checked above; collect applies them and answers. */
    if (collect_ && collect_->send_command(id, name, args)) {
      pending_cmds_[id] = {signed_cmd, mono_ms() + 60000};
      return;
    }
    error = "the collect process is not running; try again shortly";
  } else {
    error = "unknown command";
  }
  json res = {{"id", id}, {"ok", error.empty()}};
  if (!error.empty()) {
    res["error"] = error;
  } else if (!data.is_null()) {
    res["data"] = std::move(data);
  }
  const std::string out = res.dump();
  if (signed_cmd) {
    ledger_.record(id, out, 0, wall_sec());
    ledger_.flush();
  }
  send(proto::kChanControl, proto::Type::CommandResult, out);
  log::info("command ", collectors::printable(name, 64), " (", collectors::printable(id, 64),
            "): ", error.empty() ? std::string("ok") : error);
}

json Session::master_set(const json& args, std::string& error) {
  if (!master_) {
    error = "not ready";
    return {};
  }
  const std::string hash = str_field(args, "hash");
  const std::string sign_key = str_field(args, "sign_key");
  const std::string proof = str_field(args, "proof");
  auto h = ssh::parse_hash(hash);
  std::string why;
  if (!h) {
    error = "not an argon2id hash";
    return {};
  }
  if (!ssh::acceptable(*h, why)) {
    error = "hash rejected: " + why;
    return {};
  }
  if (!ssh::parse_sign_key(sign_key)) {
    error = "sign_key must be a base64 Ed25519 public key";
    return {};
  }
  const ssh::MasterRecord cur = master_->record();
  bool initial = false;
  if (cur.hash.empty()) {
    if (!cfg_.emergency_ssh.initial_from_server) {
      sink_.event(ssh_event("ssh.emergency.master_rejected", 6,
                            {{"via", "eclipse-server"}, {"reason", "initial set from the server is disabled"}},
                            "master password change refused: initial_from_server is off"));
      error = "no master password is set and initial_from_server is off; set it on the host";
      return {};
    }
    initial = true;
  } else if (cur.hash == hash && cur.sign_key == sign_key) {
    return master_->info();
  } else if (cur.sign_key.empty()) {
    sink_.event(ssh_event("ssh.emergency.master_rejected", 6,
                          {{"via", "eclipse-server"}, {"reason", "stored master has no signing key"}},
                          "master password change refused: the stored master predates signed rotation"));
    error = "the stored master has no signing key; set it again on the host with: eclipse-agent master set";
    return {};
  } else {
    if (!ssh::check_proof(cur.sign_key, id_.agent_id, hash, sign_key, proof)) {
      sink_.event(ssh_event("ssh.emergency.master_rejected", 8,
                            {{"via", "eclipse-server"}, {"reason", "bad proof of the current password"}},
                            "master password change refused: wrong proof of the current password"));
      error = "proof does not match the current master password";
      return {};
    }
  }
  try {
    master_->set(hash, sign_key);
  } catch (const std::exception& e) {
    error = std::string("cannot store the hash: ") + e.what();
    return {};
  }
  sink_.event(ssh_event("ssh.emergency.master_changed", 6, {{"via", "eclipse-server"}, {"initial", initial}},
                        initial ? "emergency master password set for the first time"
                                : "emergency master password rotated"));
  master_mtime_ = master_->mtime();
  send_hello_info();
  send_broker_inv();
  return master_->info();
}

}

