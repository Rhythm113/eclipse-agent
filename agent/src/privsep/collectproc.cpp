/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The collect process, see collectproc.hpp.
 */

#include "privsep/collectproc.hpp"

#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

#include "collectors/cmdmon.hpp"
#include "collectors/collector.hpp"
#include "collectors/crash.hpp"
#include "collectors/journal.hpp"
#include "collectors/db.hpp"
#include "collectors/disk.hpp"
#include "collectors/edr.hpp"
#include "collectors/memf.hpp"
#include "collectors/memsec.hpp"
#include "collectors/modules.hpp"
#include "collectors/mysql.hpp"
#include "collectors/net.hpp"
#include "collectors/packages.hpp"
#include "collectors/postgres.hpp"
#include "collectors/scripts.hpp"
#include "collectors/smart.hpp"
#include "collectors/ssh.hpp"
#include "collectors/syslog.hpp"
#include "collectors/system.hpp"
#include "collectors/updates.hpp"
#include "collectors/web.hpp"
#include "core/config.hpp"
#include "core/fsutil.hpp"
#include "core/load.hpp"
#include "core/log.hpp"
#include "core/privops.hpp"
#include "core/profile.hpp"
#include "core/state.hpp"
#include "edr/dns.hpp"
#include "edr/edr.hpp"
#include "memf/control.hpp"
#include "privsep/bpfclient.hpp"
#include "privsep/bpfproc.hpp"
#include "privsep/channel.hpp"
#include "privsep/netproc.hpp"
#include "privsep/sandbox.hpp"
#include "transport/frame.hpp"
#include "transport/upload.hpp"

namespace eclipse::privsep {

using json = nlohmann::json;

namespace {

constexpr std::int64_t kDrainMs = 1000;
constexpr std::int64_t kInventoryMinGapMs = 30000;
/* The collectors' first ticks are in by then (the latest first delay is
   15 s; a slow first scan gets the rest). */
constexpr std::int64_t kSettleMs = 45000;

std::int64_t mono_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::int64_t wall_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

bool ok_of(const json& r) { return r.is_object() && r.contains("ok") && r.at("ok").is_boolean() && r.at("ok").get<bool>(); }

std::string text_of(const json& r, const char* k) {
  return r.is_object() && r.contains(k) && r.at(k).is_string() ? r.at(k).get<std::string>() : std::string();
}

int errno_of(const json& r, int fallback) {
  if (r.is_object() && r.contains("errno") && r.at("errno").is_number_integer()) {
    const int e = r.at("errno").get<int>();
    if (e > 0 && e < 4096) return e;
  }
  return fallback;
}

void close_all(std::vector<int>& fds) {
  for (int f : fds) {
    if (f >= 0) ::close(f);
  }
  fds.clear();
}

std::int64_t clamp_sec(const json& j, const char* k, int lo, int hi, std::int64_t fallback_ms) {
  if (!j.contains(k) || !j.at(k).is_number_integer()) return fallback_ms;
  const int v = j.at(k).get<int>();
  if (v <= 0) return fallback_ms;
  return static_cast<std::int64_t>(std::clamp(v, lo, hi)) * 1000;
}

/* ---- the broker client: privops::Broker over fd 3 ---- */

class BrokerClient final : public privops::Broker {
 public:
  explicit BrokerClient(int fd) : fd_(fd) {
    if (::pipe2(wake_, O_CLOEXEC | O_NONBLOCK) != 0) wake_[0] = wake_[1] = -1;
    reader_ = std::thread([this] {
      log::name_thread("ecl-broker-rd");
      read_loop();
    });
  }

  ~BrokerClient() override {
    {
      std::lock_guard<std::mutex> lk(mu_);
      quit_ = true;
    }
    ::shutdown(fd_, SHUT_RDWR);
    if (reader_.joinable()) reader_.join();
    for (auto& e : events_) close_all(e.second);
    if (wake_[0] >= 0) ::close(wake_[0]);
    if (wake_[1] >= 0) ::close(wake_[1]);
  }

  BrokerClient(const BrokerClient&) = delete;
  BrokerClient& operator=(const BrokerClient&) = delete;

  int wake_fd() const { return wake_[0]; }
  bool alive() {
    std::lock_guard<std::mutex> lk(mu_);
    return !dead_;
  }

  /* The broker's own messages ("ev"), with any fds they carry. */
  std::vector<std::pair<json, std::vector<int>>> take_events() {
    char buf[64];
    while (wake_[0] >= 0 && ::read(wake_[0], buf, sizeof buf) > 0) {
    }
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::pair<json, std::vector<int>>> out(events_.begin(), events_.end());
    events_.clear();
    return out;
  }

  /* Waits for the first message, the config, at most timeout_ms. */
  bool wait_config(json& cfg, int timeout_ms) {
    std::unique_lock<std::mutex> lk(mu_);
    const bool got = cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [this] {
      if (dead_) return true;
      for (const auto& e : events_) {
        if (e.first.value("ev", std::string()) == "config") return true;
      }
      return false;
    });
    if (!got || dead_) return false;
    for (auto it = events_.begin(); it != events_.end(); ++it) {
      if (it->first.value("ev", std::string()) == "config") {
        cfg = it->first;
        close_all(it->second);
        events_.erase(it);
        return true;
      }
    }
    return false;
  }

  json call(const std::string& op, const json& args, std::vector<int>* fds = nullptr, int timeout_ms = 15000) {
    std::uint64_t id;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (dead_) return json{{"ok", false}, {"error", "the broker channel is closed"}};
      id = next_id_++;
      pending_[id] = Slot{};
    }
    const std::string msg = json{{"id", id}, {"op", op}, {"args", args}}.dump(-1, ' ', false, json::error_handler_t::replace);
    bool sent;
    {
      std::lock_guard<std::mutex> lk(send_mu_);
      sent = send_packet(fd_, msg, {});
    }
    std::unique_lock<std::mutex> lk(mu_);
    if (!sent) {
      pending_.erase(id);
      return json{{"ok", false}, {"error", "the broker channel could not be written to"}};
    }
    const bool done = cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] { return dead_ || pending_[id].done; });
    Slot slot = std::move(pending_[id]);
    pending_.erase(id);
    if (!done || !slot.done) {
      close_all(slot.fds);
      return json{{"ok", false}, {"errno", ETIMEDOUT}, {"error", dead_ ? "the broker channel is closed" : "the broker did not answer " + op}};
    }
    if (fds) {
      *fds = std::move(slot.fds);
    } else {
      close_all(slot.fds);
    }
    return slot.resp;
  }

  /* ---- privops::Broker ---- */

  int file_open(const std::string& path, int& err) override {
    std::vector<int> fds;
    const json r = call("file_open", json{{"path", path}}, &fds);
    if (!ok_of(r) || fds.size() != 1) {
      close_all(fds);
      err = errno_of(r, EACCES);
      return -1;
    }
    return fds[0];
  }

  bool file_list(const std::string& path, std::vector<privops::DirEntry>& out, int& err) override {
    out.clear();
    std::uint64_t from = 0;
    for (int page = 0; page < 200; ++page) {
      const json r = call("file_list", json{{"path", path}, {"from", from}});
      if (!ok_of(r) || !r.contains("entries") || !r.at("entries").is_array()) {
        err = errno_of(r, EACCES);
        return false;
      }
      for (const auto& e : r.at("entries")) {
        if (!e.is_array() || e.empty() || !e[0].is_string()) continue;
        privops::DirEntry d;
        d.name = e[0].get<std::string>();
        if (d.name.empty() || d.name.find('/') != std::string::npos) continue;
        d.stat_ok = e.size() > 1 && stat_from_json(e[1], d.st);
        out.push_back(std::move(d));
      }
      from += r.at("entries").size();
      if (!r.value("more", false) || r.at("entries").empty()) return true;
    }
    return true;
  }

  bool file_stat(const std::string& path, bool follow, struct stat& st, int& err) override {
    const json r = call("file_stat", json{{"path", path}, {"follow", follow}});
    if (!ok_of(r) || !r.contains("stat") || !stat_from_json(r.at("stat"), st)) {
      err = errno_of(r, EACCES);
      return false;
    }
    return true;
  }

  std::string proc_link(int pid, std::uint64_t start, const std::string& what, int& err) override {
    const json r = call("proc_link", json{{"pid", pid}, {"start", start}, {"what", what}});
    if (!ok_of(r)) {
      err = errno_of(r, EACCES);
      return {};
    }
    return text_of(r, "link");
  }

  bool proc_fds(int pid, std::uint64_t start, std::vector<std::pair<int, std::string>>& out, int& err) override {
    out.clear();
    const json r = call("proc_fds", json{{"pid", pid}, {"start", start}});
    if (!ok_of(r) || !r.contains("fds") || !r.at("fds").is_array()) {
      err = errno_of(r, EACCES);
      return false;
    }
    for (const auto& e : r.at("fds")) {
      if (e.is_array() && e.size() == 2 && e[0].is_number_integer() && e[1].is_string())
        out.emplace_back(e[0].get<int>(), e[1].get<std::string>());
    }
    return true;
  }

  int proc_open(int pid, std::uint64_t start, const std::string& what, int& err) override {
    std::vector<int> fds;
    const json r = call("proc_open", json{{"pid", pid}, {"start", start}, {"what", what}}, &fds);
    if (!ok_of(r) || fds.size() != 1) {
      close_all(fds);
      err = errno_of(r, EACCES);
      return -1;
    }
    return fds[0];
  }

  bool signal(int pid, std::uint64_t start, int sig, int& err) override {
    const json r = call("signal", json{{"pid", pid}, {"start", start}, {"sig", sig}});
    if (!ok_of(r)) err = errno_of(r, EPERM);
    return ok_of(r);
  }

  bool run_start(const std::vector<std::string>& argv, privops::RunHandle& h, std::string& err) override {
    std::vector<int> fds;
    const json r = call("run_start", json{{"argv", argv}}, &fds);
    if (!ok_of(r) || fds.size() != 1) {
      close_all(fds);
      err = text_of(r, "error");
      if (err.empty()) err = "the broker did not start " + (argv.empty() ? std::string("it") : argv[0]);
      return false;
    }
    h.fd = fds[0];
    h.id = r.value("handle", std::uint64_t{0});
    return true;
  }

  bool run_wait(std::uint64_t id, bool& done, int& status) override {
    const json r = call("run_wait", json{{"handle", id}});
    if (!ok_of(r)) return false;
    done = r.value("done", false);
    status = r.value("status", 0);
    return true;
  }

  void run_kill(std::uint64_t id) override { (void)call("run_kill", json{{"handle", id}}); }

  bool script_list(json& out, std::string& err) override {
    const json r = call("script_list", json::object(), nullptr, 30000);
    if (!ok_of(r)) {
      err = text_of(r, "error");
      return false;
    }
    out = r.value("snapshot", json::object());
    return true;
  }

  bool script_run(const std::string& name, privops::RunHandle& h, std::string& err) override {
    std::vector<int> fds;
    const json r = call("script_run", json{{"name", name}}, &fds);
    if (!ok_of(r) || fds.size() != 2) {
      close_all(fds);
      err = text_of(r, "error");
      if (err.empty()) err = "the broker did not start the script";
      return false;
    }
    h.fd = fds[0];
    h.err_fd = fds[1];
    h.id = r.value("handle", std::uint64_t{0});
    return true;
  }

  bool audit_rules(const std::string& set, const json& params, std::string& err) override {
    const json r = call("audit_rules", json{{"set", set}, {"params", params}});
    if (!ok_of(r)) err = text_of(r, "error");
    return ok_of(r);
  }

  int audit_read(json& facts, std::string& err) override {
    std::vector<int> fds;
    const json r = call("audit_read", json::object(), &fds);
    if (!ok_of(r) || fds.size() != 1) {
      close_all(fds);
      err = text_of(r, "error");
      if (err.empty()) err = "the broker gave no audit feed";
      return -1;
    }
    facts = {{"locked", r.value("locked", false)}, {"enabled_now", r.value("enabled_now", false)}};
    return fds[0];
  }

  int db_connect(const std::string& engine, const std::string& database, bool replication, json& facts,
                 std::string& err) override {
    std::vector<int> fds;
    const json r =
        call("db_connect", json{{"engine", engine}, {"database", database}, {"replication", replication}}, &fds, 30000);
    if (!ok_of(r) || fds.size() != 1) {
      close_all(fds);
      err = text_of(r, "error");
      if (err.empty()) err = "the broker could not log in";
      return -1;
    }
    facts = r.value("facts", json::object());
    return fds[0];
  }

  int status_connect(const json& target, std::string& err) override {
    std::vector<int> fds;
    const json r = call("status_connect", target, &fds, 20000);
    if (!ok_of(r) || fds.size() != 1) {
      close_all(fds);
      err = text_of(r, "error");
      if (err.empty()) err = "the broker could not connect";
      return -1;
    }
    (void)::fcntl(fds[0], F_SETFL, ::fcntl(fds[0], F_GETFL) | O_NONBLOCK);
    return fds[0];
  }

  std::vector<std::string> resolve(const std::string& host, std::string& err) override {
    std::vector<std::string> out;
    const json r = call("resolve", json{{"host", host}}, nullptr, 20000);
    if (!ok_of(r)) {
      err = text_of(r, "error");
      return out;
    }
    for (const auto& a : r.value("addrs", json::array())) {
      if (a.is_string() && out.size() < 16) out.push_back(a.get<std::string>());
    }
    return out;
  }

 private:
  struct Slot {
    bool done = false;
    json resp;
    std::vector<int> fds;
  };

  void read_loop() {
    std::string msg, err;
    std::vector<int> fds;
    for (;;) {
      {
        std::lock_guard<std::mutex> lk(mu_);
        if (quit_) break;
      }
      const int r = recv_packet(fd_, msg, fds, 1000, err);
      if (r < 0 && err == "timeout") continue;
      if (r <= 0) break;
      json j = json::parse(msg, nullptr, false);
      if (!j.is_object()) {
        close_all(fds);
        continue;
      }
      std::lock_guard<std::mutex> lk(mu_);
      if (j.contains("ev")) {
        events_.emplace_back(std::move(j), std::move(fds));
        fds.clear();
        if (wake_[1] >= 0) (void)!::write(wake_[1], "e", 1);
        cv_.notify_all();
        continue;
      }
      const std::uint64_t id = j.value("id", std::uint64_t{0});
      auto it = pending_.find(id);
      if (it == pending_.end()) {
        close_all(fds);
        continue;
      }
      it->second.done = true;
      it->second.resp = std::move(j);
      it->second.fds = std::move(fds);
      fds.clear();
      cv_.notify_all();
    }
    std::lock_guard<std::mutex> lk(mu_);
    dead_ = true;
    events_.emplace_back(json{{"ev", "broker_gone"}}, std::vector<int>{});
    if (wake_[1] >= 0) (void)!::write(wake_[1], "e", 1);
    cv_.notify_all();
  }

  int fd_;
  int wake_[2] = {-1, -1};
  std::thread reader_;
  std::mutex send_mu_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::map<std::uint64_t, Slot> pending_;
  std::uint64_t next_id_ = 1;
  std::deque<std::pair<json, std::vector<int>>> events_;
  bool dead_ = false;
  bool quit_ = false;
};

/* ---- the collectors ---- */

class Collect {
 public:
  Collect(Config cfg, BrokerClient& broker) : cfg_(std::move(cfg)), broker_(broker) {}

  ~Collect() {
    if (guard_) guard_->stop();
    if (hub_) hub_->stop();
    if (state_) state_->flush();
    install_bpf_client(nullptr);
  }

  void start() {
    bpf_.broker = [this](const std::string& op, const json& args) { return broker_.call(op, args); };
    bpf_.reconnect = [this](std::string& err) {
      std::vector<int> fds;
      const json r = broker_.call("bpf_peer", json::object(), &fds, 10000);
      if (!ok_of(r) || fds.size() != 1) {
        close_all(fds);
        err = text_of(r, "error");
        return -1;
      }
      return fds[0];
    };
    install_bpf_client(&bpf_);
    start_collectors();
  }

  int run(const std::atomic<bool>& stop) {
    next_sample_ = mono_ms();
    started_ = next_sample_;
    while (!stop.load() && !stopping_) {
      std::int64_t now = mono_ms();
      if (!net_ && now >= next_net_try_) connect_net(now);
      if (now >= next_sample_) {
        auto samples = collector_.sample(wall_ms());
        if (net_ && phase_ != "pending" && !samples.empty()) enqueue_metrics(samples);
        next_sample_ = now + iv_metrics_ms_;
      }
      if (now >= next_drain_) {
        drain(now);
        next_drain_ = now + kDrainMs;
        tune(now);
      }
      if (link_active() && now >= next_inventory_) {
        send_inventory();
        next_inventory_ = now + iv_inventory_ms_;
      }
      /* The first inventory leaves with the link, before most collectors
         have had their first tick; once they have, all of it again, so a
         restart never leaves the server short of sections for an hour. */
      if (!settled_sent_ && link_active() && now >= started_ + kSettleMs) {
        settled_sent_ = true;
        send_inventory();
      }
      pump_bundles(now);
      if (net_ && net_->want_write() && net_->flush() != Channel::Io::Ok) net_lost();

      pollfd pfds[2];
      nfds_t n = 0;
      pfds[n++] = {broker_.wake_fd(), POLLIN, 0};
      if (net_) pfds[n++] = {net_->fd(), static_cast<short>(POLLIN | (net_->want_write() ? POLLOUT : 0)), 0};
      const std::int64_t wait = std::clamp<std::int64_t>(std::min(next_sample_, next_drain_) - now, 0, 1000);
      const int r = ::poll(pfds, n, static_cast<int>(wait));
      if (r < 0 && errno != EINTR) ::poll(nullptr, 0, 100);
      for (auto& [ev, fds] : broker_.take_events()) handle_event(ev, fds);
      if (net_ && n > 1 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) read_net();
    }
    /* What the Sink still holds goes to net before collect ends. */
    drain(mono_ms());
    if (net_) (void)net_->flush_blocking(2000);
    return 0;
  }

 private:
  bool link_active() const { return net_ != nullptr && phase_ == "active"; }

  /* Phase 26c/26d: periodic collectors stretch by the profile, twice as
     much at load level 2 and above; freed heap goes back on the
     profile's beat. */
  void tune(std::int64_t now) {
    if (!hub_) return;
    const int pct = prof_.stretch_pct * (load::level() >= 2 ? 2 : 1);
    if (pct != hub_->stretch()) hub_->set_stretch(pct);
    if (prof_.trim_every_ms > 0 && now >= next_trim_) {
      next_trim_ = now + prof_.trim_every_ms;
      profile::trim_heap();
    }
  }

  json profile_set(const json& args, std::string& error) {
    const std::string name = args.is_object() ? args.value("profile", std::string()) : std::string();
    if (!profile::valid_name(name)) {
      error = "profile must be auto, minimal, standard or full";
      return nullptr;
    }
    if (!profile::save_choice(cfg_.state_dir, name, error)) return nullptr;
    /* Intervals, the Sink and heap trimming change now; ring buffers and
       cache sizes when the agent starts again. */
    const auto next = profile::resolve(name, profile::mem_total());
    prof_.chosen = next.chosen;
    prof_.name = next.name;
    prof_.stretch_pct = next.stretch_pct;
    prof_.trim_every_ms = next.trim_every_ms;
    prof_.sink_events = next.sink_events;
    prof_.sink_samples = next.sink_samples;
    sink_.set_limits(next.sink_events, next.sink_samples);
    sink_.set_section("profile", profile::to_json(next), true);
    log::info("profile set to ", name, " (", next.name, ")");
    return json{{"profile", name}, {"effective", next.name}, {"restart_for", json::array({"ring buffers", "cache sizes"})}};
  }

  void start_collectors() {
    using collectors::Hub;
    const std::string sd = cfg_.state_dir;
    state_ = std::make_unique<StateStore>(sd + "/collector-state.json");
    hub_ = std::make_unique<Hub>(sink_);
    prof_ = profile::current();
    sink_.set_limits(prof_.sink_events, prof_.sink_samples);
    hub_->set_stretch(prof_.stretch_pct);
    sink_.set_section("profile", profile::to_json(prof_), false);
    log::info("collect: profile ", prof_.name, " (", prof_.chosen, ", ", prof_.mem_total >> 20, " MB of RAM)");
    const auto& c = cfg_.collectors;
    /* One journal reader for ssh, crash and syslog (Phase 26a, D348),
       added first so it runs before them on the fast lane. */
    auto feed_owner = std::make_unique<collectors::journal::Feed>(state_.get());
    collectors::journal::Feed* feed = feed_owner.get();
    hub_->add(std::move(feed_owner), Hub::Lane::Fast);
    if (c.disk.enabled) hub_->add(std::make_unique<collectors::DiskCollector>(c.disk), Hub::Lane::Fast);
    if (c.kernel_modules.enabled)
      hub_->add(std::make_unique<collectors::ModulesCollector>(c.kernel_modules, state_.get()), Hub::Lane::Fast);
    if (c.ssh.enabled) hub_->add(std::make_unique<collectors::SshCollector>(c.ssh, state_.get(), feed), Hub::Lane::Fast);
    if (c.network.enabled) hub_->add(std::make_unique<collectors::NetCollector>(c.network), Hub::Lane::Fast);
    if (c.smart.enabled) hub_->add(std::make_unique<collectors::SmartCollector>(c.smart, state_.get()), Hub::Lane::Slow);
    if (c.updates.enabled)
      hub_->add(std::make_unique<collectors::UpdatesCollector>(c.updates, state_.get()), Hub::Lane::Slow);
    if (c.memsec.enabled)
      hub_->add(std::make_unique<collectors::MemsecCollector>(c.memsec, state_.get()), Hub::Lane::Slow);
    if (c.crashes.enabled)
      hub_->add(std::make_unique<collectors::CrashCollector>(c.crashes, state_.get(), feed), Hub::Lane::Fast);
    if (c.packages.enabled) hub_->add(std::make_unique<collectors::PackagesCollector>(c.packages), Hub::Lane::Slow);
    if (c.scripts.enabled) {
      hub_->add(std::make_unique<collectors::scripts::ScriptsCollector>(c.scripts, state_.get()), Hub::Lane::Scripts);
    }
    edr_ = std::make_shared<edr::Control>(sd + "/edr.json");
    edr_->load();
    dns_ = std::make_shared<edr::DnsControl>(sd + "/dns.json");
    dns_->load(c.dns.enabled);
    cmd_control_ = std::make_shared<collectors::cmdmon::CommandControl>(sd + "/commands.json");
    cmd_control_->load(c.commands);
    std::string boot;
    if (auto b = fs::read_file("/proc/sys/kernel/random/boot_id", 128)) boot = *b;
    boot.erase(std::remove(boot.begin(), boot.end(), '-'), boot.end());
    auto names = std::make_shared<std::map<std::uint32_t, std::string>>();
    auto user_fn = [names](std::uint32_t uid) {
      if (auto it = names->find(uid); it != names->end()) return it->second;
      std::string name = std::to_string(uid);
      passwd pw{};
      passwd* res = nullptr;
      std::vector<char> buf(16384);
      if (::getpwuid_r(uid, &pw, buf.data(), buf.size(), &res) == 0 && res && res->pw_name) {
        name = collectors::printable(res->pw_name, 64);
      }
      if (names->size() > 4096) names->clear();
      names->emplace(uid, name);
      return name;
    };
    auto alive_fn = [](std::uint32_t pid) { return ::access(("/proc/" + std::to_string(pid)).c_str(), F_OK) == 0; };
    auto cmd_engine = std::make_shared<collectors::cmdmon::Engine>(boot, user_fn, alive_fn);
    cmd_engine->configure(cmd_control_->get());
    hub_->add(std::make_unique<collectors::EdrCollector>(c.edr, edr_, dns_, cmd_engine), Hub::Lane::Edr);
    hub_->add(std::make_unique<collectors::cmdmon::CommandCollector>(cmd_control_, cmd_engine), Hub::Lane::Edr);
    {
      auto memf = std::make_unique<collectors::MemfCollector>(cfg_.memforensics, sd);
      memf_control_ = std::make_shared<memf::Control>(sd + "/memf-control.json");
      memf_control_->load();
      memf->set_control(memf_control_);
      std::vector<std::string> redact = cfg_.databases.mysql.redact_columns;
      redact.insert(redact.end(), cfg_.databases.postgresql.redact_columns.begin(),
                    cfg_.databases.postgresql.redact_columns.end());
      memf->set_redact_names(std::move(redact));
      hub_->add(std::move(memf), Hub::Lane::Memf);
    }
    syslog_ = std::make_shared<collectors::SyslogControl>(sd + "/syslog.json");
    syslog_->load(c.syslog);
    hub_->add(
        std::make_unique<collectors::SyslogCollector>(syslog_, c.syslog, c.crashes.enabled, state_.get(), feed),
        Hub::Lane::Fast);
    if (cfg_.mode != "none") {
      hub_->add(std::make_unique<collectors::WebLogCollector>(cfg_.mode, cfg_.web, state_.get()), Hub::Lane::Fast);
      hub_->add(std::make_unique<collectors::WebStatusCollector>(cfg_.mode, cfg_.web, state_.get(), sd),
                Hub::Lane::Web);
    }
    const auto& d = cfg_.databases;
    db_control_ = std::make_shared<collectors::db::DbControl>(sd + "/databases.json");
    db_control_->load();
    if (d.mysql.enabled) {
      hub_->add(std::make_unique<collectors::mysql::MysqlCollector>(d.mysql, d, state_.get(), db_control_),
                Hub::Lane::Db);
    }
    if (d.postgresql.enabled) {
      auto shared = std::make_shared<collectors::postgres::Shared>();
      for (const auto& db : d.postgresql.databases) {
        hub_->add(std::make_unique<collectors::postgres::PostgresCollector>(d.postgresql, d, db, state_.get(), shared,
                                                                            db_control_),
                  Hub::Lane::Db);
      }
    }
    hub_->start();
    uploader_ = std::make_unique<transport::BundleUploader>(sd + "/memforensics/bundles");
    guard_ = std::make_unique<load::Guard>(cfg_.load, cfg_.memforensics, sink_, sd);
    guard_->start();
  }

  /* ---- net ---- */

  void connect_net(std::int64_t now) {
    next_net_try_ = now + 1000;
    std::vector<int> fds;
    const json r = broker_.call("net_peer", json::object(), &fds, 5000);
    if (!ok_of(r) || fds.size() != 1) {
      close_all(fds);
      return;
    }
    (void)::fcntl(fds[0], F_SETFL, ::fcntl(fds[0], F_GETFL) | O_NONBLOCK);
    net_ = std::make_unique<Channel>(fds[0]);
    phase_ = "down";
    log::info("collect: connected to net");
  }

  void net_lost() {
    net_.reset();
    phase_ = "down";
    link_lost();
    next_net_try_ = mono_ms() + 1000;
  }

  void link_lost() {
    pkg_digest_sent_.clear();
    if (uploader_) uploader_->reset();
  }

  void read_net() {
    const auto io = net_->read_some();
    proto::Frame f;
    for (;;) {
      const auto st = net_->next(f);
      if (st == proto::FrameReader::Status::NeedMore) break;
      if (st == proto::FrameReader::Status::Error) {
        log::warn("collect: bad frame from net");
        net_lost();
        return;
      }
      handle_net(f);
      if (!net_) return;
    }
    if (io != Channel::Io::Ok) net_lost();
  }

  void handle_net(const proto::Frame& f) {
    const auto now = mono_ms();
    if (f.type >= 0x80) {
      json j = json::parse(f.payload, nullptr, false);
      if (!j.is_object()) return;
      switch (static_cast<Msg>(f.type)) {
        case Msg::Link: {
          const std::string phase = text_of(j, "phase");
          if (phase == "error") return;
          const auto gen = j.value("gen", std::uint64_t{0});
          const bool was = link_active();
          if (was && (phase != "active" || gen != gen_)) link_lost();
          phase_ = phase.empty() ? "disconnected" : phase;
          gen_ = gen;
          net_queued_ = j.value("queued", std::size_t{0});
          load::note_outbox(j.value("outbox", std::size_t{0}));
          if (auto shed = j.find("shed"); shed != j.end() && shed->is_object()) {
            for (auto& [name, n] : shed->items()) {
              if (!n.is_number_unsigned()) continue;
              for (const char* k : {"outbox_dropped_samples", "outbox_dropped_warning", "outbox_dropped",
                                    "spool_dropped_warning"}) {
                if (name == k) load::count_shed(k, n.get<std::uint64_t>());
              }
            }
          }
          return;
        }
        case Msg::Server: {
          iv_metrics_ms_ = clamp_sec(j, "metrics_sec", 1, 3600, 10000);
          iv_inventory_ms_ = clamp_sec(j, "inventory_sec", 60, 86400, 3600000);
          if (text_of(j, "status") == "active") {
            phase_ = "active";
            gen_ = j.value("gen", gen_);
            send_inventory();
            next_inventory_ = now + iv_inventory_ms_;
            /* A fresh link (a new collect, a reconnect) gets metrics within a
               second, not at the next 10 s beat (Phase 26b). */
            next_sample_ = std::min(next_sample_, now + 1000);
          }
          return;
        }
        case Msg::Hint: {
          auto it = j.find("load");
          if (it != j.end() && it->is_number_integer()) load::server_hint(it->get<int>());
          return;
        }
        default:
          return;
      }
    }
    if (static_cast<proto::Type>(f.type) == proto::Type::BundleAck && f.channel == proto::kChanTelemetry && uploader_) {
      json j = json::parse(f.payload, nullptr, false);
      uploader_->on_ack(j, now);
    }
  }

  std::size_t backlog() const { return net_queued_ + (net_ ? net_->queued() : 0); }

  void enqueue_metrics(const std::vector<collectors::Sample>& samples) {
    for (std::size_t i = 0; i < samples.size(); i += proto::kMaxSamplesPerFrame) {
      std::size_t end = std::min(samples.size(), i + proto::kMaxSamplesPerFrame);
      json arr = json::array();
      for (std::size_t k = i; k < end; ++k) {
        arr.push_back({{"ts", samples[k].ts}, {"name", samples[k].name}, {"value", samples[k].value}});
      }
      (void)net_->send(Msg::Batch, batch_payload(false, -1, end - i, arr.dump()));
    }
  }

  void enqueue_events(const std::vector<collectors::Event>& events) {
    constexpr std::size_t kSoftBytes = proto::kMaxPayload / 2;
    json arr = json::array();
    std::size_t bytes = 0;
    int top = 0;
    auto flush = [&]() {
      if (arr.empty()) return;
      (void)net_->send(Msg::Batch,
                       batch_payload(true, top, arr.size(), arr.dump(-1, ' ', false, json::error_handler_t::replace)));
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

  void drain(std::int64_t now) {
    /* While net is down the Sink keeps collecting within its own limits; a
       pending agent's telemetry is dropped, as before the split. */
    if (net_) {
      std::vector<collectors::Sample> samples;
      std::vector<collectors::Event> events;
      sink_.drain(samples, events);
      if (phase_ != "pending") {
        if (!samples.empty()) enqueue_metrics(samples);
        if (!events.empty()) enqueue_events(events);
      }
    }
    if (sink_.take_changed()) inventory_dirty_ = true;
    if (inventory_dirty_ && link_active() && now - last_inventory_ >= kInventoryMinGapMs) send_inventory();
    if (state_) state_->flush_if_due(now);
  }

  void send_inventory() {
    if (!net_) return;
    json host = collector_.inventory();
    host["mode"] = cfg_.mode;
    json sections = sink_.sections();
    for (auto& [name, value] : sections.items()) host[name] = std::move(value);
    std::string pkg_digest;
    if (host.contains("packages") && host["packages"].is_object()) {
      auto& pk = host["packages"];
      pkg_digest = pk.value("digest", std::string());
      if (!pkg_digest.empty() && pkg_digest == pkg_digest_sent_) pk.erase("list");
    }
    json inv = {{"ts", wall_ms()}, {"host", std::move(host)}};
    auto dump = [](const json& j) { return j.dump(-1, ' ', false, json::error_handler_t::replace); };
    /* Room for the keys net adds (D318). */
    const std::size_t limit = proto::kMaxPayload - (64u << 10);
    std::string payload = dump(inv);
    if (payload.size() > limit && inv["host"].contains("packages")) {
      log::warn("inventory is ", payload.size(), " bytes, sending it without the package list");
      inv["host"]["packages"].erase("list");
      payload = dump(inv);
      pkg_digest.clear();
    }
    if (payload.size() > limit) {
      log::warn("inventory is ", payload.size(), " bytes, sending the base host object only");
      json base = collector_.inventory();
      base["mode"] = cfg_.mode;
      payload = json{{"ts", wall_ms()}, {"host", std::move(base)}}.dump();
      pkg_digest.clear();
    }
    if (!pkg_digest.empty()) pkg_digest_sent_ = pkg_digest;
    (void)net_->send(proto::kChanTelemetry, static_cast<std::uint8_t>(proto::Type::Inventory), payload);
    inventory_dirty_ = false;
    last_inventory_ = mono_ms();
  }

  void pump_bundles(std::int64_t now) {
    if (!uploader_ || !link_active()) return;
    if (backlog() > (256u << 10)) return;
    auto p = uploader_->next(now, load::level());
    if (p) (void)net_->send(proto::kChanTelemetry, static_cast<std::uint8_t>(proto::Type::Bundle), *p);
  }

  /* ---- the broker's messages ---- */

  void handle_event(const json& ev, std::vector<int>& fds) {
    close_all(fds);
    const std::string kind = text_of(ev, "ev");
    if (kind == "command") {
      apply_command(text_of(ev, "cid"), text_of(ev, "name"), ev.value("args", json::object()));
    } else if (kind == "pids") {
      std::vector<int> pids;
      for (const auto& p : ev.value("pids", json::array())) {
        if (p.is_number_integer() && pids.size() < 64) pids.push_back(p.get<int>());
      }
      privops::set_agent_pids(std::move(pids));
    } else if (kind == "inv_dirty") {
      inventory_dirty_ = true;
    } else if (kind == "stop" || kind == "broker_gone") {
      stopping_ = true;
    }
  }

  void apply_command(const std::string& cid, const std::string& name, const json& args_in) {
    if (cid.empty()) return;
    const json args = args_in.is_object() ? args_in : json::object();
    std::string error;
    json data;
    if (name == "edr.set") {
      if (!cfg_.collectors.edr.enabled || !edr_) {
        error = "EDR is disabled in the agent configuration";
      } else {
        data = edr_->apply(args, error);
      }
    } else if (name == "dns.set") {
      if (!dns_) {
        error = "DNS logging is unavailable";
      } else {
        data = dns_->apply(args, error);
      }
    } else if (name == "cmd.set") {
      if (!cmd_control_) {
        error = "command monitoring is unavailable";
      } else {
        data = cmd_control_->apply(args, error);
      }
    } else if (name == "syslog.set") {
      if (!syslog_) {
        error = "syslog forwarding is unavailable";
      } else {
        data = syslog_->apply(args, error);
      }
    } else if (name == "memf.set") {
      if (!memf_control_) {
        error = "memory forensics is unavailable";
      } else {
        data = memf_control_->apply(args, error);
      }
    } else if (name == "profile.set") {
      data = profile_set(args, error);
    } else if (name == "load.set") {
      if (!guard_) {
        error = "the load guard is not running";
      } else {
        data = guard_->apply(args, error);
      }
    } else if (name == "db.set" || name == "db.discover") {
      const auto& d = cfg_.databases;
      if (!db_control_ || (!d.mysql.enabled && !d.postgresql.enabled)) {
        error = "database monitoring is off in the agent configuration";
      } else if (name == "db.set") {
        data = db_control_->apply(args, error);
      } else {
        data = db_control_->discover(args, error);
      }
    } else {
      error = "unknown command";
    }
    json result = {{"ok", error.empty()}};
    if (!error.empty()) {
      result["error"] = error;
    } else if (!data.is_null()) {
      result["data"] = std::move(data);
    }
    (void)broker_.call("command_result", json{{"cid", cid}, {"result", std::move(result)}});
  }

  Config cfg_;
  BrokerClient& broker_;
  BpfClient bpf_;
  collectors::SystemCollector collector_;
  collectors::Sink sink_;
  std::unique_ptr<StateStore> state_;
  std::unique_ptr<collectors::Hub> hub_;
  std::shared_ptr<edr::Control> edr_;
  std::shared_ptr<edr::DnsControl> dns_;
  std::shared_ptr<collectors::cmdmon::CommandControl> cmd_control_;
  std::shared_ptr<collectors::SyslogControl> syslog_;
  std::shared_ptr<collectors::db::DbControl> db_control_;
  std::shared_ptr<memf::Control> memf_control_;
  std::unique_ptr<load::Guard> guard_;
  std::unique_ptr<transport::BundleUploader> uploader_;
  profile::Settings prof_;
  std::int64_t next_trim_ = 0;

  std::unique_ptr<Channel> net_;
  std::string phase_ = "down";
  std::uint64_t gen_ = 0;
  std::size_t net_queued_ = 0;
  std::int64_t next_net_try_ = 0;
  std::int64_t iv_metrics_ms_ = 10000;
  std::int64_t iv_inventory_ms_ = 3600000;
  std::int64_t next_sample_ = 0;
  std::int64_t next_drain_ = 0;
  std::int64_t next_inventory_ = 0;
  std::int64_t last_inventory_ = 0;
  bool inventory_dirty_ = false;
  std::string pkg_digest_sent_;
  bool stopping_ = false;
  std::int64_t started_ = 0;
  bool settled_sent_ = false;
};

}

bool stat_from_json(const json& a, struct stat& st) {
  if (!a.is_array() || a.size() < 9) return false;
  for (const auto& v : a) {
    if (!v.is_number_integer()) return false;
  }
  st = {};
  st.st_mode = a[0].get<mode_t>();
  st.st_uid = a[1].get<uid_t>();
  st.st_gid = a[2].get<gid_t>();
  st.st_size = static_cast<off_t>(a[3].get<std::uint64_t>());
  st.st_ino = static_cast<ino_t>(a[4].get<std::uint64_t>());
  st.st_dev = static_cast<dev_t>(a[5].get<std::uint64_t>());
  const auto m = a[6].get<std::int64_t>();
  const auto c = a[7].get<std::int64_t>();
  st.st_mtim.tv_sec = static_cast<time_t>(m / 1000000000);
  st.st_mtim.tv_nsec = static_cast<long>(m % 1000000000);
  st.st_ctim.tv_sec = static_cast<time_t>(c / 1000000000);
  st.st_ctim.tv_nsec = static_cast<long>(c % 1000000000);
  st.st_nlink = static_cast<nlink_t>(a[8].get<std::uint64_t>());
  return true;
}

int collect_main(const std::string& dir, const std::atomic<bool>& stop) {
  struct stat st {};
  if (::fstat(kChildFd, &st) != 0 || !S_ISSOCK(st.st_mode)) {
    log::error("collect: fd 3 is not the broker channel; this command is started by the agent itself");
    return 2;
  }
  (void)::fcntl(kChildFd, F_SETFD, FD_CLOEXEC);
  /* libsystemd is loaded before the sandbox goes up: the loader reads
     ld.so.cache and maps the library and what it needs (D348). */
  (void)collectors::journal::preload();
  LockFacts facts;
  std::string err;
  if (!lock_down(Profile::Collect, std::vector<std::string>{dir}, 0, facts, err)) {
    log::error("collect: sandbox: ", err);
    return 3;
  }
  BrokerClient broker(kChildFd);
  json cfg_msg;
  if (!broker.wait_config(cfg_msg, 10000)) {
    log::error("collect: no config from the broker");
    return 3;
  }
  Config cfg;
  try {
    cfg = parse_config(text_of(cfg_msg, "conf"));
  } catch (const std::exception& e) {
    log::error("collect: config: ", e.what());
    return 3;
  }
  const std::string level = text_of(cfg_msg, "log_level");
  if (!level.empty()) log::set_level(level);
  cfg.state_dir = dir;
  /* Phase 26d: profile.set's choice wins over the config's. */
  {
    const std::string chosen = profile::load_choice(dir);
    profile::set_current(profile::resolve(chosen.empty() ? cfg.profile : chosen, profile::mem_total()));
  }
  std::vector<int> pids;
  for (const auto& p : cfg_msg.value("pids", json::array())) {
    if (p.is_number_integer() && pids.size() < 64) pids.push_back(p.get<int>());
  }
  privops::set_agent_pids(std::move(pids));
  privops::install(&broker);
  log::info("collect: sandbox ready (uid ", ::getuid(), ", no capabilities, seccomp on, Landlock ",
            facts.landlock ? "ABI " + std::to_string(facts.landlock_abi) : std::string("off"), ")");
  int rc = 0;
  {
    Collect c(std::move(cfg), broker);
    c.start();
    rc = c.run(stop);
  }
  privops::install(nullptr);
  return rc;
}

}
