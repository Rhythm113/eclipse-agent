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
#include "privsep/netproc.hpp"
#include "transport/esc.hpp"
#include "version.hpp"

namespace eclipse {

namespace {

using nlohmann::json;

constexpr std::int64_t kDrainMs = 1000;
constexpr std::int64_t kInventoryMinGapMs = 30000;
constexpr std::size_t kChanReadChunk = std::size_t{32} * 1024;
constexpr std::size_t kChanMaxBacklog = 4u << 20;
constexpr std::size_t kConnHighWater = 1u << 20;
constexpr std::size_t kMaxCommandIdLen = 64;
/* Net that stays up this long resets the restart backoff. */
constexpr std::int64_t kNetStableMs = 60000;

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

Session::Session(Config cfg, enroll::Identity id)
    : cfg_(std::move(cfg)),
      id_(std::move(id)),
      keys_(cfg_.state_dir + "/broker/keys.json"),
      ledger_(cfg_.state_dir + "/broker/ledger.json") {}

Session::~Session() {
  stop_net();
  if (guard_) guard_->stop();
  if (actions_) actions_->stop();
  close_all_channels("agent stopping");
  dying_.clear();
  if (hub_) hub_->stop();
  if (state_) state_->flush();
  /* The remote probes still hold bpf_ until hub_ goes; new opens stop. */
  privsep::install_bpf_host(nullptr);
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

void Session::send_inventory() {
  json host = collector_.inventory();
  host["mode"] = cfg_.mode;
  /* sections() returns a copy; keep it alive for the whole loop. */
  json sections = sink_.sections();
  for (auto& [name, value] : sections.items()) host[name] = std::move(value);
  /* The package list is large: send it once per connection and when it
     changes. Other inventories carry only its digest and count. */
  std::string pkg_digest;
  if (host.contains("packages") && host["packages"].is_object()) {
    auto& pk = host["packages"];
    pkg_digest = pk.value("digest", std::string());
    if (!pkg_digest.empty() && pkg_digest == pkg_digest_sent_) pk.erase("list");
  }
  host["emergency_ssh"] = emergency_info();
  host["privsep"] = privsep_info();
  json inv = {{"ts", wall_ms()}, {"host", std::move(host)}};
  auto dump = [](const json& j) { return j.dump(-1, ' ', false, json::error_handler_t::replace); };
  std::string payload = dump(inv);
  if (payload.size() > proto::kMaxPayload && inv["host"].contains("packages")) {
    log::warn("inventory is ", payload.size(), " bytes, sending it without the package list");
    inv["host"]["packages"].erase("list");
    payload = dump(inv);
    pkg_digest.clear();
  }
  if (payload.size() > proto::kMaxPayload) {
    log::warn("inventory is ", payload.size(), " bytes, sending the base host object only");
    json base = collector_.inventory();
    base["mode"] = cfg_.mode;
    base["emergency_ssh"] = emergency_info();
    base["privsep"] = privsep_info();
    payload = json{{"ts", wall_ms()}, {"host", std::move(base)}}.dump();
    pkg_digest.clear();
  }
  if (!pkg_digest.empty()) pkg_digest_sent_ = pkg_digest;
  send(proto::kChanTelemetry, proto::Type::Inventory, payload);
  inventory_dirty_ = false;
  last_inventory_ = mono_ms();
}

void Session::enqueue_metrics(const std::vector<collectors::Sample>& samples) {
  for (std::size_t i = 0; i < samples.size(); i += proto::kMaxSamplesPerFrame) {
    std::size_t end = std::min(samples.size(), i + proto::kMaxSamplesPerFrame);
    json arr = json::array();
    for (std::size_t k = i; k < end; ++k) {
      arr.push_back({{"ts", samples[k].ts}, {"name", samples[k].name}, {"value", samples[k].value}});
    }
    send_private(privsep::Msg::Batch, privsep::batch_payload(false, -1, end - i, arr.dump()));
  }
}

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

void Session::start_collectors() {
  using collectors::Hub;
  /* PLAN 14.23.2: as root, the eBPF probes run in the bpf process. Without
     root (tests) they load here, and fail as they always did. */
  if (::geteuid() == 0) {
    bpf_ = std::make_unique<privsep::BpfHost>(cfg_.state_dir, cfg_.log_level);
    bpf_->on_restart = [this](const std::string& why) {
      sink_.event(agent_event("agent.privsep.restart", 6, {{"process", "bpf"}, {"reason", why}},
                              "privilege separation: the bpf process " + why + "; it is started again"));
    };
    privsep::install_bpf_host(bpf_.get());
  }
  state_ = std::make_unique<StateStore>(cfg_.state_dir + "/collector-state.json");
  hub_ = std::make_unique<Hub>(sink_);
  const auto& c = cfg_.collectors;
  if (c.disk.enabled) hub_->add(std::make_unique<collectors::DiskCollector>(c.disk), Hub::Lane::Fast);
  if (c.kernel_modules.enabled) {
    hub_->add(std::make_unique<collectors::ModulesCollector>(c.kernel_modules, state_.get()), Hub::Lane::Fast);
  }
  if (c.ssh.enabled) hub_->add(std::make_unique<collectors::SshCollector>(c.ssh, state_.get()), Hub::Lane::Fast);
  if (c.network.enabled) hub_->add(std::make_unique<collectors::NetCollector>(c.network), Hub::Lane::Fast);
  if (c.smart.enabled) hub_->add(std::make_unique<collectors::SmartCollector>(c.smart, state_.get()), Hub::Lane::Slow);
  if (c.updates.enabled) {
    hub_->add(std::make_unique<collectors::UpdatesCollector>(c.updates, state_.get()), Hub::Lane::Slow);
  }
  /* Phase 7: memory safety posture, crash detection, package inventory. */
  if (c.memsec.enabled) hub_->add(std::make_unique<collectors::MemsecCollector>(c.memsec, state_.get()), Hub::Lane::Slow);
  if (c.crashes.enabled) hub_->add(std::make_unique<collectors::CrashCollector>(c.crashes, state_.get()), Hub::Lane::Fast);
  if (c.packages.enabled) hub_->add(std::make_unique<collectors::PackagesCollector>(c.packages), Hub::Lane::Slow);
  /* Phase 11: local custom scripts, on their own thread so a slow script
     never delays the other collectors. */
  if (c.scripts.enabled) {
    hub_->add(std::make_unique<collectors::scripts::ScriptsCollector>(c.scripts, state_.get()), Hub::Lane::Scripts);
  }
  /* Phase 14: EDR waits on the eBPF ring buffer on its own thread. The
     control exists even when EDR is off so edr.set gets a clear answer. */
  edr_ = std::make_shared<edr::Control>(cfg_.state_dir + "/edr.json");
  edr_->load();
  /* Phase 16: DNS query logging uses the EDR probes, so the collector is
     always added; with EDR and DNS both off it loads nothing. dns.set is
     kept in state_dir/dns.json, agent.conf collectors.dns.enabled is the
     default until the server sets it. */
  dns_ = std::make_shared<edr::DnsControl>(cfg_.state_dir + "/dns.json");
  dns_->load(c.dns.enabled);
  /* Phase 20: command monitoring shares the EDR thread; commands come
     from the EDR probes, or from audit rules where they cannot run. */
  cmd_control_ = std::make_shared<collectors::cmdmon::CommandControl>(cfg_.state_dir + "/commands.json");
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
  /* Phase 23: memory forensics on its own lane, so a collection never
     waits behind the EDR ring buffer. */
  {
    auto memf = std::make_unique<collectors::MemfCollector>(cfg_.memforensics, cfg_.state_dir);
    memf_control_ = std::make_shared<memf::Control>(cfg_.state_dir + "/memf-control.json");
    memf_control_->load();
    memf->set_control(memf_control_);
    /* D174: the database redact_columns names are zeroed in stacks too. */
    std::vector<std::string> redact = cfg_.databases.mysql.redact_columns;
    redact.insert(redact.end(), cfg_.databases.postgresql.redact_columns.begin(),
                  cfg_.databases.postgresql.redact_columns.end());
    memf->set_redact_names(std::move(redact));
    hub_->add(std::move(memf), Hub::Lane::Memf);
  }
  /* Phase 20: syslog forwarding. Always added so syslog.set can turn it
     on; agent.conf collectors.syslog only gives the defaults. */
  syslog_ = std::make_shared<collectors::SyslogControl>(cfg_.state_dir + "/syslog.json");
  syslog_->load(c.syslog);
  hub_->add(std::make_unique<collectors::SyslogCollector>(syslog_, c.syslog, c.crashes.enabled, state_.get()),
            Hub::Lane::Fast);
  if (cfg_.mode != "none") {
    /* Log following is cheap and belongs with the other tails; status
       pages can block for seconds, so they get their own thread. */
    hub_->add(std::make_unique<collectors::WebLogCollector>(cfg_.mode, cfg_.web, state_.get()), Hub::Lane::Fast);
    hub_->add(std::make_unique<collectors::WebStatusCollector>(cfg_.mode, cfg_.web, state_.get(), cfg_.state_dir),
              Hub::Lane::Web);
  }
  const auto& d = cfg_.databases;
  /* Phase 20: what the dashboard's Database page chose, kept in
     state_dir so it survives restarts. */
  db_control_ = std::make_shared<collectors::db::DbControl>(cfg_.state_dir + "/databases.json");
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
  actions::Options ao;
  ao.state_dir = cfg_.state_dir;
  ao.mode = cfg_.mode;
  ao.web = cfg_.web;
  actions_ = std::make_unique<actions::Runner>(std::move(ao), sink_);
  actions_->start();
  if (!cfg_.state_dir.empty())
    uploader_ = std::make_unique<transport::BundleUploader>(cfg_.state_dir + "/memforensics/bundles");
  guard_ = std::make_unique<load::Guard>(cfg_.load, cfg_.memforensics, sink_, cfg_.state_dir);
  guard_->start();
}

void Session::drain_collectors(std::int64_t now) {
  /* While net is down the Sink keeps collecting within its own limits; a
     pending agent's telemetry is dropped as before the split. */
  if (net_) {
    std::vector<collectors::Sample> samples;
    std::vector<collectors::Event> events;
    sink_.drain(samples, events);
    if (net_phase_ != "pending") {
      if (!samples.empty()) enqueue_metrics(samples);
      if (!events.empty()) enqueue_events(events);
    }
  }
  if (sink_.take_changed()) inventory_dirty_ = true;
  if (master_) {
    const auto mt = master_->mtime();
    if (mt != master_mtime_) {
      /* Changed on the host (eclipse-agent master set|clear), not by master.set. */
      master_mtime_ = mt;
      inventory_dirty_ = true;
      send_hello_info();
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
  if (inventory_dirty_ && link_active() && now - last_inventory_ >= kInventoryMinGapMs) send_inventory();
  if (state_) state_->flush_if_due(now);
  ledger_.flush();
}

/* One BUNDLE at a time, while the link keeps up and only after the
   telemetry backlog is on its way: events first, bundles after. */
void Session::pump_bundles(std::int64_t now) {
  if (!uploader_ || !link_active()) return;
  if (link_backlog() > (256u << 10)) return;
  auto p = uploader_->next(now, load::level());
  if (p) send(proto::kChanTelemetry, proto::Type::Bundle, *p);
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

void Session::link_lost() {
  close_all_channels("link lost");
  pkg_digest_sent_.clear();
  if (uploader_) uploader_->reset();
}

void Session::net_gone(const std::string& why, std::int64_t now) {
  if (link_active()) link_lost();
  net_.reset();
  net_pid_ = -1;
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
  write_status();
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
    net_phase_ = "active";
    net_gen_ = j.value("gen", net_gen_);
    send_inventory();
    next_inventory_ = now + iv_.inventory_ms;
    next_sample_ = std::min(next_sample_, now + iv_.metrics_ms);
  }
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
    case proto::Type::BundleAck: {
      if (!uploader_) return;
      json j = json::parse(f.payload, nullptr, false);
      uploader_->on_ack(j, now);
      return;
    }
    default:
      return;
  }
}

json Session::privsep_info() const {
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
  try {
    fs::write_file_atomic(cfg_.state_dir + "/broker/status.json", text, 0600);
    status_written_ = text;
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
  next_sample_ = mono_ms();
  start_collectors();
  start_emergency_ssh();
  start_net(mono_ms());

  while (!stop.load()) {
    std::int64_t now = mono_ms();

    if (now >= next_sample_) {
      auto samples = collector_.sample(wall_ms());
      if (net_ && net_phase_ != "pending" && !samples.empty()) enqueue_metrics(samples);
      next_sample_ = now + iv_.metrics_ms;
    }
    if (now >= next_drain_) {
      drain_collectors(now);
      next_drain_ = now + kDrainMs;
    }
    if (link_active() && now >= next_inventory_) {
      send_inventory();
      next_inventory_ = now + iv_.inventory_ms;
    }
    pump_bundles(now);
    check_net(now);
    /* The status file follows the bpf process too (stage 2); written only
       when something in it changed. */
    if (now >= next_status_) {
      next_status_ = now + 5000;
      write_status();
    }
    if (net_ && net_->want_write() && net_->flush() != privsep::Channel::Io::Ok) {
      ::kill(net_pid_, SIGKILL);
    }

    std::int64_t wait = std::clamp<std::int64_t>(std::min(next_sample_, next_drain_) - now, 0, 1000);
    if (!net_) wait = std::min<std::int64_t>(wait, std::max<std::int64_t>(0, net_next_start_ - now));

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
    const int r = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), static_cast<int>(std::min<std::int64_t>(wait, 1000)));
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
        /* Its exit is reaped by check_net; until then nothing goes to it. */
        if (link_active()) link_lost();
        net_.reset();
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
  if (guard_) guard_->stop();
  if (hub_) hub_->stop();
  stop_net();
  if (state_) state_->flush();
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
  } else if (name == "edr.set") {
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
  inventory_dirty_ = true;
  send_hello_info();
  return master_->info();
}

}

