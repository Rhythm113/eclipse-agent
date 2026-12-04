/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Agent session runtime implementation.
 */

#include "transport/session.hpp"

#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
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
#include "version.hpp"

namespace eclipse {

namespace {

using nlohmann::json;

constexpr std::int64_t kHandshakeMs = 15000;
constexpr std::int64_t kRefusedRetryMs = 300000;
constexpr double kTokenRate = 20.0;
constexpr double kTokenBurst = 40.0;
constexpr std::int64_t kDrainMs = 1000;
constexpr std::int64_t kInventoryMinGapMs = 30000;
constexpr std::size_t kChanReadChunk = std::size_t{32} * 1024;
constexpr std::size_t kChanMaxBacklog = 4u << 20;
constexpr std::size_t kConnHighWater = 1u << 20;
constexpr std::size_t kMaxCommandIdLen = 64;

std::int64_t mono_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::int64_t wall_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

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

Session::Session(Config cfg, enroll::Identity id) : cfg_(std::move(cfg)), id_(std::move(id)) {}

Session::~Session() {
  if (guard_) guard_->stop();
  if (actions_) actions_->stop();
  close_all_channels("agent stopping");
  dying_.clear();
  if (hub_) hub_->stop();
  if (state_) state_->flush();
}

void Session::send(std::uint16_t channel, proto::Type type, const std::string& payload) {
  if (conn_) conn_->queue(proto::encode(channel, type, payload));
}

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
    payload = json{{"ts", wall_ms()}, {"host", std::move(base)}}.dump();
    pkg_digest.clear();
  }
  if (!pkg_digest.empty()) pkg_digest_sent_ = pkg_digest;
  send(proto::kChanTelemetry, proto::Type::Inventory, payload);
  inventory_dirty_ = false;
  last_inventory_ = mono_ms();
}

void Session::push_batch(Batch b) {
  /* While the link is down, warnings go to the disk spool, where they
     outlive a restart and do not crowd the outbox (D159). */
  if (phase_ == Phase::Disconnected && b.top >= 6 && spool_batch(b)) return;
  outbox_.push_back(std::move(b));
  if (outbox_.size() <= kMaxOutbox) return;
  /* Full: the batch with the lowest top severity goes, oldest first.
     Metrics (-1) go before any event. */
  auto victim = std::min_element(outbox_.begin(), outbox_.end(),
                                 [](const Batch& x, const Batch& y) { return x.top < y.top; });
  Batch v = std::move(*victim);
  outbox_.erase(victim);
  if (!v.spool_name.empty() && spool_) {
    /* Its file is still in the spool: it waits there to be taken again. */
    spool_->release(v.spool_name);
    return;
  }
  if (v.top >= 6 && spool_batch(v)) return;
  if (v.top < 0) {
    load::count_shed("outbox_dropped_samples", v.count);
  } else {
    load::count_shed(v.top >= 6 ? "outbox_dropped_warning" : "outbox_dropped", v.count);
  }
  if (dropped_++ % 100 == 0) log::warn("outbox full, dropping telemetry (", dropped_, " batches so far)");
}

bool Session::spool_batch(const Batch& b) {
  if (!spool_ || b.events.empty()) return false;
  return spool_->put(b.top, b.count, b.events) != Spool::Put::Failed;
}

void Session::load_spool() {
  if (!spool_ || spool_->empty() || phase_ != Phase::Active) return;
  if (outbox_.size() >= kMaxOutbox / 2) return;
  const std::size_t room = std::min<std::size_t>(64, kMaxOutbox / 2 - outbox_.size());
  auto items = spool_->take(room);
  std::size_t n = 0;
  /* Front of the outbox, in the spool's order (warnings, oldest first). */
  for (auto it = items.rbegin(); it != items.rend(); ++it) {
    json arr = json::parse(it->data, nullptr, false);
    if (!arr.is_array() || arr.empty() || arr.size() > proto::kMaxEventsPerFrame) {
      spool_->done(it->name);
      continue;
    }
    Batch b;
    b.seq = next_seq_++;
    b.top = it->top;
    b.count = arr.size();
    b.events = std::move(it->data);
    b.spool_name = it->name;
    json msg = {{"seq", b.seq}, {"events", std::move(arr)}, {"spooled", true}};
    b.frame = proto::encode(proto::kChanTelemetry, proto::Type::Events,
                            msg.dump(-1, ' ', false, json::error_handler_t::replace));
    outbox_.push_front(std::move(b));
    ++n;
  }
  if (n > 0) log::info("sending ", n, " spooled batches, ", spool_->waiting(), " left");
}

void Session::release_spooled() {
  if (!spool_) return;
  for (const auto& b : outbox_) {
    if (!b.spool_name.empty()) spool_->release(b.spool_name);
  }
}

void Session::spool_unacked() {
  if (!spool_) return;
  std::size_t n = 0;
  for (const auto& b : outbox_) {
    /* A batch loaded from the spool still has its file there. */
    if (!b.spool_name.empty()) continue;
    if (b.top >= 6 && spool_batch(b)) ++n;
  }
  if (n > 0) log::info("spooled ", n, " unacked warning batches to ", cfg_.state_dir, "/spool");
}

void Session::enqueue_metrics(const std::vector<collectors::Sample>& samples) {
  for (std::size_t i = 0; i < samples.size(); i += proto::kMaxSamplesPerFrame) {
    std::size_t end = std::min(samples.size(), i + proto::kMaxSamplesPerFrame);
    json arr = json::array();
    for (std::size_t k = i; k < end; ++k) {
      arr.push_back({{"ts", samples[k].ts}, {"name", samples[k].name}, {"value", samples[k].value}});
    }
    Batch b;
    b.seq = next_seq_++;
    b.count = end - i;
    json msg = {{"seq", b.seq}, {"samples", std::move(arr)}};
    b.frame = proto::encode(proto::kChanTelemetry, proto::Type::Metrics, msg.dump());
    push_batch(std::move(b));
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
    Batch b;
    b.seq = next_seq_++;
    b.top = top;
    b.count = arr.size();
    if (top >= 6) b.events = arr.dump(-1, ' ', false, json::error_handler_t::replace);
    json msg = {{"seq", b.seq}, {"events", std::move(arr)}};
    b.frame = proto::encode(proto::kChanTelemetry, proto::Type::Events,
                            msg.dump(-1, ' ', false, json::error_handler_t::replace));
    push_batch(std::move(b));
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
    top = std::max(top, e.severity);
  }
  flush();
}

void Session::start_collectors() {
  using collectors::Hub;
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
  spool_ = std::make_unique<Spool>(cfg_.state_dir.empty() ? std::string() : cfg_.state_dir + "/spool");
  guard_ = std::make_unique<load::Guard>(cfg_.load, cfg_.memforensics, sink_, cfg_.state_dir);
  guard_->start();
}

void Session::drain_collectors(std::int64_t now) {
  std::vector<collectors::Sample> samples;
  std::vector<collectors::Event> events;
  sink_.drain(samples, events);
  if (phase_ != Phase::Pending) {
    if (!samples.empty()) enqueue_metrics(samples);
    if (!events.empty()) enqueue_events(events);
  }
  load::note_outbox(outbox_.size());
  if (spool_) {
    load::count_shed("spool_dropped_warning", spool_->take_dropped());
    load_spool();
  }
  if (sink_.take_changed()) inventory_dirty_ = true;
  if (master_) {
    const auto mt = master_->mtime();
    if (mt != master_mtime_) {
      /* Changed on the host (eclipse-agent master set|clear), not by master.set. */
      master_mtime_ = mt;
      inventory_dirty_ = true;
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
      if (phase_ == Phase::Active && conn_) send(proto::kChanControl, proto::Type::CommandResult, r);
    }
  }
  if (inventory_dirty_ && phase_ == Phase::Active && conn_ && now - last_inventory_ >= kInventoryMinGapMs) {
    send_inventory();
  }
  if (state_) state_->flush_if_due(now);
}

bool Session::take_token(std::int64_t now) {
  tokens_ = std::min(kTokenBurst, tokens_ + static_cast<double>(now - tokens_at_) / 1000.0 * kTokenRate);
  tokens_at_ = now;
  if (tokens_ < 1.0) return false;
  tokens_ -= 1.0;
  return true;
}

void Session::pump_outbox(std::int64_t now) {
  if (phase_ != Phase::Active || !conn_) return;
  std::size_t in_flight = 0;
  for (const auto& b : outbox_) {
    if (b.sent) ++in_flight;
  }
  /* Warnings (severity 6 and above) first, then the rest (D159). */
  for (int pass = 0; pass < 2; ++pass) {
    for (auto& b : outbox_) {
      if (in_flight >= kMaxInFlight || conn_->queued() > (1u << 20)) return;
      if (b.sent || (pass == 0) != (b.top >= 6)) continue;
      if (!take_token(now)) return;
      conn_->queue(b.frame);
      b.sent = true;
      b.sent_at = now;
      ++in_flight;
    }
  }
}

/* One BUNDLE at a time, while the link keeps up and only after the
   telemetry backlog is on its way: events first, bundles after. */
void Session::pump_bundles(std::int64_t now) {
  if (!uploader_ || phase_ != Phase::Active || !conn_) return;
  if (conn_->queued() > (256u << 10)) return;
  auto p = uploader_->next(now, load::level());
  if (p) send(proto::kChanTelemetry, proto::Type::Bundle, *p);
}

void Session::switch_transport() {
  if (cfg_.transport != "auto") return;
  const auto other = transport_ == enroll::Transport::Tls ? enroll::Transport::Wss : enroll::Transport::Tls;
  if (!enroll::transport_usable(id_, other)) return;
  transport_ = other;
  log::info("next attempt over ", enroll::transport_name(other));
}

void Session::take_server_key(const std::string& payload) {
  auto key = enroll::response_link_key(payload);
  if (!key) {
    log::warn("server sent a malformed link_key");
    return;
  }
  if (key->empty() || *key == id_.server_link_key) return;
  /* Only a key that came over mutual TLS (the server proved the pinned CA)
     may be pinned or replace a pinned one; over the WebSocket the pinned
     key was already checked in the handshake. */
  if (!conn_ || !conn_->mutual_tls()) {
    log::warn("server link key in HelloAck differs from the pinned one; ignored outside port 8443");
    return;
  }
  std::string err;
  if (enroll::pin_server_key(id_, *key, err)) {
    log::info("pinned server link key ", esc::format_key(*key));
  } else {
    log::warn("pin server link key: ", err);
  }
}

bool Session::connect_once(std::int64_t now) {
  std::string err;
  const char* via = enroll::transport_name(transport_);
  log::debug("connecting over ", via);
  conn_ = enroll::connect_link(id_, cfg_, transport_, static_cast<int>(kHandshakeMs), err);
  if (!conn_) {
    log::warn("connect over ", via, " failed: ", err);
    switch_transport();
    return false;
  }
  reader_.reset();
  for (auto& b : outbox_) b.sent = false;
  phase_ = Phase::AwaitAck;
  const auto t = mono_ms();
  last_rx_ = t;
  hello_deadline_ = t + kHandshakeMs;
  tokens_ = kTokenBurst;
  tokens_at_ = t;
  json hello = {{"protocol", kProtocolVersion},
                {"agent_version", kAgentVersion},
                {"hostname", collectors::local_hostname()},
                {"boot_id", collectors::boot_id()},
                {"emergency_ssh", emergency_info()}};
  if (id_.link_key.pk.size() == 32) hello["link_key"] = id_.link_key.text();
  send(proto::kChanControl, proto::Type::Hello, hello.dump());
  (void)now;
  return true;
}

void Session::disconnect(const std::string& why, std::int64_t retry_in_ms) {
  close_all_channels("link lost: " + why);
  if (conn_) {
    log::info("disconnected from ", conn_->peer(), ": ", why, "; retry in ", retry_in_ms / 1000, " s");
    conn_->shutdown();
    conn_.reset();
    /* No HelloAck on this connection: the attempt failed. */
    if (phase_ == Phase::AwaitAck) switch_transport();
  }
  reader_.reset();
  pkg_digest_sent_.clear();
  if (uploader_) uploader_->reset();
  phase_ = Phase::Disconnected;
  next_connect_ = mono_ms() + retry_in_ms;
}

void Session::handle_frame(const proto::Frame& f, std::int64_t now) {
  const auto type = static_cast<proto::Type>(f.type);
  switch (type) {
    case proto::Type::HelloAck: {
      json j = json::parse(f.payload, nullptr, false);
      if (!j.is_object()) {
        disconnect("malformed HelloAck", backoff_ms(attempt_++, jitter()));
        return;
      }
      iv_ = clamp_intervals(int_field(j, "heartbeat_sec"), int_field(j, "metrics_sec"), int_field(j, "inventory_sec"));
      take_server_key(f.payload);
      const std::string status = str_field(j, "status");
      next_heartbeat_ = now + iv_.heartbeat_ms;
      if (status == "active") {
        if (phase_ != Phase::Active) {
          log::info("session active with server ", str_field(j, "server_version"), " (heartbeat ",
                    iv_.heartbeat_ms / 1000, " s, metrics ", iv_.metrics_ms / 1000, " s)");
        }
        phase_ = Phase::Active;
        attempt_ = 0;
        load_spool();
        send_inventory();
        next_inventory_ = now + iv_.inventory_ms;
        next_sample_ = std::min(next_sample_, now + iv_.metrics_ms);
      } else if (status == "pending") {
        if (phase_ != Phase::Pending) log::info("agent ", id_.agent_id, " is pending approval on the server");
        phase_ = Phase::Pending;
        attempt_ = 0;
        release_spooled();
        outbox_.clear();
      } else {
        disconnect("unknown status '" + status + "'", kRefusedRetryMs);
      }
      return;
    }
    case proto::Type::HeartbeatAck: {
      /* The server's backpressure hint (D163), "load": 1 to 3. */
      if (f.payload.find("\"load\"") == std::string::npos) return;
      json j = json::parse(f.payload, nullptr, false);
      auto it = j.is_object() ? j.find("load") : j.end();
      if (it != j.end() && it->is_number_integer()) load::server_hint(it->get<int>());
      return;
    }
    case proto::Type::Command: {
      if (f.channel != proto::kChanControl || phase_ != Phase::Active) return;
      json j = json::parse(f.payload, nullptr, false);
      if (j.is_object()) handle_command(j);
      return;
    }
    case proto::Type::ChanOpen: {
      if (f.channel != proto::kChanControl) return;
      json j = json::parse(f.payload, nullptr, false);
      if (j.is_object()) open_channel(j);
      return;
    }
    case proto::Type::ChanData:
      if (f.channel > proto::kChanTelemetry) channel_input(f.channel, f.payload);
      return;
    case proto::Type::ChanClose: {
      if (f.channel != proto::kChanControl) return;
      json j = json::parse(f.payload, nullptr, false);
      auto it = j.is_object() ? j.find("channel") : j.end();
      if (it != j.end() && it->is_number_unsigned() && it->get<std::uint64_t>() <= 0xffff) {
        close_channel(static_cast<std::uint16_t>(it->get<std::uint64_t>()), "closed by server", false);
      }
      return;
    }
    case proto::Type::Ack: {
      json j = json::parse(f.payload, nullptr, false);
      auto it = j.is_object() ? j.find("seq") : j.end();
      if (it == j.end() || !it->is_number_unsigned()) return;
      const auto seq = it->get<std::uint64_t>();
      auto hint = j.find("load");
      if (hint != j.end() && hint->is_number_integer()) load::server_hint(hint->get<int>());
      auto b = std::find_if(outbox_.begin(), outbox_.end(), [&](const Batch& x) { return x.seq == seq; });
      if (b != outbox_.end()) {
        if (!b->spool_name.empty() && spool_) spool_->done(b->spool_name);
        outbox_.erase(b);
      }
      return;
    }
    case proto::Type::BundleAck: {
      if (f.channel != proto::kChanTelemetry || !uploader_) return;
      json j = json::parse(f.payload, nullptr, false);
      uploader_->on_ack(j, now);
      return;
    }
    case proto::Type::Error: {
      json j = json::parse(f.payload, nullptr, false);
      const std::string code = j.is_object() ? str_field(j, "code") : std::string{};
      const std::string msg = j.is_object() ? str_field(j, "message") : std::string{};
      log::warn("server error ", code, ": ", msg);
      if (code == "rejected" || code == "removed") {
        log::error("agent ", id_.agent_id, " was ", code, " by the server; re-enroll with --force if this is wrong");
        disconnect(code, kRefusedRetryMs);
      } else {
        disconnect("server error " + code, backoff_ms(attempt_++, jitter()));
      }
      return;
    }
    default:
      log::debug("ignoring frame type ", static_cast<int>(f.type), " on channel ", f.channel);
      return;
  }
}

int Session::run(const std::atomic<bool>& stop) {
  if (cfg_.transport == "wss" ||
      (cfg_.transport == "auto" && !enroll::transport_usable(id_, enroll::Transport::Tls))) {
    transport_ = enroll::Transport::Wss;
  }
  std::string where;
  if (id_.has_server && cfg_.transport != "wss") where = id_.server.str();
  if (!id_.ws_url.empty() && cfg_.transport != "tls") where += (where.empty() ? "" : " or ") + id_.ws_url;
  log::info("eclipse-agent ", kAgentVersion, " starting, agent ", id_.agent_id, ", server ", where, " (transport ",
            cfg_.transport, "), mode ", cfg_.mode);
  next_sample_ = mono_ms();
  next_connect_ = mono_ms();
  start_collectors();
  start_emergency_ssh();

  while (!stop.load()) {
    std::int64_t now = mono_ms();

    if (now >= next_sample_) {
      auto samples = collector_.sample(wall_ms());
      if (phase_ != Phase::Pending && !samples.empty()) enqueue_metrics(samples);
      next_sample_ = now + iv_.metrics_ms;
    }
    if (now >= next_drain_) {
      drain_collectors(now);
      next_drain_ = now + kDrainMs;
    }

    if (!conn_) {
      if (now >= next_connect_) {
        if (!connect_once(now)) {
          next_connect_ = mono_ms() + backoff_ms(attempt_++, jitter());
        }
        continue;
      }
      const auto wait = std::max<std::int64_t>(0, std::min(next_connect_, next_sample_) - now);
      ::poll(nullptr, 0, static_cast<int>(std::min<std::int64_t>(wait, 1000)));
      continue;
    }

    if (phase_ == Phase::AwaitAck && now >= hello_deadline_) {
      disconnect("no HelloAck within 15 s", backoff_ms(attempt_++, jitter()));
      continue;
    }
    if (phase_ != Phase::AwaitAck && now - last_rx_ > 3 * iv_.heartbeat_ms) {
      disconnect("server silent for 3 heartbeats", backoff_ms(attempt_++, jitter()));
      continue;
    }
    if (phase_ == Phase::Active) {
      bool stale = false;
      for (const auto& b : outbox_) {
        if (b.sent && now - b.sent_at > kAckTimeoutMs) {
          stale = true;
          break;
        }
      }
      if (stale) {
        disconnect("no ack for 30 s", backoff_ms(attempt_++, jitter()));
        continue;
      }
    }
    if ((phase_ == Phase::Active || phase_ == Phase::Pending) && now >= next_heartbeat_) {
      send(proto::kChanControl, proto::Type::Heartbeat, json{{"ts", wall_ms()}}.dump());
      next_heartbeat_ = now + iv_.heartbeat_ms;
    }
    if (phase_ == Phase::Active && now >= next_inventory_) {
      send_inventory();
      next_inventory_ = now + iv_.inventory_ms;
    }
    pump_outbox(now);
    pump_bundles(now);

    if (conn_->queued() > 0 && conn_->flush() == Link::Io::Error) {
      disconnect(conn_->error(), backoff_ms(attempt_++, jitter()));
      continue;
    }

    std::int64_t deadline = std::min(next_sample_, next_heartbeat_);
    if (phase_ == Phase::AwaitAck) deadline = std::min(deadline, hello_deadline_);
    if (phase_ == Phase::Active) deadline = std::min(deadline, next_inventory_);
    std::int64_t wait = std::clamp<std::int64_t>(deadline - now, 0, 1000);
    if (phase_ == Phase::Active && !outbox_.empty()) wait = std::min<std::int64_t>(wait, 100);
    if (conn_->has_buffered()) wait = 0;

    std::vector<pollfd> pfds;
    std::vector<std::uint16_t> ids;
    pfds.push_back({conn_->fd(), POLLIN, 0});
    if (conn_->want_pollout()) pfds[0].events |= POLLOUT;
    /* Terminal output is read only while the link keeps up; otherwise the
       SSH window and the socketpair buffer push back on the shell. */
    const bool room = conn_->queued() < kConnHighWater;
    for (auto& [cid, ch] : chans_) {
      short ev = room ? POLLIN : 0;
      if (ch.woff < ch.wbuf.size()) ev |= POLLOUT;
      pfds.push_back({ch.fd, ev, 0});
      ids.push_back(cid);
    }
    int r = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), static_cast<int>(wait));
    if (r < 0) {
      if (errno == EINTR) continue;
      disconnect("poll failed", backoff_ms(attempt_++, jitter()));
      continue;
    }
    if (r == 0 && !conn_->has_buffered()) continue;
    if (pfds[0].revents & (POLLERR | POLLNVAL)) {
      disconnect("socket error", backoff_ms(attempt_++, jitter()));
      continue;
    }
    if (!ids.empty()) service_channels(pfds, ids);
    if (pfds[0].revents == 0 && !conn_->has_buffered()) continue;

    auto io = conn_->read_into(reader_);
    if (io == Link::Io::Closed || io == Link::Io::Error) {
      std::string e = conn_->error().empty() ? "connection closed by server" : conn_->error();
      disconnect(e, backoff_ms(attempt_++, jitter()));
      continue;
    }
    now = mono_ms();
    proto::Frame f;
    for (;;) {
      auto st = reader_.next(f);
      if (st == proto::FrameReader::Status::NeedMore) break;
      if (st == proto::FrameReader::Status::Error) {
        disconnect("bad frame from server", backoff_ms(attempt_++, jitter()));
        break;
      }
      last_rx_ = now;
      handle_frame(f, now);
      if (!conn_) break;
    }
  }

  /* A clean stop is said before the link goes (D219): without it the
     server raises agent.silent when memforensics enforce was on. Sent
     direct, not through the outbox, so it is never spooled. */
  if (phase_ == Phase::Active && conn_) {
    json ev = {{"ts", wall_ms()},
               {"category", "agent"},
               {"type", "agent.stop"},
               {"severity", 1},
               {"fields", {{"reason", "service stop"}, {"agent_version", kAgentVersion}}},
               {"raw", "eclipse-agent stopping on request"}};
    json msg = {{"seq", next_seq_++}, {"events", json::array({ev})}};
    send(proto::kChanTelemetry, proto::Type::Events, msg.dump());
  }
  close_all_channels("agent stopping");
  dying_.clear();
  if (guard_) guard_->stop();
  if (hub_) hub_->stop();
  /* Warnings not yet acked wait on disk for the next start (D159). */
  spool_unacked();
  if (state_) state_->flush();
  if (conn_) {
    conn_->flush();
    conn_->shutdown();
    conn_.reset();
  }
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
  if (phase_ != Phase::Active) return reply(false, "agent is not active");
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
  if (notify && conn_) {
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

void Session::service_channels(const std::vector<pollfd>& pfds, const std::vector<std::uint16_t>& ids) {
  std::string buf;
  for (std::size_t i = 0; i < ids.size(); ++i) {
    const short rev = pfds[i + 1].revents;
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
  const std::string id = str_field(cmd, "id");
  const std::string name = str_field(cmd, "name");
  if (id.empty() || id.size() > kMaxCommandIdLen) return;
  auto a = cmd.find("args");
  const json args = a != cmd.end() && a->is_object() ? *a : json::object();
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
  send(proto::kChanControl, proto::Type::CommandResult, res.dump());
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
  return master_->info();
}

}
