/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The net process, see netproc.hpp. The link logic moved here from
 * transport/session.cpp (PLAN 14.23 D279) with the same behaviour: D159
 * warnings first and spooled, a 30 s ack timeout, 20 frames a second with
 * bursts of 40, and the transport switch of "auto".
 */

#include "privsep/netproc.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <random>

#include "collectors/collector.hpp"
#include "core/load.hpp"
#include "core/log.hpp"
#include "privsep/sandbox.hpp"
#include "transport/esc.hpp"
#include "transport/session.hpp"
#include "version.hpp"

namespace eclipse::privsep {

namespace {

using nlohmann::json;

constexpr std::int64_t kHandshakeMs = 15000;
constexpr std::int64_t kRefusedRetryMs = 300000;
constexpr double kTokenRate = 20.0;
constexpr double kTokenBurst = 40.0;
/* Phase 26b: a change of phase, generation or transport is reported at
   once; a change of the counters alone at most this often; no change,
   never (it was every second). */
constexpr std::int64_t kReportMs = 5000;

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

std::string str_field(const json& j, const char* key) {
  auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

int int_field(const json& j, const char* key) {
  auto it = j.find(key);
  return it != j.end() && it->is_number_integer() ? it->get<int>() : 0;
}

}

std::string net_config(const Config& cfg, const std::string& net_dir, const std::string& ws_ca_copy) {
  json j = {{"state_dir", net_dir},          {"server", cfg.server},       {"ws_url", cfg.ws_url},
            {"transport", cfg.transport},    {"ws_ca_file", ws_ca_copy},   {"log_level", cfg.log_level},
            {"mode", cfg.mode}};
  return j.dump();
}

std::string batch_payload(bool events, int top, std::uint64_t count, const std::string& array_json) {
  return std::string(events ? "e " : "m ") + std::to_string(top) + " " + std::to_string(count) + "\n" + array_json;
}

bool parse_batch(const std::string& payload, bool& events, int& top, std::uint64_t& count, std::string& array_json) {
  const auto nl = payload.find('\n');
  /* npos is above 64 too. */
  if (nl > 64 || payload.size() < 4) return false;
  const char kind = payload[0];
  if ((kind != 'e' && kind != 'm') || payload[1] != ' ') return false;
  events = kind == 'e';
  const std::string head = payload.substr(2, nl - 2);
  const auto sp = head.find(' ');
  if (sp == std::string::npos) return false;
  try {
    std::size_t used = 0;
    top = std::stoi(head.substr(0, sp), &used);
    if (used != sp || top < -1 || top > 15) return false;
    const std::string c = head.substr(sp + 1);
    count = std::stoull(c, &used);
    if (used != c.size() || count == 0) return false;
  } catch (const std::exception&) {
    return false;
  }
  array_json = payload.substr(nl + 1);
  return array_json.size() >= 2 && array_json.front() == '[' && array_json.back() == ']';
}

NetProcess::NetProcess(Config cfg, enroll::Identity id, std::unique_ptr<Channel> broker)
    : cfg_(std::move(cfg)), id_(std::move(id)), broker_(std::move(broker)) {
  spool_ = std::make_unique<Spool>(cfg_.state_dir + "/spool");
}

const char* NetProcess::phase_name() const {
  switch (phase_) {
    case Phase::Disconnected: return "disconnected";
    case Phase::AwaitAck: return "connecting";
    case Phase::Pending: return "pending";
    case Phase::Active: return "active";
  }
  return "disconnected";
}

void NetProcess::report_link(bool force) {
  const auto now = mono_ms();
  json j = {{"phase", phase_name()},
            {"gen", gen_},
            {"queued", conn_ ? conn_->queued() : 0},
            {"outbox", outbox_.size()},
            {"spool", spool_ ? spool_->waiting() : 0},
            {"transport", enroll::transport_name(transport_)}};
  const std::string key = j.dump();
  const std::string state = json{{"phase", j["phase"]}, {"gen", gen_}, {"transport", j["transport"]}}.dump();
  const bool counters = key != last_report_ || load::shed_pending();
  if (!force && state == last_state_ && (!counters || now < next_report_)) return;
  auto shed = load::take_shed();
  if (!shed.empty()) j["shed"] = shed;
  last_report_ = key;
  last_state_ = state;
  next_report_ = now + kReportMs;
  (void)broker_->send(Msg::Link, j.dump());
  to_collect(Msg::Link, j.dump());
}

void NetProcess::to_collect(Msg m, const std::string& payload) {
  if (collect_ && !collect_->send(m, payload)) log::warn("net: collect channel full");
}

void NetProcess::queue_server(std::uint16_t channel, proto::Type type, const std::string& payload) {
  if (conn_) conn_->queue(proto::encode(channel, type, payload));
}

void NetProcess::push_batch(Batch b) {
  if (phase_ == Phase::Disconnected && b.top >= 6 && spool_batch(b)) return;
  outbox_.push_back(std::move(b));
  if (outbox_.size() <= kMaxOutbox) return;
  auto victim = std::min_element(outbox_.begin(), outbox_.end(),
                                 [](const Batch& x, const Batch& y) { return x.top < y.top; });
  Batch v = std::move(*victim);
  outbox_.erase(victim);
  if (!v.spool_name.empty() && spool_) {
    spool_->release(v.spool_name);
    return;
  }
  if (v.top >= 6 && spool_batch(v)) return;
  if (v.top < 0) {
    load::count_shed("outbox_dropped_samples", v.count);
  } else {
    load::count_shed(v.top >= 6 ? "outbox_dropped_warning" : "outbox_dropped", v.count);
  }
  if (dropped_++ % 100 == 0) log::warn("net: outbox full, dropping telemetry (", dropped_, " batches so far)");
}

bool NetProcess::spool_batch(const Batch& b) {
  if (!spool_ || b.events.empty()) return false;
  return spool_->put(b.top, b.count, b.events) != Spool::Put::Failed;
}

void NetProcess::load_spool() {
  if (!spool_ || spool_->empty() || phase_ != Phase::Active) return;
  if (outbox_.size() >= kMaxOutbox / 2) return;
  const std::size_t room = std::min<std::size_t>(64, kMaxOutbox / 2 - outbox_.size());
  auto items = spool_->take(room);
  std::size_t n = 0;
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
  if (n > 0) log::info("net: sending ", n, " spooled batches, ", spool_->waiting(), " left");
}

void NetProcess::release_spooled() {
  if (!spool_) return;
  for (const auto& b : outbox_) {
    if (!b.spool_name.empty()) spool_->release(b.spool_name);
  }
}

void NetProcess::spool_unacked() {
  if (!spool_) return;
  std::size_t n = 0;
  for (const auto& b : outbox_) {
    if (!b.spool_name.empty()) continue;
    if (b.top >= 6 && spool_batch(b)) ++n;
  }
  if (n > 0) log::info("net: spooled ", n, " unacked warning batches");
}

bool NetProcess::take_token(std::int64_t now) {
  tokens_ = std::min(kTokenBurst, tokens_ + static_cast<double>(now - tokens_at_) / 1000.0 * kTokenRate);
  tokens_at_ = now;
  if (tokens_ < 1.0) return false;
  tokens_ -= 1.0;
  return true;
}

void NetProcess::pump_outbox(std::int64_t now) {
  if (phase_ != Phase::Active || !conn_) return;
  std::size_t in_flight = 0;
  for (const auto& b : outbox_) {
    if (b.sent) ++in_flight;
  }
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

void NetProcess::switch_transport() {
  if (cfg_.transport != "auto") return;
  const auto other = transport_ == enroll::Transport::Tls ? enroll::Transport::Wss : enroll::Transport::Tls;
  if (!enroll::transport_usable(id_, other)) return;
  transport_ = other;
  log::info("net: next attempt over ", enroll::transport_name(other));
}

void NetProcess::take_server_key(const std::string& payload) {
  auto key = enroll::response_link_key(payload);
  if (!key) {
    log::warn("net: server sent a malformed link_key");
    return;
  }
  if (key->empty() || *key == id_.server_link_key) return;
  if (!conn_ || !conn_->mutual_tls()) {
    log::warn("net: server link key in HelloAck differs from the pinned one; ignored outside port 8443");
    return;
  }
  /* Only net's own copy changes; the broker trusts the key it pinned
     itself (PLAN 14.23 D281, D283). */
  std::string err;
  if (enroll::pin_server_key(id_, *key, err)) {
    log::info("net: pinned server link key ", esc::format_key(*key));
  } else {
    log::warn("net: pin server link key: ", err);
  }
}

bool NetProcess::connect_once() {
  std::string err;
  const char* via = enroll::transport_name(transport_);
  log::debug("net: connecting over ", via);
  conn_ = enroll::connect_link(id_, cfg_, transport_, static_cast<int>(kHandshakeMs), err);
  if (!conn_) {
    log::warn("net: connect over ", via, " failed: ", err);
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
                {"hostname", hello_info_.value("hostname", collectors::local_hostname())},
                {"boot_id", hello_info_.value("boot_id", std::string())},
                {"emergency_ssh", hello_info_.value("emergency_ssh", json::object())}};
  if (id_.link_key.pk.size() == 32) hello["link_key"] = id_.link_key.text();
  queue_server(proto::kChanControl, proto::Type::Hello, hello.dump());
  report_link(true);
  return true;
}

void NetProcess::disconnect(const std::string& why, std::int64_t retry_in_ms) {
  if (conn_) {
    log::info("net: disconnected from ", conn_->peer(), ": ", why, "; retry in ", retry_in_ms / 1000, " s");
    conn_->shutdown();
    conn_.reset();
    if (phase_ == Phase::AwaitAck) switch_transport();
  }
  reader_.reset();
  phase_ = Phase::Disconnected;
  next_connect_ = mono_ms() + retry_in_ms;
  report_link(true);
}

void NetProcess::handle_frame(const proto::Frame& f, std::int64_t now) {
  const auto type = static_cast<proto::Type>(f.type);
  switch (type) {
    case proto::Type::HelloAck: {
      json j = json::parse(f.payload, nullptr, false);
      if (!j.is_object()) {
        disconnect("malformed HelloAck", backoff_ms(attempt_++, jitter()));
        return;
      }
      heartbeat_ms_ = clamp_intervals(int_field(j, "heartbeat_sec"), 0, 0).heartbeat_ms;
      take_server_key(f.payload);
      const std::string status = str_field(j, "status");
      next_heartbeat_ = now + heartbeat_ms_;
      if (status == "active") {
        if (phase_ != Phase::Active) {
          log::info("net: session active with server ", str_field(j, "server_version"), " (heartbeat ",
                    heartbeat_ms_ / 1000, " s)");
        }
        phase_ = Phase::Active;
        attempt_ = 0;
        load_spool();
      } else if (status == "pending") {
        if (phase_ != Phase::Pending) log::info("net: agent ", id_.agent_id, " is pending approval on the server");
        phase_ = Phase::Pending;
        attempt_ = 0;
        release_spooled();
        outbox_.clear();
      } else {
        disconnect("unknown status '" + status + "'", kRefusedRetryMs);
        return;
      }
      ++gen_;
      json s = {{"status", status},
                {"gen", gen_},
                {"server_version", str_field(j, "server_version")},
                {"heartbeat_sec", int_field(j, "heartbeat_sec")},
                {"metrics_sec", int_field(j, "metrics_sec")},
                {"inventory_sec", int_field(j, "inventory_sec")},
                {"command_key", str_field(j, "command_key")},
                {"command_key_sig", str_field(j, "command_key_sig")}};
      last_server_ = s.dump();
      (void)broker_->send(Msg::Server, last_server_);
      to_collect(Msg::Server, last_server_);
      report_link(true);
      return;
    }
    case proto::Type::HeartbeatAck:
    case proto::Type::Ack: {
      json j = json::parse(f.payload, nullptr, false);
      if (!j.is_object()) return;
      auto hint = j.find("load");
      /* Phase 26b: every ack carries the hint; only a change wakes the
         broker and collect. */
      if (hint != j.end() && hint->is_number_integer() && hint->get<int>() != last_hint_) {
        last_hint_ = hint->get<int>();
        (void)broker_->send(Msg::Hint, json{{"load", last_hint_}}.dump());
        to_collect(Msg::Hint, json{{"load", last_hint_}}.dump());
      }
      if (type == proto::Type::HeartbeatAck) return;
      auto it = j.find("seq");
      if (it == j.end() || !it->is_number_unsigned()) return;
      const auto seq = it->get<std::uint64_t>();
      auto b = std::find_if(outbox_.begin(), outbox_.end(), [&](const Batch& x) { return x.seq == seq; });
      if (b != outbox_.end()) {
        if (!b->spool_name.empty() && spool_) spool_->done(b->spool_name);
        outbox_.erase(b);
      }
      return;
    }
    case proto::Type::Error: {
      json j = json::parse(f.payload, nullptr, false);
      const std::string code = j.is_object() ? str_field(j, "code") : std::string{};
      const std::string msg = j.is_object() ? str_field(j, "message") : std::string{};
      log::warn("net: server error ", code, ": ", msg);
      if (code == "rejected" || code == "removed") {
        log::error("net: agent ", id_.agent_id, " was ", code, " by the server; re-enroll with --force if this is wrong");
        disconnect(code, kRefusedRetryMs);
      } else {
        disconnect("server error " + code, backoff_ms(attempt_++, jitter()));
      }
      return;
    }
    default:
      break;
  }
  /* Bundle acks belong to collect, which uploads (D318). */
  if (to_collect_ok(f.channel, f.type)) {
    if (collect_ && !collect_->send(f.channel, f.type, f.payload)) log::warn("net: collect channel full, dropped an ack");
    return;
  }
  /* Frames the broker owns. Commands and new channels only on an active
     session, as before the split. */
  if (!forward_to_broker_ok(f.channel, f.type)) {
    log::debug("net: ignoring frame type ", static_cast<int>(f.type), " on channel ", f.channel);
    return;
  }
  if ((type == proto::Type::Command || type == proto::Type::ChanOpen) && phase_ != Phase::Active) return;
  if (!broker_->send(f.channel, f.type, f.payload)) log::warn("net: broker channel full, dropped a server frame");
}

void NetProcess::handle_broker(const proto::Frame& f) {
  if (f.type < 0x80) {
    if (!forward_to_server_ok(f.channel, f.type)) {
      log::warn("net: broker sent frame type ", static_cast<int>(f.type), " that is not forwarded");
      return;
    }
    if (phase_ == Phase::Active && conn_) conn_->queue(proto::encode(f.channel, static_cast<proto::Type>(f.type), f.payload));
    return;
  }
  switch (static_cast<Msg>(f.type)) {
    case Msg::HelloInfo: {
      json j = json::parse(f.payload, nullptr, false);
      if (j.is_object()) hello_info_ = std::move(j);
      return;
    }
    case Msg::Batch:
      take_batch(f.payload, false);
      return;
    case Msg::Peer: {
      const int fd = broker_->take_fd();
      if (fd < 0) {
        log::warn("net: PEER without a channel");
        return;
      }
      (void)::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
      (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
      collect_ = std::make_unique<Channel>(fd);
      log::info("net: collect connected");
      if (!last_server_.empty()) to_collect(Msg::Server, last_server_);
      if (last_hint_ >= 0) to_collect(Msg::Hint, json{{"load", last_hint_}}.dump());
      report_link(true);
      return;
    }
    case Msg::BrokerInv: {
      json j = json::parse(f.payload, nullptr, false);
      if (j.is_object()) broker_inv_ = std::move(j);
      return;
    }
    case Msg::Stop:
      stopping_ = true;
      return;
    default:
      log::warn("net: unknown broker message ", static_cast<int>(f.type));
      return;
  }
}

void NetProcess::take_batch(const std::string& payload, bool from_collect) {
  bool events = false;
  int top = -1;
  std::uint64_t count = 0;
  std::string arr;
  if (!parse_batch(payload, events, top, count, arr)) {
    log::warn("net: malformed batch from ", from_collect ? "collect" : "the broker");
    return;
  }
  if (phase_ == Phase::Pending) return;
  if (from_collect && events) {
    /* D269, D318: the broker's own events never come from collect. */
    json a = json::parse(arr, nullptr, false);
    if (!a.is_array()) {
      log::warn("net: malformed events from collect");
      return;
    }
    json keep = json::array();
    top = -1;
    std::size_t dropped = 0;
    for (auto& e : a) {
      const std::string type = e.is_object() && e.contains("type") && e.at("type").is_string() ? e.at("type").get<std::string>() : "";
      if (type.rfind("agent.privsep.", 0) == 0 || type.rfind("agent.command", 0) == 0 ||
          type.rfind("ssh.emergency.", 0) == 0 || type == "agent.stop" || type.rfind("agent.heartbeat", 0) == 0) {
        ++dropped;
        continue;
      }
      if (e.is_object() && e.contains("severity") && e.at("severity").is_number_integer())
        top = std::max(top, std::clamp(e.at("severity").get<int>(), 0, 15));
      keep.push_back(std::move(e));
    }
    if (dropped) log::warn("net: dropped ", dropped, " event(s) from collect that only the broker sends");
    if (keep.empty()) return;
    count = keep.size();
    arr = keep.dump(-1, ' ', false, json::error_handler_t::replace);
  }
  Batch b;
  b.seq = next_seq_++;
  b.count = count;
  b.top = events ? top : -1;
  if (events && b.top >= 6) b.events = arr;
  std::string msg = "{\"seq\":" + std::to_string(b.seq) + (events ? ",\"events\":" : ",\"samples\":") + arr + "}";
  if (msg.size() > proto::kMaxPayload) {
    log::warn("net: dropping an oversized batch");
    return;
  }
  b.frame = proto::encode(proto::kChanTelemetry, events ? proto::Type::Events : proto::Type::Metrics, msg);
  push_batch(std::move(b));
}

void NetProcess::handle_collect(const proto::Frame& f) {
  if (f.type >= 0x80) {
    if (static_cast<Msg>(f.type) == Msg::Batch) take_batch(f.payload, true);
    return;
  }
  if (!from_collect_ok(f.channel, f.type)) {
    log::warn("net: collect sent frame type ", static_cast<int>(f.type), " that is not forwarded");
    return;
  }
  if (phase_ != Phase::Active || !conn_) return;
  if (static_cast<proto::Type>(f.type) == proto::Type::Inventory) {
    json inv = json::parse(f.payload, nullptr, false);
    if (!inv.is_object() || !inv.contains("host") || !inv.at("host").is_object()) {
      log::warn("net: malformed inventory from collect");
      return;
    }
    auto& host = inv["host"];
    host.erase("privsep");
    host.erase("emergency_ssh");
    for (auto it = broker_inv_.begin(); it != broker_inv_.end(); ++it) host[it.key()] = it.value();
    const std::string payload = inv.dump(-1, ' ', false, json::error_handler_t::replace);
    if (payload.size() > proto::kMaxPayload) {
      log::warn("net: dropping an oversized inventory");
      return;
    }
    queue_server(proto::kChanTelemetry, proto::Type::Inventory, payload);
    return;
  }
  queue_server(f.channel, static_cast<proto::Type>(f.type), f.payload);
}

int NetProcess::run(const std::atomic<bool>& stop) {
  if (cfg_.transport == "wss" ||
      (cfg_.transport == "auto" && !enroll::transport_usable(id_, enroll::Transport::Tls))) {
    transport_ = enroll::Transport::Wss;
  }
  next_connect_ = mono_ms();
  report_link(true);

  while (!stop.load() && !stopping_) {
    std::int64_t now = mono_ms();
    load::note_outbox(outbox_.size());
    if (spool_) {
      load::count_shed("spool_dropped_warning", spool_->take_dropped());
      load_spool();
    }

    if (!conn_ && now >= next_connect_) {
      if (!connect_once()) {
        next_connect_ = mono_ms() + backoff_ms(attempt_++, jitter());
        report_link(true);
      }
    }
    if (conn_) {
      if (phase_ == Phase::AwaitAck && now >= hello_deadline_) {
        disconnect("no HelloAck within 15 s", backoff_ms(attempt_++, jitter()));
      } else if (phase_ != Phase::AwaitAck && now - last_rx_ > 3 * heartbeat_ms_) {
        disconnect("server silent for 3 heartbeats", backoff_ms(attempt_++, jitter()));
      } else if (phase_ == Phase::Active &&
                 std::any_of(outbox_.begin(), outbox_.end(),
                             [&](const Batch& b) { return b.sent && now - b.sent_at > kAckTimeoutMs; })) {
        disconnect("no ack for 30 s", backoff_ms(attempt_++, jitter()));
      }
    }
    if (conn_ && (phase_ == Phase::Active || phase_ == Phase::Pending) && now >= next_heartbeat_) {
      queue_server(proto::kChanControl, proto::Type::Heartbeat, json{{"ts", wall_ms()}}.dump());
      next_heartbeat_ = now + heartbeat_ms_;
    }
    pump_outbox(now);
    if (conn_ && conn_->queued() > 0 && conn_->flush() == Link::Io::Error) {
      disconnect(conn_->error(), backoff_ms(attempt_++, jitter()));
    }
    report_link(false);
    if (broker_->want_write() && broker_->flush() != Channel::Io::Ok) {
      log::warn("net: broker channel closed");
      return 1;
    }
    if (collect_ && collect_->want_write() && collect_->flush() != Channel::Io::Ok) {
      log::info("net: collect went away");
      collect_.reset();
    }

    /* Phase 26b: no beat of its own below the heartbeat; frames wake it. */
    std::int64_t wait = 5000;
    if (!conn_) wait = std::clamp<std::int64_t>(next_connect_ - now, 0, 1000);
    if (conn_ && (phase_ == Phase::Active || phase_ == Phase::Pending)) {
      wait = std::clamp<std::int64_t>(next_heartbeat_ - now, 0, wait);
    }
    if (phase_ == Phase::AwaitAck) wait = std::clamp<std::int64_t>(hello_deadline_ - now, 0, wait);
    if (phase_ == Phase::Active && std::any_of(outbox_.begin(), outbox_.end(), [](const Batch& b) { return !b.sent; })) {
      wait = std::min<std::int64_t>(wait, 100);
    }
    if (conn_ && conn_->has_buffered()) wait = 0;

    pollfd pfds[3];
    nfds_t n = 0;
    pfds[n++] = {broker_->fd(), static_cast<short>(POLLIN | (broker_->want_write() ? POLLOUT : 0)), 0};
    if (conn_) {
      pfds[n] = {conn_->fd(), POLLIN, 0};
      if (conn_->want_pollout()) pfds[n].events |= POLLOUT;
      ++n;
    }
    const nfds_t collect_at = n;
    if (collect_) {
      pfds[n++] = {collect_->fd(), static_cast<short>(POLLIN | (collect_->want_write() ? POLLOUT : 0)), 0};
    }
    const int r = ::poll(pfds, n, static_cast<int>(wait));
    if (r < 0) {
      if (errno == EINTR) continue;
      log::warn("net: poll failed");
      return 1;
    }
    /* The broker side first: its frames may be for the link. */
    if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
      const auto io = broker_->read_some();
      proto::Frame f;
      for (;;) {
        const auto st = broker_->next(f);
        if (st == proto::FrameReader::Status::NeedMore) break;
        if (st == proto::FrameReader::Status::Error) {
          log::error("net: bad frame from the broker");
          return 1;
        }
        handle_broker(f);
      }
      if (io != Channel::Io::Ok) {
        log::info("net: the broker went away");
        stopping_ = true;
        break;
      }
    }
    if (collect_ && collect_at < n && (pfds[collect_at].revents & (POLLIN | POLLHUP | POLLERR))) {
      const auto io = collect_->read_some();
      proto::Frame f;
      bool bad = false;
      for (;;) {
        const auto st = collect_->next(f);
        if (st == proto::FrameReader::Status::NeedMore) break;
        if (st == proto::FrameReader::Status::Error) {
          log::warn("net: bad frame from collect; dropping its channel");
          bad = true;
          break;
        }
        handle_collect(f);
      }
      if (bad || io != Channel::Io::Ok) {
        if (!bad) log::info("net: collect went away");
        collect_.reset();
      }
    }
    if (!conn_ || collect_at < 2) continue;
    if (pfds[1].revents & (POLLERR | POLLNVAL)) {
      disconnect("socket error", backoff_ms(attempt_++, jitter()));
      continue;
    }
    if (pfds[1].revents == 0 && !conn_->has_buffered()) continue;
    const auto io = conn_->read_into(reader_);
    if (io == Link::Io::Closed || io == Link::Io::Error) {
      const std::string e = conn_->error().empty() ? "connection closed by server" : conn_->error();
      disconnect(e, backoff_ms(attempt_++, jitter()));
      continue;
    }
    now = mono_ms();
    proto::Frame f;
    for (;;) {
      const auto st = reader_.next(f);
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

  /* A clean stop: what the broker queued last (agent.stop) goes out now,
     then unacked warnings wait in the spool (D159, D219). */
  if (conn_ && phase_ == Phase::Active) {
    std::size_t n = 0;
    for (auto& b : outbox_) {
      if (b.sent || n >= 64) continue;
      conn_->queue(b.frame);
      b.sent = true;
      ++n;
    }
    const auto end = mono_ms() + 2000;
    while (conn_->queued() > 0 && mono_ms() < end) {
      if (conn_->flush() == Link::Io::Error) break;
      if (conn_->queued() == 0) break;
      pollfd p{conn_->fd(), POLLOUT, 0};
      (void)::poll(&p, 1, 100);
    }
  }
  spool_unacked();
  if (conn_) {
    conn_->shutdown();
    conn_.reset();
  }
  log::info("net: stopped");
  return 0;
}

int net_main(const std::string& dir, const std::atomic<bool>& stop) {
  struct stat st{};
  if (::fstat(kChildFd, &st) != 0 || !S_ISSOCK(st.st_mode)) {
    log::error("net: fd 3 is not the broker channel; this command is started by the agent itself");
    return 2;
  }
  (void)::fcntl(kChildFd, F_SETFD, FD_CLOEXEC);
  (void)::fcntl(kChildFd, F_SETFL, ::fcntl(kChildFd, F_GETFL) | O_NONBLOCK);
  auto ch = std::make_unique<Channel>(kChildFd);
  LockFacts facts;
  std::string err;
  if (!lock_down(Profile::Net, dir, facts, err)) {
    log::error("net: sandbox: ", err);
    (void)ch->send(Msg::Link, json{{"phase", "error"}, {"error", "sandbox: " + err}}.dump());
    (void)ch->flush_blocking(1000);
    return 3;
  }
  proto::Frame f;
  if (!ch->recv_blocking(f, 10000) || f.type != static_cast<std::uint8_t>(Msg::Config)) {
    log::error("net: no config from the broker");
    return 3;
  }
  json j = json::parse(f.payload, nullptr, false);
  if (!j.is_object()) {
    log::error("net: malformed config from the broker");
    return 3;
  }
  Config cfg;
  cfg.state_dir = dir;
  cfg.server = str_field(j, "server");
  cfg.ws_url = str_field(j, "ws_url");
  cfg.transport = str_field(j, "transport");
  cfg.ws_ca_file = str_field(j, "ws_ca_file");
  cfg.log_level = str_field(j, "log_level");
  cfg.mode = str_field(j, "mode");
  if (cfg.transport.empty()) cfg.transport = "tls";
  log::set_level(cfg.log_level);
  log::info("net: sandbox ready (uid ", ::getuid(), ", seccomp on, Landlock ",
            facts.landlock ? "ABI " + std::to_string(facts.landlock_abi) : std::string("off"), ")");
  auto id = enroll::load_identity(cfg, err);
  if (!id) {
    log::error("net: ", err);
    (void)ch->send(Msg::Link, json{{"phase", "error"}, {"error", err}}.dump());
    (void)ch->flush_blocking(1000);
    return 3;
  }
  /* The broker sends HELLO_INFO right after CONFIG; the first Hello
     carries it (the emergency SSH host key above all). */
  json hello = json::object();
  if (ch->recv_blocking(f, 3000) && f.type == static_cast<std::uint8_t>(Msg::HelloInfo)) {
    hello = json::parse(f.payload, nullptr, false);
    if (!hello.is_object()) hello = json::object();
  }
  NetProcess net(std::move(cfg), std::move(*id), std::move(ch));
  net.set_hello_info(std::move(hello));
  return net.run(stop);
}

}
