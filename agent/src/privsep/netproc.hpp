/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The net process (PLAN 14.23 D261, D279): runs as eclipse-net with no
 * capability and holds the link to the server: TLS or WSS, Hello and
 * heartbeats, the outbox of telemetry batches with its disk spool, and
 * reconnects. It reads its config and the events to send from the broker
 * channel (fd 3), and hands the broker only the server frames the broker
 * owns (commands, SSH channels, bundle acks) plus link facts.
 *
 * Net acts on nothing on the host. A command it forwards runs only when
 * the server signed it (envelope.hpp).
 */

#pragma once

#include <atomic>
#include <cstdint>
#include <deque>
#include <memory>
#include <string>

#include <nlohmann/json.hpp>

#include "core/config.hpp"
#include "enroll/enroll.hpp"
#include "privsep/channel.hpp"
#include "transport/frame.hpp"
#include "transport/link.hpp"
#include "transport/spool.hpp"

namespace eclipse::privsep {

/* The net child's main ("eclipse-agent child net DIR"): locks itself down,
   reads CONFIG from fd 3, then runs until STOP, a closed channel or stop.
   dir is its folder (D281). Returns a process exit code. */
int net_main(const std::string& dir, const std::atomic<bool>& stop);

/* Builds the CONFIG payload the broker sends; net_dir is net's folder. */
std::string net_config(const Config& cfg, const std::string& net_dir, const std::string& ws_ca_copy);

/* The batch payload of Msg::Batch: "e|m TOP COUNT\n" + array. */
std::string batch_payload(bool events, int top, std::uint64_t count, const std::string& array_json);
bool parse_batch(const std::string& payload, bool& events, int& top, std::uint64_t& count, std::string& array_json);

class NetProcess {
 public:
  static constexpr std::size_t kMaxOutbox = 1000;
  static constexpr std::size_t kMaxInFlight = 32;
  static constexpr std::int64_t kAckTimeoutMs = 30000;

  NetProcess(Config cfg, enroll::Identity id, std::unique_ptr<Channel> broker);
  int run(const std::atomic<bool>& stop);
  void set_hello_info(nlohmann::json j) { hello_info_ = std::move(j); }

 private:
  enum class Phase { Disconnected, AwaitAck, Pending, Active };

  struct Batch {
    std::uint64_t seq = 0;
    std::string frame;
    bool sent = false;
    int top = -1;
    std::int64_t sent_at = 0;
    std::uint64_t count = 0;
    std::string events;
    std::string spool_name;
  };

  bool connect_once();
  void disconnect(const std::string& why, std::int64_t retry_in_ms);
  void handle_frame(const proto::Frame& f, std::int64_t now);
  void handle_broker(const proto::Frame& f);
  /* PLAN 14.23.3 (D318): collect's frames: batches, the inventory, bundles. */
  void handle_collect(const proto::Frame& f);
  void take_batch(const std::string& payload, bool from_collect);
  void to_collect(Msg m, const std::string& payload);
  void queue_server(std::uint16_t channel, proto::Type type, const std::string& payload);
  void push_batch(Batch b);
  bool spool_batch(const Batch& b);
  void load_spool();
  void spool_unacked();
  void release_spooled();
  void pump_outbox(std::int64_t now);
  bool take_token(std::int64_t now);
  void switch_transport();
  void take_server_key(const std::string& payload);
  void report_link(bool force);
  const char* phase_name() const;

  Config cfg_;
  enroll::Identity id_;
  std::unique_ptr<Channel> broker_;
  std::unique_ptr<Channel> collect_; /* D313: from the broker's PEER */
  nlohmann::json broker_inv_ = nlohmann::json::object();
  std::string last_server_; /* the last Server facts, for a new collect */
  int last_hint_ = -1;      /* the last load hint passed on (Phase 26b) */
  std::unique_ptr<Link> conn_;
  proto::FrameReader reader_;
  Phase phase_ = Phase::Disconnected;
  std::int64_t heartbeat_ms_ = 30000;
  std::deque<Batch> outbox_;
  std::unique_ptr<Spool> spool_;
  std::uint64_t next_seq_ = 1;
  std::size_t dropped_ = 0;
  int attempt_ = 0;
  enroll::Transport transport_ = enroll::Transport::Tls;
  std::int64_t next_connect_ = 0;
  std::int64_t next_heartbeat_ = 0;
  std::int64_t last_rx_ = 0;
  std::int64_t hello_deadline_ = 0;
  double tokens_ = 0;
  std::int64_t tokens_at_ = 0;
  nlohmann::json hello_info_ = nlohmann::json::object();
  std::uint64_t gen_ = 0; /* connections that reached HelloAck */
  std::int64_t next_report_ = 0;
  std::string last_report_;
  std::string last_state_; /* phase, generation and transport last reported */
  bool stopping_ = false;
};

}
