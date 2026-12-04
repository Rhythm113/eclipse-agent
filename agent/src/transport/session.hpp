/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Agent session runtime (docs/PROTOCOL.md sections 4.2 to 4.8): connect
 * with the enrolled identity, Hello, heartbeats, inventory, and a bounded
 * outbox of telemetry batches that survives reconnects until acked.
 *
 * Single threaded. Collection keeps running while disconnected so a short
 * outage loses no samples; the outbox drops the oldest batch when full.
 *
 * Emergency SSH (Phase 6): each CHAN_OPEN of kind "ssh" gets a socketpair
 * whose far end is served by an ssh::ShellServer thread; this loop copies
 * bytes between the near end and CHAN_DATA frames.
 */

#pragma once

#include <poll.h>

#include <atomic>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "actions/actions.hpp"
#include "collectors/cmdmon.hpp"
#include "collectors/syslog.hpp"
#include "collectors/collector.hpp"
#include "collectors/db.hpp"
#include "collectors/system.hpp"
#include "core/state.hpp"
#include "core/config.hpp"
#include "core/load.hpp"
#include "edr/dns.hpp"
#include "edr/edr.hpp"
#include "memf/control.hpp"
#include "enroll/enroll.hpp"
#include "ssh/master.hpp"
#include "ssh/shell.hpp"
#include "transport/frame.hpp"
#include "transport/link.hpp"
#include "transport/spool.hpp"
#include "transport/upload.hpp"

namespace eclipse {

/* Reconnect delay: min(60 s, 1 s << attempt) plus 0 to 25 percent jitter,
   jitter01 in [0, 1). */
std::int64_t backoff_ms(int attempt, double jitter01);

struct Intervals {
  std::int64_t heartbeat_ms = 30000;
  std::int64_t metrics_ms = 10000;
  std::int64_t inventory_ms = 3600000;
};

/* Applies server supplied seconds within sane bounds. */
Intervals clamp_intervals(int heartbeat_sec, int metrics_sec, int inventory_sec);

class Session {
 public:
  static constexpr std::size_t kMaxOutbox = 1000;
  static constexpr std::size_t kMaxInFlight = 32;
  /* A batch sent and not acked for this long ends the connection (D159). */
  static constexpr std::int64_t kAckTimeoutMs = 30000;

  Session(Config cfg, enroll::Identity id);
  ~Session();

  /* Runs until stop becomes true. Returns a process exit code. */
  int run(const std::atomic<bool>& stop);

 private:
  enum class Phase { Disconnected, AwaitAck, Pending, Active };

  struct Batch {
    std::uint64_t seq = 0;
    std::string frame;
    bool sent = false;
    /* D159: the highest event severity, -1 for metrics; frames of 6 and
       above go first and are dropped last. */
    int top = -1;
    std::int64_t sent_at = 0;
    std::uint64_t count = 0; /* events or samples */
    std::string events;      /* the events array, kept for the spool (top >= 6) */
    std::string spool_name;  /* loaded from the spool: its file, removed on the ack */
  };

  bool connect_once(std::int64_t now);
  void disconnect(const std::string& why, std::int64_t retry_in_ms);
  void handle_frame(const proto::Frame& f, std::int64_t now);
  void send(std::uint16_t channel, proto::Type type, const std::string& payload);
  void send_inventory();
  void enqueue_metrics(const std::vector<collectors::Sample>& samples);
  void enqueue_events(const std::vector<collectors::Event>& events);
  void push_batch(Batch b);
  /* D159: the disk spool of batches of severity 6 and above. */
  bool spool_batch(const Batch& b);
  void load_spool();
  void spool_unacked();
  /* Outbox batches loaded from the spool go back to it untaken. */
  void release_spooled();
  void start_collectors();
  void drain_collectors(std::int64_t now);
  void pump_outbox(std::int64_t now);
  bool take_token(std::int64_t now);

  /* Emergency SSH. */
  struct Chan {
    int fd = -1;
    std::string wbuf;
    std::size_t woff = 0;
    std::unique_ptr<ssh::ShellServer> srv;
  };
  void start_emergency_ssh();
  /* After a failed attempt with transport "auto": the other transport. */
  void switch_transport();
  void take_server_key(const std::string& payload);
  nlohmann::json emergency_info() const;
  void open_channel(const nlohmann::json& req);
  void close_channel(std::uint16_t id, const std::string& reason, bool notify);
  void close_all_channels(const std::string& reason);
  void channel_input(std::uint16_t id, const std::string& data);
  bool flush_channel(Chan& ch);
  void service_channels(const std::vector<pollfd>& pfds, const std::vector<std::uint16_t>& ids);
  void reap_dying();
  void handle_command(const nlohmann::json& cmd);
  nlohmann::json master_set(const nlohmann::json& args, std::string& error);

  Config cfg_;
  enroll::Identity id_;
  collectors::SystemCollector collector_;
  collectors::Sink sink_;
  std::unique_ptr<StateStore> state_;
  std::unique_ptr<collectors::Hub> hub_;
  /* Phase 14: EDR learning switch and profile, set by edr.set; shared with
     the EDR collector. Created before the collectors start. */
  std::shared_ptr<edr::Control> edr_;
  /* Phase 16: the dns.set switch, shared with the EDR collector. */
  std::shared_ptr<edr::DnsControl> dns_;
  std::shared_ptr<collectors::cmdmon::CommandControl> cmd_control_;
  std::shared_ptr<collectors::SyslogControl> syslog_;
  /* Phase 20: the Database page's choice (db.set, db.discover). */
  std::shared_ptr<collectors::db::DbControl> db_control_;
  /* PLAN 14.7: memf.set (D214). */
  std::shared_ptr<memf::Control> memf_control_;
  /* Phase 21: host actions, on their own thread. */
  std::unique_ptr<actions::Runner> actions_;
  /* PLAN 14.13: the load guard and the outbox spool. */
  std::unique_ptr<load::Guard> guard_;
  std::unique_ptr<Spool> spool_;
  /* PLAN 14.7: forensic bundle upload (D213). */
  std::unique_ptr<transport::BundleUploader> uploader_;
  void pump_bundles(std::int64_t now);
  bool inventory_dirty_ = false;
  std::int64_t last_inventory_ = 0;
  std::string pkg_digest_sent_; /* package list digest sent on this connection */
  std::int64_t next_drain_ = 0;
  /* Port 8443 (TlsConn) or the WebSocket (WssConn), see transport_. */
  std::unique_ptr<Link> conn_;
  proto::FrameReader reader_;
  Phase phase_ = Phase::Disconnected;
  Intervals iv_;

  std::deque<Batch> outbox_;
  std::uint64_t next_seq_ = 1;
  std::size_t dropped_ = 0;

  int attempt_ = 0;
  /* The transport of the next attempt. With "auto" it stays on the one
     that last worked and moves to the other after a failed attempt. */
  enroll::Transport transport_ = enroll::Transport::Tls;
  std::int64_t next_connect_ = 0;
  std::int64_t next_sample_ = 0;
  std::int64_t next_heartbeat_ = 0;
  std::int64_t next_inventory_ = 0;
  std::int64_t last_rx_ = 0;
  std::int64_t hello_deadline_ = 0;

  double tokens_ = 0;
  std::int64_t tokens_at_ = 0;

  /* Declared last so channels, which refer to shell_ctx_, go first. */
  std::unique_ptr<ssh::MasterStore> master_;
  std::unique_ptr<ssh::Lockout> lockout_;
  std::string host_key_;
  std::int64_t master_mtime_ = 0;
  ssh::ShellContext shell_ctx_;
  std::map<std::uint16_t, Chan> chans_;
  std::vector<std::unique_ptr<ssh::ShellServer>> dying_;
};

}
