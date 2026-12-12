/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The agent session, run by the root broker (PLAN 14.23 D260, D279).
 *
 * Since stage 1 of the privilege separation the link to the server lives
 * in the net process (privsep/netproc.hpp), which runs as eclipse-net with
 * no capability. The session starts it, restarts it when it dies, hands it
 * telemetry batches, inventory, command results, bundle chunks and SSH
 * channel bytes over the broker channel, and takes back the server frames
 * it owns. A command runs only when the server signed it (D265, D282).
 *
 * Single threaded. Collection keeps running while net or the link is down,
 * within the Sink's limits.
 *
 * Emergency SSH (Phase 6): each CHAN_OPEN of kind "ssh" gets a socketpair
 * whose far end is served by an ssh::ShellServer thread; this loop copies
 * bytes between the near end and CHAN_DATA frames.
 */

#pragma once

#include <poll.h>
#include <sys/types.h>

#include <atomic>
#include <cstdint>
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
#include "privsep/bpfhost.hpp"
#include "privsep/channel.hpp"
#include "privsep/envelope.hpp"
#include "privsep/sandbox.hpp"
#include "ssh/master.hpp"
#include "ssh/shell.hpp"
#include "transport/frame.hpp"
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
  Session(Config cfg, enroll::Identity id);
  ~Session();

  /* Runs until stop becomes true. Returns a process exit code. */
  int run(const std::atomic<bool>& stop);

 private:
  void send(std::uint16_t channel, proto::Type type, const std::string& payload);
  void send_private(privsep::Msg m, const std::string& payload);
  void send_inventory();
  void enqueue_metrics(const std::vector<collectors::Sample>& samples);
  void enqueue_events(const std::vector<collectors::Event>& events);
  void start_collectors();
  void drain_collectors(std::int64_t now);

  /* The net process. */
  bool link_active() const { return net_ != nullptr && net_phase_ == "active"; }
  std::size_t link_backlog() const;
  void prepare_net_dir();
  void start_net(std::int64_t now);
  void check_net(std::int64_t now);
  void net_gone(const std::string& why, std::int64_t now);
  void stop_net();
  void handle_net_frame(const proto::Frame& f, std::int64_t now);
  void on_link(const nlohmann::json& j);
  void on_server(const nlohmann::json& j, std::int64_t now);
  void link_lost();
  void send_hello_info();
  void write_status();
  nlohmann::json privsep_info() const;

  /* Signed commands. */
  void reject_command(const std::string& id, const std::string& name, privsep::Verdict v);
  void note_action_results(const std::string& result_json);

  /* Emergency SSH. */
  struct Chan {
    int fd = -1;
    std::string wbuf;
    std::size_t woff = 0;
    std::unique_ptr<ssh::ShellServer> srv;
  };
  void start_emergency_ssh();
  nlohmann::json emergency_info() const;
  void open_channel(const nlohmann::json& req);
  void close_channel(std::uint16_t id, const std::string& reason, bool notify);
  void close_all_channels(const std::string& reason);
  void channel_input(std::uint16_t id, const std::string& data);
  bool flush_channel(Chan& ch);
  void service_channels(const std::vector<pollfd>& pfds, std::size_t first, const std::vector<std::uint16_t>& ids);
  void reap_dying();
  void handle_command(const nlohmann::json& cmd);
  nlohmann::json master_set(const nlohmann::json& args, std::string& error);

  Config cfg_;
  enroll::Identity id_;
  collectors::SystemCollector collector_;
  collectors::Sink sink_;
  /* PLAN 14.23.2: the bpf process. Declared before the hub so it outlives
     the remote probes the collectors hold. */
  std::unique_ptr<privsep::BpfHost> bpf_;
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
  /* PLAN 14.13: the load guard. */
  std::unique_ptr<load::Guard> guard_;
  /* PLAN 14.7: forensic bundle upload (D213); stays with the broker so net
     never reads process memory at rest (D279). */
  std::unique_ptr<transport::BundleUploader> uploader_;
  void pump_bundles(std::int64_t now);
  bool inventory_dirty_ = false;
  std::int64_t last_inventory_ = 0;
  std::string pkg_digest_sent_; /* package list digest sent on this connection */
  std::int64_t next_drain_ = 0;
  Intervals iv_;
  std::int64_t next_sample_ = 0;
  std::int64_t next_inventory_ = 0;

  /* The net process and what it last reported (D280). */
  std::unique_ptr<privsep::Channel> net_;
  pid_t net_pid_ = -1;
  std::string net_dir_;
  std::string ws_ca_copy_;
  privsep::Account net_account_;
  bool net_change_user_ = true;
  std::string net_phase_ = "down";
  std::string net_transport_;
  std::uint64_t net_gen_ = 0;
  std::size_t net_queued_ = 0;
  std::int64_t net_started_ = 0;
  std::int64_t net_next_start_ = 0;
  std::int64_t next_status_ = 0;
  int net_failures_ = 0;
  std::uint64_t net_restarts_ = 0;
  std::string net_error_;
  std::string server_version_;
  std::string status_written_;

  /* D282, D283: the pinned command key and the ids already run. */
  privsep::KeyStore keys_;
  privsep::Ledger ledger_;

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
