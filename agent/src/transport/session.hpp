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
#include <mutex>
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
#include "privsep/collecthost.hpp"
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

/* The broker loop's clock (Phase 26 criterion 3). All times are
   monotonic ms; a restart time of INT64_MAX means that child is running. */
inline constexpr std::int64_t kLoopMaxMs = 2000;   /* the beat, kDrainMs */
inline constexpr std::int64_t kLoopReapMs = 100;   /* net lost its channel, not yet reaped */
inline constexpr std::int64_t kLoopRestartMinMs = 50;
struct LoopClock {
  std::int64_t now = 0;
  std::int64_t next_drain = 0;
  std::int64_t next_status = 0;
  bool net_up = true;      /* the channel to net is open */
  bool net_alive = false;  /* no channel, but the net process is not reaped yet */
  std::int64_t net_next_start = 0;
  std::int64_t collect_due = INT64_MAX;
  std::int64_t bpf_due = INT64_MAX;
};
/* How long the loop may sleep: until the first thing it must do, at most
   kLoopMaxMs; a child's restart at least kLoopRestartMinMs away; while net
   is lost but not reaped, kLoopReapMs (docs/research/phase26-proofs.md,
   P2). */
std::int64_t loop_wait(const LoopClock& c);

class Session {
 public:
  /* conf_text: the text of agent.conf, which the collect process parses
     itself (PLAN 14.23.3 D317). */
  Session(Config cfg, enroll::Identity id, std::string conf_text = {});
  ~Session();

  /* Runs until stop becomes true. Returns a process exit code. */
  int run(const std::atomic<bool>& stop);

 private:
  void send(std::uint16_t channel, proto::Type type, const std::string& payload);
  void send_private(privsep::Msg m, const std::string& payload);
  void enqueue_events(const std::vector<collectors::Event>& events);
  /* PLAN 14.23.3: the bpf and collect processes; the collectors run in
     collect. */
  void start_children();
  void drain_broker(std::int64_t now);
  void service_collect(std::int64_t now);
  void service_peers();
  void send_broker_inv();
  void update_pids();
  void finish_command(const std::string& id, const nlohmann::json& result);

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
  /* Wakes the loop from another thread (Phase 26b). */
  void wake();
  nlohmann::json privsep_info() const;
  nlohmann::json privsep_info_now() const;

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
  std::string conf_text_;
  /* The broker's own events: host actions, privsep, emergency SSH. */
  collectors::Sink sink_;
  /* PLAN 14.23.2: the bpf process. */
  std::unique_ptr<privsep::BpfHost> bpf_;
  /* PLAN 14.23.3: the collect process, which runs every collector and
     sends its events, inventory and bundles to net itself (D318). */
  std::unique_ptr<privsep::CollectHost> collect_;
  /* Setters handed to collect: id -> (signed, deadline). */
  std::map<std::string, std::pair<bool, std::int64_t>> pending_cmds_;
  /* Collect's net channels waiting for the broker's loop (D313). */
  std::mutex peer_mu_;
  std::vector<int> peer_q_;
  std::atomic<bool> net_alive_{false};
  std::string broker_inv_sent_;
  std::vector<int> pids_sent_;
  /* Phase 21: host actions, on their own thread. */
  std::unique_ptr<actions::Runner> actions_;
  std::int64_t next_drain_ = 0;
  Intervals iv_;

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
  std::int64_t net_lost_at_ = 0; /* when the channel to net closed, 0 when not */
  std::int64_t next_status_ = 0;
  int net_failures_ = 0;
  std::uint64_t net_restarts_ = 0;
  std::string net_error_;
  std::string server_version_;
  std::string status_written_;
  std::string link_written_; /* the link state the status file last showed */
  std::string status_core_;  /* the status file without its counters */
  int wake_fd_ = -1;          /* eventfd: collect's thread wakes the loop */
  std::pair<pid_t, pid_t> child_pids_{-1, -1}; /* collect and bpf, as the status file last saw them */
  std::int64_t status_at_ = 0;
  mutable nlohmann::json info_cache_;
  mutable std::int64_t info_at_ = 0;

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
