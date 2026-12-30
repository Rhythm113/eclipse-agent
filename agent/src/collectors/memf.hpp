/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Memory forensics collector (Phase 23, PLAN 14). Runs on its own hub
 * lane (Lane::Memf) and ties the parts in src/memf together:
 *
 *   tiers A and B  the eBPF sensor (memf/probe.hpp) sends a record for
 *                  every signal; a process the kernel stopped is
 *                  collected and resumed within freeze_max_ms
 *   tier C         where no eBPF tier loads: audit rules (key
 *                  "eclipse_memf") for execve and connect by the web
 *                  users and dup2/dup3 onto fds 0 to 2, read from the
 *                  audit multicast group, and the /proc scanner
 *
 * For every hit the agent finishes what the kernel could not (origins
 * without bpf_find_vma, the S5 and S8 decisions), judges it with the
 * kernel's rule, freezes it itself when the kernel did not and the
 * verdict acts, collects an evidence bundle, resumes the process and
 * reports rce.intercepted, rce.storm or rce.suspect with what enforce
 * would have done. Tamper records become agent.tamper. Every process
 * the agent stops is in the ledger first, so a crash never leaves one
 * stopped: the next start resumes it (memf.recovery).
 *
 * In enforce (23b) an acting hit also ends the attacker's connections,
 * kills the process and the children it started (only the children for
 * a protected or multi-threaded one) and blocks the addresses it reached
 * (memf/enforce.hpp). Under heavy load the evidence gets thinner by level
 * (PLAN 14.13) and, with under_load "shadow", enforce behaves as shadow.
 * The egress allowlist of each web service's cgroup is kept in the
 * kernel's maps. The inventory section "memforensics" has the tier, the
 * hooks, egress, the blocks and the counters.
 */

#pragma once

#include <array>
#include <cstdint>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/audit.hpp"
#include "collectors/collector.hpp"
#include "core/config.hpp"
#include "memf/collect.hpp"
#include "memf/control.hpp"
#include "memf/engine.hpp"
#include "memf/enforce.hpp"
#include "memf/learned.hpp"
#include "memf/probe.hpp"
#include "memf/scanner.hpp"

namespace eclipse::collectors {

namespace memf_limits {
constexpr std::int64_t kTickMs = 1000;
constexpr std::int64_t kProtectRefreshMs = 30000;
constexpr std::int64_t kAuditRetryMs = 60000;
constexpr std::int64_t kTamperDedupeMs = 60000;
constexpr std::int64_t kPriorMs = 30000;       /* agent-side prior signals (tier C) */
constexpr std::int64_t kAuditGroupMs = 2000;   /* records of one event without EOE */
constexpr std::size_t kMaxPrior = 16384;
constexpr std::size_t kMaxDedupe = 4096;
constexpr std::size_t kMaxAuditPending = 256;
constexpr std::size_t kMaxProtected = 1024;
constexpr int kBundlesPerMinute = 20;           /* bundles for hits that do not act */
constexpr std::int64_t kEgressRefreshMs = 30000;
constexpr std::int64_t kResolveMs = 300000;     /* hostnames in egress_allow */
constexpr std::int64_t kLinksMs = 60000;        /* D177 self-check */
constexpr std::int64_t kJitRefreshMs = 60000;   /* D171 re-stat */
constexpr std::int64_t kBlindMs = 60000;        /* memf.blind at most once a minute */
constexpr int kRateTokens = 3;                  /* D175: full collections per program and signals */
constexpr std::int64_t kRateWindowMs = 300000;
constexpr std::int64_t kLearnedSaveMs = 300000; /* 27c.2: learned.json at most every 5 minutes */
constexpr std::int64_t kRateReportMs = 60000;
constexpr std::size_t kMaxBuckets = 4096;
constexpr std::size_t kMaxEgressServices = 64;
constexpr std::size_t kLoadDumpBytes = 16384;   /* load level 2 */
constexpr std::uint64_t kTierCSlackNs = 2000000000ull; /* tier C hits are seen late */
}

class MemfCollector : public Collector {
 public:
  MemfCollector(const MemforensicsOptions& opt, std::string state_dir, std::string proc_root = "/proc");
  ~MemfCollector() override;

  const char* name() const override { return "memforensics"; }
  std::int64_t interval_ms() const override { return memf_limits::kTickMs; }
  std::int64_t first_delay_ms() const override { return 1500; }
  void tick(std::int64_t wall_ms, Sink& sink) override;
  int fd() const override;
  void on_readable(std::int64_t wall_ms, Sink& sink) override;

  /* For the tests: use this probe (nullptr: tier C) and no audit. Call
     before the first tick. */
  void set_probe(std::unique_ptr<memf::Probe> p);
  /* For the tests: no audit rules and no scanner timer. */
  void set_no_audit() { no_audit_ = true; }
  /* For the tests: the nft program and the agent's own peers. */
  void set_enforcer_for_tests(std::string nft, std::vector<std::string> own_peers);
  /* The database redact_columns globs, zeroed on the stack too (D174). */
  void set_redact_names(std::vector<std::string> v) { redact_names_ = std::move(v); }
  /* D214: the server's mode and egress allowlist (memf.set). */
  void set_control(std::shared_ptr<memf::Control> c) { control_ = std::move(c); }

  /* One ring buffer record. */
  void handle_record(const void* data, std::size_t size, std::int64_t wall_ms, Sink& sink);
  /* One decoded hit; tier 'C' hits come from audit or the scanner. */
  void handle_hit(memf::Hit h, char tier, std::int64_t wall_ms, Sink& sink);
  void handle_tamper(const memf::Tamper& t, std::int64_t wall_ms, Sink& sink);
  /* One audit record (type, text after "type=... msg="). */
  void handle_audit(int type, std::string_view text, std::int64_t wall_ms, Sink& sink);
  /* One scanner finding. */
  void handle_finding(const memf::Finding& f, std::int64_t wall_ms, Sink& sink);

  struct Counts {
    std::uint64_t hits = 0, intercepted = 0, suspect = 0, storm = 0, storm_suppressed = 0, tamper = 0;
    std::uint64_t frozen = 0, agent_frozen = 0, deadline_hit = 0, bundles = 0, bundle_errors = 0;
    std::uint64_t gone = 0, scans = 0, recovered = 0, audit_events = 0;
    std::uint64_t enforced = 0, killed = 0, destroyed = 0, blocked = 0, enforce_errors = 0;
    std::uint64_t egress = 0, egress_denied = 0, payload = 0, payload_dropped = 0;
    std::uint64_t shed = 0, rate_limited = 0, watchdog = 0, detached = 0, blind = 0;
  };
  const Counts& counts() const { return counts_; }
  char tier() const;
  const std::set<std::uint32_t>& web_uids() const { return web_uids_; }
  /* The mode in force: enforce behaves as shadow while the load guard
     says so (D158). */
  /* D234: true while a configured enforce is withdrawn (it runs as shadow). */
  bool enforce_withdrawn() const;
  std::uint32_t effective_mode() const;

 private:
  struct AuditGroup {
    std::int64_t mono = 0;
    std::optional<memf::AuditSyscall> sys;
    std::optional<memf::AuditSockaddr> addr;
  };
  struct Prior {
    std::uint32_t bits = 0;
    std::int64_t mono = 0;
  };

  void start(std::int64_t wall_ms, Sink& sink);
  void recover(std::int64_t wall_ms, Sink& sink);
  /* Ledger entries for a process the agent froze, and for its parent. */
  void freeze_record(int pid, std::uint64_t start, std::int64_t wall_ms);
  /* Releases a frozen child's ledger entries; resumes its parent when no
     other entry needs it stopped. */
  void unledger_child(int pid, std::uint64_t start);
  void refresh_protected(std::int64_t wall_ms);
  void open_audit();
  void close_audit();
  void set_rules(bool want);
  void audit_event(const AuditGroup& g, std::int64_t wall_ms, Sink& sink);
  void flush_audit(std::int64_t mono);
  void scan(std::int64_t wall_ms, Sink& sink);
  void publish(Sink& sink, bool notify);
  void apply_mode();
  /* Takes the memf.set settings; true when the mode or allowlist changed. */
  bool apply_control(std::int64_t wall_ms);
  void housekeeping(std::int64_t wall_ms, Sink& sink);
  void refresh_jit(std::int64_t wall_ms);
  /* Phase 27a: the package managers, to the kernel (tiers A and B); and the
     "maint" field of an event, from the kernel's answer or, in tier C, from
     /proc. null outside maintenance. */
  void refresh_maint();
  nlohmann::json maint_of(std::uint32_t id, std::uint32_t root, std::uint32_t pid, std::uint32_t ppid, char tier) const;
  void refresh_socket_exempt(std::int64_t wall_ms);
  void refresh_egress(std::int64_t wall_ms);
  void net_hit(const memf::Hit& h, char tier, std::int64_t wall_ms, Sink& sink);
  void count_net(const memf::Hit& h);
  std::string service_of(const memf::Hit& h) const;
  /* 27c.2 (D394, D396 to D398): learned behaviour. */
  void load_learned();
  void save_learned(std::int64_t wall_ms, bool force);
  std::string web_service_of(std::uint32_t pid) const;
  bool rate_ok(const memf::Hit& h, std::int64_t wall_ms);

  std::uint32_t prior_bits(std::uint32_t pid, std::int64_t mono) const;
  void add_prior(std::uint32_t pid, std::uint32_t bits, std::int64_t mono);
  bool take_budget(std::int64_t wall_ms);
  bool is_protected(std::uint32_t pid) const;
  bool tcp_on_stdio(int pid, int fd) const;

  MemforensicsOptions opt_;
  std::string state_dir_;
  std::string proc_root_;
  std::uint32_t mode_ = 0; /* MF_MODE_* */
  std::uint32_t applied_mode_ = 0xffffffffu; /* what the kernel was last told */
  bool load_shadow_ = false;
  long hz_ = 100;
  int unpriv_bpf_ = -1; /* kernel.unprivileged_bpf_disabled */
  std::vector<std::string> redact_names_;
  std::int64_t last_wall_ = 0;

  bool started_ = false;
  bool armed_ = false; /* start ran with a mode other than off */
  std::shared_ptr<memf::Control> control_;
  std::uint64_t control_gen_ = 0;
  std::string base_mode_;
  /* Where mode_ came from: "agent.conf" or "server (memf-control.json)". */
  std::string mode_source_ = "agent.conf";
  std::vector<std::string> base_egress_;
  bool probe_set_ = false;
  bool no_audit_ = false;
  std::unique_ptr<memf::Probe> probe_;
  std::uint64_t bad_records_ = 0; /* records an error was thrown for */
  memf::ProbeInfo info_;
  std::string reason_;

  memf::Ledger ledger_;
  memf::BundleStore store_;
  memf::Enforcer enforcer_;
  bool unclean_stop_ = false;
  /* Wall ms of the last heartbeat file write (D248). */
  std::int64_t heartbeat_at_ = 0;

  std::set<std::uint32_t> web_uids_;
  std::vector<std::string> web_users_found_;
  std::set<std::uint32_t> protected_;
  std::int64_t protect_at_ = 0;
  /* What the protected-list walk learned of each process, kept while its
     start time and name stay the same (Phase 26b): the walk then reads
     only /proc/PID/stat, and the broker is asked for the exe link and
     the exe file of new processes only. */
  struct ProtectSeen {
    std::uint64_t start = 0;
    std::string comm;
    std::string exe; /* base name */
    bool kt_done = false;
    std::uint64_t kt_ino = 0;
    std::uint32_t kt_dev = 0;
  };
  std::map<std::uint32_t, ProtectSeen> protect_seen_;
  std::set<std::string> kill_threaded_names_;
  std::vector<std::pair<std::uint64_t, std::uint32_t>> kill_threaded_ino_;
  std::vector<std::pair<std::uint64_t, std::uint32_t>> jit_ino_;
  std::int64_t jit_at_ = 0;
  std::uint64_t maint_gen_ = 0; /* of the tools this probe has, 0: none yet */
  bool maint_ok_ = false;
  std::vector<memf::SocketExempt> socket_exempt_; /* what the kernel holds (PLAN 23d) */
  std::int64_t sx_at_ = 0;

  /* housekeeping */
  std::int64_t links_at_ = 0;
  std::int64_t blind_at_ = 0;
  std::uint64_t drops_reported_ = 0;

  /* D175 */
  struct Bucket {
    double tokens = 0;
    std::int64_t at = 0;
  };
  std::map<std::string, Bucket> buckets_;
  std::int64_t rate_report_at_ = 0;
  std::uint64_t rate_pending_ = 0;

  /* egress */
  std::int64_t egress_at_ = 0;
  std::string egress_key_;
  std::string egress_error_;
  std::string egress_note_logged_; /* the config notes last logged (F2) */
  memf::Learned learned_;
  std::int64_t learned_saved_at_ = 0;
  std::uint64_t learned_taken_back_ = 0; /* kernel combinations taken back for a learned destination */
  std::map<std::uint32_t, std::string> egress_names_; /* service id to name */
  std::map<std::uint64_t, std::string> egress_cgroups_; /* cgroup id to name */
  std::int64_t resolve_at_ = -memf_limits::kResolveMs;
  std::future<std::map<std::string, std::vector<std::array<std::uint8_t, 16>>>> resolving_;
  std::map<std::string, std::vector<std::array<std::uint8_t, 16>>> resolved_;

  /* agent-side combination budget and storm reporting */
  std::int64_t budget_minute_ = -1;
  int budget_used_ = 0;
  std::int64_t storm_minute_ = -1;
  std::int64_t bundle_minute_ = -1;
  int bundle_used_ = 0;

  std::map<std::tuple<std::uint32_t, std::uint32_t, std::uint32_t>, std::int64_t> tamper_seen_;
  std::map<std::uint32_t, Prior> prior_;

  /* tier C */
  audit::Sockets sk_;
  bool rules_ = false;
  std::string rules_error_;
  std::string audit_status_ = "off";
  std::int64_t audit_at_ = 0;
  std::map<std::uint64_t, AuditGroup> groups_;
  memf::Scanner scanner_;
  std::int64_t scan_at_ = 0;
  int scan_every_sec_ = 0; /* the interval in force (memf::scan_interval_sec) */

  Counts counts_;
  std::string last_published_;
};

}
