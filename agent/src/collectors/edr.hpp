/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * EDR collector (Phase 14). Runs on its own hub lane and waits on the
 * eBPF ring buffer. Every record becomes an item (exec, connect, accept,
 * listen, file, persist) with the process that caused it:
 *
 *   learning on   items are counted and sent every 5 minutes as
 *                 edr.learn events (unique items with count, first and
 *                 last seen) for the server to keep; a connect or accept
 *                 record counts as the connections it stands for (the
 *                 kernel deduplicates them, D161). Learning pauses while
 *                 the load level is 2 or more (D157); alerts go on;
 *   profile set   an item no profile pattern allows is a deviation:
 *                 edr.deviation.KIND with the process tree, deduplicated
 *                 per item for 10 minutes and capped per minute. File and
 *                 persistence changes have a budget per kind and user of
 *                 their own and are sent under load too (Phase 27h).
 *
 * Phase 27a: the kernel names the package manager a process runs below;
 * deviations and commands carry it as "maint" (core/maint.hpp).
 *
 * With neither, the probes are told to stay quiet (kinds = 0). The
 * inventory section "edr" says whether EDR runs here and why not.
 * The agent only observes and reports; it never kills or blocks.
 *
 * DNS query logging (Phase 16, edr/dns.hpp) shares the probe object and
 * the ring buffer: with dns.set on, the DNS probes attach and every query
 * becomes a deduplicated dns.query event. The collector is always added;
 * with collectors.edr.enabled false it loads the probes only while DNS
 * logging is on and keeps every EDR kind off. Section "dns" has the state.
 */

#pragma once

#include <sys/types.h>

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/cmdmon.hpp"
#include "collectors/collector.hpp"
#include "core/budget.hpp"
#include "core/config.hpp"
#include "core/maint.hpp"
#include "edr/dns.hpp"
#include "edr/edr.hpp"
#include "edr/probe.hpp"

namespace eclipse::collectors {

namespace edr_limits {
constexpr std::int64_t kTickMs = 5000;
constexpr std::int64_t kLearnFlushMs = 300000;
constexpr std::int64_t kDedupeMs = 600000;
constexpr std::size_t kLearnBatch = 100;    /* items per edr.learn event */
/* Serialized items per edr.learn event. The Sink and the server both
   replace fields over 16 KiB with {"truncated": true}, which would lose
   from and to; this leaves room for them. */
constexpr std::size_t kLearnBytes = 14000;
constexpr std::size_t kMaxProcs = 8192;     /* pid table */
constexpr std::size_t kMaxHashes = 4096;    /* sha256 cache */
constexpr std::size_t kMaxDedupe = 20000;
constexpr int kTreeDepth = 8;
constexpr std::uint64_t kMaxHashBytes = 256ull << 20;
}

class EdrCollector : public Collector {
 public:
  EdrCollector(const EdrOptions& opt, std::shared_ptr<edr::Control> control,
               std::shared_ptr<edr::DnsControl> dns = nullptr,
               std::shared_ptr<cmdmon::Engine> cmd = nullptr);
  ~EdrCollector() override;

  const char* name() const override { return "edr"; }
  std::int64_t interval_ms() const override { return edr_limits::kTickMs; }
  std::int64_t first_delay_ms() const override { return 2000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;
  int fd() const override;
  void on_readable(std::int64_t wall_ms, Sink& sink) override;

  /* One decoded record, also used by the tests. */
  void handle(const edr::Record& r, std::int64_t wall_ms, Sink& sink);

  /* For the tests: use this probe instead of loading one. */
  void set_probe(std::unique_ptr<edr::Probe> p);

 private:
  struct Proc {
    std::string path;
    std::string args; /* masked */
    std::uint32_t ppid = 0;
    std::uint32_t uid = 0;
    std::int64_t seen = 0;
  };
  struct HashKey {
    dev_t dev;
    ino_t ino;
    off_t size;
    std::int64_t mtime_ns;
    bool operator<(const HashKey& o) const;
  };

  void apply_control();
  void update_kinds(bool force);
  /* Phase 27a: the package managers, to the kernel. */
  void update_maint();
  void update_dns_state();
  void publish(Sink& sink);
  void publish_dns(Sink& sink);
  void dns_query(const edr::Record& r, const std::string& who, std::int64_t wall_ms, Sink& sink);
  void flush_learner(std::int64_t wall_ms, Sink& sink);
  void check_accounts(std::int64_t wall_ms, Sink& sink);
  void prune(std::int64_t wall_ms);

  const Proc* proc(std::uint32_t pid, std::int64_t wall_ms);
  std::string exec_path(const edr::Record& r) const;
  std::string user(std::uint32_t uid);
  /* Whether a deviation fits into this minute; counts it when it does not. */
  bool in_budget(const edr::Item& item, const edr::Record& r, std::int64_t wall_ms);
  /* pid: whose exe to hash when the path is out of reach (D314). */
  std::string sha256_file(const std::string& path, std::uint32_t pid = 0);
  nlohmann::json tree(std::uint32_t pid, std::int64_t wall_ms);
  void observe(const edr::Item& item, const nlohmann::json& extra, const edr::Record& r, const std::string& sample,
               std::int64_t wall_ms, Sink& sink);
  void deviation(const edr::Item& item, const nlohmann::json& extra, const edr::Record& r, std::int64_t wall_ms,
                 Sink& sink);

  EdrOptions opt_;
  std::shared_ptr<edr::Control> control_;
  std::unique_ptr<edr::Probe> probe_;
  bool opened_ = false;
  std::string reason_;

  std::uint64_t gen_ = ~0ull;
  edr::Control::Settings settings_;
  std::uint32_t kinds_ = 0;

  edr::Learner learner_;
  std::int64_t last_flush_ = 0;

  std::map<std::uint32_t, Proc> procs_;
  std::map<HashKey, std::string> hashes_;
  /* Cache sizes from the host profile (Phase 26c), at most kMaxProcs and
     kMaxHashes. */
  std::size_t max_procs_ = edr_limits::kMaxProcs;
  std::size_t max_hashes_ = edr_limits::kMaxHashes;
  std::map<std::uint32_t, std::string> users_;
  std::map<std::string, std::int64_t> alerted_;
  std::int64_t minute_ = 0;
  int minute_count_ = 0;              /* program and network deviations */
  Budget guarded_;                    /* file and persistence, by kind and user */
  std::uint64_t suppressed_ = 0;      /* over the per-minute cap, since the last report */
  std::int64_t suppressed_from_ = 0;  /* the minute of the first of them */
  std::uint64_t suppressed_total_ = 0;
  std::uint64_t bad_records_ = 0; /* records an error was thrown for */
  std::int64_t last_prune_ = 0;

  /* Writes to /etc/passwd: new account names are found on the next tick
     and the deviation, if any, waits for them. */
  std::vector<std::string> accounts_;
  bool accounts_known_ = false;
  bool accounts_dirty_ = false;
  std::vector<Event> pending_;

  std::string last_notified_;

  std::shared_ptr<edr::DnsControl> dns_;
  bool dns_on_ = false;      /* the probes report DNS queries */
  std::uint64_t maint_gen_ = 0; /* of the tools this probe has, 0: none yet */
  bool maint_ok_ = false;
  bool kinds_dirty_ = true;  /* a new probe: write its config */
  edr::DnsLog dns_log_;
  std::uint64_t dns_unparsed_ = 0;
  std::string dns_notified_;

  /* Command monitor (Phase 20): fed with exec and exit records of login
     sessions when the probes run with EDR_KIND_CMD. */
  std::shared_ptr<cmdmon::Engine> cmd_;
  bool cmd_told_ = false; /* cmd_->set_ebpf called for this probe */
};

/* Account names in an /etc/passwd text. */
std::vector<std::string> passwd_names(std::string_view text);

/*
 * Splits learned items into edr.learn batches of at most max_items items
 * and max_bytes serialized bytes. An item larger than max_bytes on its
 * own is left out and counted in dropped. Always at least one batch.
 */
std::vector<nlohmann::json> learn_batches(std::vector<nlohmann::json> items, std::size_t max_items,
                                          std::size_t max_bytes, std::size_t& dropped);

}
