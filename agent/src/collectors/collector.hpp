/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Collector framework (Phase 1). Every host collector implements
 * Collector and reports through a Sink: metric samples, events and an
 * inventory section. The Hub runs collectors on three threads, "fast" for
 * cheap /proc readers and real-time log followers, "slow" for anything
 * that runs an external tool (smartctl, apt-get), and "web" for local
 * status pages and webroot scans, and "db" for the database change
 * monitors, so a slow tool or a hung status page never delays a login event.
 * "edr" runs the process sensor and "memf" memory forensics, whose freeze
 * deadline must never wait behind EDR volume. The session thread drains
 * the Sink.
 */

#pragma once

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/system.hpp"

namespace eclipse::collectors {

struct Event {
  std::int64_t ts = 0;
  std::string category;
  std::string type;
  int severity = 0;
  nlohmann::json fields = nlohmann::json::object();
  std::string raw;
};

/* Counters of the Sink since start (D159); peak is the most events held
   since the last stats() call. */
struct SinkStats {
  std::uint64_t received = 0;       /* events offered */
  std::uint64_t summarised = 0;     /* counted into load.summary */
  std::uint64_t full = 0;           /* dropped, Sink full */
  std::uint64_t full_warning = 0;   /* of them severity 6 and above */
  std::uint64_t samples_skipped = 0;
  std::size_t size = 0;
  std::size_t peak = 0;
};

class Sink {
 public:
  /* The largest limits (profile full); set_limits lowers them for the
     host profile (Phase 26c, D349). */
  static constexpr std::size_t kMaxSamples = 50000;
  static constexpr std::size_t kMaxEvents = 10000;
  /* Room kept for events of severity 6 and above (D159): a fifth. */
  static constexpr std::size_t kReserve = kMaxEvents / 5;

  void set_limits(std::size_t max_events, std::size_t max_samples);
  std::size_t max_events() const;
  std::size_t reserve() const { return max_events() / 5; }
  static constexpr std::size_t kMaxSummaryKeys = 4096;

  /* Under load (load::level()) samples are thinned per name: every 2nd at
     level 1, every 4th at 2, one a minute at 3. */
  void sample(std::int64_t ts, std::string name, double value);
  /* Under load, events below shed_below(level) are counted into the
     summary instead (D157); severity 8 and above never are. */
  void event(Event e);
  /* Never summarised: the guard's own events (load.level, agent.shed,
     load.summary, memf.mode) and those with a budget per kind and user
     (core/budget.hpp). For callers that bound how many they send. */
  void keep_event(Event e);

  /* The severity below which events are summarised at a level: 0, 3, 6, 8. */
  static int shed_below(int level);
  /* The summary key of an event (D160): web, client and path class; db,
     database.table.op; EDR, program and remote; DNS, the domain. */
  static std::string summary_key(const Event& e);
  /* The summary since the last call (counts by type, the top 20 keys), or
     null when nothing was summarised. */
  nlohmann::json take_summary(std::int64_t now_ms);
  /* reset_peak starts a new peak (the load guard's once-a-second read). */
  SinkStats stats(bool reset_peak = true);

  /* Replaces an inventory section. notify asks the session to re-send the
     inventory soon; use it only for changes worth a round trip. */
  void set_section(const std::string& name, nlohmann::json value, bool notify);

  void drain(std::vector<Sample>& samples, std::vector<Event>& events);
  bool take_changed();
  nlohmann::json sections() const;
  std::size_t dropped() const;

 private:
  mutable std::mutex mu_;
  std::size_t max_events_ = kMaxEvents;
  std::size_t max_samples_ = kMaxSamples;
  std::vector<Sample> samples_;
  std::vector<Event> events_;
  std::map<std::string, nlohmann::json> sections_;
  bool changed_ = false;
  std::size_t dropped_ = 0;

  void push_locked(Event e, bool keep);
  void summarise_locked(const Event& e);
  struct SumEntry {
    std::string type;
    std::string key;
    std::uint64_t count = 0;
    std::int64_t first = 0;
    std::int64_t last = 0;
  };
  struct Gate {
    std::uint32_t n = 0;
    std::int64_t last = 0;
  };
  SinkStats st_;
  std::map<std::string, std::uint64_t> sum_types_;
  std::unordered_map<std::string, SumEntry> sum_keys_;
  std::uint64_t sum_other_ = 0;
  std::uint64_t sum_total_ = 0;
  std::int64_t sum_since_ = 0;
  std::unordered_map<std::string, Gate> gates_;
};

class Collector {
 public:
  virtual ~Collector() = default;
  virtual const char* name() const = 0;
  virtual std::int64_t interval_ms() const = 0;
  virtual std::int64_t first_delay_ms() const { return 0; }
  virtual void tick(std::int64_t wall_ms, Sink& sink) = 0;

  /* Periodic collectors whose interval may stretch on small hosts and
     under load (Phase 26d): the hub multiplies their interval by its
     stretch factor. Real-time sources and detections keep theirs. */
  virtual bool stretchable() const { return false; }

  /* Real-time sources: a descriptor to wait on, or -1. on_readable runs on
     the collector's thread when it becomes readable. */
  virtual int fd() const { return -1; }
  virtual void on_readable(std::int64_t wall_ms, Sink& sink) {
    (void)wall_ms;
    (void)sink;
  }
};

class Hub {
 public:
  enum class Lane { Fast, Slow, Web, Db, Scripts, Edr, Memf };

  explicit Hub(Sink& sink) : sink_(sink) {}
  ~Hub();
  Hub(const Hub&) = delete;
  Hub& operator=(const Hub&) = delete;

  void add(std::unique_ptr<Collector> c, Lane lane);
  void start();
  void stop();
  /* The stretch factor in percent (100: none) for stretchable collectors
     (Phase 26d): the host profile and the load level set it. */
  void set_stretch(int percent);
  int stretch() const { return stretch_.load(); }

 private:
  struct Entry {
    std::unique_ptr<Collector> c;
    std::int64_t next = 0;
    int failures = 0;
  };
  void loop(std::vector<Entry>& entries);
  std::int64_t interval_of(const Entry& e) const;

  Sink& sink_;
  std::vector<Entry> fast_, slow_, web_, db_, scripts_, edr_, memf_;
  std::thread fast_thread_, slow_thread_, web_thread_, db_thread_, scripts_thread_, edr_thread_, memf_thread_;
  std::atomic<bool> stop_{false};
  /* Readable once stop() ran: the lanes sleep until their next tick
     instead of waking every 500 ms to look at stop_ (Phase 26b). */
  int stop_fd_ = -1;
  std::atomic<int> stretch_{100};
};

/* Helpers shared by the collectors. */
std::int64_t wall_now_ms();
std::int64_t mono_now_ms();

/* Metric-safe token: lower case [a-z0-9_], at most max characters, "/" is
   "root". Never empty. */
std::string slug(std::string_view s, std::size_t max = 40);

/* Printable ASCII only, other bytes become '?', cut to max bytes. */
std::string printable(std::string_view s, std::size_t max);

/* Splits on '\n', dropping a trailing '\r'. */
std::vector<std::string_view> lines(std::string_view text);

/* Splits on runs of spaces and tabs. */
std::vector<std::string_view> words(std::string_view line);

bool parse_u64(std::string_view s, std::uint64_t& out);
bool parse_i64(std::string_view s, std::int64_t& out);

/* A slice of a growing log file. ok is false when the file cannot be
   opened. inode and size describe the file at the time of the read. */
struct FileSlice {
  bool ok = false;
  std::uint64_t inode = 0;
  std::uint64_t size = 0;
  std::string data;
};

/* Reads at most max bytes of path starting at offset. */
FileSlice read_slice(const std::string& path, std::uint64_t offset, std::size_t max);

/* Modification time in ms, or 0 when the path does not exist. */
std::int64_t mtime_ms(const std::string& path);

}
