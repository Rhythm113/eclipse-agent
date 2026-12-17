/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Load levels of the agent (PLAN 14.13, D155 to D158): 0 normal,
 * 1 elevated, 2 heavy, 3 critical. The load guard (load.cpp) measures the
 * agent and the host every second, applies the schedule windows and a
 * manual set, and publishes the level in force here. Collectors read it
 * with level() on their own threads; it is one relaxed atomic load.
 */

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "core/config.hpp"

namespace eclipse::collectors {
class Sink;
}

namespace eclipse::load {

/* The level in force (the highest of auto, schedule and manual), 0 to 3. */
int level() noexcept;

/* True while memforensics.under_load is "shadow" and the level is at or
   above memforensics.shadow_level from a trigger that may do it (D158):
   enforce then behaves as shadow and events carry load_shadow. */
bool memf_shadow() noexcept;

/* Why the level is what it is, for events and the agent status, e.g.
   "auto: sink_fill", "schedule: mon-fri 09:00-18:00", "manual: alice". */
std::string reason();

/* Counts something shed outside the Sink (weblog bytes skipped, database
   changes folded into a burst event, memforensics hits not collected).
   Reported once a minute in agent.shed (D159). Thread safe. */
void count_shed(const char* what, std::uint64_t n) noexcept;

/* Ring buffer drops of a BPF object since start ("edr", "memf"); the
   guard turns the rate into a measure (D155). Thread safe. */
void note_ring_drops(const char* object, std::uint64_t total) noexcept;

/* For tests and for the guard: set the published values directly. */
void publish(int level, bool memf_shadow, const std::string& reason);

/* The server's hint (D163): the level is at least this for 60 s. The
   session calls it when a HeartbeatAck or Ack carries "load" (1 to 3).
   server_hint_at takes the monotonic time, for tests. */
void server_hint(int level) noexcept;
void server_hint_at(int level, std::int64_t mono_ms) noexcept;
/* The hint in force at mono_ms, 0 when none. */
int hint_at(std::int64_t mono_ms) noexcept;

/* The session's outbox depth in batches, a measure. */
void note_outbox(std::size_t depth) noexcept;

/* Counters of count_shed since the last call, cleared. */
std::map<std::string, std::uint64_t> take_shed();
/* Whether count_shed counted anything since the last take_shed. */
bool shed_pending();
/* Ring drop totals by object as last noted. */
std::map<std::string, std::uint64_t> ring_totals();

/* Back to the start state (level 0, nothing counted), for tests. */
void reset_for_tests();

/* ------------------------------------------------------------ the pieces */

/* A schedule window, "mon-fri 09:00-18:00 2". days: bit 0 is Sunday. A
   window that ends at or before it starts runs past midnight and belongs
   to its start day. */
struct Window {
  std::uint8_t days = 0;
  int start_min = 0; /* minute of the day */
  int end_min = 0;   /* 1 to 1440 */
  int level = 1;
  std::string text;
};
bool parse_window(const std::string& text, Window& out, std::string& error);

/* A zone name below /usr/share/zoneinfo: letters, digits, "_", "-", "+"
   and "/" parts, no "..", at most 64 bytes. */
bool valid_tz_name(const std::string& name);

/* UTC offsets of a time zone, from a TZif file (version 2 and later use
   the 64-bit block and the POSIX TZ footer for times past the last
   transition) or a POSIX TZ rule. The agent is a static build, so the C
   library's zone support cannot be relied on, and setenv("TZ") is not
   thread safe. */
class Zone {
 public:
  /* "" reads /etc/localtime; otherwise /usr/share/zoneinfo/NAME. False
     when it cannot be read; offset() is then 0 (UTC). */
  bool load(const std::string& name);
  bool load_tzif(std::string_view data);
  bool load_posix(std::string_view rule); /* "EST5EDT,M3.2.0,M11.1.0" */
  /* Seconds east of UTC at unix time t. */
  std::int64_t offset(std::int64_t t) const;
  bool loaded() const { return loaded_; }

 private:
  struct Rule {
    char kind = 0; /* 'M', 'J' or 'N' (zero-based day) */
    int m = 0, w = 0, d = 0, n = 0;
    std::int32_t secs = 7200; /* local time of the change */
  };
  struct Posix {
    bool valid = false;
    std::int32_t std_off = 0; /* east of UTC */
    bool has_dst = false;
    std::int32_t dst_off = 0;
    Rule start, end;
  };
  static bool parse_posix(std::string_view s, Posix& out);
  static std::int64_t rule_time(const Rule& r, int year);
  std::int64_t posix_offset(std::int64_t t) const;

  bool loaded_ = false;
  std::vector<std::int64_t> trans_;
  std::vector<std::uint8_t> idx_;
  std::vector<std::int32_t> offs_;
  std::int32_t before_ = 0; /* offset before the first transition */
  Posix posix_;
};

/* The highest level of the windows that hold at wall_ms in zone z, and the
   text of that window in which (when not null). */
int window_level(const std::vector<Window>& ws, const Zone& z, std::int64_t wall_ms, std::string* which);

/* The manual set (D156). */
struct Manual {
  int level = 0;
  std::int64_t until_ms = 0; /* wall clock */
  std::int64_t set_ms = 0;
  std::string reason;
  std::string by;
  int at(std::int64_t wall_ms) const { return level > 0 && wall_ms < until_ms ? level : 0; }
};
constexpr std::int64_t kMaxManualMs = std::int64_t{24} * 3600 * 1000;
/* Parses load.set args: level 1 to 3 or "auto" (clears), "for" as seconds
   or "90m", "2h", "1h30m" (default 1 h, capped at 24 h), "reason", "by".
   capped tells whether the duration was cut to 24 h. */
bool parse_set(const nlohmann::json& args, std::int64_t wall_ms, Manual& out, bool& capped, std::string& error);

/* The six measures, in this order. */
enum Measure { kSinkEps, kSinkFill, kOutbox, kRingDrops, kAgentCpu, kHostCpu, kMeasures };
const char* measure_name(int m);

/* The automatic level with hysteresis (D155): up when any measure stays at
   or above its mark for 5 s (jumping to the highest such level), down one
   step when every measure stays below mark * lower for 60 s, at most one
   change every 10 s. */
class AutoLevel {
 public:
  static constexpr std::int64_t kUpMs = 5000;
  static constexpr std::int64_t kDownMs = 60000;
  static constexpr std::int64_t kGapMs = 10000;

  explicit AutoLevel(const LoadOptions& o);
  /* True when the level changed. */
  bool step(const double* m, std::int64_t mono_ms);
  int level() const { return level_; }
  /* The measure that raised the level, or "calm" after a step down. */
  const std::string& cause() const { return cause_; }
  double cause_value() const { return cause_value_; }
  double cause_mark() const { return cause_mark_; }

 private:
  double marks_[kMeasures][3];
  double lower_ = 0.7;
  int level_ = 0;
  std::int64_t above_since_[3] = {-1, -1, -1};
  int above_measure_[3] = {0, 0, 0};
  std::int64_t below_since_[3] = {-1, -1, -1};
  std::int64_t last_change_ = 0;
  bool changed_once_ = false;
  std::string cause_;
  double cause_value_ = 0;
  double cause_mark_ = 0;
};

/* D158: may memforensics behave as shadow at these trigger levels?
   auto_level includes the server hint. */
bool shadow_rule(const MemforensicsOptions& m, int auto_level, int schedule_level, int manual_level);

/* ------------------------------------------------------------- the guard */

/* Runs once a second on its own thread: measures, applies the triggers,
   publishes the level, raises load.level, memf.mode, load.summary and
   agent.shed, and keeps the inventory section "load". */
class Guard {
 public:
  Guard(LoadOptions o, MemforensicsOptions m, collectors::Sink& sink, std::string state_dir);
  ~Guard();
  Guard(const Guard&) = delete;
  Guard& operator=(const Guard&) = delete;

  void start();
  void stop();

  /* load.set (D156). */
  nlohmann::json apply(const nlohmann::json& args, std::string& error);
  nlohmann::json status();

  /* One round with these clocks; tick() measures, step() takes given
     measures (tests). */
  void tick(std::int64_t mono_ms, std::int64_t wall_ms);
  void step(const double* m, std::int64_t mono_ms, std::int64_t wall_ms);
  /* For tests: apply with a given wall clock. */
  nlohmann::json apply_at(const nlohmann::json& args, std::int64_t wall_ms, std::string& error);

 private:
  void measure(std::int64_t mono_ms, double* m);
  void minute(std::int64_t wall_ms);
  void save_manual();
  void load_manual();
  void emit(const char* category, const char* type, int severity, nlohmann::json fields, std::string raw,
            std::int64_t wall_ms);
  nlohmann::json status_locked(std::int64_t wall_ms) const;

  LoadOptions opt_;
  MemforensicsOptions memf_;
  collectors::Sink& sink_;
  std::string state_dir_;
  std::vector<Window> windows_;
  Zone zone_;
  AutoLevel auto_;

  mutable std::mutex mu_;
  Manual manual_;
  int level_ = 0;
  int auto_in_force_ = 0;
  bool shadow_ = false;
  std::string reason_ = "normal";
  std::int64_t next_minute_ = 0;
  std::int64_t last_wall_ = 0;

  /* Measure state. */
  std::uint64_t last_received_ = 0;
  std::uint64_t last_cpu_ticks_ = 0;
  std::int64_t last_mono_ = 0;
  std::uint64_t last_ring_sum_ = 0;
  bool measured_ = false;
  std::map<std::string, std::uint64_t> ring_minute_; /* totals at the last report */
  double last_m_[kMeasures] = {0, 0, 0, 0, 0, 0};
  /* Sink counters at the last agent.shed. */
  std::uint64_t base_summarised_ = 0;
  std::uint64_t base_full_ = 0;
  std::uint64_t base_full_warning_ = 0;
  std::uint64_t base_samples_ = 0;
  nlohmann::json last_shed_;

  std::thread thread_;
  std::mutex wait_mu_;
  std::condition_variable cv_;
  bool stop_ = false;
};

}
