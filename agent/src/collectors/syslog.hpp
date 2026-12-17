/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Syslog forwarding (Phase 20, D89). Follows the host's own journal
 * (through the shared journal Feed, Phase 26a, cursor persisted) or, where
 * there is no journald, tails /var/log/syslog or /var/log/messages, and
 * sends each
 * message that passes the filters as a syslog.<priority> event:
 *
 *   syslog.emerg | alert | crit | err | warning | notice | info | debug
 *   syslog.suppressed  more messages in a minute than max_per_minute
 *
 * Filters: lowest priority, facilities, programs, ignored programs. The
 * defaults leave out sshd (the ssh collector sends it), sudo, su and
 * pkexec (command monitoring sends them, and sudo logs command lines),
 * audit records and the kernel and crash messages the crash collector
 * turns into events, so nothing is sent twice. Secrets in messages are
 * masked like command lines (edr::mask_text).
 *
 * The server changes the filters with syslog.set; they are kept in
 * state_dir/syslog.json (mode 0600). Field "fields" of each event:
 * program, pid, priority, facility, unit, source, message, and
 * priority_guessed for file lines (classic files carry no priority).
 */

#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "collectors/journal.hpp"
#include "core/config.hpp"
#include "core/state.hpp"

namespace eclipse::collectors {

constexpr std::size_t kSyslogMaxMessage = 2048;

/* What the server can change with syslog.set. */
struct SyslogSettings {
  bool enabled = true;
  int min_priority = 4;
  std::vector<std::string> facilities;
  std::vector<std::string> programs;
  std::vector<std::string> ignore_programs;
  int max_per_minute = 300;
};

/* "emerg" .. "debug" for 0..7, "" otherwise. */
const char* syslog_priority_name(int priority);
/* A priority name ("warning", "warn", "error" too) or digit; -1 if unknown. */
int syslog_priority_of(std::string_view name);
/* "kern", "user", ... "local7" for 0..23, "" otherwise. */
const char* syslog_facility_name(int facility);
int syslog_facility_of(std::string_view name);

SyslogSettings syslog_from_options(const SyslogOptions& o);
nlohmann::json syslog_settings_json(const SyslogSettings& s);
/* Merges syslog.set arguments into s; false and error when one is wrong
   (s may then be half changed, callers merge into a copy). */
bool syslog_merge(const nlohmann::json& args, SyslogSettings& s, std::string& error);

/* Settings kept in state_dir/syslog.json; written by the session thread,
   read by the collector. */
class SyslogControl {
 public:
  explicit SyslogControl(std::string path);
  void load(const SyslogOptions& defaults);
  /* syslog.set {"enabled", "min_priority", "facilities", "programs",
     "ignore_programs", "max_per_minute"}; every key optional. */
  nlohmann::json apply(const nlohmann::json& args, std::string& error);
  SyslogSettings get() const;
  std::uint64_t generation() const;

 private:
  std::string path_;
  mutable std::mutex mu_;
  SyslogSettings s_;
  std::uint64_t gen_ = 1;
};

/* One message from either source. */
struct SyslogRecord {
  std::int64_t ts = 0;
  int priority = -1;
  bool priority_guessed = false;
  int facility = -1;
  std::string program;
  long pid = 0;
  std::string unit;
  std::string transport; /* journal _TRANSPORT: kernel, syslog, journal, stdout, audit */
  bool root = false;     /* sent by uid 0 */
  std::string message;
  std::string source; /* journal or the file path */
};

enum class SyslogVerdict { Send, Filtered, Duplicate };

/* Whether a message is sent. crashes_on: the crash collector runs, so
   the messages it turns into events are duplicates. */
SyslogVerdict syslog_check(const SyslogRecord& r, const SyslogSettings& s, bool crashes_on);

/* Priority of a classic file line, from its words ("error", "failed",
   "warning", ...); info when nothing matches. */
int syslog_guess_priority(std::string_view message);

/* The event for a record that passed. */
Event syslog_event(const SyslogRecord& r);

class SyslogCollector : public Collector {
 public:
  /* feed: the shared journal reader; without one the journal is not a
     source (tests). */
  SyslogCollector(std::shared_ptr<SyslogControl> control, SyslogOptions opt, bool crashes_on, StateStore* state,
                  journal::Feed* feed = nullptr);
  ~SyslogCollector() override = default;
  const char* name() const override { return "syslog"; }
  /* Only a file tail needs a tick every second (Phase 26b). */
  std::int64_t interval_ms() const override { return source_ == "file" ? 1000 : 5000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;

  /* Both sources end here. Public for tests. */
  void handle(SyslogRecord r, Sink& sink);
  /* One journal entry as the Feed hands it over, or one "journalctl -o
     json" line. */
  void handle_journal_entry(const nlohmann::json& j, Sink& sink);
  void handle_journal_line(std::string_view line, Sink& sink);
  /* The Feed's pre-filter: a PRIORITY at or above the lowest one sent
     (journalctl's --priority before Phase 26a). */
  bool journal_wants(const nlohmann::json& entry) const;
  /* Ends the current minute: the suppressed event and the inventory
     section. Public for tests. */
  void report(std::int64_t wall_ms, Sink& sink);

 private:
  void choose_source();
  void follow_journal(bool on);
  void tail_file(Sink& sink);

  std::shared_ptr<SyslogControl> control_;
  SyslogOptions opt_;
  bool crashes_on_;
  StateStore* state_;
  journal::Feed* feed_;
  SyslogSettings s_;
  std::uint64_t gen_ = 0;
  std::string source_ = "none";
  std::string file_;

  std::int64_t last_choose_ = 0;

  std::int64_t last_minute_ = 0;
  int minute_sent_ = 0;
  std::uint64_t minute_suppressed_ = 0;
  std::uint64_t sent_ = 0;
  std::uint64_t filtered_ = 0;
  std::uint64_t duplicates_ = 0;
  std::uint64_t suppressed_ = 0;
  std::map<std::string, std::uint64_t> seen_; /* program -> messages, for the dashboard's program list */
  std::string last_signature_;
};

}
