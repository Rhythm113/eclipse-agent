/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * One journal reader for the ssh, crash and syslog collectors (Phase 26a,
 * D348). Before Phase 26 each of them ran its own "journalctl -f -o json"
 * child, three processes that mapped every journal file (about 10 to 20 MB
 * PSS together). The Feed reads the journal once, inside the collect
 * process:
 *
 *   sd-journal  libsystemd.so.0, loaded at run time with dlopen (the
 *               universal binary does not link it); eclipse-collect gets
 *               the systemd-journal group from the broker to read the
 *               files. To catch up from the saved cursor it opens every
 *               file; at their end it follows only the active ones
 *               (system.journal, user-UID.journal) through
 *               sd_journal_open_files and its own inotify watches, so the
 *               archived files are not kept mapped. A rotation or a new
 *               user journal starts another catch-up from the cursor.
 *   journalctl  where libsystemd cannot be loaded or the journal cannot be
 *               opened: one "journalctl -f -o json" follower with the union
 *               of the three field lists and no filter, started through
 *               the broker's run table
 *
 * Each collector subscribes with a cheap pre-filter on the entry and a
 * handler. The entry is a JSON object shaped like a "journalctl -o json"
 * line: the asked fields as strings, plus __CURSOR and
 * __REALTIME_TIMESTAMP. One cursor ("journal_cursor" in the collector
 * state) is kept for all; the old per-collector cursors seed it once.
 *
 * Everything runs on the collectors' fast lane thread: subscribe,
 * unsubscribe and the handlers are called on it only.
 */

#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "core/process.hpp"
#include "core/state.hpp"

namespace eclipse::collectors::journal {

/* The fields the subscribers read; journalctl's --output-fields for the
   fallback (the broker's run table matches it, D314, D348). */
inline constexpr const char* kFields =
    "--output-fields=MESSAGE,PRIORITY,SYSLOG_FACILITY,SYSLOG_IDENTIFIER,_PID,_UID,_COMM,_EXE,_SYSTEMD_UNIT,"
    "_TRANSPORT,COREDUMP_PID,COREDUMP_UID,COREDUMP_SIGNAL,COREDUMP_SIGNAL_NAME,COREDUMP_EXE,COREDUMP_COMM,"
    "COREDUMP_UNIT";

/* Loads libsystemd.so.0 once. The collect process calls it before its
   sandbox goes up; later calls return the first answer. */
bool preload();

/* Whether this host has a journal at all (journald's socket). */
bool host_has_journal();

/* A file journald writes to now: system.journal or user-UID.journal (not
   an archived NAME@...journal). */
bool active_name(const std::string& name);

/* A string field of a journalctl JSON entry (journalctl writes fields
   that are not UTF-8 as arrays of byte values). */
std::string field_string(const nlohmann::json& j);
std::string field_of(const nlohmann::json& entry, const char* key);

class Feed : public Collector {
 public:
  enum class Who { Ssh = 0, Crash = 1, Syslog = 2 };
  /* The pre-filter sees the entry before the other fields are read: it
     always has MESSAGE, SYSLOG_IDENTIFIER and PRIORITY when the entry has
     them. */
  using Filter = std::function<bool(const nlohmann::json& entry)>;
  using Handler = std::function<void(const nlohmann::json& entry, Sink& sink)>;

  /* state: where journal_cursor is kept (may be null in tests).
     allow_sd: false makes the Feed use journalctl only (tests). */
  explicit Feed(StateStore* state, bool allow_sd = true);
  ~Feed() override;

  const char* name() const override { return "journal"; }
  std::int64_t interval_ms() const override;
  void tick(std::int64_t wall_ms, Sink& sink) override;
  int fd() const override;
  void on_readable(std::int64_t wall_ms, Sink& sink) override;

  /* Replaces an earlier subscription of the same collector. */
  void subscribe(Who who, Filter filter, Handler handler);
  void unsubscribe(Who who);
  bool subscribed(Who who) const;

  /* "sd-journal", "journalctl" or "none" (nothing open). */
  const char* backend() const;
  /* Whether a journal source can serve: the host has a journal and
     either libsystemd loaded or journalctl exists. */
  bool available() const;

  /* Hands one entry to the subscribers. Public for tests and for the
     journalctl backend. */
  void dispatch(const nlohmann::json& entry, Sink& sink);

  struct Stats {
    std::uint64_t entries = 0;   /* read from the journal */
    std::uint64_t delivered = 0; /* handed to a subscriber */
    std::uint64_t reopens = 0;
  };
  Stats stats() const { return stats_; }

 private:
  struct Sub {
    bool on = false;
    Filter filter;
    Handler handler;
  };
  class Sd;

  bool any_subscriber() const;
  bool open_sd(bool follow, const std::string& cursor);
  void open();
  void close();
  void drain(Sink& sink);
  void drain_sd(Sink& sink);
  void drain_ctl(Sink& sink);
  std::string saved_cursor() const;
  void save_cursor(const std::string& c);

  StateStore* state_;
  bool allow_sd_;
  Sub subs_[3];
  std::unique_ptr<Sd> sd_;
  std::unique_ptr<proc::Child> child_;
  std::string buf_;
  std::string cursor_;
  bool backlog_ = false;
  bool caught_up_ = false; /* read every file up to the end since the last change */
  std::int64_t no_follow_until_ = 0; /* following the active files failed: not before */
  std::int64_t opened_at_ = 0;
  std::int64_t restart_at_ = 0;
  std::int64_t backoff_ms_ = 5000;
  Stats stats_;
};

}
