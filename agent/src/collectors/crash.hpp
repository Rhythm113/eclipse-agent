/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Crash and overflow detection (Phase 7, part B). Follows, in real time:
 *
 *  - kernel reports about user processes: "segfault at", general
 *    protection faults and other traps;
 *  - glibc abort messages: "*** stack smashing detected ***", "*** buffer
 *    overflow detected ***" (FORTIFY_SOURCE) and heap consistency checks
 *    such as "double free or corruption" and "malloc(): corrupted top
 *    size";
 *  - systemd-coredump and apport reports, and services that systemd saw
 *    dump core;
 *  - kernel memory errors: KASAN, UBSAN, oops, BUG, the kernel stack
 *    protector and kernel FORTIFY_SOURCE.
 *
 * Source "journal" runs "journalctl -f -o json" (with --grep when
 * journalctl has PCRE2, so most lines are filtered before they reach the
 * agent) and persists the cursor. Source "kmsg" reads /dev/kmsg and only
 * sees kernel lines. "auto" prefers the journal.
 *
 * Kernel patterns are trusted only on kernel transport lines, and the
 * coredump, apport and systemd patterns only from root, so an ordinary
 * user cannot forge them with logger(1). glibc messages come from the
 * crashing process itself and are taken from any sender.
 *
 * Event types (field "process" names the program, so the server can
 * group repeated crashes of one program into a "possible exploitation
 * attempt" alert):
 *   crash.process.segfault | gpf | trap | stack_smash | fortify | heap
 *   crash.coredump, crash.service
 *   crash.kernel.kasan | ubsan | oops | bug | stack_smash | fortify
 */

#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "collectors/journal.hpp"
#include "core/config.hpp"
#include "core/state.hpp"

namespace eclipse::collectors {

/* Journal messages worth a look: one of these words, case sensitive. It
   is the journal Feed's pre-filter (Phase 26a) and was journalctl's
   --grep before; parse_crash_message decides. */
bool crash_candidate(std::string_view msg);

/* What is known about the sender of a message. */
struct CrashContext {
  std::int64_t ts = 0;
  bool kernel = false;      /* kernel transport (trusted) */
  bool root = false;        /* sent by uid 0 (trusted) */
  /* The stdout or stderr of a system service (_TRANSPORT=stdout and a
     _SYSTEMD_UNIT ending in .service, not user@N.service): a user cannot
     write there, so a glibc abort from it is the real thing. */
  bool service = false;
  std::string identifier;   /* SYSLOG_IDENTIFIER */
  std::string comm;         /* _COMM */
  std::string exe;          /* _EXE */
  std::string unit;         /* _SYSTEMD_UNIT */
  long pid = 0;             /* _PID */
  nlohmann::json coredump = nlohmann::json::object(); /* COREDUMP_* fields */
  std::string source = "journal";
};

/* Turns one log message into a crash event, or nothing. */
std::optional<Event> parse_crash_message(std::string_view msg, const CrashContext& ctx);

/* One /dev/kmsg record "pri,seq,usec,flags;text". Continuation lines
   (" KEY=value") are dropped. */
struct KmsgRecord {
  int priority = 0;
  std::uint64_t seq = 0;
  std::uint64_t usec = 0;
  std::string text;
};
bool parse_kmsg_record(std::string_view rec, KmsgRecord& out);

class CrashCollector : public Collector {
 public:
  /* feed: the shared journal reader; without one the journal is not a
     source (tests). */
  CrashCollector(CrashOptions opt, StateStore* state, journal::Feed* feed = nullptr);
  ~CrashCollector() override;
  const char* name() const override { return "crashes"; }
  /* Both sources wake it through the Feed or /dev/kmsg (Phase 26b). */
  std::int64_t interval_ms() const override { return 5000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;
  int fd() const override;
  void on_readable(std::int64_t wall_ms, Sink& sink) override;

  /* Handles one journal entry, or one "journalctl -o json" line. Public
     for tests. */
  void handle_journal_entry(const nlohmann::json& j, Sink& sink);
  void handle_journal_line(std::string_view line, Sink& sink);

 private:
  void choose_source();
  void open_kmsg();
  void read_kmsg(Sink& sink);
  void emit(Event e, Sink& sink);
  void roll_window(Sink& sink);

  CrashOptions opt_;
  StateStore* state_;
  journal::Feed* feed_;
  std::string source_ = "none";
  int kmsg_fd_ = -1;
  std::string boot_id_;
  std::uint64_t kmsg_last_seq_ = 0;
  std::int64_t restart_at_ = 0;
  std::int64_t backoff_ms_ = 5000;
  std::int64_t last_choose_ = 0;
  std::int64_t window_start_ = 0;
  int window_count_ = 0;
  std::uint64_t suppressed_ = 0;
};

}
