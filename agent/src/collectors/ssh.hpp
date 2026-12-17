/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * SSH collector: follows sshd messages in real time, from the systemd
 * journal (through the shared journal Feed, Phase 26a) or by tailing
 * auth.log, and
 * turns them into login, failure, scan and daemon events. utmp gives the
 * open sessions and wtmp the recent logins. Cursors are persisted (the
 * journal's by the Feed), so a restart neither loses nor repeats lines.
 */

#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "collectors/journal.hpp"
#include "core/config.hpp"
#include "core/state.hpp"

namespace eclipse::collectors {

/* Turns one sshd message into an event. ts is the time of the line. */
std::optional<Event> parse_sshd_message(std::string_view msg, std::int64_t ts);

struct SyslogLine {
  std::int64_t ts = 0;
  std::string_view tag; /* program name without [pid] */
  std::string_view message;
};

/* Classic "Nov 10 12:34:56 host prog[pid]: msg" (local time, year
   guessed from now_ms) or RFC 3339 "2026-11-10T12:34:56.123+00:00 host
   prog[pid]: msg". busybox syslogd's "facility.level" word after the
   host (Alpine) is skipped. */
bool parse_syslog_line(std::string_view line, std::int64_t now_ms, SyslogLine& out);

struct UtmpEntry {
  std::string user;
  std::string line;
  std::string host;
  std::int64_t ts = 0;
};

/* The log file to tail: the configured one when it exists. When the
   default /var/log/auth.log is missing, /var/log/secure (RHEL, Fedora,
   SUSE with rsyslog) and then /var/log/messages (Alpine's busybox
   syslogd) under root, the first that exists (Phase 22d). "" when none
   does. */
std::string pick_auth_log(const std::string& configured, const std::string& root = "");

/* USER_PROCESS records of a utmp or wtmp file image. */
std::vector<UtmpEntry> parse_utmp(std::string_view bytes);

class SshCollector : public Collector {
 public:
  /* feed: the shared journal reader; without one the journal is not a
     source (tests). */
  SshCollector(SshOptions opt, StateStore* state, journal::Feed* feed = nullptr, std::string utmp = "/var/run/utmp",
               std::string wtmp = "/var/log/wtmp");
  const char* name() const override { return "ssh"; }
  /* Following the journal is the Feed's work; only the auth.log tail
     needs a tick every second (Phase 26b). */
  std::int64_t interval_ms() const override { return source_ == "auth.log" ? 1000 : 5000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;

  /* Handles one sshd message (both sources end here). Public for tests. */
  void handle_message(std::string_view msg, std::int64_t ts, std::string_view raw, Sink& sink);
  /* One journal entry, as the Feed hands it over; the line form parses a
     "journalctl -o json" line first. Public for tests. */
  void handle_journal_entry(const nlohmann::json& j, Sink& sink);
  void handle_journal_line(std::string_view line, Sink& sink);
  /* The Feed's pre-filter: sshd's two identifiers. */
  static bool journal_wants(const nlohmann::json& entry);

 private:
  void choose_source();
  void tail_auth_log(Sink& sink);
  void report_minute(std::int64_t wall_ms, Sink& sink);

  SshOptions opt_;
  StateStore* state_;
  journal::Feed* feed_;
  std::string utmp_;
  std::string wtmp_;
  std::string source_ = "none";
  std::string auth_path_; /* the file tail_auth_log reads, from pick_auth_log */

  std::int64_t last_choose_ = 0;
  std::int64_t last_daemon_start_ = 0;

  std::int64_t last_minute_ = 0;
  std::uint64_t successes_ = 0;
  std::uint64_t failures_ = 0;
  std::string last_signature_;
};

}
