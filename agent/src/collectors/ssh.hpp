/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * SSH collector: follows sshd messages in real time, from the systemd
 * journal (a "journalctl -f -o json" child) or by tailing auth.log, and
 * turns them into login, failure, scan and daemon events. utmp gives the
 * open sessions and wtmp the recent logins. Cursors are persisted, so a
 * restart neither loses nor repeats lines.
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
#include "core/config.hpp"
#include "core/process.hpp"
#include "core/state.hpp"

namespace eclipse::collectors {

/* journalctl's field list; the broker's run table matches it (D314). */
inline constexpr const char* kSshJournalFields = "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_PID";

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
  SshCollector(SshOptions opt, StateStore* state, std::string utmp = "/var/run/utmp",
               std::string wtmp = "/var/log/wtmp");
  const char* name() const override { return "ssh"; }
  std::int64_t interval_ms() const override { return 1000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;
  int fd() const override { return child_ ? child_->fd() : -1; }
  void on_readable(std::int64_t wall_ms, Sink& sink) override;

  /* Handles one sshd message (both sources end here). Public for tests. */
  void handle_message(std::string_view msg, std::int64_t ts, std::string_view raw, Sink& sink);

 private:
  void choose_source();
  void start_journal();
  void tail_auth_log(Sink& sink);
  void handle_journal_line(std::string_view line, Sink& sink);
  void report_minute(std::int64_t wall_ms, Sink& sink);

  SshOptions opt_;
  StateStore* state_;
  std::string utmp_;
  std::string wtmp_;
  std::string source_ = "none";
  std::string auth_path_; /* the file tail_auth_log reads, from pick_auth_log */

  std::unique_ptr<proc::Child> child_;
  std::string buf_;
  std::int64_t restart_at_ = 0;
  std::int64_t backoff_ms_ = 5000;
  std::int64_t last_choose_ = 0;
  std::int64_t last_daemon_start_ = 0;

  std::int64_t last_minute_ = 0;
  std::uint64_t successes_ = 0;
  std::uint64_t failures_ = 0;
  std::string last_signature_;
};

}
