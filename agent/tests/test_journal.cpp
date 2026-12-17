/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The shared journal reader (Phase 26a, D348): subscriptions, pre-filters
 * and dispatch, the crash words that replaced journalctl's --grep, the
 * syslog priority filter, and the ssh, crash and syslog collectors fed
 * one entry each. No journal is opened here; the lab VM covers sd-journal
 * and the journalctl fallback.
 */

#include <stdlib.h>

#include <string>
#include <vector>

#include "check.hpp"
#include "collectors/crash.hpp"
#include "collectors/journal.hpp"
#include "collectors/ssh.hpp"
#include "collectors/syslog.hpp"
#include "core/config.hpp"

using namespace eclipse;
using namespace eclipse::collectors;
using nlohmann::json;
using journal::Feed;

namespace {

std::vector<Event> drain(Sink& sink) {
  std::vector<Sample> s;
  std::vector<Event> e;
  sink.drain(s, e);
  return e;
}

json entry(const json& extra) {
  json j = {{"__REALTIME_TIMESTAMP", "1700000000123456"}};
  for (auto it = extra.begin(); it != extra.end(); ++it) j[it.key()] = it.value();
  return j;
}

}

TEST_CASE("journal: one field list for the three collectors") {
  const std::string f = journal::kFields;
  CHECK(f.rfind("--output-fields=", 0) == 0);
  for (const char* k : {"MESSAGE", "PRIORITY", "SYSLOG_FACILITY", "SYSLOG_IDENTIFIER", "_PID", "_UID", "_COMM", "_EXE",
                        "_SYSTEMD_UNIT", "_TRANSPORT", "COREDUMP_SIGNAL_NAME", "COREDUMP_UNIT"}) {
    CHECK(f.find(k) != std::string::npos);
  }
  CHECK(f.find(' ') == std::string::npos);
}

TEST_CASE("journal: the active files the feed follows") {
  CHECK(journal::active_name("system.journal"));
  CHECK(journal::active_name("user-1000.journal"));
  CHECK(!journal::active_name("system@0006625e692305be-1780451aa6ed11ca.journal~"));
  CHECK(!journal::active_name("system@abc-0000000000003bd5-0006622511e3c00f.journal"));
  CHECK(!journal::active_name("user-1000@0b5855-0000000000003bd4-0006622511e27a78.journal"));
  CHECK(!journal::active_name("user-.journal"));
  CHECK(!journal::active_name("user-x.journal"));
  CHECK(!journal::active_name("system.journal~"));
  CHECK(!journal::active_name("../system.journal"));
}

TEST_CASE("journal: field strings, byte arrays included") {
  CHECK_EQ(journal::field_string(json("abc")), std::string("abc"));
  CHECK_EQ(journal::field_string(json::array({104, 105, 255})), std::string("hi\xff"));
  CHECK_EQ(journal::field_string(json(5)), std::string());
  CHECK_EQ(journal::field_of(json{{"A", "x"}}, "A"), std::string("x"));
  CHECK_EQ(journal::field_of(json{{"A", "x"}}, "B"), std::string());
}

TEST_CASE("journal: the feed hands each entry to the subscribers whose filter takes it") {
  StateStore state("");
  Feed feed(&state, false);
  Sink sink;
  int ssh = 0, crash = 0, syslog = 0;
  feed.subscribe(Feed::Who::Ssh, SshCollector::journal_wants, [&](const json&, Sink&) { ++ssh; });
  feed.subscribe(
      Feed::Who::Crash, [](const json& e) { return crash_candidate(journal::field_of(e, "MESSAGE")); },
      [&](const json&, Sink&) { ++crash; });
  feed.subscribe(Feed::Who::Syslog, nullptr, [&](const json&, Sink&) { ++syslog; });
  CHECK(feed.subscribed(Feed::Who::Ssh));
  CHECK_EQ(std::string(feed.backend()), std::string("none"));

  feed.dispatch(entry({{"SYSLOG_IDENTIFIER", "sshd"}, {"MESSAGE", "Accepted password for a"}}), sink);
  feed.dispatch(entry({{"SYSLOG_IDENTIFIER", "kernel"}, {"MESSAGE", "app[12]: segfault at 0 ip 1"}}), sink);
  feed.dispatch(entry({{"SYSLOG_IDENTIFIER", "cron"}, {"MESSAGE", "job done"}}), sink);
  CHECK_EQ(ssh, 1);
  CHECK_EQ(crash, 1);
  CHECK_EQ(syslog, 3);
  CHECK_EQ(feed.stats().delivered, 5u);

  feed.unsubscribe(Feed::Who::Syslog);
  CHECK(!feed.subscribed(Feed::Who::Syslog));
  feed.dispatch(entry({{"SYSLOG_IDENTIFIER", "sshd-session"}, {"MESSAGE", "x"}}), sink);
  CHECK_EQ(ssh, 2);
  CHECK_EQ(syslog, 3);

  /* A new subscription of the same collector replaces the old one. */
  int again = 0;
  feed.subscribe(Feed::Who::Ssh, nullptr, [&](const json&, Sink&) { ++again; });
  feed.dispatch(entry({{"MESSAGE", "anything"}}), sink);
  CHECK_EQ(again, 1);
  CHECK_EQ(ssh, 2);
}

TEST_CASE("journal: with nobody subscribed the feed opens nothing") {
  StateStore state("");
  Feed feed(&state, false);
  Sink sink;
  feed.tick(0, sink);
  CHECK_EQ(std::string(feed.backend()), std::string("none"));
  CHECK_EQ(feed.fd(), -1);
  CHECK_EQ(feed.interval_ms(), 1000);
}

TEST_CASE("journal: the crash words replace journalctl's --grep") {
  CHECK(crash_candidate("app[1234]: segfault at 0 ip 00007f sp 00007ff error 4"));
  CHECK(crash_candidate("*** stack smashing detected ***: terminated"));
  CHECK(crash_candidate("free(): invalid pointer"));
  CHECK(crash_candidate("Process 77 (x) of user 0 dumped core."));
  CHECK(crash_candidate("BUG: KASAN: slab-out-of-bounds"));
  CHECK(crash_candidate("traps: x[1] general protection fault"));
  CHECK(crash_candidate("Main process exited, code=dumped, status=11/SEGV"));
  CHECK(!crash_candidate("Started Session 3 of User root."));
  CHECK(!crash_candidate("segfault"));
  /* Case sensitive, like --grep with an upper case letter. */
  CHECK(!crash_candidate("oops, a typo"));
}

TEST_CASE("journal: the syslog pre-filter follows the lowest priority sent") {
  char tmpl[] = "/tmp/eclipse-journal-XXXXXX";
  const char* dir = ::mkdtemp(tmpl);
  CHECK(dir != nullptr);
  auto control = std::make_shared<SyslogControl>(std::string(dir ? dir : "/tmp") + "/syslog.json");
  SyslogOptions o;
  control->load(o);
  SyslogCollector c(control, o, true, nullptr);
  CHECK(c.journal_wants(entry({{"PRIORITY", "3"}})));
  CHECK(c.journal_wants(entry({{"PRIORITY", "4"}})));
  CHECK(!c.journal_wants(entry({{"PRIORITY", "6"}})));
  CHECK(!c.journal_wants(entry({{"MESSAGE", "no priority"}})));
  CHECK(!c.journal_wants(entry({{"PRIORITY", "x"}})));
  CHECK(!c.journal_wants(entry({{"PRIORITY", "12"}})));
  std::string err;
  control->apply(json{{"min_priority", 6}}, err);
  CHECK(err.empty());
  Sink sink;
  c.tick(0, sink); /* takes the new settings */
  CHECK(c.journal_wants(entry({{"PRIORITY", "6"}})));
  CHECK(!c.journal_wants(entry({{"PRIORITY", "7"}})));
}

TEST_CASE("journal: entries reach the ssh, crash and syslog handlers as before") {
  Sink sink;
  SshOptions so;
  SshCollector ssh(so, nullptr);
  ssh.handle_journal_entry(
      entry({{"SYSLOG_IDENTIFIER", "sshd"},
             {"MESSAGE", "Accepted publickey for alice from 203.0.113.9 port 50000 ssh2: ED25519 SHA256:x"}}),
      sink);
  auto ev = drain(sink);
  CHECK_EQ(ev.size(), 1u);
  if (ev.size() == 1) {
    CHECK_EQ(ev[0].type, std::string("ssh.login.success"));
    CHECK_EQ(ev[0].ts, 1700000000123LL);
  }

  CrashOptions co;
  CrashCollector crash(co, nullptr);
  crash.handle_journal_entry(entry({{"MESSAGE", "app[42]: segfault at 0 ip 0000 sp 0000 error 4 in app[400000+1000]"},
                                    {"_TRANSPORT", "kernel"},
                                    {"SYSLOG_IDENTIFIER", "kernel"}}),
                             sink);
  ev = drain(sink);
  CHECK_EQ(ev.size(), 1u);
  if (ev.size() == 1) CHECK(ev[0].type.rfind("crash.", 0) == 0);

  auto control = std::make_shared<SyslogControl>("");
  SyslogOptions o;
  control->load(o);
  SyslogCollector sys(control, o, true, nullptr);
  sys.handle_journal_entry(entry({{"MESSAGE", "disk almost full"},
                                  {"PRIORITY", "3"},
                                  {"SYSLOG_FACILITY", "3"},
                                  {"SYSLOG_IDENTIFIER", "monitor"},
                                  {"_PID", "77"},
                                  {"_UID", "0"},
                                  {"_TRANSPORT", "syslog"}}),
                           sink);
  ev = drain(sink);
  CHECK_EQ(ev.size(), 1u);
  if (ev.size() == 1) {
    CHECK_EQ(ev[0].type, std::string("syslog.err"));
    CHECK_EQ(ev[0].fields["program"].get<std::string>(), std::string("monitor"));
    CHECK_EQ(ev[0].fields["pid"].get<long>(), 77L);
  }
}

TEST_CASE("journal: without a feed the journal is no source") {
  /* The collectors pick another source (or none) and start nothing. */
  Sink sink;
  SshOptions so;
  so.source = "journal";
  SshCollector ssh(so, nullptr);
  ssh.tick(0, sink);
  CHECK_EQ(ssh.fd(), -1);
  CrashOptions co;
  co.source = "journal";
  CrashCollector crash(co, nullptr);
  crash.tick(0, sink);
  CHECK_EQ(crash.fd(), -1);
}
