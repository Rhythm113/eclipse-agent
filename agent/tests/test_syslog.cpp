/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Syslog forwarding (Phase 20): priority and facility names, the
 * syslog.set settings and their file, the filters and the duplicate
 * checks, secret masking of messages, journal lines, the rate limit and
 * the inventory section. No journalctl is started.
 */

#include <stdlib.h>

#include <filesystem>
#include <string>
#include <vector>

#include "check.hpp"
#include "collectors/syslog.hpp"
#include "core/config.hpp"
#include "edr/edr.hpp"

using namespace eclipse;
using namespace eclipse::collectors;
using nlohmann::json;

namespace {

std::vector<Event> drain(Sink& sink) {
  std::vector<Sample> s;
  std::vector<Event> e;
  sink.drain(s, e);
  return e;
}

std::string temp_dir() {
  char tmpl[] = "/tmp/eclipse-syslog-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? d : "/tmp";
}

SyslogRecord rec(const std::string& program, int priority, const std::string& msg) {
  SyslogRecord r;
  r.ts = 1700000000000LL;
  r.program = program;
  r.priority = priority;
  r.facility = 3;
  r.message = msg;
  r.source = "journal";
  r.transport = "syslog";
  return r;
}

std::string journal_line(const json& extra) {
  json j = {{"__CURSOR", "s=abc;i=1"}, {"__REALTIME_TIMESTAMP", "1700000000123456"}};
  for (auto it = extra.begin(); it != extra.end(); ++it) j[it.key()] = it.value();
  return j.dump();
}

}

TEST_CASE("syslog: priority and facility names") {
  CHECK_EQ(std::string(syslog_priority_name(0)), std::string("emerg"));
  CHECK_EQ(std::string(syslog_priority_name(4)), std::string("warning"));
  CHECK_EQ(std::string(syslog_priority_name(8)), std::string(""));
  CHECK_EQ(syslog_priority_of("err"), 3);
  CHECK_EQ(syslog_priority_of("Error"), 3);
  CHECK_EQ(syslog_priority_of("warn"), 4);
  CHECK_EQ(syslog_priority_of("7"), 7);
  CHECK_EQ(syslog_priority_of("8"), -1);
  CHECK_EQ(syslog_priority_of("loud"), -1);
  CHECK_EQ(std::string(syslog_facility_name(4)), std::string("auth"));
  CHECK_EQ(std::string(syslog_facility_name(23)), std::string("local7"));
  CHECK_EQ(syslog_facility_of("cron"), 9);
  CHECK_EQ(syslog_facility_of("bogus"), -1);
}

TEST_CASE("syslog: config section") {
  auto c = parse_config(R"({"server": "eclipse.example:8443", "collectors": {"syslog": {
      "min_priority": 6, "facilities": ["daemon", "local0"], "programs": ["nginx*"], "max_per_minute": 50}}})");
  CHECK_EQ(c.collectors.syslog.min_priority, 6);
  CHECK_EQ(c.collectors.syslog.facilities.size(), 2u);
  CHECK_EQ(c.collectors.syslog.programs[0], std::string("nginx*"));
  CHECK_EQ(c.collectors.syslog.max_per_minute, 50);
  CHECK_EQ(c.collectors.syslog.ignore_programs.front(), std::string("sshd"));
  CHECK_THROWS(parse_config(R"({"server": "e.example:8443", "collectors": {"syslog": {"facilities": ["x"]}}})"));
  CHECK_THROWS(parse_config(R"({"server": "e.example:8443", "collectors": {"syslog": {"min_priority": 9}}})"));
  CHECK_THROWS(parse_config(R"({"server": "e.example:8443", "collectors": {"syslog": {"source": "udp"}}})"));
  CHECK_THROWS(parse_config(R"({"server": "e.example:8443", "collectors": {"syslog": {"files": ["syslog"]}}})"));
}

TEST_CASE("syslog: syslog.set and its file") {
  const std::string path = temp_dir() + "/syslog.json";
  SyslogControl c(path);
  SyslogOptions d;
  c.load(d);
  const auto g = c.generation();
  std::string err;
  auto r = c.apply({{"min_priority", "err"}, {"programs", {"nginx", "php-fpm*"}}, {"facilities", {"daemon"}}}, err);
  CHECK(err.empty());
  CHECK_EQ(r["min_priority"].get<int>(), 3);
  CHECK(c.generation() > g);
  CHECK((std::filesystem::status(path).permissions() & std::filesystem::perms::others_read) ==
        std::filesystem::perms::none);

  SyslogControl c2(path);
  c2.load(d);
  CHECK_EQ(c2.get().min_priority, 3);
  CHECK_EQ(c2.get().programs.size(), 2u);
  CHECK(c2.get().facilities == std::vector<std::string>{"daemon"});
  CHECK(c2.get().ignore_programs == d.ignore_programs);

  for (const json& bad : {json{{"min_priority", 8}}, json{{"min_priority", "loud"}}, json{{"facilities", {"x"}}},
                          json{{"programs", {"has space"}}}, json{{"programs", "nginx"}},
                          json{{"max_per_minute", 5}}, json{{"enabled", 1}}, json{{"colour", "red"}}, json::array()}) {
    err.clear();
    CHECK(c.apply(bad, err).is_null());
    CHECK(!err.empty());
  }
  CHECK_EQ(c.get().min_priority, 3); /* a refused change keeps the old settings */
}

TEST_CASE("syslog: filters and duplicates") {
  SyslogSettings s = syslog_from_options(SyslogOptions{});
  CHECK(syslog_check(rec("nginx", 3, "upstream timed out"), s, true) == SyslogVerdict::Send);
  CHECK(syslog_check(rec("nginx", 6, "started"), s, true) == SyslogVerdict::Filtered);
  CHECK(syslog_check(rec("sshd", 3, "error: kex_exchange_identification"), s, true) == SyslogVerdict::Filtered);
  CHECK(syslog_check(rec("sudo", 2, "alice : TTY=pts/0 ; COMMAND=/bin/ls"), s, true) == SyslogVerdict::Filtered);
  auto audit = rec("audit", 3, "type=1400");
  audit.transport = "audit";
  CHECK(syslog_check(audit, s, true) == SyslogVerdict::Duplicate);

  /* The kernel line the crash collector reports is not sent twice, but
     other kernel lines are. */
  auto seg = rec("kernel", 3,
                 "vuln[4242]: segfault at 41414141 ip 0000000041414141 sp 00007ffc1d2e0a10 error 14 in "
                 "vuln[400000+1000]");
  seg.transport = "kernel";
  seg.root = true;
  CHECK(syslog_check(seg, s, true) == SyslogVerdict::Duplicate);
  CHECK(syslog_check(seg, s, false) == SyslogVerdict::Send);
  auto oom = rec("kernel", 3, "Out of memory: Killed process 1234 (java) total-vm:123kB");
  oom.transport = "kernel";
  CHECK(syslog_check(oom, s, true) == SyslogVerdict::Send);

  s.facilities = {"local0"};
  CHECK(syslog_check(rec("nginx", 3, "x"), s, true) == SyslogVerdict::Filtered);
  auto unknown = rec("nginx", 3, "x");
  unknown.facility = -1;
  CHECK(syslog_check(unknown, s, true) == SyslogVerdict::Filtered);
  s.facilities = {"daemon"};
  s.programs = {"php-fpm*"};
  CHECK(syslog_check(rec("nginx", 3, "x"), s, true) == SyslogVerdict::Filtered);
  CHECK(syslog_check(rec("php-fpm8.3", 3, "x"), s, true) == SyslogVerdict::Send);
  s.ignore_programs = {"php-fpm8.3"};
  CHECK(syslog_check(rec("php-fpm8.3", 3, "x"), s, true) == SyslogVerdict::Filtered);
  s.enabled = false;
  CHECK(syslog_check(rec("php-fpm8.1", 3, "x"), s, true) == SyslogVerdict::Filtered);
}

TEST_CASE("syslog: guessed priority of file lines") {
  CHECK_EQ(syslog_guess_priority("kernel panic - not syncing"), 2);
  CHECK_EQ(syslog_guess_priority("Failed to start nginx.service"), 3);
  CHECK_EQ(syslog_guess_priority("WARNING: low disk space"), 4);
  CHECK_EQ(syslog_guess_priority("Started Daily apt download activities."), 6);
}

TEST_CASE("syslog: messages are masked") {
  CHECK_EQ(edr::mask_text("login password=hunter2 ok", 100), std::string("login password=*** ok"));
  CHECK_EQ(edr::mask_text("api token: abc123 used", 100), std::string("api token: *** used"));
  CHECK_EQ(edr::mask_text("Authorization: Bearer eyJhbGc rest", 100),
           std::string("Authorization: Bearer *** rest"));
  CHECK_EQ(edr::mask_text("run --password s3cret now", 100), std::string("run --password *** now"));
  CHECK_EQ(edr::mask_text("fetch https://bob:pw@example.com/x  done", 100),
           std::string("fetch https://bob:***@example.com/x  done"));
  CHECK_EQ(edr::mask_text("Failed password for root from 1.2.3.4", 100),
           std::string("Failed password for root from 1.2.3.4"));
  CHECK_EQ(edr::mask_text("abcdef", 3), std::string("abc"));

  auto e = syslog_event(rec("app", 3, "db password=x failed"));
  CHECK_EQ(e.fields["message"].get<std::string>(), std::string("db password=*** failed"));
  CHECK_EQ(e.raw, std::string("db password=*** failed"));
  CHECK_EQ(e.type, std::string("syslog.err"));
  CHECK_EQ(e.category, std::string("syslog"));
  CHECK_EQ(e.fields["facility"].get<std::string>(), std::string("daemon"));
}

TEST_CASE("syslog: journal lines, rate limit and inventory") {
  auto control = std::make_shared<SyslogControl>(temp_dir() + "/syslog.json");
  SyslogOptions o;
  control->load(o);
  std::string err;
  control->apply({{"max_per_minute", 10}}, err);
  CHECK(err.empty());
  SyslogCollector col(control, o, true, nullptr);
  Sink sink;

  col.handle_journal_line(journal_line({{"MESSAGE", "disk sda: I/O error"}, {"PRIORITY", "3"},
                                        {"SYSLOG_FACILITY", "0"}, {"SYSLOG_IDENTIFIER", "kernel"},
                                        {"_TRANSPORT", "kernel"}}),
                          sink);
  auto ev = drain(sink);
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].type, std::string("syslog.err"));
    CHECK_EQ(ev[0].ts, 1700000000123LL);
    CHECK_EQ(ev[0].fields["program"].get<std::string>(), std::string("kernel"));
    CHECK_EQ(ev[0].fields["facility"].get<std::string>(), std::string("kern"));
    CHECK_EQ(ev[0].fields["source"].get<std::string>(), std::string("journal"));
  }
  /* No identifier: the command name; a byte array message. */
  col.handle_journal_line(journal_line({{"MESSAGE", {104, 105}}, {"PRIORITY", "4"}, {"_COMM", "myapp"},
                                        {"_PID", "77"}, {"_SYSTEMD_UNIT", "myapp.service"}}),
                          sink);
  ev = drain(sink);
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["program"].get<std::string>(), std::string("myapp"));
    CHECK_EQ(ev[0].fields["message"].get<std::string>(), std::string("hi"));
    CHECK_EQ(ev[0].fields["pid"].get<int>(), 77);
    CHECK_EQ(ev[0].fields["unit"].get<std::string>(), std::string("myapp.service"));
    CHECK(!ev[0].fields.contains("facility"));
  }
  col.handle_journal_line("not json", sink);
  col.handle_journal_line(journal_line({{"MESSAGE", "Accepted"}, {"PRIORITY", "3"}, {"SYSLOG_IDENTIFIER", "sshd"}}),
                          sink);
  CHECK(drain(sink).empty());

  for (int i = 0; i < 20; ++i) col.handle(rec("app", 3, "boom " + std::to_string(i)), sink);
  CHECK_EQ(drain(sink).size(), 8u); /* two of the ten went to the lines above */
  col.report(1700000060000LL, sink);
  ev = drain(sink);
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].type, std::string("syslog.suppressed"));
    CHECK_EQ(ev[0].fields["count"].get<int>(), 12);
  }
  auto sec = sink.sections()["syslog"];
  CHECK_EQ(sec["sent"].get<int>(), 10);
  CHECK_EQ(sec["suppressed"].get<int>(), 12);
  CHECK_EQ(sec["filtered"].get<int>(), 1);
  CHECK_EQ(sec["max_per_minute"].get<int>(), 10);
  CHECK_EQ(sec["seen"][0]["program"].get<std::string>(), std::string("app"));
  CHECK_EQ(sec["seen"][0]["count"].get<int>(), 20);
  CHECK(sink.take_changed());
  /* A new minute sends again. */
  col.handle(rec("app", 3, "again"), sink);
  CHECK_EQ(drain(sink).size(), 1u);
  col.report(1700000120000LL, sink);
  CHECK(drain(sink).empty());
  CHECK(!sink.take_changed()); /* settings unchanged: no extra inventory round trip */
}
