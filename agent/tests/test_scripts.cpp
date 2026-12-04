/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Tests for Phase 11: custom scripts. The pure parts (sidecar, file names,
 * output lines, the per run limits) run everywhere; the collector tests
 * run real scripts from a temporary directory owned by the user running
 * the tests, and the user switch test runs only as root.
 */

#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "check.hpp"
#include "collectors/scripts.hpp"
#include "core/state.hpp"

using namespace eclipse;
using namespace eclipse::collectors;
using namespace eclipse::collectors::scripts;
using nlohmann::json;

namespace {

struct Drained {
  std::vector<Sample> samples;
  std::vector<Event> events;
};

Drained drain(Sink& sink) {
  Drained d;
  sink.drain(d.samples, d.events);
  return d;
}

std::vector<Event> of_type(const std::vector<Event>& ev, const std::string& type) {
  std::vector<Event> out;
  for (const auto& e : ev) {
    if (e.type == type) out.push_back(e);
  }
  return out;
}

/*
 * valgrind turns execveat on a descriptor into execve by path: a script in
 * a directory the new user cannot enter does not start, and an exec that
 * fails ends the child with valgrind's own exit code 101 instead of the
 * collector's report. Those two checks are skipped under valgrind (its
 * preload library is in LD_PRELOAD); the sanitizer run keeps them.
 */
bool under_valgrind() {
  const char* p = std::getenv("LD_PRELOAD");
  return p && std::string(p).find("vgpreload") != std::string::npos;
}

std::string temp_dir() {
  char tmpl[] = "/tmp/eclipse-scripts-test-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? std::string(d) : std::string();
}

void write(const std::string& path, const std::string& body, mode_t mode) {
  {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f << body;
  }
  ::chmod(path.c_str(), mode);
}

/* The user the scripts can run as in this test process. */
std::string self_user() {
  if (::geteuid() == 0) return "root";
  const passwd* pw = ::getpwuid(::geteuid());
  return pw ? pw->pw_name : "root";
}

std::string sidecar(int interval, int timeout, const std::string& user = self_user()) {
  return "{ /* test */ \"interval_sec\": " + std::to_string(interval) + ", \"timeout_sec\": " + std::to_string(timeout) +
         ", \"user\": \"" + user + "\" }";
}

Policy test_policy() {
  Policy p;
  p.owner = ::geteuid();
  p.check_ancestors = false;
  p.first_delay_ms = 0;
  p.scan_interval_ms = 0;
  return p;
}

/* One scan, the runs it starts, and the publish after them. */
void run_once(ScriptsCollector& c, Sink& sink) {
  c.tick(0, sink);
  const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(15);
  while (c.busy() && std::chrono::steady_clock::now() < until) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    c.tick(0, sink);
  }
}

json find_script(Sink& sink, const std::string& name) {
  const json sec = sink.sections();
  if (!sec.contains("scripts")) return nullptr;
  for (const auto& s : sec["scripts"]["scripts"]) {
    if (s.value("name", "") == name) return s;
  }
  return nullptr;
}

}

TEST_CASE("scripts: sidecar defaults, limits and unknown keys") {
  Spec s;
  std::string err;
  CHECK(parse_sidecar("{}", s, err));
  CHECK_EQ(s.interval_sec, 300);
  CHECK_EQ(s.timeout_sec, 30);
  CHECK_EQ(s.user, std::string("eclipse-script"));
  CHECK(s.enabled);

  CHECK(parse_sidecar("/* comment */ {\"interval_sec\": 60, \"timeout_sec\": 60, \"user\": \"root\", "
                      "\"args\": [\"--fast\"], \"description\": \"d\", \"enabled\": false}",
                      s, err));
  CHECK_EQ(s.interval_sec, 60);
  CHECK_EQ(s.user, std::string("root"));
  CHECK_EQ(s.args.size(), std::size_t(1));
  CHECK(!s.enabled);

  CHECK(!parse_sidecar("{\"interval_sec\": 5}", s, err));
  CHECK(!parse_sidecar("{\"interval_sec\": 60, \"timeout_sec\": 61}", s, err));
  CHECK(err.find("timeout_sec") != std::string::npos);
  CHECK(!parse_sidecar("{\"timeout_sec\": 0}", s, err));
  CHECK(!parse_sidecar("{\"interval_sec\": \"60\"}", s, err));
  CHECK(!parse_sidecar("{\"user\": \"Root\"}", s, err));
  CHECK(!parse_sidecar("{\"user\": \"a b\"}", s, err));
  CHECK(!parse_sidecar("{\"command\": \"rm -rf /\"}", s, err));
  CHECK(err.find("unknown key") != std::string::npos);
  CHECK(!parse_sidecar("[]", s, err));
  CHECK(!parse_sidecar("{", s, err));
  CHECK(!parse_sidecar("{\"args\": [1]}", s, err));
  CHECK(!parse_sidecar("{\"args\": [\"" + std::string(300, 'a') + "\"]}", s, err));
}

TEST_CASE("scripts: file names") {
  std::string n;
  CHECK(script_file_name("disk_check", n));
  CHECK_EQ(n, std::string("disk_check"));
  CHECK(script_file_name("disk_check.sh", n));
  CHECK_EQ(n, std::string("disk_check"));
  CHECK(script_file_name("probe.py", n));
  CHECK(!script_file_name("Disk.sh", n));
  CHECK(!script_file_name("disk-check.sh", n));
  CHECK(!script_file_name("a.b.sh", n));
  CHECK(!script_file_name("x.json", n));
  CHECK(!script_file_name(".sh", n));
  CHECK(!script_file_name(std::string(33, 'a'), n));

  CHECK(skipped_file_name(".hidden"));
  CHECK(skipped_file_name("probe.sh~"));
  CHECK(skipped_file_name("probe.sh.dpkg-old"));
  CHECK(skipped_file_name("probe.json"));
  CHECK(skipped_file_name("probe.sh.swp"));
  CHECK(!skipped_file_name("probe.sh"));

  CHECK(reserved_name("error"));
  CHECK(reserved_name("refused"));
  CHECK(reserved_name("changed"));
  CHECK(!reserved_name("errors"));
}

TEST_CASE("scripts: event and metric lines") {
  Line l;
  std::string err;
  CHECK(parse_line(R"({"event":"port.open","severity":6,"fields":{"port":22,"proto":"tcp","ok":true,"script":"x"},)"
                   R"("message":"hello"})",
                   "probe", l, err));
  CHECK(l.is_event);
  CHECK_EQ(l.name, std::string("script.probe.port.open"));
  CHECK_EQ(l.severity, 6);
  CHECK_EQ(l.fields["port"].get<int>(), 22);
  CHECK_EQ(l.fields["script"].get<std::string>(), std::string("probe")); /* the agent's, not the script's */
  CHECK_EQ(l.message, std::string("hello"));

  CHECK(parse_line(R"({"event":"ran"})", "probe", l, err));
  CHECK_EQ(l.severity, kDefaultSeverity);

  CHECK(parse_line(R"({"metric":"queue_len","value":12.5})", "probe", l, err));
  CHECK(!l.is_event);
  CHECK_EQ(l.name, std::string("script.probe.queue_len"));
  CHECK(l.value == 12.5);

  CHECK(!parse_line("not json", "probe", l, err));
  CHECK(!parse_line("[1]", "probe", l, err));
  CHECK(!parse_line(R"({"event":"a","metric":"b","value":1})", "probe", l, err));
  CHECK(!parse_line(R"({"severity":3})", "probe", l, err));
  CHECK(!parse_line(R"({"event":"Bad"})", "probe", l, err));
  CHECK(!parse_line(R"({"event":".a"})", "probe", l, err));
  CHECK(!parse_line(R"({"event":"a."})", "probe", l, err));
  CHECK(!parse_line(R"({"event":"a..b"})", "probe", l, err));
  CHECK(!parse_line(R"({"event":"a","severity":16})", "probe", l, err));
  CHECK(!parse_line(R"({"event":"a","severity":"high"})", "probe", l, err));
  CHECK(!parse_line(R"({"event":"a","fields":{"Bad":1}})", "probe", l, err));
  CHECK(!parse_line(R"({"event":"a","fields":{"x":{"y":1}}})", "probe", l, err));
  CHECK(!parse_line(R"({"event":"a","fields":{"x":[1]}})", "probe", l, err));
  CHECK(!parse_line(R"({"event":"a","fields":{"x":null}})", "probe", l, err));
  CHECK(!parse_line(R"({"event":"a","value":1})", "probe", l, err));
  CHECK(!parse_line(R"({"metric":"a"})", "probe", l, err));
  CHECK(!parse_line(R"({"metric":"a","value":"1"})", "probe", l, err));
  CHECK(!parse_line(R"({"event":"a","extra":1})", "probe", l, err));
  CHECK(err.find("unknown key") != std::string::npos);
  /* script.probe. is 13 characters; 51 more pass, 52 do not. */
  CHECK(parse_line("{\"event\":\"" + std::string(51, 'a') + "\"}", "probe", l, err));
  CHECK(!parse_line("{\"event\":\"" + std::string(52, 'a') + "\"}", "probe", l, err));

  std::string many = "{\"event\":\"a\",\"fields\":{";
  for (int i = 0; i < 33; ++i) many += (i ? "," : "") + std::string("\"f") + std::to_string(i) + "\":1";
  many += "}}";
  CHECK(!parse_line(many, "probe", l, err));

  /* Long strings are cut on a UTF-8 boundary. */
  std::string big = std::string(1023, 'a') + "\xc3\xa9";
  CHECK(parse_line("{\"event\":\"a\",\"fields\":{\"s\":\"" + big + "\"}}", "probe", l, err));
  CHECK_EQ(l.fields["s"].get<std::string>().size(), std::size_t(1023));
}

TEST_CASE("scripts: a broken line becomes script.error and the rest is kept") {
  Sink sink;
  RunOutput out("probe", "abc");
  CHECK(out.feed("{\"event\":\"one\"}\nnot json\n{\"met", sink));
  CHECK(out.feed("ric\":\"m\",\"value\":3}\n\n   \n{\"event\":\"two\"}", sink));
  out.finish(sink);
  auto d = drain(sink);
  CHECK_EQ(of_type(d.events, "script.probe.one").size(), std::size_t(1));
  CHECK_EQ(of_type(d.events, "script.probe.two").size(), std::size_t(1));
  const auto errs = of_type(d.events, "script.error");
  CHECK_EQ(errs.size(), std::size_t(1));
  if (!errs.empty()) {
    CHECK_EQ(errs[0].fields["reason"].get<std::string>(), std::string("invalid_line"));
    CHECK_EQ(errs[0].fields["line"].get<int>(), 2);
    CHECK_EQ(errs[0].fields["sha256"].get<std::string>(), std::string("abc"));
    CHECK_EQ(errs[0].category, std::string("script"));
  }
  CHECK_EQ(d.samples.size(), std::size_t(1));
  if (!d.samples.empty()) CHECK_EQ(d.samples[0].name, std::string("script.probe.m"));
  CHECK_EQ(out.events(), 2);
  CHECK_EQ(out.metrics(), 1);
  CHECK_EQ(out.errors(), 1);
}

TEST_CASE("scripts: line, event and error limits") {
  {
    Sink sink;
    RunOutput out("probe", "");
    CHECK(out.feed(std::string(20000, 'x'), sink));
    CHECK(out.feed(std::string(100, 'x') + "\n{\"event\":\"after\"}\n", sink));
    out.finish(sink);
    auto d = drain(sink);
    CHECK_EQ(of_type(d.events, "script.error").size(), std::size_t(1));
    CHECK_EQ(of_type(d.events, "script.probe.after").size(), std::size_t(1));
  }
  {
    Sink sink;
    RunOutput out("probe", "");
    std::string lines;
    for (int i = 0; i < 150; ++i) lines += "{\"event\":\"e\"}\n";
    CHECK(out.feed(lines, sink));
    out.finish(sink);
    auto d = drain(sink);
    CHECK_EQ(of_type(d.events, "script.probe.e").size(), std::size_t(kMaxEventsPerRun));
    const auto errs = of_type(d.events, "script.error");
    CHECK_EQ(errs.size(), std::size_t(1));
    if (!errs.empty()) CHECK_EQ(errs[0].fields["reason"].get<std::string>(), std::string("too_many_events"));
  }
  {
    Sink sink;
    RunOutput out("probe", "");
    std::string lines;
    for (int i = 0; i < 12; ++i) lines += "bad\n";
    CHECK(out.feed(lines, sink));
    out.finish(sink);
    auto d = drain(sink);
    const auto errs = of_type(d.events, "script.error");
    CHECK_EQ(errs.size(), std::size_t(kMaxErrorsPerRun + 1));
    if (!errs.empty()) CHECK_EQ(errs.back().fields["reason"].get<std::string>(), std::string("more_errors"));
  }
  {
    Sink sink;
    RunOutput out("probe", "");
    std::string lines;
    for (int i = 0; i < 1100; ++i) lines += "{\"metric\":\"m\",\"value\":1}\n";
    CHECK(!out.feed(lines, sink));
    CHECK(!out.feed("{\"event\":\"late\"}\n", sink));
    out.finish(sink);
    auto d = drain(sink);
    CHECK(of_type(d.events, "script.probe.late").empty());
    CHECK_EQ(d.samples.size(), std::size_t(kMaxMetricsPerRun));
  }
  {
    Sink sink;
    RunOutput out("probe", "");
    const std::string chunk = std::string(1000, ' ') + "\n";
    bool ok = true;
    for (int i = 0; i < 300 && ok; ++i) ok = out.feed(chunk, sink);
    CHECK(!ok);
    CHECK(out.bytes() <= kMaxOutputBytes);
  }
}

TEST_CASE("scripts: sha256") {
  CHECK_EQ(sha256_hex("abc"), std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
}

TEST_CASE("scripts: runs a script, keeps good lines, reports changes") {
  const std::string dir = temp_dir();
  CHECK(!dir.empty());
  write(dir + "/probe.sh",
        "#!/bin/sh\n"
        "echo '{\"event\":\"found\",\"severity\":5,\"fields\":{\"arg\":\"'\"$1\"'\",\"name\":\"'\"$ECLIPSE_SCRIPT\"'\"}}'\n"
        "echo 'garbage'\n"
        "echo '{\"metric\":\"count\",\"value\":7}'\n",
        0755);
  write(dir + "/probe.json", "{\"interval_sec\": 60, \"timeout_sec\": 10, \"user\": \"" + self_user() +
                                 "\", \"args\": [\"hello\"], \"description\": \"test probe\"}",
        0644);
  ScriptsOptions opt;
  opt.dir = dir;
  StateStore state("");
  Sink sink;
  {
    ScriptsCollector c(opt, &state, test_policy());
    run_once(c, sink);
    auto d = drain(sink);
    const auto found = of_type(d.events, "script.probe.found");
    CHECK_EQ(found.size(), std::size_t(1));
    if (!found.empty()) {
      CHECK_EQ(found[0].severity, 5);
      CHECK_EQ(found[0].fields["arg"].get<std::string>(), std::string("hello"));
      CHECK_EQ(found[0].fields["name"].get<std::string>(), std::string("probe"));
      CHECK_EQ(found[0].fields["script"].get<std::string>(), std::string("probe"));
    }
    CHECK_EQ(of_type(d.events, "script.error").size(), std::size_t(1));
    const auto added = of_type(d.events, "script.changed");
    CHECK_EQ(added.size(), std::size_t(1));
    if (!added.empty()) CHECK_EQ(added[0].fields["action"].get<std::string>(), std::string("added"));
    CHECK_EQ(d.samples.size(), std::size_t(1));
    const json s = find_script(sink, "probe");
    CHECK(s.is_object());
    if (s.is_object()) {
      CHECK_EQ(s["status"].get<std::string>(), std::string("ok"));
      CHECK_EQ(s["result"].get<std::string>(), std::string("ok"));
      CHECK_EQ(s["events"].get<int>(), 1);
      CHECK_EQ(s["errors"].get<int>(), 1);
      CHECK_EQ(s["description"].get<std::string>(), std::string("test probe"));
      CHECK_EQ(s["sha256"].get<std::string>().size(), std::size_t(64));
    }
  }
  /* A new collector with the same state: no "added" again, then a change. */
  {
    ScriptsCollector c(opt, &state, test_policy());
    c.tick(0, sink);
    auto d = drain(sink);
    CHECK(of_type(d.events, "script.changed").empty());
    run_once(c, sink);
    drain(sink);
    write(dir + "/probe.sh", "#!/bin/sh\necho '{\"event\":\"v2\"}'\n", 0755);
    c.tick(0, sink);
    run_once(c, sink);
    d = drain(sink);
    const auto mod = of_type(d.events, "script.changed");
    CHECK_EQ(mod.size(), std::size_t(1));
    if (!mod.empty()) {
      CHECK_EQ(mod[0].fields["action"].get<std::string>(), std::string("modified"));
      CHECK(mod[0].fields.contains("previous_sha256"));
    }
    std::filesystem::remove(dir + "/probe.sh");
    c.tick(0, sink);
    d = drain(sink);
    const auto rm = of_type(d.events, "script.changed");
    CHECK_EQ(rm.size(), std::size_t(1));
    if (!rm.empty()) CHECK_EQ(rm[0].fields["action"].get<std::string>(), std::string("removed"));
    CHECK(find_script(sink, "probe").is_null());
  }
  std::filesystem::remove_all(dir);
}

TEST_CASE("scripts: unsafe files and directories are refused and never run") {
  const std::string dir = temp_dir();
  const std::string marker = dir + ".ran";
  const std::string body = "#!/bin/sh\ntouch " + marker + "\necho '{\"event\":\"ran\"}'\n";
  write(dir + "/loose.sh", body, 0757);
  write(dir + "/loose.json", sidecar(60, 5), 0644);
  write(dir + "/nocfg.sh", body, 0755);
  write(dir + "/badcfg.sh", body, 0755);
  write(dir + "/badcfg.json", "{\"interval\": 60}", 0644);
  write(dir + "/loosecfg.sh", body, 0755);
  write(dir + "/loosecfg.json", sidecar(60, 5), 0666);
  write(dir + "/suid.sh", body, 04755);
  write(dir + "/suid.json", sidecar(60, 5), 0644);
  write(dir + "/target.sh", body, 0755);
  CHECK_EQ(::symlink((dir + "/target.sh").c_str(), (dir + "/link.sh").c_str()), 0);
  write(dir + "/link.json", sidecar(60, 5), 0644);
  write(dir + "/twin.sh", body, 0755);
  write(dir + "/twin.py", body, 0755);
  write(dir + "/twin.json", sidecar(60, 5), 0644);
  write(dir + "/error.sh", body, 0755);
  write(dir + "/error.json", sidecar(60, 5), 0644);
  write(dir + "/off.sh", body, 0755);
  write(dir + "/off.json", "{\"enabled\": false}", 0644);
  write(dir + "/nouser.sh", body, 0755);
  write(dir + "/nouser.json", "{\"user\": \"no_such_user_eclipse\"}", 0644);
  write(dir + "/Bad-Name.sh", body, 0755);

  ScriptsOptions opt;
  opt.dir = dir;
  Sink sink;
  ScriptsCollector c(opt, nullptr, test_policy());
  run_once(c, sink);
  auto d = drain(sink);
  const auto refused = of_type(d.events, "script.refused");
  std::vector<std::string> names;
  for (const auto& e : refused) names.push_back(e.fields["script"].get<std::string>());
  const auto has = [&](const std::string& n) { return std::find(names.begin(), names.end(), n) != names.end(); };
  CHECK(has("loose"));
  CHECK(has("nocfg"));
  CHECK(has("badcfg"));
  CHECK(has("loosecfg"));
  CHECK(has("suid"));
  CHECK(has("link"));
  CHECK(has("twin"));
  CHECK(has("error"));
  CHECK(has("nouser"));
  CHECK(!has("off"));
  CHECK(has("target")); /* no sidecar of its own */
  CHECK(of_type(d.events, "script.loose.ran").empty());
  CHECK(!std::filesystem::exists(marker));
  const json off = find_script(sink, "off");
  CHECK(off.is_object() && off["status"] == "disabled");
  const json bad = find_script(sink, "Bad-Name.sh");
  CHECK(bad.is_object() && bad["status"] == "ignored");
  const json loose = find_script(sink, "loose");
  CHECK(loose.is_object() && loose["status"] == "refused" &&
        loose["reason"].get<std::string>().find("writable by group or others") != std::string::npos);

  /* The same reason is reported once, not on every scan. */
  c.tick(0, sink);
  d = drain(sink);
  CHECK(of_type(d.events, "script.refused").empty());

  /* A directory writable by others stops everything. */
  for (const auto& f : std::filesystem::directory_iterator(dir)) std::filesystem::remove(f.path());
  write(dir + "/fine.sh", body, 0755);
  write(dir + "/fine.json", sidecar(60, 5), 0644);
  ::chmod(dir.c_str(), 0777);
  c.tick(0, sink);
  d = drain(sink);
  const auto dir_refused = of_type(d.events, "script.refused");
  CHECK_EQ(dir_refused.size(), std::size_t(1));
  if (!dir_refused.empty()) CHECK_EQ(dir_refused[0].fields["path"].get<std::string>(), dir);
  CHECK(of_type(d.events, "script.fine.ran").empty());
  CHECK(!std::filesystem::exists(marker));
  CHECK(sink.sections()["scripts"].contains("problem"));
  ::chmod(dir.c_str(), 0700);
  run_once(c, sink);
  d = drain(sink);
  CHECK_EQ(of_type(d.events, "script.fine.ran").size(), std::size_t(1));
  std::filesystem::remove_all(dir);
  std::filesystem::remove(marker);
}

TEST_CASE("scripts: timeout, exit codes and a missing directory") {
  const std::string dir = temp_dir();
  write(dir + "/slow.sh", "#!/bin/sh\necho '{\"event\":\"before\"}'\nsleep 30\necho '{\"event\":\"after\"}'\n", 0755);
  write(dir + "/slow.json", sidecar(60, 1), 0644);
  write(dir + "/fails.sh", "#!/bin/sh\necho 'something broke' >&2\nexit 3\n", 0755);
  write(dir + "/fails.json", sidecar(60, 5), 0644);
  const bool vg = under_valgrind();
  if (!vg) {
    write(dir + "/noint.sh", "#!/no/such/interpreter\n", 0755);
    write(dir + "/noint.json", sidecar(60, 5), 0644);
  }
  ScriptsOptions opt;
  opt.dir = dir;
  Sink sink;
  ScriptsCollector c(opt, nullptr, test_policy());
  const auto t0 = std::chrono::steady_clock::now();
  run_once(c, sink);
  const auto took = std::chrono::steady_clock::now() - t0;
  CHECK(took < std::chrono::seconds(10));
  auto d = drain(sink);
  CHECK_EQ(of_type(d.events, "script.slow.before").size(), std::size_t(1));
  CHECK(of_type(d.events, "script.slow.after").empty());
  std::string reasons;
  for (const auto& e : of_type(d.events, "script.error")) {
    reasons += e.fields["script"].get<std::string>() + ":" + e.fields["reason"].get<std::string>() + " ";
    if (e.fields["reason"] == "exit") {
      CHECK_EQ(e.fields["exit_code"].get<int>(), 3);
      CHECK(e.fields["detail"].get<std::string>().find("something broke") != std::string::npos);
    }
  }
  CHECK(reasons.find("slow:timeout") != std::string::npos);
  CHECK(reasons.find("fails:exit") != std::string::npos);
  CHECK(vg || reasons.find("noint:") != std::string::npos);
  const json slow = find_script(sink, "slow");
  CHECK(slow.is_object() && slow["result"] == "timeout");

  std::filesystem::remove_all(dir);
  c.tick(0, sink);
  CHECK(sink.sections()["scripts"]["present"] == false);
  CHECK(sink.sections()["scripts"]["scripts"].empty());
}

TEST_CASE("scripts: drops to the sidecar's user") {
  if (::geteuid() != 0 || !::getpwnam("nobody") || under_valgrind()) return;
  const std::string dir = temp_dir();
  /* The directory is 0700 root: nobody runs the script through the
     checked descriptor, never by path. */
  write(dir + "/who.sh",
        "#!/bin/sh\necho \"{\\\"event\\\":\\\"id\\\",\\\"fields\\\":{\\\"uid\\\":\\\"$(id -u)\\\","
        "\\\"gid\\\":\\\"$(id -g)\\\",\\\"cwd\\\":\\\"$(pwd)\\\",\\\"home\\\":\\\"$HOME\\\"}}\"\n",
        0755);
  write(dir + "/who.json", "{\"user\": \"nobody\", \"interval_sec\": 60, \"timeout_sec\": 5}", 0644);
  write(dir + "/hidden.sh", "#!/bin/sh\necho hi\n", 0750);
  write(dir + "/hidden.json", "{\"user\": \"nobody\"}", 0644);
  ScriptsOptions opt;
  opt.dir = dir;
  Sink sink;
  ScriptsCollector c(opt, nullptr, test_policy());
  run_once(c, sink);
  auto d = drain(sink);
  const auto id = of_type(d.events, "script.who.id");
  CHECK_EQ(id.size(), std::size_t(1));
  if (!id.empty()) {
    const passwd* pw = ::getpwnam("nobody");
    CHECK_EQ(id[0].fields["uid"].get<std::string>(), std::to_string(pw->pw_uid));
    CHECK(id[0].fields["uid"].get<std::string>() != "0");
    CHECK_EQ(id[0].fields["cwd"].get<std::string>(), std::string("/"));
    CHECK_EQ(id[0].fields["home"].get<std::string>(), std::string("/"));
  }
  /* 0750 root:root is not executable by nobody. */
  const json hidden = find_script(sink, "hidden");
  CHECK(hidden.is_object() && hidden["status"] == "refused");
  std::filesystem::remove_all(dir);
}
