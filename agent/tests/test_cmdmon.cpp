/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Command monitoring (Phase 20): the engine (commands, exit codes, scope,
 * rate limit, shells, sessions, sudo and su), the audit record parsing,
 * the settings control, the probe records and the EDR collector feeding
 * the engine. Nothing here touches the kernel audit socket.
 */

#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

#include "check.hpp"
#include "collectors/cmdmon.hpp"
#include "collectors/edr.hpp"
#include "core/fsutil.hpp"
#include "core/load.hpp"
#include "edr/edr.hpp"
#include "edr_events.h"

using namespace eclipse;
using namespace eclipse::collectors;
using namespace eclipse::collectors::cmdmon;
using nlohmann::json;

namespace {

constexpr std::int64_t T0 = 1700000000000LL; /* a minute boundary plus 20 s */

std::vector<Event> events(Sink& sink) {
  std::vector<Sample> s;
  std::vector<Event> e;
  sink.drain(s, e);
  return e;
}

std::vector<Event> of_type(const std::vector<Event>& ev, const std::string& type) {
  std::vector<Event> out;
  for (const auto& e : ev) {
    if (e.type == type) out.push_back(e);
  }
  return out;
}

std::shared_ptr<Engine> engine(Settings s = {}) {
  auto user = [](std::uint32_t uid) -> std::string {
    if (uid == 0) return "root";
    if (uid == 1000) return "alice";
    return std::to_string(uid);
  };
  auto alive = [](std::uint32_t) { return false; };
  auto e = std::make_shared<Engine>("0123456789abcdef", user, alive);
  e->configure(s);
  return e;
}

Exec ex(std::uint32_t pid, std::uint32_t ppid, const std::string& path, std::vector<std::string> argv,
        std::int64_t ts = T0, std::uint32_t euid = 1000, const std::string& parent = "/usr/bin/bash") {
  Exec e;
  e.ts = ts;
  e.pid = pid;
  e.ppid = ppid;
  e.uid = euid;
  e.euid = euid;
  e.auid = 1000;
  e.ses = 7;
  e.tty = "pts/1";
  e.cwd = "/home/alice";
  e.path = path;
  e.argv = std::move(argv);
  e.parent = parent;
  e.source = "ebpf";
  return e;
}

std::string temp_dir() {
  char tmpl[] = "/tmp/eclipse-cmd-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? d : "/tmp";
}

class CmdProbe : public edr::Probe {
 public:
  explicit CmdProbe(std::uint32_t* kinds) : kinds_(kinds) {}
  int fd() const override { return -1; }
  int consume(const std::function<void(const void*, std::size_t)>& fn) override {
    (void)fn;
    return 0;
  }
  bool set_kinds(std::uint32_t k) override {
    *kinds_ = k;
    return true;
  }
  std::uint64_t drops() const override { return 0; }
  std::vector<edr::ProbeState> probes() const override { return {{"exec", true, ""}, {"exit", true, ""}}; }

 private:
  std::uint32_t* kinds_;
};

}

TEST_CASE("cmdmon helpers") {
  CHECK_EQ(base_name("/usr/bin/sudo"), std::string("sudo"));
  CHECK_EQ(base_name("bash"), std::string("bash"));
  CHECK_EQ(base_name("/usr/sbin/"), std::string("sbin"));
  auto parts = split_command("mysql  -u root -psecret db");
  CHECK_EQ(parts.size(), 5u);
  CHECK_EQ(parts[2], std::string("root"));
  CHECK(arch_calls(audit::kArchX86_64).has_value());
  /* arch_calls returns by value: keep each result, CHECK_EQ binds references */
  const auto x86 = arch_calls(audit::kArchX86_64);
  const auto i386 = arch_calls(audit::kArchI386);
  const auto arm = arch_calls(audit::kArchAarch64);
  CHECK(x86 && i386 && arm);
  CHECK_EQ(x86->execve, 59u);
  CHECK_EQ(i386->exit_group, 252u);
  CHECK_EQ(arm->execveat, 281u);
  CHECK(!arch_calls(0x1234).has_value());
}

TEST_CASE("cmdmon probe exec and exit records") {
  edr_exec e{};
  e.h.type = EDR_EV_EXEC;
  e.h.pid = 42;
  e.h.ppid = 41;
  e.h.uid = 1000;
  e.euid = 0;
  e.auid = 1000;
  e.ses = 7;
  std::strcpy(e.tty, "pts1");
  std::strcpy(e.path, "/usr/bin/id");
  const char args[] = "id";
  std::memcpy(e.args, args, sizeof(args));
  e.args_len = sizeof(args) - 1;
  edr::Record r;
  CHECK(edr::decode(&e, sizeof(e), r));
  CHECK_EQ(r.euid, 0u);
  CHECK_EQ(r.auid, 1000u);
  CHECK_EQ(r.ses, 7u);
  CHECK_EQ(r.tty, std::string("pts/1"));

  edr_exit x{};
  x.h.type = EDR_EV_EXIT;
  x.h.pid = 42;
  x.code = 3 << 8;
  x.auid = 1000;
  x.ses = 7;
  edr::Record q;
  CHECK(edr::decode(&x, sizeof(x), q));
  CHECK(q.kind == edr::Kind::Exit);
  CHECK_EQ(q.pid, 42u);
  CHECK_EQ(q.exit_code, 3u << 8);
  CHECK(!edr::decode(&x, sizeof(x) - 1, q));
}

TEST_CASE("cmdmon command with exit code, signal and replace") {
  auto en = engine();
  Sink sink;
  en->exec(ex(100, 50, "/usr/bin/ls", {"ls", "-la"}), sink);
  CHECK(events(sink).empty()); /* waits for the exit */
  CHECK_EQ(en->pending(), 1u);
  en->exit_status(100, 2 << 8, T0 + 30, sink);
  auto ev = of_type(events(sink), "cmd.exec");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    const auto& f = ev[0].fields;
    CHECK_EQ(ev[0].category, std::string("commands"));
    CHECK_EQ(f["session"].get<std::string>(), std::string("01234567:7"));
    CHECK_EQ(f["user"].get<std::string>(), std::string("alice"));
    CHECK_EQ(f["run_as"].get<std::string>(), std::string("alice"));
    CHECK_EQ(f["args"].get<std::string>(), std::string("ls -la"));
    CHECK_EQ(f["cwd"].get<std::string>(), std::string("/home/alice"));
    CHECK_EQ(f["tty"].get<std::string>(), std::string("pts/1"));
    CHECK_EQ(f["exit"].get<int>(), 2);
    CHECK_EQ(f["duration_ms"].get<std::int64_t>(), 30);
    CHECK_EQ(f["source"].get<std::string>(), std::string("ebpf"));
    CHECK_EQ(ev[0].severity, 3);
  }
  CHECK_EQ(en->pending(), 0u);

  en->exec(ex(101, 50, "/usr/bin/sleep", {"sleep", "100"}), sink);
  en->exit_status(101, 9, T0 + 50, sink);
  ev = of_type(events(sink), "cmd.exec");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["signal"].get<int>(), 9);
    CHECK(!ev[0].fields.contains("exit"));
  }

  /* exec without fork: the first program is reported as replaced. */
  en->exec(ex(102, 50, "/usr/bin/env", {"env", "ls"}), sink);
  en->exec(ex(102, 50, "/usr/bin/ls", {"ls"}, T0 + 5), sink);
  ev = of_type(events(sink), "cmd.exec");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK(ev[0].fields["replaced"].get<bool>());
  en->exit_code(102, 0, T0 + 9, sink);
  ev = of_type(events(sink), "cmd.exec");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK_EQ(ev[0].fields["path"].get<std::string>(), std::string("/usr/bin/ls"));

  /* Secrets in arguments are masked. */
  en->exec(ex(103, 50, "/usr/bin/mysql", {"mysql", "-u", "root", "--password=hunter2"}), sink);
  en->exit_status(103, 0, T0 + 60, sink);
  ev = of_type(events(sink), "cmd.exec");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK(ev[0].fields["args"].get<std::string>().find("hunter2") == std::string::npos);
    CHECK(ev[0].raw.find("hunter2") == std::string::npos);
  }

  /* No loginuid: not a login session, ignored. */
  auto daemon = ex(104, 1, "/usr/bin/true", {"true"});
  daemon.auid = kNoAuid;
  en->exec(daemon, sink);
  CHECK_EQ(en->pending(), 0u);
}

TEST_CASE("cmdmon running commands and late exit") {
  auto en = engine();
  Sink sink;
  en->exec(ex(200, 50, "/usr/bin/vim", {"vim", "notes"}), sink);
  en->tick(T0 + 3000, sink);
  CHECK(of_type(events(sink), "cmd.exec").empty());
  en->tick(T0 + 6000, sink);
  auto ev = of_type(events(sink), "cmd.exec");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK(ev[0].fields["running"].get<bool>());
  en->exit_status(200, 0, T0 + 9000, sink);
  auto all = events(sink);
  CHECK(of_type(all, "cmd.exec").empty());
  auto ex2 = of_type(all, "cmd.exit");
  CHECK_EQ(ex2.size(), 1u);
  if (!ex2.empty()) {
    CHECK_EQ(ex2[0].fields["exit"].get<int>(), 0);
    CHECK_EQ(ex2[0].fields["duration_ms"].get<std::int64_t>(), 9000);
  }

  /* Sent as running, process gone (alive is false here), forgotten. */
  en->exec(ex(201, 50, "/usr/bin/top", {"top"}), sink);
  en->tick(T0 + 6000, sink);
  CHECK_EQ(en->pending(), 1u);
  en->tick(T0 + 700000, sink);
  CHECK_EQ(en->pending(), 0u);
}

TEST_CASE("cmdmon scope root") {
  Settings s;
  s.scope = "root";
  auto en = engine(s);
  Sink sink;
  en->exec(ex(300, 50, "/usr/bin/ls", {"ls"}), sink);
  en->exit_status(300, 0, T0 + 1, sink);
  CHECK(of_type(events(sink), "cmd.exec").empty());
  en->exec(ex(301, 50, "/usr/bin/apt", {"apt", "update"}, T0, 0), sink);
  en->exit_status(301, 0, T0 + 1, sink);
  auto ev = of_type(events(sink), "cmd.exec");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["run_as"].get<std::string>(), std::string("root"));
    CHECK_EQ(ev[0].fields["user"].get<std::string>(), std::string("alice"));
    CHECK_EQ(ev[0].severity, 4);
  }
}

TEST_CASE("cmdmon rate limit and suppressed count") {
  Settings s;
  s.max_per_minute = 2;
  auto en = engine(s);
  Sink sink;
  for (std::uint32_t i = 0; i < 3; ++i) {
    en->exec(ex(400 + i, 50, "/usr/bin/true", {"true"}), sink);
    en->exit_status(400 + i, 0, T0 + i, sink);
  }
  CHECK_EQ(of_type(events(sink), "cmd.exec").size(), 2u);
  CHECK_EQ(en->suppressed_total(), 1u);
  en->tick(T0 + 60000, sink);
  auto sup = of_type(events(sink), "cmd.suppressed");
  CHECK_EQ(sup.size(), 1u);
  if (!sup.empty()) CHECK_EQ(sup[0].fields["count"].get<std::uint64_t>(), 1u);
}

TEST_CASE("cmdmon tampering commands are told from others") {
  auto kind = [](const std::string& path, std::vector<std::string> argv) {
    return std::string(tamper_kind(ex(1, 1, path, std::move(argv))));
  };
  CHECK_EQ(kind("/usr/bin/rm", {"rm", "-f", "/root/.bash_history"}), std::string("history"));
  CHECK_EQ(kind("/usr/bin/ln", {"ln", "-sf", "/dev/null", ".zsh_history"}), std::string("history"));
  CHECK_EQ(kind("/usr/lib/cargo/bin/coreutils", {"rm", ".bash_history"}), std::string("history"));
  CHECK_EQ(kind("/usr/bin/rm", {"rm", "notes"}), std::string());
  CHECK_EQ(kind("/usr/bin/cat", {"cat", ".bash_history"}), std::string());
  CHECK_EQ(kind("/usr/sbin/auditctl", {"auditctl", "-D"}), std::string("audit"));
  CHECK_EQ(kind("/usr/sbin/auditctl", {"/usr/sbin/auditctl", "-e", "0"}), std::string("audit"));
  CHECK_EQ(kind("/usr/sbin/auditctl", {"auditctl", "-e", "1"}), std::string());
  CHECK_EQ(kind("/usr/sbin/auditctl", {"auditctl", "-e"}), std::string());
  CHECK_EQ(kind("/usr/sbin/auditctl", {"auditctl", "-l"}), std::string());
  CHECK_EQ(kind("/usr/bin/systemctl", {"systemctl", "--now", "disable", "auditd"}), std::string("audit"));
  CHECK_EQ(kind("/usr/bin/systemctl", {"systemctl", "stop", "auditd.service"}), std::string("audit"));
  CHECK_EQ(kind("/usr/bin/systemctl", {"systemctl", "status", "auditd"}), std::string());
  CHECK_EQ(kind("/usr/bin/systemctl", {"systemctl", "stop", "nginx"}), std::string());
  CHECK_EQ(kind("/usr/sbin/service", {"/bin/sh", "/usr/sbin/service", "auditd", "stop"}), std::string("audit"));
  CHECK_EQ(kind("/usr/bin/rm", {}), std::string());
}

TEST_CASE("cmdmon a burst of commands does not hide tampering") {
  load::reset_for_tests();
  Settings s;
  s.max_per_minute = 10;
  auto en = engine(s);
  Sink sink;
  std::uint32_t pid = 10000;
  auto run = [&](const std::string& path, std::vector<std::string> argv, std::uint32_t uid, std::uint32_t auid) {
    auto e = ex(++pid, 50, path, std::move(argv));
    e.uid = uid;
    e.auid = auid;
    e.ses = auid + 1;
    en->exec(e, sink);
    en->exit_status(pid, 0, T0 + 1, sink);
  };
  for (int i = 0; i < 50; ++i) run("/usr/bin/true", {"true"}, 1000, 1000);
  /* Another user's flood of the same kind, one of ids without an account,
     and one by a daemon that set its login id to root's. */
  for (int i = 0; i < 50; ++i) run("/usr/bin/rm", {"rm", "x_history"}, 1000, 1000);
  for (std::uint32_t i = 0; i < 50; ++i) run("/usr/bin/rm", {"rm", "x_history"}, 100000 + i, 100000 + i);
  for (int i = 0; i < 50; ++i) run("/usr/bin/rm", {"rm", "x_history"}, 1000, 0);
  CHECK_EQ(of_type(events(sink), "cmd.exec").size(), 10u + kTamperPerMinute * 3u);

  /* Under load ordinary commands are only counted. */
  load::publish(3, false, "test");
  run("/usr/bin/rm", {"rm", "/root/.bash_history"}, 0, 0);
  run("/usr/sbin/auditctl", {"auditctl", "-D"}, 0, 0);
  auto ev = of_type(events(sink), "cmd.exec");
  load::reset_for_tests();
  CHECK_EQ(ev.size(), 2u);
  if (ev.size() == 2) {
    CHECK_EQ(ev[0].fields["tamper"].get<std::string>(), std::string("history"));
    CHECK_EQ(ev[1].fields["tamper"].get<std::string>(), std::string("audit"));
    CHECK_EQ(ev[0].severity, 7);
  }

  en->tick(T0 + 60000, sink);
  auto sup = of_type(events(sink), "cmd.suppressed");
  CHECK_EQ(sup.size(), 1u);
  if (!sup.empty()) {
    CHECK_EQ(sup[0].fields["count"].get<int>(), 130);
    CHECK_EQ(sup[0].fields["guarded"].get<int>(), 90);
    CHECK_EQ(sup[0].fields["over"].dump(),
             std::string("[\"history by alice: 30\",\"history by root as alice: 30\",\"history by unknown users: 30\"]"));
    CHECK_EQ(sup[0].severity, 6);
  }

  /* Once a minute, also when only tampering was over. */
  for (int i = 0; i < 30; ++i) {
    auto e = ex(++pid, 50, "/usr/bin/rm", {"rm", "x_history"}, T0 + 120000);
    en->exec(e, sink);
    en->exit_status(pid, 0, T0 + 120001, sink);
  }
  events(sink);
  en->tick(T0 + 122000, sink);
  CHECK(of_type(events(sink), "cmd.suppressed").empty());
  /* The flood goes on: a command of the new minute comes before the tick. */
  {
    auto e = ex(++pid, 50, "/usr/bin/true", {"true"}, T0 + 180000);
    en->exec(e, sink);
    en->exit_status(pid, 0, T0 + 180000, sink);
  }
  en->tick(T0 + 180001, sink);
  CHECK_EQ(of_type(events(sink), "cmd.suppressed").size(), 1u);
}

TEST_CASE("cmdmon knows tampering by other names and options") {
  auto kind = [](const std::string& path, std::vector<std::string> argv) {
    return std::string(tamper_kind(ex(1, 0, path, std::move(argv))));
  };
  const std::string no;
  CHECK_EQ(kind("/usr/sbin/auditctl", {"auditctl", "-D"}), std::string("audit"));
  CHECK_EQ(kind("/usr/sbin/auditctl", {"auditctl", "-iD"}), std::string("audit"));
  CHECK_EQ(kind("/usr/sbin/auditctl", {"auditctl", "-e0"}), std::string("audit"));
  CHECK_EQ(kind("/usr/sbin/auditctl", {"auditctl", "-e", "1", "-e", "0"}), std::string("audit"));
  CHECK_EQ(kind("/usr/sbin/auditctl", {"auditctl", "-e"}), no);
  CHECK_EQ(kind("/usr/sbin/auditctl", {"auditctl", "-w", "/etc", "-k", "-D"}), no);
  CHECK_EQ(kind("/usr/sbin/auditctl", {"auditctl", "-kD"}), no);
  CHECK_EQ(kind("/usr/bin/systemctl", {"systemctl", "stop", "audit*"}), std::string("audit"));
  CHECK_EQ(kind("/usr/bin/systemctl", {"systemctl", "--now", "disable", "auditd.service"}), std::string("audit"));
  CHECK_EQ(kind("/usr/bin/systemctl", {"systemctl", "stop", "nginx"}), no);
  CHECK_EQ(kind("/usr/bin/systemctl", {"systemctl", "status", "auditd"}), no);
  CHECK_EQ(kind("/usr/bin/systemctl", {}), no);
  CHECK_EQ(kind("/usr/bin/busybox", {"busybox", "rm", "/root/.bash_history"}), std::string("history"));
  CHECK_EQ(kind("/usr/bin/busybox", {"rm", "/root/.bash_history"}), std::string("history"));
  CHECK_EQ(kind("/usr/bin/busybox", {"busybox"}), no);
}

TEST_CASE("cmdmon long sudo commands keep their result") {
  auto en = engine();
  Sink sink;
  std::string cmd = "echo";
  while (cmd.size() < 4000) cmd += " word" + std::to_string(cmd.size());
  cmd += " end";
  std::string hex;
  for (const char c : cmd) {
    char b[3];
    (void)std::snprintf(b, sizeof(b), "%02X", static_cast<unsigned>(static_cast<unsigned char>(c)));
    hex += b;
  }
  auto user_cmd = [&](int pid, const std::string& tail) {
    en->user_record(1123, "pid=" + std::to_string(pid) + " uid=1000 auid=1000 ses=7 msg='cwd=\"/tmp\" cmd=" + hex + tail + "'",
                    T0, sink);
  };
  auto session = [&](int pid) {
    en->user_record(1105,
                    "pid=" + std::to_string(pid) +
                        " uid=0 auid=1000 ses=7 msg='op=PAM:session_open grantors=pam_unix acct=\"root\" "
                        "exe=\"/usr/bin/sudo\" hostname=? addr=? terminal=/dev/pts/1 res=success'",
                    T0 + 10, sink);
  };
  const std::string prog = " exe=\"/usr/bin/sudo\" terminal=pts/1";
  user_cmd(1, prog + " res=success");
  CHECK(events(sink).empty());
  session(1);
  auto ev = events(sink);
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].type, std::string("session.elevate"));
    CHECK_EQ(ev[0].fields["command"].get<std::string>(), cmd);
  }
  user_cmd(2, prog + " res=failed");
  ev = events(sink);
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].type, std::string("session.elevate.failure"));
    CHECK_EQ(ev[0].fields["command"].get<std::string>(), cmd);
  }

  /* Cut by the kernel, here in the middle of a character: the session
     record decides, without one it was refused. */
  user_cmd(3, "4");
  session(3);
  ev = events(sink);
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].type, std::string("session.elevate"));
    CHECK_EQ(ev[0].fields["command"].get<std::string>(), cmd);
  }
  user_cmd(4, "");
  CHECK(events(sink).empty());
  en->tick(T0 + kSudoWaitMs, sink);
  ev = events(sink);
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].type, std::string("session.elevate.failure"));
    CHECK(ev[0].fields.value("cut", false));
  }

  /* Cut inside the name of the program, or inside the result. */
  int pid = 5;
  for (const char* tail : {" exe=\"/usr/bi", " exe=\"/usr/bin/sudo\" terminal=pts/1 res=succ"}) {
    user_cmd(pid, tail);
    CHECK(events(sink).empty());
    session(pid++);
    ev = events(sink);
    CHECK_EQ(ev.size(), 1u);
    if (!ev.empty()) CHECK_EQ(ev[0].type, std::string("session.elevate"));
  }

  /* A daemon runs sudo: no login session, the pair still decides. */
  const std::string none = " auid=4294967295 ses=4294967295 msg='";
  en->user_record(1123, "pid=9 uid=33" + none + "cwd=\"/tmp\" cmd=" + hex + "'", T0, sink);
  en->user_record(1105, "pid=9 uid=33" + none + "op=PAM:session_open acct=\"root\" exe=\"/usr/bin/sudo\" res=success'",
                  T0 + 10, sink);
  ev = events(sink);
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK_EQ(ev[0].type, std::string("session.elevate"));
}

TEST_CASE("cmdmon sudo is told under load") {
  auto en = engine();
  Sink sink;
  load::reset_for_tests();
  load::publish(3, false, "test");
  for (int i = 0; i < kElevatePerMinute + 10; ++i) {
    en->user_record(1123, "pid=" + std::to_string(i + 1) +
                              " uid=1000 auid=1000 ses=7 msg='cwd=\"/\" cmd=\"id\" exe=\"/usr/bin/sudo\" res=failed'",
                    T0, sink);
  }
  auto ev = events(sink);
  load::reset_for_tests();
  CHECK_EQ(of_type(ev, "session.elevate.failure").size(), std::size_t{kElevatePerMinute});
}

TEST_CASE("cmdmon ignored services and disable") {
  Settings s;
  s.ignore_services = {"cron"};
  auto en = engine(s);
  Sink sink;
  auto job = ex(500, 499, "/bin/sh", {"/bin/sh", "-c", "backup"}, T0, 0, "/usr/sbin/cron");
  job.ses = 9;
  en->exec(job, sink);
  auto child = ex(501, 500, "/usr/bin/tar", {"tar", "cf", "x"}, T0, 0, "/bin/sh");
  child.ses = 9;
  en->exec(child, sink);
  CHECK_EQ(en->pending(), 0u);
  auto wipe = ex(503, 500, "/usr/bin/rm", {"rm", "/root/.bash_history"}, T0, 0, "/bin/sh");
  wipe.ses = 9;
  en->exec(wipe, sink);
  en->exit_status(503, 0, T0 + 5, sink);
  CHECK_EQ(of_type(events(sink), "cmd.exec").size(), 1u);

  s.enabled = false;
  en->configure(s);
  en->exec(ex(502, 50, "/usr/bin/ls", {"ls"}), sink);
  CHECK_EQ(en->pending(), 0u);
}

TEST_CASE("cmdmon tells typed commands from script commands") {
  auto en = engine();
  Sink sink;
  en->exec(ex(600, 599, "/usr/bin/bash", {"-bash"}, T0, 1000, "/usr/sbin/sshd"), sink);
  en->exec(ex(601, 600, "/usr/bin/ls", {"ls"}), sink);
  en->exit_status(601, 0, T0 + 1, sink);
  en->exec(ex(602, 600, "/usr/bin/bash", {"bash", "deploy.sh"}), sink);
  en->exec(ex(603, 602, "/usr/bin/cp", {"cp", "a", "b"}), sink);
  en->exit_status(603, 0, T0 + 2, sink);
  en->exit_status(602, 0, T0 + 3, sink);
  auto ev = of_type(events(sink), "cmd.exec");
  CHECK_EQ(ev.size(), 3u);
  std::map<std::string, bool> top;
  for (const auto& e : ev) top[e.fields["path"].get<std::string>() + e.fields["args"].get<std::string>()] =
      e.fields["top"].get<bool>();
  CHECK(top["/usr/bin/lsls"]);
  CHECK(top["/usr/bin/bashbash deploy.sh"]);
  CHECK(!top["/usr/bin/cpcp a b"]);
}

TEST_CASE("cmdmon logins, sudo, su and logout") {
  auto en = engine();
  Sink sink;
  en->user_record(1112,
                  "pid=900 uid=0 auid=1000 ses=7 msg='op=login id=1000 exe=\"/usr/sbin/sshd\" hostname=10.0.0.5 "
                  "addr=10.0.0.5 terminal=/dev/pts/1 res=success'",
                  T0, sink);
  auto ev = of_type(events(sink), "session.open");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["user"].get<std::string>(), std::string("alice"));
    CHECK_EQ(ev[0].fields["addr"].get<std::string>(), std::string("10.0.0.5"));
    CHECK_EQ(ev[0].fields["tty"].get<std::string>(), std::string("pts/1"));
    CHECK_EQ(ev[0].fields["service"].get<std::string>(), std::string("sshd"));
    CHECK_EQ(ev[0].fields["session"].get<std::string>(), std::string("01234567:7"));
  }
  auto sessions = en->sessions_json();
  CHECK_EQ(sessions.size(), 1u);

  /* sudo: USER_CMD has the command, USER_START the target. */
  en->user_record(1123,
                  "pid=2000 uid=1000 auid=1000 ses=7 msg='cwd=\"/home/alice\" cmd=6C73202D6C61202F726F6F74 "
                  "exe=\"/usr/bin/sudo\" terminal=pts/1 res=success'",
                  T0 + 100, sink);
  CHECK(of_type(events(sink), "session.elevate").empty());
  en->user_record(1105,
                  "pid=2000 uid=0 auid=1000 ses=7 msg='op=PAM:session_open grantors=pam_limits,pam_unix "
                  "acct=\"root\" exe=\"/usr/bin/sudo\" hostname=? addr=? terminal=/dev/pts/1 res=success'",
                  T0 + 110, sink);
  ev = of_type(events(sink), "session.elevate");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["via"].get<std::string>(), std::string("sudo"));
    CHECK_EQ(ev[0].fields["target"].get<std::string>(), std::string("root"));
    CHECK_EQ(ev[0].fields["command"].get<std::string>(), std::string("ls -la /root"));
    CHECK_EQ(ev[0].fields["cwd"].get<std::string>(), std::string("/home/alice"));
    CHECK_EQ(ev[0].severity, 5);
  }

  /* sudo without its USER_START (no PAM session): sent after the wait. */
  en->user_record(1123,
                  "pid=2001 uid=1000 auid=1000 ses=7 msg='cwd=\"/tmp\" cmd=\"id\" exe=\"/usr/bin/sudo\" "
                  "terminal=pts/1 res=success'",
                  T0 + 200, sink);
  en->tick(T0 + 1000, sink);
  CHECK(of_type(events(sink), "session.elevate").empty());
  en->tick(T0 + 2300, sink);
  ev = of_type(events(sink), "session.elevate");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK_EQ(ev[0].fields["command"].get<std::string>(), std::string("id"));

  /* sudo refused. */
  en->user_record(1123,
                  "pid=2002 uid=1000 auid=1000 ses=7 msg='cwd=\"/tmp\" cmd=\"reboot\" exe=\"/usr/bin/sudo\" "
                  "terminal=pts/1 res=failed'",
                  T0 + 300, sink);
  ev = of_type(events(sink), "session.elevate.failure");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK_EQ(ev[0].fields["reason"].get<std::string>(), std::string("denied"));

  /* su with a wrong password, then right. */
  en->user_record(1100,
                  "pid=2100 uid=1000 auid=1000 ses=7 msg='op=PAM:authentication grantors=? acct=\"root\" "
                  "exe=\"/usr/bin/su\" hostname=? addr=? terminal=/dev/pts/1 res=failed'",
                  T0 + 400, sink);
  ev = of_type(events(sink), "session.elevate.failure");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["target"].get<std::string>(), std::string("root"));
    CHECK_EQ(ev[0].severity, 6);
  }
  en->user_record(1105,
                  "pid=2101 uid=0 auid=1000 ses=7 msg='op=PAM:session_open grantors=pam_unix acct=\"root\" "
                  "exe=\"/usr/bin/su\" hostname=? addr=? terminal=/dev/pts/1 res=success'",
                  T0 + 500, sink);
  ev = of_type(events(sink), "session.elevate");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK_EQ(ev[0].fields["via"].get<std::string>(), std::string("su"));

  /* doas: USER_CMD and USER_START give one event, not two. */
  en->user_record(1123,
                  "pid=2150 uid=1000 auid=1000 ses=7 msg='cwd=\"/tmp\" cmd=\"id\" exe=\"/usr/bin/doas\" "
                  "terminal=pts/1 res=success'",
                  T0 + 520, sink);
  en->user_record(1105,
                  "pid=2150 uid=0 auid=1000 ses=7 msg='op=PAM:session_open grantors=pam_unix acct=\"root\" "
                  "exe=\"/usr/bin/doas\" hostname=? addr=? terminal=/dev/pts/1 res=success'",
                  T0 + 530, sink);
  en->tick(T0 + 3000, sink);
  ev = of_type(events(sink), "session.elevate");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["via"].get<std::string>(), std::string("doas"));
    CHECK_EQ(ev[0].fields["command"].get<std::string>(), std::string("id"));
  }

  en->exec(ex(2200, 2101, "/usr/bin/whoami", {"whoami"}, T0 + 600, 0, "/usr/bin/bash"), sink);
  en->exit_status(2200, 0, T0 + 601, sink);
  CHECK_EQ(of_type(events(sink), "cmd.exec").size(), 1u);

  en->user_record(1106,
                  "pid=900 uid=0 auid=1000 ses=7 msg='op=PAM:session_close grantors=pam_unix acct=\"alice\" "
                  "exe=\"/usr/sbin/sshd\" hostname=10.0.0.5 addr=10.0.0.5 terminal=ssh res=success'",
                  T0 + 60000, sink);
  ev = of_type(events(sink), "session.close");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["commands"].get<std::uint64_t>(), 1u);
    CHECK_EQ(ev[0].fields["duration_ms"].get<std::int64_t>(), 60000);
  }
  CHECK(en->sessions_json().empty());

  /* A cron session is not a login. */
  en->user_record(1105,
                  "pid=3000 uid=0 auid=0 ses=12 msg='op=PAM:session_open grantors=pam_unix acct=\"root\" "
                  "exe=\"/usr/sbin/cron\" hostname=? addr=? terminal=cron res=success'",
                  T0, sink);
  CHECK(events(sink).empty());
  Exec cj = ex(3001, 3000, "/bin/sh", {"sh", "-c", "x"}, T0, 0, "/usr/sbin/cron");
  cj.auid = 0;
  cj.ses = 12;
  cj.tty.clear();
  en->exec(cj, sink);
  CHECK_EQ(en->pending(), 0u);
}

TEST_CASE("cmdmon audit exec and exit records") {
  auto control = std::make_shared<CommandControl>(temp_dir() + "/commands.json");
  control->load(CommandsOptions{});
  auto en = engine();
  CommandCollector col(control, en);
  Sink sink;
  col.handle(1300,
             "audit(1700000000.100:42): arch=c000003e syscall=59 success=yes exit=0 a0=55d0 a1=55d1 a2=55d2 a3=0 "
             "items=2 ppid=999999 pid=1600 auid=1000 uid=1000 gid=1000 euid=0 suid=0 fsuid=0 egid=0 sgid=0 "
             "fsgid=0 tty=pts1 ses=7 comm=\"ls\" exe=\"/usr/bin/ls\" key=\"eclipse_cmd\"",
             sink);
  col.handle(1309, "audit(1700000000.100:42): argc=3 a0=\"ls\" a1=\"-la\" a2=2F746D702F6120622063", sink);
  col.handle(1307, "audit(1700000000.100:42): cwd=\"/root\"", sink);
  col.handle(1302, "audit(1700000000.100:42): item=0 name=\"/usr/bin/ls\" inode=1", sink);
  col.handle(1320, "audit(1700000000.100:42): ", sink);
  CHECK_EQ(en->pending(), 1u);
  col.handle(1300,
             "audit(1700000000.300:43): arch=c000003e syscall=231 a0=2 a1=0 a2=0 a3=0 items=0 ppid=999999 "
             "pid=1600 auid=1000 uid=1000 gid=1000 euid=0 tty=pts1 ses=7 comm=\"ls\" exe=\"/usr/bin/ls\"",
             sink);
  col.handle(1320, "audit(1700000000.300:43): ", sink);
  auto ev = of_type(events(sink), "cmd.exec");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    const auto& f = ev[0].fields;
    CHECK_EQ(f["args"].get<std::string>(), std::string("ls -la /tmp/a b c"));
    CHECK_EQ(f["cwd"].get<std::string>(), std::string("/root"));
    CHECK_EQ(f["tty"].get<std::string>(), std::string("pts/1"));
    CHECK_EQ(f["exit"].get<int>(), 2);
    CHECK_EQ(f["run_as"].get<std::string>(), std::string("root"));
    CHECK_EQ(f["source"].get<std::string>(), std::string("audit"));
    CHECK_EQ(f["duration_ms"].get<std::int64_t>(), 200);
    CHECK_EQ(ev[0].ts, 1700000000100LL);
  }

  /* No loginuid: a daemon, ignored. A failed exec: ignored. */
  col.handle(1300,
             "audit(1700000001.000:44): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=1700 "
             "auid=4294967295 uid=0 euid=0 tty=(none) ses=4294967295 comm=\"x\" exe=\"/usr/bin/x\"",
             sink);
  col.handle(1320, "audit(1700000001.000:44): ", sink);
  col.handle(1300,
             "audit(1700000001.000:45): arch=c000003e syscall=59 success=no exit=-2 ppid=1 pid=1701 "
             "auid=1000 uid=1000 euid=1000 tty=pts1 ses=7 comm=\"x\" exe=\"/usr/bin/x\"",
             sink);
  col.handle(1320, "audit(1700000001.000:45): ", sink);
  CHECK_EQ(en->pending(), 0u);
}

TEST_CASE("cmdmon audit long arguments and lost EOE") {
  AuditExecs ae;
  std::vector<AuditExecs::Done> out;
  ae.record(1300,
            "arch=c000003e syscall=59 success=yes exit=0 ppid=5 pid=6 auid=1000 uid=1000 euid=1000 tty=pts0 "
            "ses=3 comm=\"echo\" exe=\"/usr/bin/echo\"",
            T0, 7, out);
  ae.record(1309, "argc=2 a0=\"echo\" a1_len=6 a1[0]=616263 a1[1]=646566", T0, 7, out);
  CHECK(out.empty());
  ae.flush(mono_now_ms() + 3000, out);
  CHECK_EQ(out.size(), 1u);
  if (!out.empty()) {
    CHECK(out[0].exec);
    CHECK_EQ(out[0].e.argv.size(), 2u);
    if (out[0].e.argv.size() == 2) CHECK_EQ(out[0].e.argv[1], std::string("abcdef"));
    CHECK_EQ(out[0].e.tty, std::string("pts/0"));
    CHECK_EQ(out[0].e.path, std::string("/usr/bin/echo"));
  }
  /* Records of other rules without our SYSCALL are dropped. */
  out.clear();
  ae.record(1307, "cwd=\"/\"", T0, 8, out);
  ae.record(1320, "", T0, 8, out);
  CHECK(out.empty());
}

TEST_CASE("cmdmon settings apply, store and load") {
  const std::string path = temp_dir() + "/commands.json";
  CommandControl c(path);
  CommandsOptions d;
  d.scope = "all";
  c.load(d);
  const auto g = c.generation();
  std::string err;
  auto r = c.apply({{"scope", "root"}, {"max_per_minute", 50}}, err);
  CHECK(err.empty());
  CHECK_EQ(r["scope"].get<std::string>(), std::string("root"));
  CHECK(c.generation() > g);
  CHECK(std::filesystem::exists(path));
  CHECK((std::filesystem::status(path).permissions() & std::filesystem::perms::others_read) ==
        std::filesystem::perms::none);

  CommandControl c2(path);
  c2.load(d);
  CHECK_EQ(c2.get().scope, std::string("root"));
  CHECK_EQ(c2.get().max_per_minute, 50);
  CHECK(c2.get().ignore_services == d.ignore_services);

  err.clear();
  CHECK(c.apply({{"scope", "everyone"}}, err).is_null());
  CHECK(!err.empty());
  err.clear();
  CHECK(c.apply({{"max_per_minute", 5}}, err).is_null());
  CHECK(!err.empty());
  err.clear();
  CHECK(c.apply({{"enabled", "yes"}}, err).is_null());
  CHECK(!err.empty());
  err.clear();
  CHECK(c.apply({{"ignore_services", json::array()}}, err).is_null());
  CHECK(!err.empty());
  CHECK_EQ(c.get().scope, std::string("root"));

  /* A broken file falls back to agent.conf. */
  fs::write_file_atomic(path, "{broken", 0600);
  CommandControl c3(path);
  c3.load(d);
  CHECK_EQ(c3.get().scope, std::string("all"));
}

TEST_CASE("cmdmon EDR probe records feed the engine") {
  EdrOptions opt;
  opt.enabled = false;
  auto en = engine();
  auto control = std::make_shared<edr::Control>(temp_dir() + "/edr.json");
  EdrCollector col(opt, control, nullptr, en);
  std::uint32_t kinds = 0;
  col.set_probe(std::make_unique<CmdProbe>(&kinds));
  Sink sink;
  col.tick(T0, sink);
  CHECK((kinds & EDR_KIND_CMD) != 0);
  CHECK((kinds & EDR_KIND_EXEC) == 0);
  CHECK(en->ebpf().has_value() && *en->ebpf());

  edr::Record r;
  r.kind = edr::Kind::Exec;
  r.pid = static_cast<std::uint32_t>(::getpid());
  r.ppid = static_cast<std::uint32_t>(::getppid());
  r.uid = 1000;
  r.euid = 1000;
  r.auid = 1000;
  r.ses = 7;
  r.tty = "pts/2";
  r.comm = "test";
  r.path = "/usr/bin/uptime";
  r.argv = {"uptime"};
  col.handle(r, T0 + 10, sink);
  CHECK_EQ(en->pending(), 1u);
  CHECK(of_type(events(sink), "edr.exec").empty());

  edr::Record x;
  x.kind = edr::Kind::Exit;
  x.pid = r.pid;
  x.exit_code = 0;
  col.handle(x, T0 + 20, sink);
  auto ev = of_type(events(sink), "cmd.exec");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["tty"].get<std::string>(), std::string("pts/2"));
    CHECK_EQ(ev[0].fields["exit"].get<int>(), 0);
    CHECK(!ev[0].fields["cwd"].get<std::string>().empty()); /* this process is alive */
  }

  /* Monitor off: the CMD kind goes away and the probes are unloaded. */
  Settings off;
  off.enabled = false;
  en->configure(off);
  col.tick(T0 + 5000, sink);
  CHECK_EQ(col.fd(), -1);
}
