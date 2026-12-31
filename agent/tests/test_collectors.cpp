/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Phase 1 collector tests: disk, SMART, apt, kernel module, sshd and
 * network parsers, the spike detector, and the SSH collector fed from a
 * temporary auth.log.
 */

#include <unistd.h>
#include <utmp.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

#include "check.hpp"
#include "collectors/collector.hpp"
#include "collectors/disk.hpp"
#include "collectors/modules.hpp"
#include "collectors/net.hpp"
#include "collectors/smart.hpp"
#include "collectors/ssh.hpp"
#include "collectors/updates.hpp"
#include "core/state.hpp"

using namespace eclipse;
using namespace eclipse::collectors;
using nlohmann::json;

namespace {

std::vector<Event> drain_events(Sink& sink) {
  std::vector<Sample> s;
  std::vector<Event> e;
  sink.drain(s, e);
  return e;
}

std::string temp_path(const char* tag) {
  return std::string("/tmp/eclipse-test-") + tag + "-" + std::to_string(::getpid());
}

}

/* ---------------- helpers ---------------- */

TEST_CASE("collectors: slug and printable") {
  CHECK_EQ(slug("/"), std::string("root"));
  CHECK_EQ(slug("/var/lib"), std::string("var_lib"));
  CHECK_EQ(slug("eth0.100"), std::string("eth0_100"));
  CHECK_EQ(printable("a\x01" "b", 10), std::string("a?b"));
  CHECK_EQ(printable("abcdef", 3), std::string("abc"));
}

/* ---------------- disk ---------------- */

TEST_CASE("disk: mounts and selection") {
  auto m = parse_mounts(
      "/dev/sda1 / ext4 rw,relatime 0 0\n"
      "proc /proc proc rw 0 0\n"
      "/dev/sda2 /mnt/my\\040disk xfs ro 0 0\n"
      "/dev/sda1 /var/lib/docker/overlay ext4 rw 0 0\n"
      "tmpfs /run tmpfs rw 0 0\n"
      "/dev/sdb1 /snap/core/1 squashfs ro 0 0\n");
  CHECK_EQ(m.size(), 6u);
  CHECK_EQ(m[2].mount, std::string("/mnt/my disk"));
  CHECK(m[2].readonly);
  auto sel = select_mounts(m, {"/var/lib/docker"});
  CHECK_EQ(sel.size(), 2u);
  if (sel.size() == 2) {
    CHECK_EQ(sel[0].mount, std::string("/"));
    CHECK_EQ(sel[1].mount, std::string("/mnt/my disk"));
  }
  CHECK(is_disk_fs("ext4"));
  CHECK(!is_disk_fs("nfs"));
}

TEST_CASE("disk: diskstats and devices") {
  auto d = parse_diskstats(
      "   8       0 sda 100 0 2000 50 300 0 4000 60 0 70 110 0 0 0 0\n"
      "   7       0 loop0 1 0 2 0 0 0 0 0 0 0 0\n");
  CHECK(d.count("sda") == 1);
  CHECK_EQ(d["sda"].sectors_read, 2000u);
  CHECK_EQ(d["sda"].sectors_written, 4000u);
  CHECK_EQ(d["sda"].io_ms, 70u);
  CHECK(is_ignored_block_device("loop0"));
  CHECK(is_ignored_block_device("zram0"));
  CHECK(!is_ignored_block_device("nvme0n1"));
  CHECK(is_stacked_block_device("dm-0"));
  CHECK(!is_stacked_block_device("sda"));
  auto u = unique_slugs({"a.b", "a_b", "c"});
  CHECK_EQ(u[0], std::string("a_b"));
  CHECK_EQ(u[1], std::string("a_b_2"));
}

/* ---------------- SMART ---------------- */

TEST_CASE("smart: scan validation") {
  auto j = json::parse(R"({"devices":[
    {"name":"/dev/sda","type":"sat"},
    {"name":"/dev/../etc/passwd","type":"sat"},
    {"name":"/dev/nvme0","type":"nvme"},
    {"name":"/dev/sdb; rm","type":"sat"},
    {"name":"/dev/sdc","type":"sat;x"}]})");
  auto d = parse_smart_scan(j);
  CHECK_EQ(d.size(), 2u);
  if (d.size() == 2) CHECK_EQ(d[1].name, std::string("/dev/nvme0"));
}

TEST_CASE("smart: ata report and events") {
  auto j = json::parse(R"({
    "device":{"name":"/dev/sda","type":"sat","protocol":"ATA"},
    "model_name":"Disk X","serial_number":"S1","smart_status":{"passed":true},
    "temperature":{"current":38},"power_on_time":{"hours":1200},
    "ata_smart_attributes":{"table":[
      {"id":5,"value":100,"raw":{"value":8}},
      {"id":197,"value":100,"raw":{"value":0}},
      {"id":177,"value":15,"raw":{"value":0}}]}})");
  auto s = parse_smartctl(j);
  CHECK_EQ(s.health, std::string("passed"));
  CHECK_EQ(s.reallocated.value_or(-1), 8.0);
  CHECK_EQ(s.pending.value_or(-1), 0.0);
  CHECK_EQ(s.wear_pct.value_or(-1), 85.0);
  CHECK_EQ(s.temperature_c.value_or(-1), 38.0);

  json prev = smart_to_json(s);
  prev["reallocated"] = 2;
  prev["wear_pct"] = 70;
  auto ev = smart_events(s, prev, 1000);
  bool degraded = false, wear = false;
  for (auto& e : ev) {
    if (e.type == "disk.smart.degraded") degraded = true;
    if (e.type == "disk.smart.wear") wear = true;
  }
  CHECK(degraded);
  CHECK(wear);
  CHECK(smart_events(s, smart_to_json(s), 1000).empty());
}

TEST_CASE("smart: nvme spare below threshold is failed") {
  auto j = json::parse(R"({"device":{"name":"/dev/nvme0","type":"nvme"},"smart_status":{"passed":true},
    "nvme_smart_health_information_log":{"critical_warning":1,"available_spare":5,
    "available_spare_threshold":10,"percentage_used":3,"media_errors":0,"temperature":40}})");
  auto s = parse_smartctl(j);
  CHECK_EQ(s.health, std::string("failed"));
  auto ev = smart_events(s, json(), 5);
  CHECK(!ev.empty());
  if (!ev.empty()) {
    CHECK_EQ(ev[0].type, std::string("disk.smart.failed"));
    CHECK_EQ(ev[0].severity, 12);
  }
  CHECK_EQ(parse_smartctl(json::parse("[1,2]")).health, std::string("unknown"));
}

/* ---------------- updates ---------------- */

TEST_CASE("updates: apt history") {
  const char* text =
      "\n"
      "Start-Date: 2026-11-10  10:00:00\n"
      "Commandline: apt-get install -y curl\n"
      "Requested-By: alice (1000)\n"
      "Install: curl:amd64 (8.5.0-2), libcurl4:amd64 (8.5.0-2, automatic)\n"
      "Upgrade: openssl:amd64 (3.0.13-0ubuntu3, 3.0.13-0ubuntu3.4)\n"
      "Remove: nano:amd64 (7.2-2)\n"
      "End-Date: 2026-11-10  10:00:05\n"
      "\n"
      "Start-Date: 2026-11-10  11:00:00\n"
      "Commandline: apt-get upgrade\n";
  auto h = parse_apt_history(text);
  CHECK_EQ(h.transactions.size(), 1u);
  CHECK(h.consumed > 0 && h.consumed < std::strlen(text));
  if (h.transactions.empty()) return;
  const auto& t = h.transactions[0];
  CHECK_EQ(t.commandline, std::string("apt-get install -y curl"));
  CHECK_EQ(t.actions.size(), 3u);
  CHECK(t.end_ms - t.start_ms == 5000);
  auto ev = apt_events(t);
  int install = 0, upgrade = 0, remove = 0;
  for (auto& e : ev) {
    if (e.type == "package.install") install++;
    if (e.type == "package.upgrade") upgrade++;
    if (e.type == "package.remove") {
      remove++;
      CHECK_EQ(e.severity, 5);
    }
  }
  CHECK_EQ(install, 1);
  CHECK_EQ(upgrade, 1);
  CHECK_EQ(remove, 1);

  /* Found by fuzz_logs: a huge year overflowed the millisecond product.
     Such dates now read as 0 instead. */
  auto bad = parse_apt_history(
      "Start-Date: 2147483647-12-31  23:59:59\n"
      "Install: x (1)\n"
      "End-Date: -900000000-1-1  0:0:0\n\n");
  for (const auto& b : bad.transactions) {
    CHECK_EQ(b.start_ms, 0);
    CHECK_EQ(b.end_ms, 0);
  }
}

TEST_CASE("updates: package lists and simulation") {
  auto p = parse_apt_packages("upgrade", "a:amd64 (1.0, 1.1), b (2.0 (x), 2.1)");
  CHECK_EQ(p.size(), 2u);
  if (p.size() == 2) {
    CHECK_EQ(p[0].name, std::string("a:amd64"));
    CHECK_EQ(p[0].to, std::string("1.1"));
  }
  auto s = parse_apt_simulation(
      "Reading package lists...\n"
      "Inst openssl [3.0.13-0ubuntu3] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])\n"
      "Inst vim [2:9.1.0016-1] (2:9.1.0016-1ubuntu7 Ubuntu:24.04/noble-updates [amd64])\n"
      "Conf openssl (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])\n");
  CHECK_EQ(s.size(), 2u);
  if (s.size() == 2) {
    CHECK(s[0].security);
    CHECK(!s[1].security);
    CHECK_EQ(s[1].from, std::string("2:9.1.0016-1"));
  }
}

/* ---------------- kernel modules ---------------- */

TEST_CASE("modules: proc modules and taint") {
  auto m = parse_proc_modules(
      "nf_tables 376832 3 nft_chain_nat,nft_compat, Live 0x0000000000000000\n"
      "evil 16384 0 - Live 0x0000000000000000 (OE)\n");
  CHECK_EQ(m.size(), 2u);
  if (m.size() == 2) {
    CHECK_EQ(m[0].used_by.size(), 2u);
    CHECK_EQ(m[1].flags, std::string("OE"));
    CHECK(m[1].used_by.empty());
  }
  CHECK_EQ(taint_letters(0), std::string(""));
  CHECK_EQ(taint_letters((1u << 12) | (1u << 13)), std::string("OE"));
}

TEST_CASE("modules: audit records") {
  std::int64_t ts = 0;
  std::uint64_t serial = 0;
  std::string_view rest;
  CHECK(parse_audit_header("audit(1700000000.123:456): arch=c000003e syscall=313 success=yes", ts, serial, rest));
  CHECK_EQ(ts, 1700000000123LL);
  CHECK_EQ(serial, 456u);
  /* Found by fuzz_logs: seconds * 1000 used to overflow. */
  CHECK(!parse_audit_header("audit(170000000700000000.1:1): x=1", ts, serial, rest));
  CHECK(!parse_audit_header("audit(-5.1:1): x=1", ts, serial, rest));
  auto f = parse_audit_fields("arch=c000003e syscall=313 comm=\"insmod\" exe=2F7573722F62696E2F6B6D6F64 key=\"eclipse_mod\"");
  CHECK_EQ(f["comm"], std::string("insmod"));
  CHECK_EQ(f["exe"], std::string("/usr/bin/kmod"));
  /* Phase 27h: the end of msg is its last quote, and it is not cut at 512. */
  const std::string cmd(2000, 'a');
  f = parse_audit_fields("pid=1 msg='cmd=\"" + cmd + "'x\" res=success'");
  CHECK_EQ(f["msg"], "cmd=\"" + cmd + "'x\" res=success");
  f = parse_audit_fields("pid=1 subj=snap.x.y (enforce) msg='cmd=\"id\" res=success'");
  CHECK_EQ(f["msg"], std::string("cmd=\"id\" res=success"));
  f = parse_audit_fields("msg='open");
  CHECK_EQ(f["msg"], std::string("open"));
  f = parse_audit_fields("msg='");
  CHECK_EQ(f["msg"], std::string());
  f = parse_audit_fields("name=" + cmd);
  CHECK_EQ(f["name"].size(), 512u);
  CHECK_EQ(module_syscall(0xC000003E, 313), std::string("finit_module"));
  CHECK_EQ(module_syscall(0xC000003E, 176), std::string("delete_module"));
  CHECK_EQ(module_syscall(0xC000003E, 1), std::string(""));

  ModulesOptions opt;
  opt.audit = false;
  StateStore st("");
  ModulesCollector c(opt, &st, "/nonexistent");
  Sink sink;
  c.handle_audit(1300,
                 "audit(1700000000.123:77): arch=c000003e syscall=313 success=yes exit=0 auid=1000 uid=0 "
                 "comm=\"insmod\" exe=\"/usr/bin/kmod\" key=\"eclipse_mod\"",
                 sink);
  c.handle_audit(1330, "audit(1700000000.123:77): name=\"evil\"", sink);
  c.handle_audit(1320, "audit(1700000000.123:77): ", sink);
  auto ev = drain_events(sink);
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].type, std::string("kernel.module.load"));
    CHECK_EQ(ev[0].fields.value("module", std::string()), std::string("evil"));
  }
}

/* ---------------- ssh ---------------- */

TEST_CASE("ssh: accepted and failed") {
  auto e = parse_sshd_message("Accepted publickey for alice from 10.0.0.5 port 50022 ssh2: ED25519 SHA256:abc", 1);
  CHECK(e.has_value());
  if (e) {
    CHECK_EQ(e->type, std::string("ssh.login.success"));
    CHECK_EQ(e->severity, 3);
    CHECK_EQ(e->fields["user"].get<std::string>(), std::string("alice"));
    CHECK_EQ(e->fields["src_ip"].get<std::string>(), std::string("10.0.0.5"));
    CHECK_EQ(e->fields["src_port"].get<int>(), 50022);
    CHECK_EQ(e->fields["key_type"].get<std::string>(), std::string("ED25519"));
  }
  e = parse_sshd_message("Accepted password for root from 2001:db8::1 port 22 ssh2", 1);
  CHECK(e && e->severity == 7 && e->fields["src_ip"] == "2001:db8::1");

  e = parse_sshd_message("Failed password for invalid user admin from 1.2.3.4 port 4444 ssh2", 1);
  CHECK(e.has_value());
  if (e) {
    CHECK_EQ(e->type, std::string("ssh.login.failure"));
    CHECK_EQ(e->fields["user"].get<std::string>(), std::string("admin"));
    CHECK(e->fields["invalid_user"].get<bool>());
  }
}

TEST_CASE("ssh: spoofed user name cannot fake the address") {
  auto e = parse_sshd_message(
      "Failed password for invalid user x from 6.6.6.6 port 1 from 1.2.3.4 port 4444 ssh2", 1);
  CHECK(e.has_value());
  if (e) {
    CHECK_EQ(e->fields["src_ip"].get<std::string>(), std::string("1.2.3.4"));
    CHECK_EQ(e->fields["user"].get<std::string>(), std::string("x from 6.6.6.6 port 1"));
  }
}

TEST_CASE("ssh: other messages") {
  auto t = [](const char* m) {
    auto e = parse_sshd_message(m, 1);
    return e ? e->type : std::string("-");
  };
  CHECK_EQ(t("Invalid user oracle from 5.6.7.8 port 1234"), std::string("ssh.invalid_user"));
  CHECK_EQ(t("error: maximum authentication attempts exceeded for root from 5.6.7.8 port 1 ssh2 [preauth]"),
           std::string("ssh.max_attempts"));
  CHECK_EQ(t("Connection closed by authenticating user root 5.6.7.8 port 1 [preauth]"),
           std::string("ssh.login.abort"));
  CHECK_EQ(t("Disconnected from user alice 10.0.0.5 port 50022"), std::string("ssh.session.close"));
  CHECK_EQ(t("Connection closed by 5.6.7.8 port 1 [preauth]"), std::string("ssh.scan"));
  CHECK_EQ(t("Did not receive identification string from 5.6.7.8 port 1"), std::string("ssh.scan"));
  CHECK_EQ(t("Server listening on 0.0.0.0 port 22."), std::string("ssh.daemon.start"));
  CHECK_EQ(t("Received signal 15; terminating."), std::string("ssh.daemon.stop"));
  CHECK_EQ(t("pam_unix(sshd:session): session opened for user alice"), std::string("-"));
  CHECK_EQ(t("Connection closed by 5.6.7.8 port 1"), std::string("-"));

  auto e = parse_sshd_message("message repeated 3 times: [ Failed password for root from 9.9.9.9 port 22 ssh2]", 1);
  CHECK(e.has_value());
  if (e) CHECK_EQ(e->fields["count"].get<int>(), 3);
}

TEST_CASE("ssh: syslog lines") {
  SyslogLine l;
  CHECK(parse_syslog_line("2026-11-10T12:00:00.500+02:00 web1 sshd[123]: Accepted password for a from 1.1.1.1 port 2 ssh2",
                          0, l));
  CHECK_EQ(l.tag, std::string_view("sshd"));
  CHECK_EQ(l.ts, 1794304800500LL);
  CHECK(l.message.substr(0, 8) == "Accepted");
  CHECK(parse_syslog_line("Nov  3 04:05:06 web1 sshd-session[9]: Invalid user x from 1.1.1.1 port 2",
                          1794304800000LL, l));
  CHECK_EQ(l.tag, std::string_view("sshd-session"));
  CHECK(!parse_syslog_line("garbage", 0, l));
}

TEST_CASE("ssh: utmp records") {
  struct utmp u[3];
  std::memset(u, 0, sizeof u);
  u[0].ut_type = USER_PROCESS;
  std::strcpy(u[0].ut_user, "alice");
  std::strcpy(u[0].ut_line, "pts/0");
  std::strcpy(u[0].ut_host, "10.0.0.5");
  u[0].ut_tv.tv_sec = 1700000000;
  u[1].ut_type = DEAD_PROCESS;
  u[2].ut_type = USER_PROCESS;
  std::strcpy(u[2].ut_user, "bob");
  auto v = parse_utmp(std::string_view(reinterpret_cast<const char*>(u), sizeof u));
  CHECK_EQ(v.size(), 2u);
  if (v.size() == 2) {
    CHECK_EQ(v[0].host, std::string("10.0.0.5"));
    CHECK_EQ(v[0].ts, 1700000000000LL);
    CHECK_EQ(v[1].user, std::string("bob"));
  }
}

TEST_CASE("ssh: collector tails auth.log") {
  const std::string log = temp_path("auth");
  std::remove(log.c_str());
  {
    std::ofstream f(log);
    f << "Nov 10 10:00:00 h sshd[1]: Accepted password for old from 1.1.1.1 port 2 ssh2\n";
  }
  SshOptions opt;
  opt.source = "auth.log";
  opt.auth_log = log;
  StateStore st("");
  SshCollector c(opt, &st, nullptr, "/nonexistent-utmp", "/nonexistent-wtmp");
  Sink sink;
  c.tick(wall_now_ms(), sink);
  CHECK(drain_events(sink).empty()); /* first run starts at the end */
  {
    std::ofstream f(log, std::ios::app);
    f << "Nov 10 10:00:01 h sshd[2]: Failed password for root from 2.2.2.2 port 3 ssh2\n";
    f << "Nov 10 10:00:02 h cron[3]: Accepted password for nope from 3.3.3.3 port 4 ssh2\n";
    f << "Nov 10 10:00:03 h sshd[2]: Accepted publickey for bob from 2.2.2.2 port 3 ssh2: RSA SHA256:x\n";
    f << "Nov 10 10:00:04 h sshd[2]: partial line without newline";
  }
  c.tick(wall_now_ms(), sink);
  auto ev = drain_events(sink);
  CHECK_EQ(ev.size(), 2u);
  if (ev.size() == 2) {
    CHECK_EQ(ev[0].type, std::string("ssh.login.failure"));
    CHECK_EQ(ev[1].type, std::string("ssh.login.success"));
    CHECK(ev[1].raw.find("bob") != std::string::npos);
  }
  {
    std::ofstream f(log, std::ios::trunc);
    f << "Nov 10 10:01:00 h sshd[5]: Invalid user zz from 4.4.4.4 port 9\n";
  }
  c.tick(wall_now_ms(), sink);
  ev = drain_events(sink);
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK_EQ(ev[0].type, std::string("ssh.invalid_user"));
  CHECK(sink.sections().contains("logins"));
  std::remove(log.c_str());
}

/* ---------------- network ---------------- */

TEST_CASE("net: proc net dev") {
  auto d = parse_net_dev(
      "Inter-|   Receive                                                |  Transmit\n"
      " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
      "    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n"
      "  eth0: 5000 50 0 2 0 0 0 0 7000 70 0 1 0 0 0 0\n");
  CHECK_EQ(d.size(), 2u);
  CHECK_EQ(d["eth0"].rx_bytes, 5000u);
  CHECK_EQ(d["eth0"].rx_drop, 2u);
  CHECK_EQ(d["eth0"].tx_packets, 70u);
  CHECK_EQ(d["eth0"].tx_drop, 1u);
  CHECK(iface_ignored("veth123", {"lo", "veth*"}));
  CHECK(!iface_ignored("eth0", {"lo", "veth*"}));
}

TEST_CASE("net: proc net tcp") {
  TcpStats st;
  parse_proc_net_tcp(
      "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
      "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n"
      "   1: 0100000A:0016 0500000A:C350 01 00000000:00000000 00:00000000 00000000     0        0 2\n"
      "   2: 0100000A:0016 0600000A:C351 03 00000000:00000000 00:00000000 00000000     0        0 3\n",
      false, st);
  CHECK_EQ(st.listen, 1u);
  CHECK_EQ(st.established, 1u);
  CHECK_EQ(st.syn_recv, 1u);
  /* Test hosts are little endian: 0500000A is 10.0.0.5. */
  CHECK(st.est_sources.count("10.0.0.5") == 1);
  parse_proc_net_tcp(
      "  sl  local_address rem_address st\n"
      "   0: 00000000000000000000000000000000:0016 0000000000000000FFFF00000600000A:C350 03 0\n",
      true, st);
  CHECK_EQ(st.syn_recv, 2u);
  CHECK_EQ(st.syn_sources["10.0.0.6"], 2u);
  auto top = top_sources(st.syn_sources, 5);
  CHECK_EQ(top.size(), 1u);
}

TEST_CASE("net: spike detector") {
  SpikeDetector::Params p;
  p.z = 4;
  p.consecutive = 3;
  p.warmup = 20;
  p.floor = 1000;
  SpikeDetector d(p);
  int starts = 0, ends = 0;
  for (int i = 0; i < 60; ++i) {
    auto c = d.update(500 + (i % 5) * 10);
    CHECK(c == SpikeDetector::Change::None);
  }
  for (int i = 0; i < 6; ++i) {
    if (d.update(100000) == SpikeDetector::Change::Start) starts++;
  }
  CHECK_EQ(starts, 1);
  CHECK(d.active());
  CHECK(!d.by_ceiling());
  for (int i = 0; i < 6; ++i) {
    if (d.update(520) == SpikeDetector::Change::End) ends++;
  }
  CHECK_EQ(ends, 1);
  CHECK(!d.active());
  CHECK_EQ(d.peak(), 100000.0);

  /* Below the floor a big relative jump is not a spike. */
  SpikeDetector q(p);
  for (int i = 0; i < 40; ++i) q.update(10);
  for (int i = 0; i < 5; ++i) CHECK(q.update(900) == SpikeDetector::Change::None);

  /* Ceiling fires even before warmup. */
  p.ceiling = 5000;
  SpikeDetector r(p);
  int rs = 0;
  for (int i = 0; i < 4; ++i) rs += r.update(9000) == SpikeDetector::Change::Start;
  CHECK_EQ(rs, 1);
  CHECK(r.by_ceiling());
}
