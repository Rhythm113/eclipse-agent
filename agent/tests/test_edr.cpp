/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Tests for Phase 14: EDR. The pure parts (record decoding, secret
 * masking, write classification, patterns, the learning table, profiles
 * and the edr.set control) run everywhere; the collector is driven with a
 * fake probe and records that point at the test process itself, so no
 * eBPF or root is needed.
 */

#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#include "check.hpp"
#include "collectors/edr.hpp"
#include "core/load.hpp"
#include "edr/btf_fix.hpp"
#include "edr/edr.hpp"
#include "edr_events.h"

using namespace eclipse;
using namespace eclipse::collectors;
using nlohmann::json;

/* glibc before 2.28 has no name for it (the universal toolchain). */
#ifndef SYS_renameat2
#if defined(__x86_64__)
#define SYS_renameat2 316
#else
#define SYS_renameat2 276
#endif
#endif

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

std::string temp_dir() {
  char tmpl[] = "/tmp/eclipse-edr-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? d : "/tmp";
}

class FakeProbe : public edr::Probe {
 public:
  explicit FakeProbe(std::uint32_t* kinds) : kinds_(kinds) {}
  int fd() const override { return -1; }
  int consume(const std::function<void(const void*, std::size_t)>& fn) override {
    (void)fn;
    return 0;
  }
  bool set_kinds(std::uint32_t k) override {
    *kinds_ = k;
    return true;
  }
  std::uint64_t drops() const override { return 7; }
  std::vector<edr::ProbeState> probes() const override { return {{"exec", true, ""}, {"file", false, "test"}}; }

 private:
  std::uint32_t* kinds_;
};

edr::Record exec_rec(const std::string& path, std::vector<std::string> argv) {
  edr::Record r;
  r.kind = edr::Kind::Exec;
  r.pid = static_cast<std::uint32_t>(::getpid());
  r.ppid = static_cast<std::uint32_t>(::getppid());
  r.uid = static_cast<std::uint32_t>(::getuid());
  r.comm = "test";
  r.path = path;
  r.argv = std::move(argv);
  return r;
}

edr::Record net_rec(edr::Kind k, const std::string& raddr, std::uint16_t rport, std::uint16_t lport = 40000) {
  edr::Record r;
  r.kind = k;
  r.pid = static_cast<std::uint32_t>(::getpid());
  r.uid = static_cast<std::uint32_t>(::getuid());
  r.comm = "test";
  r.family = 4;
  r.laddr = "10.1.1.1";
  r.lport = lport;
  r.raddr = raddr;
  r.rport = rport;
  return r;
}

edr::Record file_rec(const std::string& path) {
  edr::Record r;
  r.kind = edr::Kind::File;
  r.pid = static_cast<std::uint32_t>(::getpid());
  r.uid = static_cast<std::uint32_t>(::getuid());
  r.comm = "test";
  r.path = path;
  return r;
}

}

TEST_CASE("edr decode exec record") {
  edr_exec e{};
  e.h.type = EDR_EV_EXEC;
  e.h.pid = 42;
  e.h.ppid = 1;
  e.h.uid = 1000;
  std::memcpy(e.h.comm, "bash", 4);
  std::strcpy(e.path, "/usr/bin/curl");
  const char args[] = "curl\0-s\0https://example.org";
  std::memcpy(e.args, args, sizeof(args));
  e.args_len = sizeof(args) - 1;
  edr::Record r;
  CHECK(edr::decode(&e, sizeof(e), r));
  CHECK(r.kind == edr::Kind::Exec);
  CHECK_EQ(r.pid, 42u);
  CHECK_EQ(r.uid, 1000u);
  CHECK_EQ(r.comm, std::string("bash"));
  CHECK_EQ(r.path, std::string("/usr/bin/curl"));
  CHECK_EQ(r.argv.size(), 3u);
  CHECK_EQ(r.argv[2], std::string("https://example.org"));
  CHECK(!edr::decode(&e, sizeof(e) - 1, r));
  CHECK(!edr::decode(&e, 4, r));

  /* args_len larger than the buffer is cut, not trusted. */
  e.args_len = 100000;
  CHECK(edr::decode(&e, sizeof(e), r));
}

TEST_CASE("edr decode network and file records") {
  edr_net n{};
  n.h.type = EDR_EV_CONNECT;
  n.family = AF_INET;
  n.lport = 51000;
  n.rport = 443;
  const unsigned char l4[] = {10, 0, 0, 2}, r4[] = {93, 184, 216, 34};
  std::memcpy(n.laddr, l4, 4);
  std::memcpy(n.raddr, r4, 4);
  edr::Record r;
  CHECK(edr::decode(&n, sizeof(n), r));
  CHECK(r.kind == edr::Kind::Connect);
  CHECK_EQ(r.laddr, std::string("10.0.0.2"));
  CHECK_EQ(r.raddr, std::string("93.184.216.34"));
  CHECK_EQ(r.rport, 443);
  CHECK_EQ(r.family, 4);
  /* A record from the kernel always stands for one connection or more. */
  CHECK_EQ(r.count, 1u);
  n.count = 5;
  CHECK(edr::decode(&n, sizeof(n), r));
  CHECK_EQ(r.count, 5u);
  n.count = 0;
  CHECK(edr::decode(&n, sizeof(n), r));
  CHECK_EQ(r.count, 1u);

  /* IPv4 on an IPv6 socket reads as IPv4. */
  edr_net m{};
  m.h.type = EDR_EV_ACCEPT;
  m.family = AF_INET6;
  const unsigned char mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 9};
  std::memcpy(m.laddr, mapped, 16);
  std::memcpy(m.raddr, mapped, 16);
  CHECK(edr::decode(&m, sizeof(m), r));
  CHECK(r.kind == edr::Kind::Accept);
  CHECK_EQ(r.raddr, std::string("192.168.1.9"));
  CHECK_EQ(r.family, 4);

  m.raddr[10] = 0;
  m.raddr[15] = 1;
  m.laddr[10] = 0;
  m.laddr[15] = 1;
  CHECK(edr::decode(&m, sizeof(m), r));
  CHECK_EQ(r.family, 6);

  m.family = 99;
  CHECK(!edr::decode(&m, sizeof(m), r));

  edr_file f{};
  f.h.type = EDR_EV_FILE;
  std::strcpy(f.path, "/etc/cron.d/backup");
  CHECK(edr::decode(&f, sizeof(f), r));
  CHECK(r.kind == edr::Kind::File);
  CHECK_EQ(r.path, std::string("/etc/cron.d/backup"));
  f.path[0] = 0;
  CHECK(!edr::decode(&f, sizeof(f), r));

  edr_head h{};
  h.type = 77;
  CHECK(!edr::decode(&h, sizeof(h), r));
}

namespace {

/* A change record as the kernel fills it: names from the file up. */
edr_change change(std::uint32_t op, const std::vector<std::string>& up, std::uint32_t flags = 0) {
  edr_change c{};
  c.h.type = EDR_EV_CHANGE;
  c.h.pid = 42;
  c.op = op;
  c.flags = flags;
  std::string s;
  for (const auto& n : up) s += n + '\0';
  std::memcpy(c.names, s.data(), std::min(s.size(), sizeof(c.names)));
  c.len = static_cast<std::uint32_t>(s.size());
  return c;
}

}

TEST_CASE("edr decode change records") {
  edr::Record r;
  auto c = change(EDR_OP_RENAME, {"job", "cron.d", "etc"});
  CHECK(edr::decode(&c, sizeof(c), r));
  CHECK(r.kind == edr::Kind::File);
  CHECK_EQ(r.path, std::string("/etc/cron.d/job"));
  CHECK_EQ(r.op, std::string("rename"));
  CHECK(!r.setid && !r.holds && !r.source);

  c = change(EDR_OP_LINK, {"crontab", "etc"}, EDR_CHG_SOURCE);
  CHECK(edr::decode(&c, sizeof(c), r));
  CHECK_EQ(r.op, std::string("link"));
  CHECK(r.source);
  c = change(EDR_OP_SYMLINK, {".ssh", "root"}, EDR_CHG_HOLDS);
  CHECK(edr::decode(&c, sizeof(c), r));
  CHECK_EQ(r.op, std::string("symlink"));
  CHECK(r.holds);
  c = change(EDR_OP_MODE, {"x", "tmp"}, EDR_CHG_SETID | EDR_CHG_ANYWHERE);
  c.mode = 0104755;
  c.owner = 33;
  CHECK(edr::decode(&c, sizeof(c), r));
  CHECK_EQ(r.op, std::string("mode"));
  CHECK_EQ(r.mode, 04755u);
  CHECK_EQ(r.owner, 33u);
  CHECK(r.setid);
  /* The walk ended early: the path must not look complete. */
  c.flags |= EDR_CHG_PARTIAL;
  CHECK(edr::decode(&c, sizeof(c), r));
  CHECK_EQ(r.path, std::string("/.../tmp/x"));

  /* What the kernel never sends is refused, not repaired. */
  c = change(9, {"job"});
  CHECK(!edr::decode(&c, sizeof(c), r));
  c = change(EDR_OP_RENAME, {"job", "", "etc"});
  CHECK(!edr::decode(&c, sizeof(c), r));
  c = change(EDR_OP_RENAME, {"a/b", "etc"});
  CHECK(!edr::decode(&c, sizeof(c), r));
  c = change(EDR_OP_RENAME, {});
  CHECK(!edr::decode(&c, sizeof(c), r));
  c = change(EDR_OP_RENAME, {"job", "etc"});
  c.len -= 1; /* the last NUL is outside */
  CHECK(!edr::decode(&c, sizeof(c), r));
  c = change(EDR_OP_RENAME, {std::string(255, 'n'), std::string(255, 'm')});
  CHECK_EQ(c.len, 512u);
  CHECK(edr::decode(&c, sizeof(c), r));
  CHECK_EQ(r.path.size(), 512u);
  c.len = 100000; /* cut to the buffer, not trusted */
  CHECK(edr::decode(&c, sizeof(c), r));
  CHECK(!edr::decode(&c, sizeof(c) - 1, r));

  /* A file opened for writing tells its mode too. */
  edr_file f{};
  f.h.type = EDR_EV_FILE;
  std::strcpy(f.path, "/var/tmp/x");
  f.mode = 0104755;
  CHECK(edr::decode(&f, sizeof(f), r));
  CHECK_EQ(r.op, std::string("write"));
  CHECK(r.setid);
  f.mode = 0102745; /* setgid without group execute does nothing */
  CHECK(edr::decode(&f, sizeof(f), r));
  CHECK(!r.setid);
  f.mode = 0102755;
  CHECK(edr::decode(&f, sizeof(f), r));
  CHECK(r.setid);
}

TEST_CASE("edr classify changes") {
  auto rec = [](const char* op, const char* path, bool holds = false, bool source = false, bool setid = false) {
    edr::Record r;
    r.kind = edr::Kind::File;
    r.op = op;
    r.path = path;
    r.holds = holds;
    r.source = source;
    r.setid = setid;
    return edr::classify(r);
  };
  /* The same answer as for a write, so a learned profile keeps fitting. */
  CHECK_EQ(rec("rename", "/etc/cron.d/job").what, std::string("cron"));
  CHECK_EQ(rec("rename", "/etc/cron.d/job.dpkg-new").target, std::string("/etc/cron.d/job"));
  CHECK_EQ(rec("link", "/etc/systemd/system/x.service").what, std::string("service"));
  CHECK_EQ(rec("symlink", "/etc/systemd/system/multi-user.target.wants/x.service", true).what, std::string("service"));
  CHECK_EQ(rec("mode", "/etc/shadow").what, std::string("account"));
  CHECK_EQ(rec("rename", "/etc/hosts").kind, std::string("file"));
  CHECK(rec("rename", "/home/bob/notes.txt").kind.empty());

  /* A folder or a symbolic link counts as what it may hold. */
  auto h = rec("rename", "/root/.ssh", true);
  CHECK_EQ(h.kind, std::string("persist"));
  CHECK_EQ(h.what, std::string("ssh_key"));
  CHECK_EQ(h.target, std::string("/root/.ssh"));
  CHECK_EQ(rec("symlink", "/home/bob/.ssh", true).what, std::string("ssh_key"));
  CHECK_EQ(rec("rename", "/home/bob/.config", true).what, std::string("service"));
  CHECK_EQ(rec("rename", "/etc/cron.d", true).what, std::string("cron"));
  CHECK_EQ(rec("rename", "/var/spool/cron", true).what, std::string("cron"));
  CHECK_EQ(rec("symlink", "/etc/systemd/system", true).what, std::string("service"));
  CHECK_EQ(rec("symlink", "/etc/alternatives/vi", true).kind, std::string("file"));
  CHECK(rec("rename", "/home/bob/project", true).kind.empty());
  /* The folders above those places. */
  CHECK_EQ(rec("rename", "/var/spool", true).what, std::string("cron"));
  CHECK_EQ(rec("symlink", "/var", true).what, std::string("cron"));
  CHECK_EQ(rec("rename", "/etc/systemd", true).what, std::string("service"));
  CHECK_EQ(rec("rename", "/home/bob", true).what, std::string("startup"));
  CHECK_EQ(rec("symlink", "/root", true).what, std::string("startup"));

  /* Made-up names of a moment, apart from the real one. */
  CHECK_EQ(rec("mode", "/srv/copy/usr/bin/.sudo.Ab12Cd", false, false, true).target,
           std::string("/srv/copy/usr/bin/.sudo.*"));
  CHECK_EQ(rec("symlink", "/etc/systemd/system/CuX3f9aZ", true).target, std::string("/etc/systemd/system/Cu*"));
  CHECK_EQ(rec("symlink", "/etc/systemd/system/.#cron.service0123456789abcdef", true).target,
           std::string("/etc/systemd/system/cron.service*"));
  CHECK_EQ(rec("rename", "/etc/cron.d/.my.backup").target, std::string("/etc/cron.d/.my.backup"));
  CHECK_EQ(rec("write", "/etc/cron.d/CuX3f9aZ").target, std::string("/etc/cron.d/CuX3f9aZ"));

  /* Names that are not UTF-8 still give a target JSON can hold. */
  CHECK_EQ(rec("write", "/home/bob/.ssh/authorized_keys\xff").target, std::string("/home/bob/.ssh/authorized_keys?"));
  CHECK_EQ(rec("mode", "/tmp/\xc3\x28", false, false, true).target, std::string("/tmp/?("));
  CHECK_EQ(rec("mode", "/tmp/\xc3\xa9", false, false, true).target, std::string("/tmp/\xc3\xa9"));
  /* A plain file with such a name holds nothing. */
  CHECK(rec("rename", "/root/.ssh").kind.empty());

  /* A second name for a watched file. */
  CHECK_EQ(rec("link", "/etc/crontab", false, true).what, std::string("cron"));
  CHECK(rec("link", "/etc/hosts", false, true).kind.empty());

  /* Setuid counts anywhere. */
  auto s = rec("mode", "/var/tmp/x", false, false, true);
  CHECK_EQ(s.kind, std::string("persist"));
  CHECK_EQ(s.what, std::string("setuid"));
  CHECK_EQ(s.target, std::string("/var/tmp/x"));
  CHECK_EQ(rec("mode", "/usr/bin/sudo.dpkg-new", false, false, true).target, std::string("/usr/bin/sudo"));

  /* Image layers differ in every pull. */
  CHECK_EQ(edr::setid_target("/var/lib/docker/overlay2/0f3a9c0d1e2f/diff/usr/bin/su"),
           std::string("/var/lib/docker/overlay2/*/diff/usr/bin/su"));
  CHECK_EQ(edr::setid_target("/var/lib/containerd/tmpmounts/containerd-mount3021459/usr/bin/su"),
           std::string("/var/lib/containerd/tmpmounts/containerd-mount*/usr/bin/su"));
  CHECK_EQ(edr::setid_target("/x/snapshots/12/fs/su"), std::string("/x/snapshots/*/fs/su"));
  CHECK_EQ(edr::setid_target("/opt/php8.3/bin/su1234567"), std::string("/opt/php8.3/bin/su1234567"));
  CHECK_EQ(edr::setid_target("/su"), std::string("/su"));
}

TEST_CASE("edr split_args bounds") {
  std::string many;
  for (int i = 0; i < 200; ++i) many += std::string("a") + '\0';
  CHECK_EQ(edr::split_args(many.data(), many.size()).size(), 128u);
  std::string longarg(1000, 'x');
  auto v = edr::split_args(longarg.data(), longarg.size());
  CHECK_EQ(v.size(), 1u);
  CHECK_EQ(v[0].size(), 256u);
  CHECK(edr::split_args("", 0).empty());
}

TEST_CASE("edr mask_args hides secrets") {
  using V = std::vector<std::string>;
  CHECK_EQ(edr::mask_args(V{"mysql", "-uroot", "-pS3cret", "app"}), std::string("mysql -uroot -p*** app"));
  CHECK_EQ(edr::mask_args(V{"mysql", "-p", "app"}), std::string("mysql -p app"));
  CHECK_EQ(edr::mask_args(V{"sshpass", "-p", "S3cret", "ssh", "h"}), std::string("sshpass -p *** ssh h"));
  CHECK_EQ(edr::mask_args(V{"/usr/bin/tool", "--password", "S3cret", "-v"}),
           std::string("/usr/bin/tool --password *** -v"));
  CHECK_EQ(edr::mask_args(V{"tool", "--password", "--verbose"}), std::string("tool --password --verbose"));
  CHECK_EQ(edr::mask_args(V{"tool", "--api-key=abc", "--token=x", "name=value"}),
           std::string("tool --api-key=*** --token=*** name=value"));
  CHECK_EQ(edr::mask_args(V{"env", "DB_PASSWORD=x", "AWS_SECRET_ACCESS_KEY=y", "run"}),
           std::string("env DB_PASSWORD=*** AWS_SECRET_ACCESS_KEY=*** run"));
  CHECK_EQ(edr::mask_args(V{"curl", "https://bob:hunter2@example.org/x"}),
           std::string("curl https://bob:***@example.org/x"));
  CHECK_EQ(edr::mask_args(V{"curl", "-H", "Authorization: Bearer abc.def"}),
           std::string("curl -H Authorization: Bearer ***"));
  CHECK_EQ(edr::mask_args(V{"curl", "-H", "X-Api-Key: abc"}), std::string("curl -H X-Api-Key: ***"));
  CHECK_EQ(edr::mask_args(V{"ls", "-la", "/tmp"}), std::string("ls -la /tmp"));
  /* The program name itself is never changed; -p of other tools is kept. */
  CHECK_EQ(edr::mask_args(V{"mkdir", "-p", "/a/b"}), std::string("mkdir -p /a/b"));
  CHECK_EQ(edr::mask_args(V{"ssh", "-p2222", "h"}), std::string("ssh -p2222 h"));

  /* Bounded and printable. */
  V big{"x"};
  for (int i = 0; i < 50; ++i) big.push_back(std::string(50, 'a'));
  CHECK(edr::mask_args(big).size() <= edr::kMaxArgsText);
  CHECK_EQ(edr::mask_args(V{"a", std::string("b\x01\xff")}).find('\x01'), std::string::npos);
}

TEST_CASE("edr normalise_target drops editor and package suffixes") {
  CHECK_EQ(edr::normalise_target("/etc/ssh/sshd_config.dpkg-new"), std::string("/etc/ssh/sshd_config"));
  CHECK_EQ(edr::normalise_target("/etc/passwd+"), std::string("/etc/passwd"));
  CHECK_EQ(edr::normalise_target("/etc/passwd-"), std::string("/etc/passwd"));
  CHECK_EQ(edr::normalise_target("/etc/shadow.lock"), std::string("/etc/shadow"));
  CHECK_EQ(edr::normalise_target("/etc/hosts~"), std::string("/etc/hosts"));
  CHECK_EQ(edr::normalise_target("/etc/.hosts.swp"), std::string("/etc/hosts"));
  CHECK_EQ(edr::normalise_target("/etc/.#hosts"), std::string("/etc/hosts"));
  CHECK_EQ(edr::normalise_target("/etc/#hosts#"), std::string("/etc/hosts"));
  CHECK_EQ(edr::normalise_target("/etc/default/grub.ucf-dist"), std::string("/etc/default/grub"));
  CHECK_EQ(edr::normalise_target("/etc/x.conf.bak.old"), std::string("/etc/x.conf"));
  CHECK_EQ(edr::normalise_target("/etc/passwd.18329"), std::string("/etc/passwd"));
  CHECK_EQ(edr::normalise_target("/etc/subuid.7.lock"), std::string("/etc/subuid"));
  /* Only a short all-digit suffix is a PID; versions and dotted names stay. */
  CHECK_EQ(edr::normalise_target("/etc/ld.so.conf.d/x86_64.conf"), std::string("/etc/ld.so.conf.d/x86_64.conf"));
  CHECK_EQ(edr::normalise_target("/usr/lib/libfoo.so.1a"), std::string("/usr/lib/libfoo.so.1a"));
  CHECK_EQ(edr::normalise_target("/usr/lib/libssl.so.3"), std::string("/usr/lib/libssl.so.3"));
  CHECK_EQ(edr::normalise_target("/usr/lib/libz.so.1.3.1"), std::string("/usr/lib/libz.so.1.3.1"));
  CHECK_EQ(edr::normalise_target("/etc/.123"), std::string("/etc/.123"));
  /* A name that is only a suffix stays. */
  CHECK_EQ(edr::normalise_target("/etc/-"), std::string("/etc/-"));
  CHECK_EQ(edr::normalise_target("/etc/.tmp"), std::string("/etc/.tmp"));
}

TEST_CASE("edr classify writes") {
  auto c = edr::classify("/etc/systemd/system/evil.service");
  CHECK_EQ(c.kind, std::string("persist"));
  CHECK_EQ(c.what, std::string("service"));
  CHECK_EQ(c.target, std::string("/etc/systemd/system/evil.service"));
  CHECK_EQ(edr::classify("/lib/systemd/system/x.timer").what, std::string("timer"));
  CHECK_EQ(edr::classify("/etc/cron.d/job").what, std::string("cron"));
  CHECK_EQ(edr::classify("/var/spool/cron/crontabs/root").what, std::string("cron"));
  CHECK_EQ(edr::classify("/etc/crontab").what, std::string("cron"));
  CHECK_EQ(edr::classify("/etc/profile.d/x.sh").what, std::string("startup"));
  CHECK_EQ(edr::classify("/etc/rc.local").what, std::string("startup"));
  CHECK_EQ(edr::classify("/etc/ld.so.preload").what, std::string("preload"));
  CHECK_EQ(edr::classify("/etc/sudoers.d/90-x").what, std::string("account"));
  auto p = edr::classify("/etc/passwd+");
  CHECK_EQ(p.what, std::string("account"));
  CHECK_EQ(p.target, std::string("/etc/passwd"));

  CHECK_EQ(edr::classify("/root/.ssh/authorized_keys").what, std::string("ssh_key"));
  CHECK_EQ(edr::classify("/home/bob/.ssh/authorized_keys2").what, std::string("ssh_key"));
  CHECK_EQ(edr::classify("/home/bob/.bashrc").what, std::string("startup"));
  CHECK_EQ(edr::classify("/home/bob/.config/systemd/user/x.service").what, std::string("service"));
  CHECK_EQ(edr::classify("/home/bob/.config/autostart/x.desktop").what, std::string("startup"));
  CHECK(edr::classify("/home/bob/notes.txt").kind.empty());
  CHECK(edr::classify("/root/.bash_history").kind.empty());
  CHECK(edr::classify("/home/bob").kind.empty());
  CHECK(edr::classify("/var/spool/postfix/x").kind.empty());

  auto f = edr::classify("/etc/nginx/nginx.conf");
  CHECK_EQ(f.kind, std::string("file"));
  CHECK_EQ(f.target, std::string("/etc/nginx/nginx.conf"));
  CHECK_EQ(edr::classify("/usr/bin/sshd").target, std::string("/usr/bin/sshd"));
  CHECK_EQ(edr::classify("/usr/lib/x86_64-linux-gnu/libz.so.1").target, std::string("/usr/lib/x86_64-linux-gnu/*"));
  CHECK_EQ(edr::classify("/usr/lib/python3/dist-packages/a/b.py").target, std::string("/usr/lib/python3/*"));
  CHECK_EQ(edr::classify("/opt/app").target, std::string("/opt/*"));
  CHECK_EQ(edr::classify("/x").target, std::string("/*"));
}

TEST_CASE("edr glob, address and port patterns") {
  CHECK(edr::glob("*", ""));
  CHECK(edr::glob("*", "/usr/bin/x"));
  CHECK(edr::glob("/usr/bin/*", "/usr/bin/a/b"));
  CHECK(edr::glob("/usr/*/python3*", "/usr/bin/python3.12"));
  CHECK(edr::glob("/tmp/?", "/tmp/a"));
  CHECK(!edr::glob("/tmp/?", "/tmp/ab"));
  CHECK(!edr::glob("/usr/bin/*", "/usr/sbin/x"));
  CHECK(edr::glob("a*b*c", "aXbYbZc"));
  CHECK(!edr::glob("a*b*c", "aXbYbZ"));
  CHECK(edr::glob("", ""));
  CHECK(!edr::glob("", "x"));

  CHECK(edr::addr_match("*", "1.2.3.4"));
  CHECK(edr::addr_match("10.0.0.0/8", "10.200.1.1"));
  CHECK(!edr::addr_match("10.0.0.0/8", "11.0.0.1"));
  CHECK(edr::addr_match("192.168.1.5", "192.168.1.5"));
  CHECK(!edr::addr_match("192.168.1.5", "192.168.1.6"));
  CHECK(edr::addr_match("192.168.0.0/23", "192.168.1.255"));
  CHECK(!edr::addr_match("192.168.0.0/23", "192.168.2.0"));
  CHECK(edr::addr_match("fd00::/8", "fd12::1"));
  CHECK(!edr::addr_match("fd00::/8", "fe80::1"));
  CHECK(!edr::addr_match("10.0.0.0/8", "fd12::1"));
  CHECK(!edr::addr_match("10.0.0.0/40", "10.0.0.1"));
  CHECK(!edr::addr_match("bogus", "10.0.0.1"));
  CHECK(edr::addr_match("0.0.0.0/0", "8.8.8.8"));

  CHECK(edr::port_match("*", 1));
  CHECK(edr::port_match("443", 443));
  CHECK(!edr::port_match("443", 444));
  CHECK(edr::port_match("1024-65535", 40000));
  CHECK(!edr::port_match("1024-65535", 80));
  CHECK(!edr::port_match("70000", 4464));
  CHECK(!edr::port_match("90-80", 85));
  CHECK(!edr::port_match("x", 0));
}

TEST_CASE("edr learner counts unique items") {
  edr::Learner l;
  edr::Item a{"exec", {{"path", "/bin/ls"}, {"user", "root"}}};
  edr::Item b{"connect", {{"path", "/usr/bin/curl"}, {"addr", "1.1.1.1"}, {"port", 443}}};
  l.add(a, 100, "ls -l");
  l.add(a, 200, "ls -l");
  l.add(a, 300, "ls -a");
  l.add(a, 400, "ls 1");
  l.add(a, 500, "ls 2");
  l.add(b, 250);
  CHECK_EQ(l.size(), 2u);
  auto items = l.take();
  CHECK_EQ(items.size(), 2u);
  CHECK_EQ(l.size(), 0u);
  bool saw = false;
  for (const auto& j : items) {
    if (j["kind"] == "exec") {
      saw = true;
      CHECK_EQ(j["count"].get<int>(), 5);
      CHECK_EQ(j["first"].get<std::int64_t>(), 100);
      CHECK_EQ(j["last"].get<std::int64_t>(), 500);
      CHECK_EQ(j["samples"].size(), edr::kMaxArgSamples);
      CHECK_EQ(j["path"].get<std::string>(), std::string("/bin/ls"));
    } else {
      CHECK_EQ(j["port"].get<int>(), 443);
      CHECK(!j.contains("samples"));
    }
  }
  CHECK(saw);

  for (std::size_t i = 0; i < edr::kMaxLearnItems + 10; ++i) l.add({"exec", {{"path", "/p" + std::to_string(i)}}}, 1);
  CHECK_EQ(l.size(), edr::kMaxLearnItems);
  CHECK_EQ(l.overflow(), 10u);
  CHECK_EQ(l.take_overflow(), 10u);
  CHECK_EQ(l.overflow(), 0u);
}

TEST_CASE("edr learner adds the counts of deduplicated records") {
  edr::Learner l;
  edr::Item c{"connect", {{"path", "/usr/sbin/nginx"}, {"user", "www-data"}, {"addr", "10.0.0.5"}, {"port", 5432}}};
  l.add(c, 100, {}, 1);   /* first sight */
  l.add(c, 60100, {}, 250); /* the minute after: 250 connections */
  l.add(c, 120100, {}, 0); /* 0 never undercounts */
  l.add(c, 130000);
  auto items = l.take();
  CHECK_EQ(items.size(), 1u);
  if (!items.empty()) {
    CHECK_EQ(items[0]["count"].get<std::uint64_t>(), 253u);
    CHECK_EQ(items[0]["first"].get<std::int64_t>(), 100);
    CHECK_EQ(items[0]["last"].get<std::int64_t>(), 130000);
  }
}

TEST_CASE("edr profile parse and deviations") {
  std::string err;
  const json pj = {{"version", 3},
                   {"kinds", {{"file", false}}},
                   {"exec", {{{"path", "/usr/bin/*"}, {"user", "root"}}, {{"path", "/opt/app/run"}, {"sha256", "abc"}}}},
                   {"net",
                    {{{"dir", "connect"}, {"path", "/usr/bin/curl"}, {"addr", "10.0.0.0/8"}, {"port", "443"}},
                     {{"dir", "listen"}, {"path", "/usr/sbin/sshd"}, {"port", 22}},
                     {{"dir", "accept"}, {"path", "/usr/sbin/sshd"}, {"addr", nullptr}, {"port", "22"}}}},
                   {"persist", {{{"path", "/usr/bin/dpkg"}, {"target", "/etc/systemd/system/*"}}}}};
  auto p = edr::Profile::parse(pj, err);
  CHECK(p.has_value());
  if (!p) return;
  CHECK_EQ(p->version, 3);
  CHECK_EQ(p->entries(), 6u);
  CHECK(!p->file_on);
  CHECK(p->exec_on);

  CHECK(!p->deviates({"exec", {{"path", "/usr/bin/ls"}, {"sha256", "x"}, {"parent", "/bin/bash"}, {"user", "root"}}}));
  CHECK(p->deviates({"exec", {{"path", "/usr/bin/ls"}, {"sha256", "x"}, {"parent", "/bin/bash"}, {"user", "bob"}}}));
  CHECK(p->deviates({"exec", {{"path", "/tmp/x"}, {"user", "root"}}}));
  CHECK(!p->deviates({"exec", {{"path", "/opt/app/run"}, {"sha256", "abc"}, {"user", "app"}}}));
  CHECK(p->deviates({"exec", {{"path", "/opt/app/run"}, {"sha256", "abd"}, {"user", "app"}}}));

  CHECK(!p->deviates({"connect", {{"path", "/usr/bin/curl"}, {"user", "root"}, {"addr", "10.2.3.4"}, {"port", 443}}}));
  CHECK(p->deviates({"connect", {{"path", "/usr/bin/curl"}, {"user", "root"}, {"addr", "8.8.8.8"}, {"port", 443}}}));
  CHECK(p->deviates({"connect", {{"path", "/usr/bin/curl"}, {"user", "root"}, {"addr", "10.2.3.4"}, {"port", 80}}}));
  CHECK(!p->deviates({"listen", {{"path", "/usr/sbin/sshd"}, {"user", "root"}, {"addr", "0.0.0.0"}, {"port", 22}}}));
  CHECK(p->deviates({"listen", {{"path", "/usr/sbin/sshd"}, {"user", "root"}, {"addr", "0.0.0.0"}, {"port", 2222}}}));
  CHECK(!p->deviates({"accept", {{"path", "/usr/sbin/sshd"}, {"user", "root"}, {"port", 22}}}));
  CHECK(p->deviates({"accept", {{"path", "/usr/bin/nc"}, {"user", "root"}, {"port", 22}}}));

  /* file is not watched in this profile. */
  CHECK(!p->deviates({"file", {{"path", "/usr/bin/vi"}, {"target", "/etc/hosts"}}}));
  CHECK(!p->deviates({"persist", {{"path", "/usr/bin/dpkg"}, {"target", "/etc/systemd/system/a.service"}, {"what", "service"}}}));
  CHECK(p->deviates({"persist", {{"path", "/usr/bin/vi"}, {"target", "/etc/systemd/system/a.service"}, {"what", "service"}}}));

  /* Round trip. */
  auto again = edr::Profile::parse(p->to_json(), err);
  CHECK(again.has_value());
  if (again) {
    CHECK_EQ(again->entries(), 6u);
    CHECK(!again->file_on);
  }

  /* Invalid profiles. */
  auto bad = [&](const json& j) {
    std::string e;
    return !edr::Profile::parse(j, e).has_value() && !e.empty();
  };
  CHECK(bad(json::array()));
  CHECK(bad({{"exec", json::array()}}));
  CHECK(bad({{"version", 0}}));
  CHECK(bad({{"version", "1"}}));
  CHECK(bad({{"version", 1}, {"exec", "x"}}));
  CHECK(bad({{"version", 1}, {"exec", {1}}}));
  CHECK(bad({{"version", 1}, {"exec", {{{"path", 5.5}}}}}));
  CHECK(bad({{"version", 1}, {"exec", {{{"path", std::string("a\nb")}}}}}));
  CHECK(bad({{"version", 1}, {"exec", {{{"path", std::string(600, 'a')}}}}}));
  CHECK(bad({{"version", 1}, {"net", {{{"dir", "out"}}}}}));
  CHECK(bad({{"version", 1}, {"net", {{{"addr", "10.0.0.0/33"}}}}}));
  CHECK(bad({{"version", 1}, {"net", {{{"port", "99999"}}}}}));
  CHECK(bad({{"version", 1}, {"kinds", {{"exec", 1}}}}));
  json many = {{"version", 1}, {"exec", json::array()}};
  for (std::size_t i = 0; i <= edr::kMaxProfileEntries; ++i) many["exec"].push_back({{"path", "/p"}});
  CHECK(bad(many));

  /* An empty profile flags everything that is watched. */
  auto empty = edr::Profile::parse({{"version", 1}}, err);
  CHECK(empty.has_value());
  if (empty) CHECK(empty->deviates({"file", {{"path", "/x"}, {"target", "/etc/hosts"}}}));
}

TEST_CASE("edr control apply, store and load") {
  const std::string dir = temp_dir();
  const std::string path = dir + "/edr.json";
  edr::Control c(path);
  c.load();
  CHECK(!c.get().learning);
  const auto g0 = c.generation();

  std::string err;
  auto st = c.apply({{"learning", true}}, err);
  CHECK(err.empty());
  CHECK_EQ(st["learning"].get<bool>(), true);
  CHECK(c.generation() > g0);
  CHECK(std::filesystem::exists(path));
  CHECK((std::filesystem::status(path).permissions() & std::filesystem::perms::others_read) ==
        std::filesystem::perms::none);

  st = c.apply({{"profile", {{"version", 4}, {"exec", {{{"path", "/usr/bin/*"}}}}}}}, err);
  CHECK(err.empty());
  CHECK_EQ(st["profile_version"].get<int>(), 4);
  CHECK_EQ(st["profile_entries"].get<int>(), 1);
  CHECK(c.get().learning); /* untouched */

  /* Invalid input changes nothing. */
  const auto g1 = c.generation();
  c.apply({{"learning", "yes"}}, err);
  CHECK(!err.empty());
  err.clear();
  c.apply({{"profile", {{"version", -1}}}}, err);
  CHECK(!err.empty());
  err.clear();
  CHECK_EQ(c.generation(), g1);
  const auto kept = c.get(); /* get() returns a copy; keep it alive for CHECK_EQ */
  CHECK(kept.profile.has_value());
  if (kept.profile) CHECK_EQ(kept.profile->version, 4);

  edr::Control d(path);
  d.load();
  CHECK(d.get().learning);
  CHECK(d.get().profile.has_value());
  CHECK_EQ(d.status()["profile_version"].get<int>(), 4);

  c.apply({{"profile", nullptr}, {"learning", false}}, err);
  CHECK(err.empty());
  edr::Control e(path);
  e.load();
  CHECK(!e.get().learning);
  CHECK(!e.get().profile.has_value());

  /* A broken file leaves EDR idle. */
  std::FILE* f = std::fopen(path.c_str(), "w");
  std::fputs("{not json", f);
  std::fclose(f);
  edr::Control b(path);
  b.load();
  CHECK(!b.get().learning);
  std::filesystem::remove_all(dir);
}

TEST_CASE("edr passwd_names") {
  auto n = passwd_names("root:x:0:0::/root:/bin/bash\n# c\n\nbob:x:1000:1000::/home/bob:/bin/sh\n:x:1\nroot:x:0:0\n");
  CHECK_EQ(n.size(), 2u);
  CHECK_EQ(n[0], std::string("bob"));
  CHECK_EQ(n[1], std::string("root"));
}

TEST_CASE("edr learn batches stay under the field limit") {
  std::vector<json> items;
  for (int k = 0; k < 250; ++k) {
    items.push_back({{"kind", "exec"}, {"path", "/usr/bin/" + std::string(300, static_cast<char>('a' + k % 26))}, {"count", k}});
  }
  items.push_back({{"kind", "exec"}, {"path", std::string(20000, 'x')}});
  std::size_t dropped = 0;
  auto b = learn_batches(items, 100, 14000, dropped);
  CHECK_EQ(dropped, 1u);
  CHECK(b.size() >= 6u);
  std::size_t total = 0;
  for (const auto& x : b) {
    CHECK(!x.empty());
    CHECK(x.size() <= 100u);
    CHECK(x.dump().size() <= 14000u);
    json fields = {{"items", x}, {"from", 1700000000000LL}, {"to", 1700000300000LL}, {"overflow", 123456}};
    CHECK(fields.dump().size() <= 16384u);
    total += x.size();
  }
  CHECK_EQ(total, 250u);
  CHECK_EQ(b[0][0]["count"].get<int>(), 0);

  dropped = 0;
  auto small = learn_batches(std::vector<json>(250, json{{"kind", "net"}}), 100, 14000, dropped);
  CHECK_EQ(small.size(), 3u);
  CHECK_EQ(small[0].size(), 100u);
  CHECK_EQ(small[2].size(), 50u);
  auto none = learn_batches({}, 100, 14000, dropped);
  CHECK_EQ(none.size(), 1u);
  CHECK(none[0].empty());
}

TEST_CASE("edr collector learning and deviations") {
  const std::string dir = temp_dir();
  auto control = std::make_shared<edr::Control>(dir + "/edr.json");
  control->load();
  std::uint32_t kinds = 999;
  EdrOptions opt;
  EdrCollector col(opt, control);
  col.set_probe(std::make_unique<FakeProbe>(&kinds));
  Sink sink;

  /* Idle: probes quiet, the section says EDR runs. */
  const std::int64_t t0 = 1700000000000;
  col.tick(t0, sink);
  CHECK_EQ(kinds, 0u);
  auto sec = sink.sections()["edr"];
  CHECK_EQ(sec["available"].get<bool>(), true);
  CHECK_EQ(sec["learning"].get<bool>(), false);
  CHECK_EQ(sec["drops"].get<int>(), 7);
  CHECK_EQ(sec["probes"].size(), 2u);
  CHECK(sink.take_changed());
  drain(sink);

  /* Learning. */
  std::string err;
  control->apply({{"learning", true}}, err);
  CHECK(err.empty());
  col.tick(t0 + 5000, sink);
  CHECK_EQ(kinds, static_cast<std::uint32_t>(EDR_KIND_EXEC | EDR_KIND_NET | EDR_KIND_FILE));
  CHECK_EQ(sink.sections()["edr"]["learning"].get<bool>(), true);

  col.handle(exec_rec("/bin/sh", {"sh", "-c", "mysql -pX", "--password", "hunter2"}), t0 + 6000, sink);
  col.handle(exec_rec("/bin/sh", {"sh"}), t0 + 6500, sink);
  col.handle(net_rec(edr::Kind::Connect, "10.9.9.9", 443), t0 + 7000, sink);
  col.handle(file_rec("/etc/cron.d/backup"), t0 + 7500, sink);
  col.handle(file_rec("/home/bob/notes.txt"), t0 + 7600, sink); /* not kept */
  CHECK(drain(sink).events.empty());

  control->apply({{"learning", false}}, err);
  col.tick(t0 + 10000, sink);
  CHECK_EQ(kinds, 0u);
  auto ev = drain(sink).events;
  auto learn = of_type(ev, "edr.learn");
  CHECK_EQ(learn.size(), 1u);
  if (!learn.empty()) {
    const auto& items = learn[0].fields["items"];
    CHECK_EQ(items.size(), 3u);
    CHECK_EQ(learn[0].fields["from"].get<std::int64_t>(), t0 + 5000);
    CHECK_EQ(learn[0].fields["to"].get<std::int64_t>(), t0 + 10000);
    for (const auto& it : items) {
      if (it["kind"] == "exec") {
        CHECK_EQ(it["count"].get<int>(), 2);
        CHECK_EQ(it["path"].get<std::string>(), std::string("/bin/sh"));
        CHECK(it["sha256"].get<std::string>().size() == 64 || it["sha256"].get<std::string>().empty());
        const auto s = it["samples"].dump();
        CHECK(s.find("hunter2") == std::string::npos);
      } else if (it["kind"] == "connect") {
        CHECK_EQ(it["addr"].get<std::string>(), std::string("10.9.9.9"));
        CHECK_EQ(it["port"].get<int>(), 443);
      } else {
        CHECK_EQ(it["kind"].get<std::string>(), std::string("persist"));
        CHECK_EQ(it["what"].get<std::string>(), std::string("cron"));
      }
    }
  }

  /* A profile: exec of /bin/sh and connects to 10/8:443 are normal. */
  control->apply({{"profile",
                   {{"version", 2},
                    {"kinds", {{"file", false}}},
                    {"exec", {{{"path", "/bin/sh"}}}},
                    {"net", {{{"dir", "connect"}, {"addr", "10.0.0.0/8"}, {"port", "443"}}}}}}},
                 err);
  CHECK(err.empty());
  const std::int64_t t1 = t0 + 120000;
  col.tick(t1, sink);
  CHECK_EQ(kinds, static_cast<std::uint32_t>(EDR_KIND_EXEC | EDR_KIND_NET | EDR_KIND_FILE));
  drain(sink);

  col.handle(exec_rec("/bin/sh", {"sh"}), t1 + 1, sink);
  col.handle(net_rec(edr::Kind::Connect, "10.1.2.3", 443), t1 + 2, sink);
  CHECK(drain(sink).events.empty());

  col.handle(exec_rec("/usr/bin/id", {"id", "--token=abc"}), t1 + 3, sink);
  col.handle(exec_rec("/usr/bin/id", {"id"}), t1 + 4, sink); /* same item: deduplicated */
  col.handle(net_rec(edr::Kind::Connect, "8.8.8.8", 53), t1 + 5, sink);
  col.handle(file_rec("/etc/cron.d/evil"), t1 + 6, sink);
  col.handle(file_rec("/etc/hosts"), t1 + 7, sink); /* file kind off */
  ev = drain(sink).events;
  auto ex = of_type(ev, "edr.deviation.exec");
  CHECK_EQ(ex.size(), 1u);
  if (!ex.empty()) {
    CHECK_EQ(ex[0].severity, 5);
    CHECK_EQ(ex[0].category, std::string("edr"));
    CHECK_EQ(ex[0].fields["path"].get<std::string>(), std::string("/usr/bin/id"));
    CHECK_EQ(ex[0].fields["args"].get<std::string>(), std::string("id --token=***"));
    CHECK_EQ(ex[0].fields["profile_version"].get<int>(), 2);
    CHECK(ex[0].fields["tree"].is_array());
    CHECK(ex[0].fields["tree"].size() >= 1u);
    CHECK(ex[0].raw.find("unusual program /usr/bin/id") == 0);
  }
  auto net = of_type(ev, "edr.deviation.net");
  CHECK_EQ(net.size(), 1u);
  if (!net.empty()) {
    CHECK_EQ(net[0].fields["kind"].get<std::string>(), std::string("connect"));
    CHECK_EQ(net[0].fields["raddr"].get<std::string>(), std::string("8.8.8.8"));
    CHECK(net[0].raw.find("8.8.8.8:53") != std::string::npos);
  }
  auto per = of_type(ev, "edr.deviation.persist");
  CHECK_EQ(per.size(), 1u);
  if (!per.empty()) {
    CHECK_EQ(per[0].severity, 7);
    CHECK_EQ(per[0].fields["target"].get<std::string>(), std::string("/etc/cron.d/evil"));
  }
  CHECK(of_type(ev, "edr.deviation.file").empty());

  /* After the dedupe window the same item reports again. */
  col.handle(exec_rec("/usr/bin/id", {"id"}), t1 + edr_limits::kDedupeMs + 10, sink);
  CHECK_EQ(of_type(drain(sink).events, "edr.deviation.exec").size(), 1u);

  /* A write to /etc/passwd waits for the next tick to name new accounts. */
  col.handle(file_rec("/etc/passwd"), t1 + edr_limits::kDedupeMs + 20, sink);
  CHECK(drain(sink).events.empty());
  col.tick(t1 + edr_limits::kDedupeMs + 5000, sink);
  CHECK_EQ(of_type(drain(sink).events, "edr.deviation.persist").size(), 1u);

  /* Removing the profile quiets the probes. */
  control->apply({{"profile", nullptr}}, err);
  col.tick(t1 + edr_limits::kDedupeMs + 10000, sink);
  CHECK_EQ(kinds, 0u);
  col.handle(exec_rec("/usr/bin/whoami", {"whoami"}), t1 + edr_limits::kDedupeMs + 10001, sink);
  CHECK(of_type(drain(sink).events, "edr.deviation.exec").empty());
  std::filesystem::remove_all(dir);
}

TEST_CASE("edr collector reports how a file was changed") {
  const std::string dir = temp_dir();
  auto control = std::make_shared<edr::Control>(dir + "/edr.json");
  std::string err;
  /* A profile learned before 27g: it lists writers, not ways to write. */
  control->apply({{"profile", {{"version", 1}, {"persist", {{{"path", "*"}, {"target", "/etc/cron.d/known"}, {"what", "cron"}}}}}}}, err);
  CHECK(err.empty());
  std::uint32_t kinds = 0;
  EdrCollector col(EdrOptions{}, control);
  col.set_probe(std::make_unique<FakeProbe>(&kinds));
  Sink sink;
  const std::int64_t t0 = 1700000000000;
  col.tick(t0, sink);
  drain(sink);
  auto rec = [](const std::string& op, const std::string& path) {
    auto r = file_rec(path);
    r.op = op;
    return r;
  };
  col.handle(rec("rename", "/etc/cron.d/known"), t0 + 1, sink);
  CHECK(drain(sink).events.empty());

  col.handle(rec("rename", "/etc/cron.d/job"), t0 + 2, sink);
  col.handle(rec("write", "/etc/cron.d/job"), t0 + 3, sink); /* the same item */
  auto ev = of_type(drain(sink).events, "edr.deviation.persist");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["op"].get<std::string>(), std::string("rename"));
    CHECK_EQ(ev[0].fields["what"].get<std::string>(), std::string("cron"));
    CHECK(!ev[0].fields.contains("mode"));
  }

  auto s = rec("mode", "/var/tmp/x");
  s.setid = true;
  s.mode = 04755;
  s.owner = 0;
  col.handle(s, t0 + 4, sink);
  ev = of_type(drain(sink).events, "edr.deviation.persist");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["what"].get<std::string>(), std::string("setuid"));
    CHECK_EQ(ev[0].fields["mode"].get<std::string>(), std::string("4755"));
    CHECK_EQ(ev[0].fields["owner"].get<std::string>(), std::string("root"));
    CHECK(ev[0].raw.find("setuid file /var/tmp/x made or changed by ") == 0);
  }
  std::filesystem::remove_all(dir);
}

/*
 * The kernel's own answer, with ECLIPSE_MEMF_KERNEL=1 as root: real
 * renames, links and mode changes below /etc (names of this test only) and
 * /var/tmp, by a child, read back from the ring buffer.
 */
TEST_CASE("edr kernel change probes") {
  const char* on = std::getenv("ECLIPSE_MEMF_KERNEL");
  if (!on || std::string(on) != "1" || ::getuid() != 0) return;
  std::string reason;
  auto p = edr::Probe::open_local(reason);
  if (!p) {
    std::fprintf(stderr, "  edr kernel: skipped: %s\n", reason.c_str());
    return;
  }
  for (const auto& s : p->probes()) {
    if (s.name == "rename" || s.name == "link" || s.name == "symlink" || s.name == "mode") {
      if (!s.attached) std::fprintf(stderr, "  %s: %s\n", s.name.c_str(), s.error.c_str());
      CHECK(s.attached);
    }
  }
  namespace fs = std::filesystem;
  const std::string id = "eclipse-27g-" + std::to_string(::getpid());
  const std::string out = "/var/tmp/" + id, etc = "/etc/" + id, deep = etc + "/a/b/c";
  std::error_code ec;
  fs::create_directories(out + "/dir", ec);
  fs::create_directories(deep, ec);
  ::chmod(out.c_str(), 0755);
  ::chmod(etc.c_str(), 0755);
  auto touch = [](const std::string& f, mode_t m = 0644) {
    const int fd = ::open(f.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, m);
    if (fd >= 0) ::close(fd);
  };
  for (const char* n : {"/r", "/l", "/x1", "/m", "/g", "/u", "/plain"}) touch(out + n);
  for (const char* n : {"/x2", "/w", "/src", "/keep"}) touch(etc + n);
  CHECK_EQ(::chown((out + "/u").c_str(), 65534, 65534), 0);
  /* Another file system below the watched folder, and a root of its own. */
  fs::create_directories(etc + "/mnt", ec);
  const bool mounted = ::mount("tmpfs", (etc + "/mnt").c_str(), "tmpfs", 0, "size=64k") == 0;
  if (mounted) touch(etc + "/mnt/a");
  fs::create_directories(out + "/jail/etc", ec);
  for (const char* n : {"/jail/a", "/jail/b", "/nosetgid"}) touch(out + n);
  CHECK_EQ(::chown((out + "/nosetgid").c_str(), 65534, 0), 0);
  CHECK_EQ(::symlink("/nowhere", (out + "/sym").c_str()), 0);
  const std::string home = "/root/" + id;
  fs::create_directories(home, ec);

  CHECK(p->set_kinds(EDR_KIND_FILE));
  /* The probes leave this process out, so a child makes the changes. */
  const pid_t kid = ::fork();
  if (kid == 0) {
    int bad = 0;
    auto must = [&](int rc) { bad += rc != 0 ? 1 : 0; };
    must(::rename((out + "/r").c_str(), (etc + "/r").c_str()));
    must(::link((out + "/l").c_str(), (etc + "/l").c_str()));
    must(::symlink("/nowhere", (deep + "/s").c_str()));
    must(::rename((out + "/dir").c_str(), (etc + "/dir").c_str()));
    must(static_cast<int>(::syscall(SYS_renameat2, AT_FDCWD, (out + "/x1").c_str(), AT_FDCWD, (etc + "/x2").c_str(), 2)));
    must(::link((etc + "/src").c_str(), (out + "/out").c_str()));
    must(::chmod((out + "/m").c_str(), 04755));
    must(::chmod((out + "/g").c_str(), 02755));
    must(::chmod((etc + "/w").c_str(), 0666));
    must(::chmod((etc + "/keep").c_str(), 0600));  /* nothing gained */
    must(::chmod((out + "/plain").c_str(), 0666)); /* not a watched place */
    touch(out + "/born", 04755);                   /* created with the bit */
    touch(out + "/born", 04755);
    if (mounted) must(::rename((etc + "/mnt/a").c_str(), (etc + "/mnt/b").c_str()));
    const pid_t jailed = ::fork();
    if (jailed == 0) {
      /* The second root is the watched folder itself. */
      const int from = ::open((out + "/jail").c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
      const int top = ::open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
      if (::chroot((out + "/jail").c_str()) != 0 || ::chdir("/") != 0) ::_exit(1);
      if (::rename("/a", "/etc/jailed") != 0) ::_exit(1);
      if (::fchdir(top) != 0 || ::chroot(etc.c_str() + 1) != 0) ::_exit(1);
      ::_exit(::renameat(from, "b", AT_FDCWD, "/hidden") == 0 ? 0 : 1);
    }
    int js = 0;
    must(::waitpid(jailed, &js, 0) == jailed && WIFEXITED(js) && WEXITSTATUS(js) == 0 ? 0 : 1);
    must(::link((etc + "/src").c_str(), (home + "/copy").c_str()));
    must(::linkat(AT_FDCWD, (out + "/sym").c_str(), AT_FDCWD, (etc + "/sym").c_str(), 0));
    /* Refused by the kernel: an ordinary user, also as root of a user
       namespace of its own, where it has every capability. */
    const pid_t boxed = ::fork();
    if (boxed == 0) {
      if (::setgid(65534) != 0 || ::setuid(65534) != 0) ::_exit(1);
      (void)::unshare(CLONE_NEWUSER);
      ::_exit(::chmod((out + "/plain").c_str(), 04755) == 0 ? 1 : 0);
    }
    must(::waitpid(boxed, &js, 0) == boxed && WIFEXITED(js) && WEXITSTATUS(js) == 0 ? 0 : 1);
    if (::setgroups(0, nullptr) != 0) ::_exit(101);
    if (::setgid(65534) != 0 || ::setuid(65534) != 0) ::_exit(100);
    bad += ::rename((out + "/plain").c_str(), (etc + "/denied-r").c_str()) == 0 ? 1 : 0;
    bad += ::link((out + "/u").c_str(), (etc + "/denied-l").c_str()) == 0 ? 1 : 0;
    bad += ::symlink("/x", (etc + "/denied-s").c_str()) == 0 ? 1 : 0;
    bad += ::chmod((out + "/plain").c_str(), 04755) == 0 ? 1 : 0;
    must(::chmod((out + "/u").c_str(), 04755)); /* the user's own file */
    /* Not a member of its group: the kernel drops the bit and says nothing. */
    must(::chmod((out + "/nosetgid").c_str(), 02755));
    ::_exit(bad);
  }
  int st = 0;
  CHECK(::waitpid(kid, &st, 0) == kid);
  CHECK(WIFEXITED(st));
  CHECK_EQ(WEXITSTATUS(st), 0);

  std::vector<edr::Record> got;
  for (int i = 0; i < 20; ++i) {
    p->consume([&](const void* d, std::size_t n) {
      edr::Record r;
      if (edr::decode(d, n, r) && r.kind == edr::Kind::File &&
          (r.pid == static_cast<std::uint32_t>(kid) || r.ppid == static_cast<std::uint32_t>(kid)))
        got.push_back(r);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  auto find = [&](const std::string& op, const std::string& path) -> const edr::Record* {
    for (const auto& r : got) {
      if (r.op == op && r.path == path) return &r;
    }
    std::fprintf(stderr, "  missing: %s %s\n", op.c_str(), path.c_str());
    return nullptr;
  };
  CHECK(find("rename", etc + "/r") != nullptr);
  CHECK(find("link", etc + "/l") != nullptr);
  const auto* s = find("symlink", deep + "/s");
  CHECK(s != nullptr && s->holds);
  const auto* d = find("rename", etc + "/dir");
  CHECK(d != nullptr && d->holds);
  /* Exchanged: the watched name now holds the other file; the outer one is
     of no interest. */
  CHECK(find("rename", etc + "/x2") != nullptr);
  const auto* src = find("link", etc + "/src");
  CHECK(src != nullptr && src->source);
  CHECK_EQ(std::count_if(got.begin(), got.end(),
                         [&](const edr::Record& r) { return r.op == "link" && r.path == etc + "/src" && r.source; }),
           2);
  CHECK(find("link", home + "/copy") != nullptr);
  const auto* sym = find("link", etc + "/sym");
  CHECK(sym != nullptr && sym->holds);
  const auto* m = find("mode", out + "/m");
  CHECK(m != nullptr && m->setid && m->mode == 04755u && m->owner == 0u);
  const auto* g = find("mode", out + "/g");
  CHECK(g != nullptr && g->setid);
  const auto* w = find("mode", etc + "/w");
  CHECK(w != nullptr && !w->setid && w->mode == 0666u);
  const auto* u = find("mode", out + "/u");
  CHECK(u != nullptr && u->setid && u->owner == 65534u && u->uid == 65534u);
  if (mounted) CHECK(find("rename", etc + "/mnt/b") != nullptr);
  /* The path as the process sees it, like the one of a write. */
  CHECK(find("rename", "/etc/jailed") != nullptr);
  /* A root of its own does not hide a watched place of the host. */
  CHECK(find("rename", etc + "/hidden") != nullptr);
  bool file_on = false;
  for (const auto& x : p->probes()) file_on = file_on || (x.name == "file" && x.attached);
  if (file_on) {
    const auto* b = find("write", out + "/born");
    CHECK(b != nullptr && b->setid);
  }
  /* Nothing refused, nothing twice. Writes are apart: overlayfs opens the
     file of its lower layer too. */
  std::size_t changes = 0;
  for (const auto& r : got) {
    if (r.op == "write") CHECK_EQ(r.path, out + "/born");
    else ++changes;
  }
  const std::size_t want = mounted ? 16 : 15;
  if (changes != want) {
    for (const auto& r : got) std::fprintf(stderr, "  got: %s %s\n", r.op.c_str(), r.path.c_str());
  }
  CHECK_EQ(changes, want);
  p->set_kinds(0);
  if (mounted) ::umount((etc + "/mnt").c_str());
  fs::remove_all(etc, ec);
  fs::remove_all(out, ec);
  fs::remove_all(home, ec);
}

TEST_CASE("edr collector survives a file name that is not text") {
  const std::string dir = temp_dir();
  auto control = std::make_shared<edr::Control>(dir + "/edr.json");
  std::string err;
  control->apply({{"learning", true}, {"profile", {{"version", 1}}}}, err);
  CHECK(err.empty());
  std::uint32_t kinds = 0;
  EdrOptions opt;
  EdrCollector col(opt, control);
  col.set_probe(std::make_unique<FakeProbe>(&kinds));
  Sink sink;
  const std::int64_t t0 = 1700000000000;
  col.tick(t0, sink);
  drain(sink);
  edr::Record r;
  r.kind = edr::Kind::File;
  r.op = "mode";
  r.path = "/tmp/\xff\xfe";
  r.setid = true;
  r.mode = 04755;
  r.comm = "chmod";
  col.handle(r, t0 + 10, sink);
  auto ev = of_type(drain(sink).events, "edr.deviation.persist");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK_EQ(ev[0].fields["target"].get<std::string>(), std::string("/tmp/??"));
  std::filesystem::remove_all(dir);
}

TEST_CASE("edr collector caps deviations per minute") {
  const std::string dir = temp_dir();
  auto control = std::make_shared<edr::Control>(dir + "/edr.json");
  std::string err;
  control->apply({{"profile", {{"version", 1}}}}, err);
  CHECK(err.empty());
  std::uint32_t kinds = 0;
  EdrOptions opt;
  opt.alerts_per_minute = 3;
  EdrCollector col(opt, control);
  col.set_probe(std::make_unique<FakeProbe>(&kinds));
  Sink sink;
  const std::int64_t t0 = 1700000000000 - (1700000000000 % 60000);
  col.tick(t0, sink);
  drain(sink);
  for (int i = 0; i < 10; ++i) col.handle(exec_rec("/usr/bin/p" + std::to_string(i), {"p"}), t0 + 10 + i, sink);
  CHECK_EQ(of_type(drain(sink).events, "edr.deviation.exec").size(), 3u);
  col.tick(t0 + 60000, sink);
  auto ev = drain(sink).events;
  auto sup = of_type(ev, "edr.suppressed");
  CHECK_EQ(sup.size(), 1u);
  if (!sup.empty()) CHECK_EQ(sup[0].fields["count"].get<int>(), 7);
  CHECK_EQ(sink.sections()["edr"]["suppressed"].get<int>(), 7);

  /* Suppressed items were not marked as reported, so they come back. */
  col.handle(exec_rec("/usr/bin/p9", {"p"}), t0 + 60010, sink);
  CHECK_EQ(of_type(drain(sink).events, "edr.deviation.exec").size(), 1u);
  std::filesystem::remove_all(dir);
}

TEST_CASE("edr collector keeps file and persistence changes apart") {
  load::reset_for_tests();
  const std::string dir = temp_dir();
  auto control = std::make_shared<edr::Control>(dir + "/edr.json");
  std::string err;
  control->apply({{"profile", {{"version", 1}}}}, err);
  CHECK(err.empty());
  std::uint32_t kinds = 0;
  EdrOptions opt;
  opt.alerts_per_minute = 9;
  EdrCollector col(opt, control);
  col.set_probe(std::make_unique<FakeProbe>(&kinds));
  Sink sink;
  const std::int64_t t0 = 1700000000000 - (1700000000000 % 60000);
  col.tick(t0, sink);
  drain(sink);
  auto change = [&](const std::string& path, std::uint32_t uid, bool setid = false, std::uint32_t tool = 0,
                    bool container = false) {
    auto r = file_rec(path);
    r.container = container;
    r.uid = uid;
    r.setid = setid;
    r.maint_tool = tool;
    r.maint_pid = tool ? r.pid : 0;
    col.handle(r, t0 + 100, sink);
  };
  auto count = [&] { return of_type(drain(sink).events, "edr.deviation.persist").size(); };
  /* A bare container image may have no account but root. User 1 is then one
     of the unknown users and has used up what they share. */
  const bool own = ::getpwuid(1) != nullptr;
  const int unknown_over = own ? 17 : 20;

  /* Programs, then the changes of others: ids without an account share. */
  for (int i = 0; i < 30; ++i) col.handle(exec_rec("/usr/bin/p" + std::to_string(i), {"p"}), t0 + 10, sink);
  for (int i = 0; i < 20; ++i) change("/var/tmp/s" + std::to_string(i), 1, true);
  CHECK_EQ(count(), 3u);
  for (std::uint32_t i = 0; i < 20; ++i) change("/var/tmp/u" + std::to_string(i), 3000000000u + i, true);
  CHECK_EQ(count(), own ? 3u : 0u);
  /* The same user, another kind. */
  change("/home/x/.ssh/authorized_keys", 1);
  CHECK_EQ(count(), 1u);
  /* A package upgrade, then root without one. */
  for (int i = 0; i < 20; ++i) change("/etc/cron.d/m" + std::to_string(i), 0, false, 2);
  CHECK_EQ(count(), 9u);
  /* root of a container has the host's user id 0. */
  for (int i = 0; i < 20; ++i) change("/etc/cron.d/c" + std::to_string(i), 0, false, 0, true);
  CHECK_EQ(count(), 9u);
  load::publish(3, false, "test");
  change("/etc/cron.d/x", 0);
  change("/etc/sudoers.d/x", 0);
  change("/var/tmp/root-setuid", 0, true);
  change("/etc/ssh/sshd_config", 0);
  auto ev = drain(sink).events;
  load::reset_for_tests();
  CHECK_EQ(of_type(ev, "edr.deviation.persist").size(), 3u);
  CHECK_EQ(of_type(ev, "edr.deviation.file").size(), 1u);
  col.tick(t0 + 5000, sink);
  CHECK(of_type(drain(sink).events, "edr.suppressed").empty());
  /* The flood goes on: an event of the new minute comes before the tick. */
  col.handle(exec_rec("/usr/bin/next", {"p"}), t0 + 60000, sink);
  drain(sink);
  col.tick(t0 + 60001, sink);
  auto sup = of_type(drain(sink).events, "edr.suppressed");
  CHECK_EQ(sup.size(), 1u);
  if (!sup.empty()) {
    CHECK_EQ(sup[0].fields["count"].get<int>(), 21 + 17 + unknown_over + 11 + 11);
    CHECK_EQ(sup[0].fields["guarded"].get<int>(), 17 + unknown_over + 11 + 11);
    CHECK_EQ(sup[0].fields["over"].size(), own ? 4u : 3u);
    CHECK_EQ(sup[0].severity, 6);
  }

  /* The same file: the first change does not hide one by another user, nor
     one that makes it another user's. */
  auto mode = [&](std::uint32_t uid, std::uint32_t owner) {
    auto r = file_rec("/var/tmp/same");
    r.op = "mode";
    r.setid = true;
    r.mode = 04755;
    r.uid = uid;
    r.owner = owner;
    col.handle(r, t0 + 61000, sink);
  };
  mode(1, 1);
  mode(1, 1);
  CHECK_EQ(count(), 1u);
  mode(0, 1);
  CHECK_EQ(count(), 1u);
  mode(0, 0);
  CHECK_EQ(count(), 1u);
  std::filesystem::remove_all(dir);
}

TEST_CASE("edr collector counts deduplicated connections and pauses learning under load") {
  load::reset_for_tests();
  const std::string dir = temp_dir();
  auto control = std::make_shared<edr::Control>(dir + "/edr.json");
  std::string err;
  control->apply({{"learning", true}}, err);
  CHECK(err.empty());
  std::uint32_t kinds = 0;
  EdrOptions opt;
  EdrCollector col(opt, control);
  col.set_probe(std::make_unique<FakeProbe>(&kinds));
  Sink sink;
  const std::int64_t t0 = 1700000000000;
  col.tick(t0, sink);
  drain(sink);
  /* The ring buffer drops reach the load guard every tick. */
  const auto rings = load::ring_totals();
  CHECK(rings.count("edr") == 1 && rings.at("edr") == 7u);

  /* First sight (1), a later summary of 40 connections, and an accept on
     local port 22 standing for 3 clients. */
  auto c1 = net_rec(edr::Kind::Connect, "10.2.2.2", 5432);
  col.handle(c1, t0 + 1000, sink);
  c1.count = 40;
  col.handle(c1, t0 + 61000, sink);
  auto a1 = net_rec(edr::Kind::Accept, "203.0.113.7", 51123, 22);
  a1.count = 3;
  col.handle(a1, t0 + 62000, sink);

  /* Load level 2: learning pauses, the sightings are not added. */
  load::publish(2, false, "test");
  c1.count = 1000;
  col.handle(c1, t0 + 121000, sink);
  load::publish(0, false, "");
  const auto shed = load::take_shed();
  CHECK(shed.count("edr_learn") == 1 && shed.at("edr_learn") == 1000u);

  control->apply({{"learning", false}}, err);
  col.tick(t0 + 130000, sink);
  auto learn = of_type(drain(sink).events, "edr.learn");
  CHECK_EQ(learn.size(), 1u);
  bool saw_c = false, saw_a = false;
  if (!learn.empty()) {
    for (const auto& it : learn[0].fields["items"]) {
      if (it["kind"] == "connect") {
        saw_c = true;
        CHECK_EQ(it["count"].get<std::uint64_t>(), 41u);
        CHECK_EQ(it["port"].get<int>(), 5432);
      } else if (it["kind"] == "accept") {
        saw_a = true;
        CHECK_EQ(it["count"].get<std::uint64_t>(), 3u);
        CHECK_EQ(it["port"].get<int>(), 22);
        CHECK(!it.contains("addr"));
      }
    }
  }
  CHECK(saw_c);
  CHECK(saw_a);

  /* Alerts go on at level 2: the collector still raises the deviation and
     the Sink, which keeps only severity 6 and above at level 2, counts this
     severity 5 one into load.summary (D157). */
  control->apply({{"profile", {{"version", 3}}}}, err);
  CHECK(err.empty());
  col.tick(t0 + 140000, sink);
  drain(sink);
  sink.take_summary(t0 + 140000);
  load::publish(2, false, "test");
  auto c2 = net_rec(edr::Kind::Connect, "198.51.100.9", 4444);
  c2.count = 7;
  col.handle(c2, t0 + 141000, sink);
  auto sum = sink.take_summary(t0 + 141000);
  CHECK(sum.is_object());
  if (sum.is_object()) {
    auto types = sum["types"];
    CHECK(types.contains("edr.deviation.net"));
    if (types.contains("edr.deviation.net")) CHECK_EQ(types["edr.deviation.net"].get<int>(), 1);
  }

  /* At level 1 it is kept and carries the count. */
  load::publish(1, false, "test");
  auto c3 = net_rec(edr::Kind::Connect, "198.51.100.10", 4444);
  c3.count = 7;
  col.handle(c3, t0 + 142000, sink);
  load::publish(0, false, "");
  auto net = of_type(drain(sink).events, "edr.deviation.net");
  CHECK_EQ(net.size(), 1u);
  if (!net.empty()) {
    CHECK_EQ(net[0].fields["count"].get<int>(), 7);
    CHECK_EQ(net[0].fields["raddr"].get<std::string>(), std::string("198.51.100.10"));
  }
  load::reset_for_tests();
  std::filesystem::remove_all(dir);
}

TEST_CASE("edr collector without a probe reports why") {
  auto control = std::make_shared<edr::Control>("/nonexistent/edr.json");
  EdrOptions opt;
  EdrCollector col(opt, control);
  Sink sink;
  col.tick(1700000000000, sink);
  auto sec = sink.sections()["edr"];
  CHECK(sec.contains("available"));
  if (!sec["available"].get<bool>()) {
    CHECK(sec.contains("reason"));
    CHECK(!sec["reason"].get<std::string>().empty());
  }
  CHECK(sec.contains("kernel"));
}

namespace {

/* Raw BTF builder for the downgrade tests (host byte order). */
struct BtfBuilder {
  std::string types;
  std::string strings{std::string(1, '\0')};

  std::uint32_t str(const char* s) {
    const auto off = static_cast<std::uint32_t>(strings.size());
    strings += s;
    strings.push_back('\0');
    return off;
  }
  void u32(std::uint32_t v) { types.append(reinterpret_cast<const char*>(&v), 4); }
  void type(std::uint32_t name, std::uint32_t kind, std::uint32_t vlen, std::uint32_t size_type) {
    u32(name);
    u32((kind << 24) | vlen);
    u32(size_type);
  }
  std::string raw() const {
    std::string out;
    const std::uint16_t magic = 0xeB9F;
    out.append(reinterpret_cast<const char*>(&magic), 2);
    out.push_back(1);
    out.push_back(0);
    auto put = [&](std::uint32_t v) { out.append(reinterpret_cast<const char*>(&v), 4); };
    put(24);
    put(0);
    put(static_cast<std::uint32_t>(types.size()));
    put(static_cast<std::uint32_t>(types.size()));
    put(static_cast<std::uint32_t>(strings.size()));
    return out + types + strings;
  }
};

std::uint32_t word(const std::string& s, std::size_t at) {
  std::uint32_t v;
  std::memcpy(&v, s.data() + at, 4);
  return v;
}

}

TEST_CASE("edr btf downgrade for libbpf 0.5") {
  BtfBuilder b;
  b.type(b.str("int"), 1, 0, 4); /* 1 INT */
  b.u32(32);
  b.type(b.str("user"), 18, 0, 1); /* 2 TYPE_TAG -> 1 */
  b.type(0, 2, 0, 2);              /* 3 PTR -> 2 */
  b.type(b.str("big"), 19, 2, 8);  /* 4 ENUM64 */
  b.u32(b.str("A"));
  b.u32(1);
  b.u32(0);
  b.u32(b.str("B"));
  b.u32(2);
  b.u32(1);
  b.type(b.str("tag"), 17, 0, 1); /* 5 DECL_TAG -> 1 */
  b.u32(0xffffffffu);
  b.type(b.str("s"), 4, 1, 8); /* 6 STRUCT { x: 3 } */
  b.u32(b.str("x"));
  b.u32(3);
  b.u32(0);
  const std::string raw = b.raw();
  CHECK(edr::btf_needs_downgrade(raw));

  const auto d = edr::downgrade_btf(raw);
  CHECK(d.ok);
  CHECK(d.changed());
  CHECK_EQ(d.types, 6u);
  CHECK_EQ(d.type_tags, 1u);
  CHECK_EQ(d.decl_tags, 1u);
  CHECK_EQ(d.enum64s, 1u);
  CHECK(!edr::btf_needs_downgrade(d.data));
  /* Same string section, 4 bytes shorter per enum value. */
  CHECK_EQ(d.data.size(), raw.size() - 8);
  const std::size_t t = 24;
  CHECK_EQ(word(d.data, 12), word(d.data, 16)); /* str_off == type_len */
  CHECK_EQ(d.data.substr(t + word(d.data, 16)), b.strings);
  /* 1 INT unchanged */
  CHECK_EQ(word(d.data, t + 4), 1u << 24);
  CHECK_EQ(word(d.data, t + 12), 32u);
  /* 2 TYPE_TAG -> CONST to 1, no name */
  CHECK_EQ(word(d.data, t + 16), 0u);
  CHECK_EQ(word(d.data, t + 20), 10u << 24);
  CHECK_EQ(word(d.data, t + 24), 1u);
  /* 3 PTR -> 2 unchanged */
  CHECK_EQ(word(d.data, t + 32), 2u << 24);
  CHECK_EQ(word(d.data, t + 36), 2u);
  /* 4 ENUM64 -> ENUM, size 8, low 32 bits */
  CHECK_EQ(word(d.data, t + 44), (6u << 24) | 2u);
  CHECK_EQ(word(d.data, t + 48), 8u);
  CHECK_EQ(word(d.data, t + 56), 1u);
  CHECK_EQ(word(d.data, t + 64), 2u);
  /* 5 DECL_TAG -> INT, 1 byte, 8 bits */
  CHECK_EQ(word(d.data, t + 68), 0u);
  CHECK_EQ(word(d.data, t + 72), 1u << 24);
  CHECK_EQ(word(d.data, t + 76), 1u);
  CHECK_EQ(word(d.data, t + 80), 8u);
  /* 6 STRUCT unchanged, member still points at type 3 */
  CHECK_EQ(word(d.data, t + 88), (4u << 24) | 1u);
  CHECK_EQ(word(d.data, t + 100), 3u);
}

TEST_CASE("edr btf downgrade leaves old BTF and refuses what it does not know") {
  BtfBuilder plain;
  plain.type(plain.str("int"), 1, 0, 4);
  plain.u32(32);
  plain.type(0, 2, 0, 1);
  CHECK(!edr::btf_needs_downgrade(plain.raw()));
  const auto same = edr::downgrade_btf(plain.raw());
  CHECK(same.ok);
  CHECK(!same.changed());
  CHECK_EQ(same.data, plain.raw());

  BtfBuilder future;
  future.type(0, 20, 0, 0);
  CHECK(edr::btf_needs_downgrade(future.raw()));
  const auto bad = edr::downgrade_btf(future.raw());
  CHECK(!bad.ok);
  CHECK(bad.error.find("unknown BTF kind 20") != std::string::npos);

  CHECK(!edr::downgrade_btf("not btf at all, not btf at all").ok);
  std::string cut = plain.raw();
  cut.resize(30);
  CHECK(!edr::downgrade_btf(cut).ok);
  std::string trailing = plain.raw();
  std::uint32_t tlen = word(trailing, 12) + 4; /* type_len past the strings */
  std::memcpy(&trailing[12], &tlen, 4);
  std::memcpy(&trailing[16], &tlen, 4);
  CHECK(!edr::downgrade_btf(trailing).ok);
}
