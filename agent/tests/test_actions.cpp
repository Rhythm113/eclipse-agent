/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Tests for the host actions (Phase 21): process titles and SSH sessions,
 * addresses, the nftables script, address blocks with a stand-in nft,
 * package update helpers and the run tail, and ending a PHP session.
 */

#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <fstream>
#include <string>

#include "actions/actions.hpp"
#include "check.hpp"
#include "collectors/php.hpp"
#include "core/fsutil.hpp"

using namespace eclipse;
using namespace eclipse::actions;
using nlohmann::json;
namespace php = eclipse::collectors::php;

namespace {

std::string temp_dir() {
  char tmpl[] = "/tmp/eclipse-actions-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? d : "/tmp";
}

void write(const std::string& path, const std::string& data, mode_t mode = 0644) {
  std::ofstream(path) << data;
  ::chmod(path.c_str(), mode);
}

std::vector<collectors::Event> drain(collectors::Sink& sink) {
  std::vector<collectors::Sample> s;
  std::vector<collectors::Event> e;
  sink.drain(s, e);
  return e;
}

std::string stat_line(int pid, const std::string& comm, int ppid, std::uint64_t start) {
  std::string s = std::to_string(pid) + " (" + comm + ") S " + std::to_string(ppid);
  for (int i = 0; i < 17; ++i) s += " 0";
  return s + " " + std::to_string(start) + " 0 0\n";
}

Proc proc(const std::string& comm, int ppid, std::uint64_t start, const std::string& cmdline, std::uint32_t euid) {
  Proc p;
  p.st.comm = comm;
  p.st.state = 'S';
  p.st.ppid = ppid;
  p.st.start = start;
  p.cmdline = cmdline;
  p.euid = euid;
  return p;
}

}

TEST_CASE("actions: parse_stat keeps a comm with spaces and parens") {
  ProcStat st;
  CHECK(parse_stat(stat_line(42, "a) b (c", 7, 12345), st));
  CHECK_EQ(st.comm, std::string("a) b (c"));
  CHECK_EQ(st.state, 'S');
  CHECK_EQ(st.ppid, 7);
  CHECK_EQ(st.start, 12345u);
  CHECK(!parse_stat("42 (x) S 1 2", st));
  CHECK(!parse_stat("garbage", st));
}

TEST_CASE("actions: sshd process titles") {
  CHECK(parse_ssh_title("sshd", "/usr/sbin/sshd -D").role == SshRole::Listener);
  CHECK(parse_ssh_title("sshd", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups").role ==
        SshRole::Listener);
  auto m = parse_ssh_title("sshd", "sshd: alice [priv]");
  CHECK(m.role == SshRole::Monitor);
  CHECK_EQ(m.user, std::string("alice"));
  auto u = parse_ssh_title("sshd-session", "sshd-session: alice@pts/3");
  CHECK(u.role == SshRole::User);
  CHECK_EQ(u.user, std::string("alice"));
  CHECK_EQ(u.tty, std::string("pts/3"));
  CHECK_EQ(parse_ssh_title("sshd", "sshd: bob@notty").tty, std::string("notty"));
  CHECK(parse_ssh_title("sshd", "sshd: unknown [priv]").role == SshRole::None);
  CHECK(parse_ssh_title("sshd", "sshd: alice [preauth]").role == SshRole::None);
  CHECK(parse_ssh_title("sshd", "sshd: alice [net]").role == SshRole::None);
}

TEST_CASE("actions: SSH sessions from a process table") {
  ProcTable t;
  t[100] = proc("sshd", 1, 10, "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", 0);
  /* alice: monitor, user process, a shell that ran sudo */
  t[200] = proc("sshd", 100, 500, "sshd: alice [priv]", 0);
  t[201] = proc("sshd", 200, 501, "sshd: alice@pts/0", 1000);
  t[202] = proc("bash", 201, 502, "", 1000);
  t[203] = proc("sudo", 202, 503, "", 0);
  /* bob: still logging in */
  t[300] = proc("sshd", 100, 600, "sshd: bob [priv]", 0);
  t[301] = proc("sshd", 300, 601, "sshd: bob [net]", 1001);
  /* carol: no monitor (root login without privilege separation) */
  t[400] = proc("sshd-session", 100, 700, "sshd-session: carol@notty", 1002);
  auto s = find_ssh_sessions(t);
  CHECK_EQ(s.size(), 2u);
  if (s.size() == 2) {
    CHECK_EQ(s[0].pid, 200);
    CHECK_EQ(s[0].start, 500u);
    CHECK_EQ(s[0].user, std::string("alice"));
    CHECK_EQ(s[0].tty, std::string("pts/0"));
    CHECK_EQ(s[0].user_pid, 201);
    CHECK_EQ(s[0].processes, 4);
    CHECK(s[0].root);
    CHECK_EQ(s[1].pid, 400);
    CHECK_EQ(s[1].user, std::string("carol"));
    CHECK(!s[1].root);
  }
  auto tree = process_tree(t, 200);
  CHECK_EQ(tree.size(), 4u);
}

TEST_CASE("actions: read_procs from a fake proc folder") {
  const auto root = temp_dir();
  ::mkdir((root + "/55").c_str(), 0755);
  write(root + "/55/stat", stat_line(55, "sshd", 1, 99));
  write(root + "/55/status", "Name:\tsshd\nUid:\t0\t0\t0\t0\n");
  write(root + "/55/cmdline", std::string("sshd: dave@pts/1\0\0", 18));
  ::mkdir((root + "/56").c_str(), 0755);
  write(root + "/56/stat", stat_line(56, "bash", 55, 100));
  write(root + "/56/status", "Name:\tbash\nUid:\t1000\t1001\t1000\t1000\n");
  ::mkdir((root + "/self").c_str(), 0755);
  auto t = read_procs(root);
  CHECK_EQ(t.size(), 2u);
  CHECK_EQ(t[55].cmdline, std::string("sshd: dave@pts/1"));
  CHECK_EQ(t[56].euid, 1001u);
  CHECK(t[56].cmdline.empty());
}

TEST_CASE("actions: addresses") {
  std::string out, err;
  int fam = 0;
  CHECK(normalize_address("203.0.113.9", out, fam, err));
  CHECK_EQ(out, std::string("203.0.113.9"));
  CHECK_EQ(fam, AF_INET);
  CHECK(normalize_address("2001:DB8:0:0::1", out, fam, err));
  CHECK_EQ(out, std::string("2001:db8::1"));
  CHECK_EQ(fam, AF_INET6);
  for (const char* bad : {"127.0.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "::", "ff02::1",
                          "::ffff:1.2.3.4", "10.0.0.0/8", "1.2.3", "", "example.com", "1.2.3.4 "}) {
    CHECK(!normalize_address(bad, out, fam, err));
  }
}

TEST_CASE("actions: ufw.conf and the nft script") {
  CHECK(ufw_enabled("# comment\nENABLED=yes\n"));
  CHECK(ufw_enabled("ENABLED=\"yes\"\n"));
  CHECK(!ufw_enabled("ENABLED=no\n"));
  CHECK(!ufw_enabled(""));

  const std::int64_t now = 1700000000000;
  std::vector<Block> b(3);
  b[0].address = "203.0.113.9";
  b[0].family = AF_INET;
  b[0].until_ms = now + 60000;
  b[0].via = "nftables";
  b[1].address = "2001:db8::1";
  b[1].family = AF_INET6;
  b[1].until_ms = now + 1500;
  b[1].via = "nftables";
  b[2].address = "198.51.100.1";
  b[2].family = AF_INET;
  b[2].until_ms = now + 60000;
  b[2].via = "ufw";
  auto s = nft_script(b, now);
  CHECK(s.rfind("table inet eclipse_block {}\ndelete table inet eclipse_block\n", 0) == 0);
  CHECK(s.find("elements = { 203.0.113.9 timeout 60s }") != std::string::npos);
  CHECK(s.find("elements = { 2001:db8::1 timeout 2s }") != std::string::npos);
  CHECK(s.find("198.51.100.1") == std::string::npos);
  CHECK(s.find("ip saddr @v4 drop") != std::string::npos);
  CHECK(s.find("chain forward { type filter hook forward") != std::string::npos);
  auto empty = nft_script({b[2]}, now);
  CHECK_EQ(empty, std::string("table inet eclipse_block {}\ndelete table inet eclipse_block\n"));
}

TEST_CASE("actions: blocks through a stand-in nft") {
  const auto dir = temp_dir();
  Tools tools;
  tools.ufw = dir + "/no-ufw";
  tools.nft = dir + "/nft";
  write(tools.nft, "#!/bin/sh\ncat > " + dir + "/nft.in\n", 0755);
  const std::int64_t now = 1700000000000;
  Blocks b(dir + "/blocks.json", tools);
  CHECK_EQ(b.backend(), std::string("nftables"));
  std::string err;
  auto r = b.add({{"address", "203.0.113.9"}, {"minutes", 10}, {"by", "admin"}}, {}, now, err);
  CHECK_EQ(err, std::string());
  CHECK_EQ(r["via"].get<std::string>(), std::string("nftables"));
  CHECK_EQ(r["until"].get<std::int64_t>(), now + 600000);
  auto script = fs::read_file(dir + "/nft.in");
  CHECK(script && script->find("203.0.113.9 timeout 600s") != std::string::npos);

  err.clear();
  b.add({{"address", "198.51.100.7"}, {"minutes", 10}}, {"198.51.100.7"}, now, err);
  CHECK(err.find("Eclipse server") != std::string::npos);
  err.clear();
  b.add({{"address", "198.51.100.8"}, {"minutes", 0}}, {}, now, err);
  CHECK(!err.empty());
  err.clear();
  b.add({{"address", "198.51.100.8"}, {"minutes", 43201}}, {}, now, err);
  CHECK(!err.empty());

  /* Saved, and loaded back by a new instance after a restart. */
  Blocks again(dir + "/blocks.json", tools);
  again.load(now + 1000);
  CHECK_EQ(again.list(now + 1000).size(), 1u);
  auto gone = again.expire(now + 600001);
  CHECK_EQ(gone.size(), 1u);
  CHECK_EQ(again.list(now + 600001).size(), 0u);

  err.clear();
  b.remove({{"address", "203.0.113.9"}}, now, err);
  CHECK(err.empty());
  script = fs::read_file(dir + "/nft.in");
  CHECK(script && script->find("203.0.113.9") == std::string::npos);
  err.clear();
  b.remove({{"address", "203.0.113.9"}}, now, err);
  CHECK(!err.empty());

  /* A failing nft leaves nothing behind. */
  write(tools.nft, "#!/bin/sh\necho 'Error: no' >&2\nexit 1\n", 0755);
  Blocks bad(dir + "/blocks2.json", tools);
  err.clear();
  bad.add({{"address", "203.0.113.10"}, {"minutes", 5}}, {}, now, err);
  CHECK(err.find("nft failed") != std::string::npos);
  CHECK_EQ(bad.list(now).size(), 0u);
}

TEST_CASE("actions: package update helpers") {
  CHECK(valid_package("openssl"));
  CHECK(valid_package("libstdc++6"));
  CHECK(valid_package("python3.11"));
  CHECK(valid_package("linux-image-6.8.0-45-generic"));
  CHECK(!valid_package("-o"));
  CHECK(!valid_package(""));
  CHECK(!valid_package("a b"));
  CHECK(!valid_package("a;b"));
  CHECK(!valid_package("$(x)"));
  CHECK(!valid_package(std::string(129, 'a')));
  CHECK(valid_run_id("u-1a2b"));
  CHECK(!valid_run_id("U1"));
  CHECK(!valid_run_id("../x"));

  const auto root = temp_dir();
  CHECK_EQ(detect_manager(root), std::string(""));
  ::mkdir((root + "/usr").c_str(), 0755);
  ::mkdir((root + "/usr/bin").c_str(), 0755);
  write(root + "/usr/bin/dnf", "");
  CHECK_EQ(detect_manager(root), std::string("dnf"));
  write(root + "/usr/bin/apt-get", "");
  CHECK_EQ(detect_manager(root), std::string("apt"));

  Tools tools;
  auto a = update_argv(tools, "u1", "apt", "package", "openssl", "/s/u1.log", "/s/u1.exit");
  CHECK_EQ(a.front(), std::string("/usr/bin/systemd-run"));
  CHECK(std::find(a.begin(), a.end(), std::string("--unit=eclipse-update-u1")) != a.end());
  CHECK(std::find(a.begin(), a.end(), std::string("--property=StandardOutput=file:/s/u1.log")) != a.end());
  CHECK_EQ(a.back(), std::string("openssl"));
  CHECK_EQ(a[a.size() - 2], std::string("/s/u1.exit"));
  auto all = update_argv(tools, "u1", "apt", "all", "ignored", "/s/u1.log", "/s/u1.exit");
  CHECK_EQ(all.back(), std::string("/s/u1.exit"));

  int rc = -1;
  std::string reboot;
  CHECK(parse_exit_file("0 yes\n", rc, reboot));
  CHECK_EQ(rc, 0);
  CHECK_EQ(reboot, std::string("yes"));
  CHECK(parse_exit_file("100 unknown", rc, reboot));
  CHECK_EQ(rc, 100);
  CHECK(!parse_exit_file("0 maybe", rc, reboot));
  CHECK(!parse_exit_file("", rc, reboot));
  CHECK(!parse_exit_file("x yes", rc, reboot));
}

TEST_CASE("actions: an update run is followed to its end") {
  const auto dir = temp_dir();
  Tools tools;
  tools.systemctl = "/bin/false";
  collectors::Sink sink;
  const std::int64_t now = 1700000000000;
  write(dir + "/current.json",
        json{{"id", "u7"}, {"scope", "security"}, {"manager", "apt"}, {"by", "admin"}, {"started", now - 5000}}.dump());
  write(dir + "/u7.log", "[eclipse] update: apt, security\nline \x01 two\r\n");
  Updates u(dir, tools);
  u.load();
  CHECK(u.current().is_object());
  u.tick(now, sink);
  auto ev = drain(sink);
  CHECK_EQ(ev.size(), 1u);
  if (ev.size() == 1) {
    CHECK_EQ(ev[0].type, std::string("update.output"));
    CHECK_EQ(ev[0].category, std::string("updates"));
    CHECK_EQ(ev[0].fields["seq"].get<int>(), 1);
    CHECK_EQ(ev[0].fields["text"].get<std::string>(), std::string("[eclipse] update: apt, security\nline ? two\n"));
  }
  /* More output and the exit file in one tick: the output comes first. */
  std::ofstream(dir + "/u7.log", std::ios::app) << "[eclipse] finished\n";
  write(dir + "/u7.exit", "0 yes\n");
  u.tick(now + 2000, sink);
  ev = drain(sink);
  CHECK_EQ(ev.size(), 2u);
  if (ev.size() == 2) {
    CHECK_EQ(ev[0].fields["seq"].get<int>(), 2);
    CHECK_EQ(ev[1].type, std::string("update.finished"));
    CHECK(ev[1].fields["ok"].get<bool>());
    CHECK_EQ(ev[1].fields["reboot_required"].get<std::string>(), std::string("yes"));
    CHECK_EQ(ev[1].fields["duration_sec"].get<int>(), 7);
  }
  CHECK(u.current().is_null());
  CHECK(!fs::exists(dir + "/current.json"));
  CHECK(fs::exists(dir + "/u7.log"));

  /* A unit that went away without an exit file ends as failed. */
  write(dir + "/current.json", json{{"id", "u8"}, {"scope", "all"}, {"manager", "apt"}, {"started", now}}.dump());
  Updates v(dir, tools);
  v.load();
  v.tick(now + 40000, sink);
  CHECK(drain(sink).empty());
  v.tick(now + 42000, sink);
  ev = drain(sink);
  CHECK_EQ(ev.size(), 1u);
  if (ev.size() == 1) {
    CHECK(!ev[0].fields["ok"].get<bool>());
    CHECK(ev[0].fields.contains("error"));
  }

  /* start() checks its arguments before running anything. */
  std::string err;
  Updates w(dir, tools, dir + "/no-root");
  w.start({{"run", "u9"}, {"scope", "package"}, {"package", "-rf"}}, now, sink, err);
  CHECK_EQ(err, std::string("bad package name"));
  err.clear();
  w.start({{"run", "u9"}, {"scope", "everything"}}, now, sink, err);
  CHECK(!err.empty());
  err.clear();
  w.start({{"run", "u9"}, {"scope", "all"}}, now, sink, err);
  CHECK(err.find("package manager") != std::string::npos);
}

TEST_CASE("actions: ending a PHP session") {
  const auto root = temp_dir();
  ::mkdir((root + "/sess").c_str(), 0755);
  write(root + "/sess/sess_abc123", "user|s:1:\"a\";");
  write(root + "/sess/sess_def456", "");
  CHECK_EQ(::symlink("/etc/hostname", (root + "/sess/sess_link").c_str()), 0);
  Options o;
  o.state_dir = root;
  o.host_root = root;
  o.mode = "php-nginx";
  o.web.php_session_path = "/sess";
  collectors::Sink sink;
  Runner r(o, sink);
  std::string err;
  const auto id = php::session_hash("abc123");
  auto data = r.run("php.kill", {{"path", "/sess"}, {"id", id}, {"by", "admin"}}, err);
  CHECK(err.empty());
  CHECK(!fs::exists(root + "/sess/sess_abc123"));
  CHECK(fs::exists(root + "/sess/sess_def456"));
  bool seen = false;
  for (const auto& e : drain(sink)) {
    if (e.type == "action.php.kill") {
      seen = true;
      CHECK_EQ(e.category, std::string("action"));
      CHECK_EQ(e.fields["by"].get<std::string>(), std::string("admin"));
      CHECK(e.raw.find("abc123") == std::string::npos);
    }
  }
  CHECK(seen);
  err.clear();
  r.run("php.kill", {{"path", "/sess"}, {"id", id}}, err);
  CHECK_EQ(err, std::string("this session has ended"));
  err.clear();
  r.run("php.kill", {{"path", "/sess"}, {"id", php::session_hash("link")}}, err);
  CHECK(err.find("not a regular file") != std::string::npos);
  struct stat lst {};
  CHECK(::lstat((root + "/sess/sess_link").c_str(), &lst) == 0);
  err.clear();
  r.run("php.kill", {{"path", "/etc"}, {"id", id}}, err);
  CHECK(err.find("not one of the watched") != std::string::npos);
  err.clear();
  r.run("php.kill", {{"path", "/sess"}, {"id", "ABC"}}, err);
  CHECK(!err.empty());

  Options none = o;
  none.mode = "none";
  Runner n(none, sink);
  err.clear();
  n.run("php.kill", {{"path", "/sess"}, {"id", id}}, err);
  CHECK(err.find("php-apache") != std::string::npos);
}

TEST_CASE("actions: removing a web shell") {
  /* sha256("abc") */
  const std::string abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
  const auto root = temp_dir();
  ::mkdir((root + "/www").c_str(), 0755);
  ::mkdir((root + "/www/real").c_str(), 0755);
  write(root + "/www/shell.php", "abc");
  write(root + "/www/other.php", "xyz");
  write(root + "/www/notes.txt", "abc");
  write(root + "/www/real/x.php", "abc");
  CHECK_EQ(::symlink("shell.php", (root + "/www/link.php").c_str()), 0);
  CHECK_EQ(::symlink("real", (root + "/www/evil").c_str()), 0);
  Options o;
  o.state_dir = root;
  o.host_root = root;
  o.mode = "php-nginx";
  o.web.webroot = "/www";
  collectors::Sink sink;
  Runner r(o, sink);
  std::string err;

  r.run("webshell.delete", {{"path", "/www/other.php"}, {"sha256", abc}, {"by", "admin"}}, err);
  CHECK(err.find("changed since the alert") != std::string::npos);
  CHECK(fs::exists(root + "/www/other.php"));

  err.clear();
  r.run("webshell.delete", {{"path", "/www/shell.php"}, {"sha256", abc}, {"by", "admin"}}, err);
  CHECK(err.empty());
  CHECK(!fs::exists(root + "/www/shell.php"));
  bool seen = false;
  for (const auto& e : drain(sink)) {
    if (e.type == "action.webshell.delete") {
      seen = true;
      CHECK_EQ(e.category, std::string("action"));
      CHECK_EQ(e.fields["by"].get<std::string>(), std::string("admin"));
    }
  }
  CHECK(seen);

  err.clear();
  r.run("webshell.delete", {{"path", "/www/notes.txt"}, {"sha256", abc}}, err);
  CHECK(err.find("only script files") != std::string::npos);
  CHECK(fs::exists(root + "/www/notes.txt"));

  err.clear();
  r.run("webshell.delete", {{"path", "/etc/shell.php"}, {"sha256", abc}}, err);
  CHECK(err.find("not under the web root") != std::string::npos);

  err.clear();
  r.run("webshell.delete", {{"path", "/www/../real/x.php"}, {"sha256", abc}}, err);
  CHECK(err.find("not allowed") != std::string::npos);
  CHECK(fs::exists(root + "/www/real/x.php"));

  err.clear();
  r.run("webshell.delete", {{"path", "/www/link.php"}, {"sha256", abc}}, err);
  CHECK(err.find("not a regular file") != std::string::npos);
  struct stat lst {};
  CHECK(::lstat((root + "/www/link.php").c_str(), &lst) == 0);
  CHECK(fs::exists(root + "/www/shell.php") == false);

  err.clear();
  r.run("webshell.delete", {{"path", "/www/evil/x.php"}, {"sha256", abc}}, err);
  CHECK(err.find("on the way to the file") != std::string::npos);
  CHECK(fs::exists(root + "/www/real/x.php"));

  err.clear();
  r.run("webshell.delete", {{"path", "/www/missing.php"}, {"sha256", abc}}, err);
  CHECK(!err.empty());

  err.clear();
  r.run("webshell.delete", {{"path", "/www/other.php"}, {"sha256", "ABC"}}, err);
  CHECK_EQ(err, std::string("path and sha256 are required"));

  Options none = o;
  none.mode = "none";
  Runner n(none, sink);
  err.clear();
  n.run("webshell.delete", {{"path", "/www/other.php"}, {"sha256", abc}}, err);
  CHECK(err.find("web modes") != std::string::npos);
  CHECK(fs::exists(root + "/www/other.php"));
}

TEST_CASE("actions: argument checks and the queue") {
  const auto root = temp_dir();
  Options o;
  o.state_dir = root;
  o.proc_root = root + "/proc";
  collectors::Sink sink;
  Runner r(o, sink);
  CHECK(Runner::handles("host.list"));
  CHECK(Runner::handles("pkg.update"));
  CHECK(!Runner::handles("master.set"));
  std::string err;
  r.run("ssh.kill", {{"pid", 1}, {"start", 5}}, err);
  CHECK(!err.empty());
  err.clear();
  r.run("ssh.kill", {{"pid", 12345}, {"start", 5}}, err);
  CHECK_EQ(err, std::string("this SSH session has ended"));
  err.clear();
  r.run("tcp.kill", {{"local", "1.2.3.4"}, {"lport", 0}, {"remote", "5.6.7.8"}, {"rport", 1}}, err);
  CHECK(!err.empty());
  err.clear();
  r.run("net.block", {{"address", "127.0.0.1"}, {"minutes", 5}}, err);
  CHECK(!err.empty());
  err.clear();
  r.run("nope", json::object(), err);
  CHECK_EQ(err, std::string("unknown command"));

  /* The queue is bounded; the worker answers each job by id. */
  r.start();
  CHECK(r.submit("a1", "nope", json::object()));
  std::vector<std::string> got;
  for (int i = 0; i < 100 && got.empty(); ++i) {
    ::usleep(20000);
    got = r.take_results();
  }
  r.stop();
  CHECK_EQ(got.size(), 1u);
  if (got.size() == 1) {
    auto j = json::parse(got[0]);
    CHECK_EQ(j["id"].get<std::string>(), std::string("a1"));
    CHECK(!j["ok"].get<bool>());
  }
  for (std::size_t i = 0; i < Runner::kMaxQueue; ++i) CHECK(r.submit("q", "nope", json::object()));
  CHECK(!r.submit("q", "nope", json::object()));
}
