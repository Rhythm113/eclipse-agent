/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Tests for Phase 22d: distribution detection, the rpm, apk and pacman
 * package inventories, the dnf, zypper and apk update checks, updates on
 * hosts without systemd, the auth log fallback and busybox syslog lines,
 * and PHP on SUSE and Alpine.
 */

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>

#include "actions/actions.hpp"
#include "check.hpp"
#include "collectors/distro.hpp"
#include "collectors/packages.hpp"
#include "collectors/php.hpp"
#include "collectors/ssh.hpp"
#include "collectors/updates.hpp"
#include "core/process.hpp"

using namespace eclipse;
using namespace eclipse::collectors;
using nlohmann::json;

namespace {

std::string temp_root(const char* tag) {
  auto p = std::string("/tmp/eclipse-22d-") + tag + "-" + std::to_string(::getpid());
  std::filesystem::remove_all(p);
  std::filesystem::create_directories(p);
  return p;
}

void put(const std::string& path, const std::string& text) {
  std::filesystem::create_directories(std::filesystem::path(path).parent_path());
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  f << text;
}

std::string slurp(const std::string& path) {
  std::ifstream f(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

}

TEST_CASE("distro: family from ID and ID_LIKE") {
  CHECK_EQ(distro::family_of("ubuntu", "debian"), std::string("debian"));
  CHECK_EQ(distro::family_of("\"rocky\"", "\"rhel centos fedora\""), std::string("rhel"));
  CHECK_EQ(distro::family_of("almalinux", ""), std::string("rhel"));
  CHECK_EQ(distro::family_of("fedora", ""), std::string("fedora"));
  CHECK_EQ(distro::family_of("amzn", "\"centos rhel fedora\""), std::string("amazon"));
  CHECK_EQ(distro::family_of("opensuse-leap", "\"suse opensuse\""), std::string("suse"));
  CHECK_EQ(distro::family_of("sles", ""), std::string("suse"));
  CHECK_EQ(distro::family_of("alpine", ""), std::string("alpine"));
  CHECK_EQ(distro::family_of("manjaro", "arch"), std::string("arch"));
  /* An unknown ID falls back to its ID_LIKE words, in order. */
  CHECK_EQ(distro::family_of("linuxmint", "\"ubuntu debian\""), std::string("debian"));
  CHECK_EQ(distro::family_of("nixos", ""), std::string("other"));
  CHECK_EQ(distro::family_of("", ""), std::string("other"));
}

TEST_CASE("distro: detect on fake roots") {
  {
    auto root = temp_root("rocky");
    put(root + "/etc/os-release", "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n");
    put(root + "/usr/bin/rpm", "");
    std::filesystem::create_directories(root + "/var/lib/rpm");
    auto in = distro::detect(root);
    CHECK_EQ(in.id, std::string("rocky"));
    CHECK_EQ(in.version_id, std::string("9.4"));
    CHECK_EQ(in.family, std::string("rhel"));
    CHECK_EQ(in.pkg_db, std::string("rpm"));
    CHECK_EQ(in.libc, std::string("glibc"));
    CHECK_EQ(in.init, std::string("none"));
    std::filesystem::create_directories(root + "/run/systemd/system");
    CHECK_EQ(distro::detect(root).init, std::string("systemd"));
    std::filesystem::remove_all(root);
  }
  {
    auto root = temp_root("alpine");
    put(root + "/etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n");
    put(root + "/lib/apk/db/installed", "");
    put(root + "/lib/ld-musl-x86_64.so.1", "");
    put(root + "/sbin/openrc-run", "");
    auto in = distro::detect(root);
    CHECK_EQ(in.family, std::string("alpine"));
    CHECK_EQ(in.pkg_db, std::string("apk"));
    CHECK_EQ(in.libc, std::string("musl"));
    CHECK_EQ(in.init, std::string("openrc"));
    std::filesystem::remove_all(root);
  }
  {
    /* No os-release: the old release files, and the package database
       found by looking when the family's own is missing. */
    auto root = temp_root("old");
    put(root + "/etc/redhat-release", "CentOS release 6.10 (Final)\n");
    put(root + "/var/lib/dpkg/status", "");
    auto in = distro::detect(root);
    CHECK_EQ(in.family, std::string("rhel"));
    CHECK_EQ(in.pkg_db, std::string("dpkg"));
    std::filesystem::remove_all(root);
  }
  {
    auto root = temp_root("none");
    auto in = distro::detect(root);
    CHECK_EQ(in.family, std::string("other"));
    CHECK_EQ(in.pkg_db, std::string(""));
    std::filesystem::remove_all(root);
  }
}

TEST_CASE("packages: rpm query output") {
  CHECK_EQ(std::string(kRpmQueryFormat), std::string("%{NAME}\\t%{EPOCH}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\n"));
  const std::string text =
      "openssl-libs\t1:3.0.7-27.el9\tx86_64\n"
      "bash\t(none):5.1.8-9.el9\tx86_64\n"
      "gpg-pubkey\t(none):fd431d51-4ae0493b\t(none)\n"
      "kernel-headers\t(none):5.14.0-427.el9\t(none)\n"
      "broken line\n"
      "bad\t(none):-\tx86_64\n"
      "\n";
  auto p = parse_rpm_qa(text);
  CHECK_EQ(p.size(), 3u);
  if (p.size() == 3) {
    CHECK_EQ(p[0].name, std::string("bash"));
    CHECK_EQ(p[0].version, std::string("5.1.8-9.el9"));
    CHECK_EQ(p[1].name, std::string("kernel-headers"));
    CHECK_EQ(p[1].arch, std::string(""));
    CHECK_EQ(p[2].name, std::string("openssl-libs"));
    CHECK_EQ(p[2].version, std::string("1:3.0.7-27.el9"));
  }
  CHECK_EQ(parse_rpm_qa(text, 1).size(), 1u);
  CHECK(parse_rpm_qa("").empty());
}

TEST_CASE("packages: apk installed database") {
  const std::string db =
      "C:Q1abc=\nP:musl\nV:1.2.5-r0\nA:x86_64\nS:383152\n\n"
      "P:busybox\nV:1.36.1-r29\nA:x86_64\n\n"
      "P:noversion\nA:x86_64\n";
  auto p = parse_apk_installed(db);
  CHECK_EQ(p.size(), 2u);
  if (p.size() == 2) {
    CHECK_EQ(p[0].name, std::string("busybox"));
    CHECK_EQ(p[1].name, std::string("musl"));
    CHECK_EQ(p[1].version, std::string("1.2.5-r0"));
    CHECK_EQ(p[1].arch, std::string("x86_64"));
  }
  CHECK(parse_apk_installed("").empty());
}

TEST_CASE("packages: pacman desc files") {
  auto p = parse_pacman_desc("%NAME%\nopenssl\n\n%VERSION%\n3.3.2-1\n\n%DESC%\nThe toolkit\n\n%ARCH%\nx86_64\n");
  CHECK(p.has_value());
  if (p) {
    CHECK_EQ(p->name, std::string("openssl"));
    CHECK_EQ(p->version, std::string("3.3.2-1"));
    CHECK_EQ(p->arch, std::string("x86_64"));
  }
  CHECK(!parse_pacman_desc("%NAME%\nx\n").has_value());
  CHECK(!parse_pacman_desc("").has_value());
}

TEST_CASE("packages: collector on apk, pacman and unknown hosts") {
  {
    auto root = temp_root("apkc");
    put(root + "/etc/os-release", "ID=alpine\n");
    put(root + "/lib/apk/db/installed", "P:musl\nV:1.2.5-r0\nA:x86_64\n\n");
    PackagesCollector c(PackagesOptions{}, root);
    Sink sink;
    c.tick(1000, sink);
    auto sec = sink.sections();
    CHECK_EQ(sec["packages"]["format"].get<std::string>(), std::string("apk"));
    CHECK_EQ(sec["packages"]["count"].get<int>(), 1);
    CHECK(sink.take_changed());
    c.tick(2000, sink);
    CHECK(!sink.take_changed());
    std::filesystem::remove_all(root);
  }
  {
    auto root = temp_root("pacc");
    put(root + "/etc/os-release", "ID=arch\n");
    put(root + "/var/lib/pacman/local/zlib-1:1.3.1-2/desc", "%NAME%\nzlib\n\n%VERSION%\n1:1.3.1-2\n\n%ARCH%\nx86_64\n");
    put(root + "/var/lib/pacman/local/ALPM_DB_VERSION", "9\n");
    PackagesCollector c(PackagesOptions{}, root);
    Sink sink;
    c.tick(1000, sink);
    auto sec = sink.sections();
    CHECK_EQ(sec["packages"]["format"].get<std::string>(), std::string("pacman"));
    CHECK_EQ(sec["packages"]["count"].get<int>(), 1);
    std::filesystem::remove_all(root);
  }
  {
    auto root = temp_root("unk");
    PackagesCollector c(PackagesOptions{}, root);
    Sink sink;
    c.tick(1000, sink);
    auto sec = sink.sections();
    CHECK_EQ(sec["packages"]["format"].get<std::string>(), std::string("unknown"));
    CHECK_EQ(sec["packages"]["count"].get<int>(), 0);
    CHECK(sink.take_changed());
    c.tick(2000, sink);
    CHECK(!sink.take_changed());
    std::filesystem::remove_all(root);
  }
}

TEST_CASE("updates: dnf check-update and updateinfo") {
  const std::string text =
      "Last metadata expiration check: 0:12:01 ago on Thu 28 Nov 2026.\n"
      "\n"
      "openssl-libs.x86_64              1:3.0.7-28.el9_4          baseos\n"
      "python3-a-very-long-package-name-indeed.noarch\n"
      "                                 2.1-3.el9                 appstream\n"
      "kernel.x86_64                    5.14.0-503.el9            baseos\n"
      "Obsoleting Packages\n"
      "grub2-tools.x86_64               1:2.06-80.el9             baseos\n";
  auto u = parse_dnf_check_update(text);
  CHECK_EQ(u.size(), 3u);
  if (u.size() == 3) {
    CHECK_EQ(u[0].name, std::string("openssl-libs"));
    CHECK_EQ(u[0].to, std::string("1:3.0.7-28.el9_4"));
    CHECK_EQ(u[1].name, std::string("python3-a-very-long-package-name-indeed"));
    CHECK_EQ(u[1].to, std::string("2.1-3.el9"));
    CHECK_EQ(u[2].name, std::string("kernel"));
  }
  CHECK(parse_dnf_check_update("").empty());

  CHECK_EQ(nevra_name("openssl-libs-1:3.0.7-28.el9_4.x86_64"), std::string("openssl-libs"));
  CHECK_EQ(nevra_name("kernel-5.14.0-503.el9.x86_64"), std::string("kernel"));
  CHECK_EQ(nevra_name("noversion"), std::string(""));
  const std::string info =
      "RLSA-2024:1234 Important/Sec. openssl-libs-1:3.0.7-28.el9_4.x86_64\n"
      "RLSA-2024:1234 Important/Sec. openssl-1:3.0.7-28.el9_4.x86_64\n"
      "RLSA-2024:2222 Moderate/Sec.  openssl-libs-1:3.0.7-29.el9_4.x86_64\n"
      "FEDORA-2026-ab12 Critical/Sec. curl-8.9.1-2.fc41.x86_64\n";
  auto names = parse_dnf_updateinfo(info);
  CHECK_EQ(names.size(), 3u);
  if (names.size() == 3) {
    CHECK_EQ(names[0], std::string("curl"));
    CHECK_EQ(names[1], std::string("openssl"));
    CHECK_EQ(names[2], std::string("openssl-libs"));
  }
}

TEST_CASE("updates: zypper tables and apk version") {
  const std::string text =
      "S | Repository           | Name | Current Version | Available Version | Arch\n"
      "--+----------------------+------+-----------------+-------------------+-------\n"
      "v | Update repository    | curl | 8.6.0-150600.4.6.1 | 8.6.0-150600.4.9.1 | x86_64\n"
      "v | Update repository    | vim  | 9.1.0330-150500.20.9.1 | 9.1.0836-150500.20.15.1 | x86_64\n";
  auto u = parse_zypper_updates(text);
  CHECK_EQ(u.size(), 2u);
  if (u.size() == 2) {
    CHECK_EQ(u[0].name, std::string("curl"));
    CHECK_EQ(u[0].from, std::string("8.6.0-150600.4.6.1"));
    CHECK_EQ(u[0].to, std::string("8.6.0-150600.4.9.1"));
    CHECK_EQ(u[1].name, std::string("vim"));
  }
  CHECK(parse_zypper_updates("No updates found.\n").empty());
  const std::string patches =
      "Repository | Name | Category | Severity | Interactive | Status | Summary\n"
      "-----------+------+----------+----------+-------------+--------+--------\n"
      "Update     | SUSE-2026-1 | security | important | --- | needed | curl\n"
      "Update     | SUSE-2026-2 | security | moderate  | --- | needed | vim\n";
  CHECK_EQ(count_zypper_rows(patches), 2u);
  CHECK_EQ(count_zypper_rows(""), 0u);

  const std::string apk =
      "Installed:                                Available:\n"
      "busybox-1.36.1-r29                      < 1.36.1-r30\n"
      "libcrypto3-3.3.2-r0                     < 3.3.2-r1\n"
      "musl-1.2.5-r0                           = 1.2.5-r0\n";
  auto a = parse_apk_version(apk);
  CHECK_EQ(a.size(), 2u);
  if (a.size() == 2) {
    CHECK_EQ(a[0].name, std::string("busybox"));
    CHECK_EQ(a[0].from, std::string("1.36.1-r29"));
    CHECK_EQ(a[0].to, std::string("1.36.1-r30"));
    CHECK_EQ(a[1].name, std::string("libcrypto3"));
  }
}

TEST_CASE("updates: apk manager and detached script") {
  auto root = temp_root("apkm");
  put(root + "/sbin/apk", "");
  CHECK_EQ(actions::detect_manager(root), std::string("apk"));
  std::filesystem::remove_all(root);

  auto a = actions::update_script_argv("apk", "package", "curl", "/s/u1.exit");
  CHECK_EQ(a.size(), 8u);
  CHECK_EQ(a[0], std::string("/bin/sh"));
  CHECK_EQ(a[3], std::string("eclipse-update"));
  CHECK_EQ(a[4], std::string("apk"));
  CHECK_EQ(a.back(), std::string("curl"));
  auto all = actions::update_script_argv("apk", "all", "ignored", "/s/u1.exit");
  CHECK_EQ(all.back(), std::string("/s/u1.exit"));
  CHECK(std::string(actions::kUpdateScript).find("apk add --upgrade") != std::string::npos);
}

TEST_CASE("process: spawn_detached and alive") {
  auto root = temp_root("spawn");
  const std::string out = root + "/out.log";
  std::string err;
  auto pid = proc::spawn_detached({"/bin/sh", "-c", "echo hello; echo oops >&2", "eclipse-update"}, out, err);
  CHECK(pid > 0);
  for (int i = 0; i < 200 && proc::alive(pid, "eclipse-update"); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  CHECK(!proc::alive(pid, "eclipse-update"));
  auto text = slurp(out);
  CHECK(text.find("hello") != std::string::npos);
  CHECK(text.find("oops") != std::string::npos);

  CHECK_EQ(proc::spawn_detached({"sh"}, out, err), -1);
  CHECK(!err.empty());
  CHECK_EQ(proc::spawn_detached({"/bin/true"}, root + "/missing/out.log", err), -1);

  /* A pid that is not our child counts only with the marker in its
     cmdline, so a reused pid is not taken for the update. */
  put(root + "/proc/1/cmdline", std::string("/bin/sh\0-c\0x\0eclipse-update\0", 28));
  CHECK(proc::alive(1, "eclipse-update", root + "/proc"));
  CHECK(!proc::alive(1, "something-else", root + "/proc"));
  CHECK(!proc::alive(0, "", root + "/proc"));
  std::filesystem::remove_all(root);
}

TEST_CASE("ssh: auth log fallback and busybox syslog") {
  auto root = temp_root("authlog");
  CHECK_EQ(pick_auth_log("/var/log/auth.log", root), std::string(""));
  put(root + "/var/log/messages", "");
  CHECK_EQ(pick_auth_log("/var/log/auth.log", root), root + "/var/log/messages");
  put(root + "/var/log/secure", "");
  CHECK_EQ(pick_auth_log("/var/log/auth.log", root), root + "/var/log/secure");
  put(root + "/var/log/auth.log", "");
  CHECK_EQ(pick_auth_log("/var/log/auth.log", root), root + "/var/log/auth.log");
  /* A path the admin chose has no fallback. */
  CHECK_EQ(pick_auth_log("/var/log/custom.log", root), std::string(""));
  std::filesystem::remove_all(root);

  SyslogLine sl;
  CHECK(parse_syslog_line("Nov 28 10:00:00 alp authpriv.info sshd[812]: Accepted publickey for root from 10.0.0.5 port "
                          "51234 ssh2",
                          1764324000000, sl));
  CHECK_EQ(std::string(sl.tag), std::string("sshd"));
  CHECK(std::string(sl.message).rfind("Accepted publickey", 0) == 0);
  CHECK(parse_syslog_line("Nov 28 10:00:00 rocky sshd[812]: Failed password for x from 10.0.0.5 port 1 ssh2", 1764324000000,
                          sl));
  CHECK_EQ(std::string(sl.tag), std::string("sshd"));
  CHECK(parse_syslog_line("Nov 28 10:00:00 alp auth.notice sshd-session[9]: Connection closed", 1764324000000, sl));
  CHECK_EQ(std::string(sl.tag), std::string("sshd-session"));
}

TEST_CASE("php: SUSE and Alpine layouts") {
  {
    auto root = temp_root("phpsuse");
    put(root + "/etc/php8/cli/php.ini", "[Session]\nsession.save_handler = files\n");
    put(root + "/etc/php8/fpm/php.ini", "[Session]\nsession.save_path = \"/var/lib/php8/sessions\"\n");
    put(root + "/etc/php8/fpm/php-fpm.d/www.conf", "[www]\nlisten = /run/php-fpm/www.sock\n");
    put(root + "/usr/sbin/php-fpm", "");
    put(root + "/usr/bin/php8", "");
    auto in = php::discover(root);
    CHECK_EQ(in.size(), 1u);
    if (in.size() == 1) {
      CHECK_EQ(in[0].version, std::string("8"));
      CHECK_EQ(in[0].fpm_binary, std::string("/usr/sbin/php-fpm"));
      CHECK_EQ(in[0].cli_binary, std::string("/usr/bin/php8"));
      CHECK_EQ(in[0].pools.size(), 1u);
      CHECK(std::find(in[0].sapis.begin(), in[0].sapis.end(), "fpm") != in[0].sapis.end());
    }
    std::filesystem::remove_all(root);
  }
  {
    auto root = temp_root("phpalp");
    put(root + "/etc/php83/php.ini", "[Session]\nsession.save_handler = files\n");
    put(root + "/etc/php83/php-fpm.d/www.conf", "[www]\nlisten = 127.0.0.1:9000\n");
    put(root + "/usr/sbin/php-fpm83", "");
    put(root + "/usr/bin/php83", "");
    put(root + "/etc/phpmyadmin/config.inc.php", "");
    auto in = php::discover(root);
    CHECK_EQ(in.size(), 1u);
    if (in.size() == 1) {
      CHECK_EQ(in[0].version, std::string("8.3"));
      CHECK_EQ(in[0].fpm_binary, std::string("/usr/sbin/php-fpm83"));
      CHECK_EQ(in[0].cli_binary, std::string("/usr/bin/php83"));
      CHECK_EQ(in[0].fpm.save_path, std::string("/tmp"));
      CHECK_EQ(in[0].pools.size(), 1u);
    }
    std::filesystem::remove_all(root);
  }
}

TEST_CASE("blocks: reason when there is no firewall") {
  auto root = temp_root("fw");
  actions::Tools tools;
  tools.ufw = root + "/ufw";
  tools.ufw_conf = root + "/ufw.conf";
  tools.nft = root + "/nft";
  actions::Blocks none(root + "/blocks.json", tools);
  CHECK_EQ(none.backend(), std::string(""));
  CHECK(none.backend_reason().find("neither") != std::string::npos);
  put(tools.ufw, "");
  put(tools.ufw_conf, "ENABLED=no\n");
  actions::Blocks off(root + "/blocks.json", tools);
  CHECK(off.backend_reason().find("not enabled") != std::string::npos);
  put(tools.nft, "");
  actions::Blocks nft(root + "/blocks.json", tools);
  CHECK_EQ(nft.backend(), std::string("nftables"));
  CHECK_EQ(nft.backend_reason(), std::string(""));
  std::filesystem::remove_all(root);
}
