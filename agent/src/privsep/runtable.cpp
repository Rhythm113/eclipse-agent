/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The broker's run table for the collect process (PLAN 14.23.3, D314).
 */

#include "privsep/runtable.hpp"

#include <cstddef>

#include "collectors/crash.hpp"
#include "collectors/packages.hpp"
#include "collectors/ssh.hpp"
#include "collectors/syslog.hpp"

namespace eclipse::privsep {

namespace {

using Argv = std::vector<std::string>;

bool same(const Argv& a, std::size_t from, const Argv& want) {
  if (a.size() < from + want.size()) return false;
  for (std::size_t i = 0; i < want.size(); ++i) {
    if (a[from + i] != want[i]) return false;
  }
  return true;
}

bool one_of(const std::string& s, std::initializer_list<const char*> list) {
  for (const char* c : list) {
    if (s == c) return true;
  }
  return false;
}

bool starts(const std::string& s, const char* prefix, std::string& rest) {
  const std::string p(prefix);
  if (s.compare(0, p.size(), p) != 0) return false;
  rest = s.substr(p.size());
  return true;
}

/* --after-cursor=C or --lines=0 at a, true when it is one of them. */
bool cursor_arg(const std::string& a) {
  std::string c;
  if (a == "--lines=0") return true;
  return starts(a, "--after-cursor=", c) && journal_cursor_ok(c);
}

bool journal(const Argv& a, std::string& why) {
  static const Argv kHead = {"/usr/bin/journalctl", "-f", "-q", "-o", "json", "--no-pager"};
  if (a.size() == 2 && a[1] == "--version") return true;
  if (!same(a, 0, kHead) || a.size() < kHead.size() + 2) {
    why = "not a journal follower of the collectors";
    return false;
  }
  const std::string& fields = a[6];
  if (fields == collectors::kSshJournalFields) {
    /* ssh: cursor, then the two identifiers. */
    if (a.size() == 10 && cursor_arg(a[7]) && a[8] == "SYSLOG_IDENTIFIER=sshd" &&
        a[9] == "SYSLOG_IDENTIFIER=sshd-session")
      return true;
  } else if (fields == collectors::kCrashJournalFields) {
    /* crash: cursor, then --grep when journalctl has PCRE2. */
    if (a.size() == 8 && cursor_arg(a[7])) return true;
    if (a.size() == 9 && cursor_arg(a[7]) && a[8] == std::string("--grep=") + collectors::kCrashGrep) return true;
  } else if (fields == collectors::kSyslogJournalFields) {
    /* syslog: --priority=0..7, then the cursor. */
    std::string pr;
    if (a.size() == 9 && starts(a[7], "--priority=", pr) && pr.size() == 1 && pr[0] >= '0' && pr[0] <= '7' &&
        cursor_arg(a[8]))
      return true;
  }
  why = "journalctl arguments not in the table";
  return false;
}

bool smart_name(const std::string& s, const char* extra) {
  if (s.empty() || s.size() > 64) return false;
  for (char c : s) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
    bool more = false;
    for (const char* e = extra; *e; ++e) more = more || c == *e;
    if (!ok && !more) return false;
  }
  return true;
}

bool smartctl(const Argv& a, std::string& why) {
  if (a.size() == 3 && a[1] == "--scan" && a[2] == "-j") return true;
  /* smartctl -j -a -n standby -d TYPE DEV: reads a report, changes nothing.
     DEV is a /dev name; the broker checks it is a device before it runs. */
  static const Argv kHead = {"/usr/sbin/smartctl", "-j", "-a", "-n", "standby", "-d"};
  std::string rest;
  if (a.size() == 8 && same(a, 0, kHead) && smart_name(a[6], ",+") && starts(a[7], "/dev/", rest) &&
      smart_name(rest, "/") && rest.find("..") == std::string::npos && rest.find("//") == std::string::npos &&
      rest.back() != '/')
    return true;
  why = "smartctl arguments not in the table";
  return false;
}

}

bool journal_cursor_ok(const std::string& cursor) {
  if (cursor.empty() || cursor.size() > 512) return false;
  for (char c : cursor) {
    const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '=' ||
                    c == ';' || c == '_' || c == '-';
    if (!ok) return false;
  }
  return true;
}

bool run_allowed(const std::vector<std::string>& a, std::string& why) {
  if (a.empty() || a.size() > 16) {
    why = "no such program in the table";
    return false;
  }
  for (const auto& s : a) {
    if (s.size() > 1024 || s.find('\0') != std::string::npos) {
      why = "an argument is too long";
      return false;
    }
  }
  const std::string& p = a[0];
  if (p == "/usr/bin/journalctl") return journal(a, why);
  if (p == "/usr/sbin/smartctl") return smartctl(a, why);
  if (p == "/usr/bin/apt-get") {
    static const Argv kApt = {"/usr/bin/apt-get", "-s", "-q", "-o", "Debug::NoLocking=1", "-o",
                              "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "dist-upgrade"};
    if (a == kApt) return true;
  } else if (one_of(p, {"/usr/bin/dnf", "/usr/bin/yum"})) {
    if (a.size() == 4 && same(a, 1, {"-C", "-q", "check-update"})) return true;
    if (a.size() == 6 && same(a, 1, {"-C", "-q", "updateinfo", "list"}) && one_of(a[5], {"--security", "security"}))
      return true;
  } else if (one_of(p, {"/usr/bin/needs-restarting", "/bin/needs-restarting"})) {
    if (a.size() == 2 && a[1] == "-r") return true;
  } else if (p == "/usr/bin/zypper") {
    if (a.size() == 5 && same(a, 1, {"--non-interactive", "--no-refresh", "-q", "list-updates"})) return true;
    if (a.size() == 8 &&
        same(a, 1, {"--non-interactive", "--no-refresh", "-q", "list-patches", "--category", "security"}))
      return true;
  } else if (one_of(p, {"/sbin/apk", "/usr/sbin/apk", "/usr/bin/apk"})) {
    if (a.size() == 4 && same(a, 1, {"version", "-l", "<"})) return true;
  } else if (one_of(p, {"/usr/bin/rpm", "/bin/rpm"})) {
    if (a.size() == 4 && a[1] == "-qa" && a[2] == "--qf" && a[3] == collectors::kRpmQueryFormat) return true;
  } else {
    why = "no such program in the table";
    return false;
  }
  why = "arguments not in the table";
  return false;
}

}
