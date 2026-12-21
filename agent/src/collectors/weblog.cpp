/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Web log parsing and the access/error log follower (WebLogCollector).
 */

#include <dirent.h>
#include <sys/stat.h>

#include <algorithm>
#include <cmath>
#include <cstring>

#include "collectors/web.hpp"
#include "core/fsutil.hpp"
#include "core/http.hpp"
#include "core/load.hpp"
#include "core/privops.hpp"

namespace eclipse::collectors {

using nlohmann::json;

namespace {

constexpr std::size_t kLogChunk = 1u << 20;
/* Under load level 2, a log further behind than this skips ahead (D157). */
constexpr std::uint64_t kMaxBehind = std::uint64_t{64} << 20;
constexpr std::size_t kMaxLine = 16384;
constexpr std::size_t kMaxClients = 20000;
constexpr std::size_t kMaxPaths5xx = 500;
constexpr std::size_t kMaxAttackKeys = 500;
constexpr std::uint64_t kMaxErrorEvents = 30;
constexpr std::size_t kMaxScanEvents = 20;
constexpr std::int64_t kBucketMs = 10000;
constexpr std::int64_t kMinuteMs = 60000;

bool contains(std::string_view hay, std::string_view needle) { return hay.find(needle) != std::string_view::npos; }

bool ends_with(std::string_view s, std::string_view suffix) {
  return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

bool starts_with(std::string_view s, std::string_view prefix) { return s.substr(0, prefix.size()) == prefix; }

std::string lower(std::string_view s) {
  std::string out(s);
  for (auto& c : out) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

std::int64_t days_from_civil(int y, int m, int d) {
  y -= m <= 2 ? 1 : 0;
  const int era = (y >= 0 ? y : y - 399) / 400;
  const int yoe = y - era * 400;
  const int doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return static_cast<std::int64_t>(era) * 146097 + doe - 719468;
}

/* Found by fuzz_logs: a long run of digits (a client port in an error
   log) overflowed int. Nine digits always fit; callers need at most 5. */
bool digits(std::string_view s, int& out) {
  if (s.empty() || s.size() > 9) return false;
  out = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    out = out * 10 + (c - '0');
  }
  return true;
}

/* Reads a double quoted field starting at s[0] == '"'. Backslash escapes
   are kept as they are. Returns the content and moves s past the quote. */
bool take_quoted(std::string_view& s, std::string_view& out) {
  if (s.empty() || s.front() != '"') return false;
  std::size_t i = 1;
  while (i < s.size()) {
    if (s[i] == '\\' && i + 1 < s.size()) {
      i += 2;
      continue;
    }
    if (s[i] == '"') break;
    ++i;
  }
  if (i >= s.size()) return false;
  out = s.substr(1, i - 1);
  s.remove_prefix(i + 1);
  return true;
}

void skip_spaces(std::string_view& s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
}

std::string_view take_word(std::string_view& s) {
  skip_spaces(s);
  std::size_t i = 0;
  while (i < s.size() && s[i] != ' ' && s[i] != '\t') ++i;
  auto w = s.substr(0, i);
  s.remove_prefix(i);
  return w;
}

bool loopback_client(std::string_view c) { return c == "::1" || c == "localhost" || starts_with(c, "127."); }

std::string strip_port(std::string_view addr) {
  /* "1.2.3.4:5678", "[::1]:5678" and "::1:5678" (Apache) */
  if (!addr.empty() && addr.front() == '[') {
    auto close = addr.find(']');
    if (close != std::string_view::npos) return std::string(addr.substr(1, close - 1));
  }
  auto colon = addr.rfind(':');
  if (colon == std::string_view::npos) return std::string(addr);
  auto port = addr.substr(colon + 1);
  if (port.empty() || port.find_first_not_of("0123456789") != std::string_view::npos) return std::string(addr);
  const auto first = addr.find(':');
  if (first != colon || addr.find('.') != std::string_view::npos) return std::string(addr.substr(0, colon));
  return std::string(addr);
}

/* Hosts a web server should never fetch for a client: loopback, link-local
   (cloud metadata), private ranges, metadata names and numeric forms such as
   2130706433 or 0x7f000001 that hide them. h is lower case. */
bool internal_host(std::string_view h) {
  if (h.empty()) return false;
  for (auto name : {"localhost", "0", "0.0.0.0", "::", "::1", "metadata", "metadata.google.internal",
                    "100.100.100.200"}) {
    if (h == name) return true;
  }
  if (ends_with(h, ".localhost") || ends_with(h, ".internal")) return true;
  for (auto p : {"127.", "10.", "192.168.", "169.254.", "0x"}) {
    if (starts_with(h, p)) return true;
  }
  if (starts_with(h, "172.")) {
    int second = 0;
    auto rest = h.substr(4);
    auto dot = rest.find('.');
    if (dot != std::string_view::npos && digits(rest.substr(0, dot), second) && second >= 16 && second <= 31) {
      return true;
    }
  }
  if (h.find(':') != std::string_view::npos) {
    return starts_with(h, "fe80:") || starts_with(h, "fc") || starts_with(h, "fd") || starts_with(h, "::ffff:");
  }
  return h.find_first_not_of("0123456789") == std::string_view::npos;
}

/* Looks at each scheme://host in a decoded, lower-case request target. A
   URL in the query string, or an absolute request target, that points at an
   internal host or uses gopher:// or dict:// is "ssrf". A remote URL given
   to a parameter named like an include, or naming a script, is
   "file_inclusion" (remote file inclusion). */
std::string url_kind(std::string_view n) {
  const auto q = n.find('?');
  if (q != std::string_view::npos) {
    const auto query = n.substr(q);
    if (contains(query, "169.254.169.254") || contains(query, "metadata.google.internal")) return "ssrf";
  }
  for (auto at = n.find("://"); at != std::string_view::npos; at = n.find("://", at + 3)) {
    auto s = at;
    while (s > 0 && n[s - 1] >= 'a' && n[s - 1] <= 'z') --s;
    const auto scheme = n.substr(s, at - s);
    const bool absolute = s == 0;
    if (!absolute && (q == std::string_view::npos || s < q)) continue;
    const auto rest = n.substr(at + 3);
    auto host = rest.substr(0, rest.find_first_of("/?#&"));
    if (auto u = host.rfind('@'); u != std::string_view::npos) host.remove_prefix(u + 1);
    if (!host.empty() && host.front() == '[') {
      host = host.substr(1, host.find(']') == std::string_view::npos ? std::string_view::npos : host.find(']') - 1);
    } else if (auto c = host.find(':'); c != std::string_view::npos) {
      host = host.substr(0, c);
    }
    if (scheme == "gopher" || scheme == "dict") return "ssrf";
    if (scheme != "http" && scheme != "https" && scheme != "ftp") continue;
    if (internal_host(host)) return "ssrf";
    if (absolute || s == 0 || n[s - 1] != '=') continue;
    const auto name_start = n.find_last_of("?&;", s - 1);
    const auto name = n.substr(name_start + 1, s - 1 - (name_start + 1));
    const auto url = rest.substr(0, rest.find_first_of("&#"));
    bool remote_include = ends_with(url, "?");
    for (auto ext : {".txt", ".php", ".sh", ".pl", ".py", ".jsp", ".asp", ".aspx", ".cgi"}) {
      remote_include = remote_include || ends_with(url, ext) || contains(url, std::string(ext) + "?");
    }
    for (auto p : {"include", "inc", "file", "page", "template", "require", "path", "dir", "folder", "module",
                   "load", "lang", "language", "conf", "config"}) {
      remote_include = remote_include || name == p;
    }
    if (remote_include) return "file_inclusion";
  }
  return {};
}

int attack_severity(const std::string& kind) {
  if (kind == "jndi") return 9;
  if (kind == "cmd_injection") return 8;
  if (kind == "sqli" || kind == "traversal" || kind == "file_inclusion" || kind == "ssrf") return 7;
  if (kind == "xss" || kind == "sensitive_file") return 5;
  return 4;
}

json tally_json(const std::map<std::string, std::uint64_t>& tally, std::size_t n, const char* key) {
  std::vector<std::pair<std::string, std::uint64_t>> v(tally.begin(), tally.end());
  std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
    return a.second != b.second ? a.second > b.second : a.first < b.first;
  });
  json out = json::array();
  for (std::size_t i = 0; i < v.size() && i < n; ++i) out.push_back({{key, v[i].first}, {"count", v[i].second}});
  return out;
}

/* Newest regular file in dir whose name has the prefix and suffix. */
std::string newest(const std::string& dir, std::string_view prefix, std::string_view suffix) {
  /* A 0750 log folder is listed by the broker in collect (D314). */
  std::vector<privops::DirEntry> ents;
  if (!privops::list_dir(dir, ents)) return {};
  std::string best;
  std::int64_t best_m = -1;
  for (const auto& ent : ents) {
    std::string_view n = ent.name;
    if (!starts_with(n, prefix) || !ends_with(n, suffix)) continue;
    const auto path = fs::join(dir, n);
    const struct stat& st = ent.st;
    if (!ent.stat_ok || !S_ISREG(st.st_mode)) continue;
    const auto m = static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000 + st.st_mtim.tv_nsec / 1000000;
    if (m > best_m || (m == best_m && path > best)) {
      best_m = m;
      best = path;
    }
  }
  return best;
}

/* Reads complete lines of path from offset (moved forward), at most
   max_rounds chunks. */
template <typename Fn>
void read_lines(const std::string& path, std::uint64_t size, std::uint64_t& offset, Fn fn, int max_rounds = 16) {
  for (int round = 0; round < max_rounds && offset < size; ++round) {
    auto slice = read_slice(path, offset, kLogChunk);
    if (!slice.ok || slice.data.empty()) break;
    std::string_view data = slice.data;
    auto last_nl = data.rfind('\n');
    if (last_nl == std::string_view::npos) {
      if (data.size() >= kLogChunk) offset += data.size();
      break;
    }
    for (auto line : lines(data.substr(0, last_nl))) {
      if (line.size() > kMaxLine) line = line.substr(0, kMaxLine);
      if (!line.empty()) fn(line);
    }
    offset += last_nl + 1;
  }
}

}

/* ---------------------------------------------------------------- parsers */

bool parse_clf_time(std::string_view s, std::int64_t& ms) {
  static const char* kMonths[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  if (s.size() < 20 || s[2] != '/' || s[6] != '/' || s[11] != ':' || s[14] != ':' || s[17] != ':') return false;
  int day = 0, year = 0, h = 0, mi = 0, sec = 0, mon = 0;
  if (!digits(s.substr(0, 2), day) || !digits(s.substr(7, 4), year) || !digits(s.substr(12, 2), h) ||
      !digits(s.substr(15, 2), mi) || !digits(s.substr(18, 2), sec)) {
    return false;
  }
  for (int i = 0; i < 12; ++i) {
    if (s.substr(3, 3) == kMonths[i]) mon = i + 1;
  }
  if (mon == 0 || day < 1 || day > 31 || h > 23 || mi > 59 || sec > 60) return false;
  std::int64_t offset = 0;
  if (s.size() >= 26 && s[20] == ' ' && (s[21] == '+' || s[21] == '-')) {
    int oh = 0, om = 0;
    if (!digits(s.substr(22, 2), oh) || !digits(s.substr(24, 2), om)) return false;
    offset = (std::int64_t{oh} * 60 + om) * 60 * (s[21] == '-' ? -1 : 1);
  }
  ms = ((days_from_civil(year, mon, day) * 86400 + std::int64_t{h} * 3600 + std::int64_t{mi} * 60 + sec) - offset) *
       1000;
  return true;
}

bool parse_access_line(std::string_view line, AccessLine& out) {
  out = AccessLine{};
  const auto lb = line.find(" [");
  if (lb == std::string_view::npos) return false;
  const auto head = words(line.substr(0, lb));
  if (head.size() == 4) {
    out.vhost = printable(head[0], 128);
    out.client = printable(head[1], 64);
  } else if (head.size() == 3) {
    out.client = printable(head[0], 64);
  } else {
    return false;
  }
  const auto rb = line.find(']', lb);
  if (rb == std::string_view::npos) return false;
  std::int64_t ts = 0;
  if (parse_clf_time(line.substr(lb + 2, rb - lb - 2), ts)) out.ts = ts;

  auto rest = line.substr(rb + 1);
  skip_spaces(rest);
  std::string_view request;
  if (!take_quoted(rest, request)) return false;
  auto req = request;
  auto method = take_word(req);
  auto target = take_word(req);
  if (method != "-") {
    out.method = printable(method, 16);
    out.target = std::string(target.substr(0, 4096));
  }
  if (!digits(take_word(rest), out.status) || out.status < 100 || out.status > 999) return false;
  auto bytes = take_word(rest);
  if (bytes != "-" && !parse_u64(bytes, out.bytes)) return false;
  skip_spaces(rest);
  std::string_view referer, ua;
  if (take_quoted(rest, referer)) {
    skip_spaces(rest);
    if (take_quoted(rest, ua) && ua != "-") out.user_agent = std::string(ua.substr(0, 1024));
  }
  return true;
}

std::string url_decode_lower(std::string_view s) {
  auto once = [](std::string_view in) {
    std::string out;
    out.reserve(in.size());
    auto hex = [](char c) {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    for (std::size_t i = 0; i < in.size(); ++i) {
      char c = in[i];
      if (c == '%' && i + 2 < in.size() && hex(in[i + 1]) >= 0 && hex(in[i + 2]) >= 0) {
        c = static_cast<char>(hex(in[i + 1]) * 16 + hex(in[i + 2]));
        i += 2;
      } else if (c == '+') {
        c = ' ';
      }
      if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
      out.push_back(c);
    }
    return out;
  };
  auto out = once(s);
  /* Double encoding (%252e) is a common evasion. */
  if (out.find('%') != std::string::npos) out = once(out);
  return out;
}

std::string strip_query(std::string_view target, std::size_t max) {
  auto q = target.find_first_of("?#;");
  return printable(target.substr(0, q), max);
}

bool login_path(std::string_view path) {
  for (auto p : {"login", "signin", "sign-in", "sign_in", "logon", "wp-login.php", "xmlrpc.php", "/auth", "/session",
                 "/oauth", "/token", "/admin", "j_security_check", "/authenticate", "/manager/html"}) {
    if (contains(path, p)) return true;
  }
  return false;
}

/* A shell command chained after a separator in the query (PLAN 16.2.4
   AC27c.6): ";id", "|whoami", "&&uname -a", a newline then "cat /etc/passwd",
   "`id`". A lone '&' separates query parameters ("&id=5"), so it is not a
   separator here; the command word must end the query or be followed by a
   space or another separator, so "?a=1;idx=2" does not match. d is the
   decoded, lower-cased target. */
bool shell_chain(std::string_view d) {
  const auto q = d.find('?');
  if (q == std::string_view::npos) return false;
  const std::string_view s = d.substr(q + 1);
  static constexpr std::string_view kWords[] = {
      "id",   "whoami", "uname", "cat",  "ls",   "pwd",  "wget",   "curl",     "nc",    "ncat", "bash",
      "sh",   "zsh",    "dash",  "python", "python3", "perl", "php", "ruby", "busybox", "ping", "sleep",
      "echo", "env",    "ps",    "netstat", "ifconfig", "chmod", "rm", "nslookup", "telnet", "socat"};
  for (std::size_t i = 0; i < s.size(); ++i) {
    std::size_t j; /* set by both branches below; any other byte continues */
    if (s[i] == ';' || s[i] == '|' || s[i] == '\n' || s[i] == '`') {
      j = i + 1;
      if (j < s.size() && s[i] == '|' && s[j] == '|') ++j;
    } else if (s.compare(i, 2, "&&") == 0) {
      j = i + 2;
    } else {
      continue;
    }
    while (j < s.size() && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r' || s[j] == '\n')) ++j;
    for (auto w : kWords) {
      if (s.compare(j, w.size(), w) != 0) continue;
      const std::size_t e = j + w.size();
      if (e == s.size() || std::string_view(" \t;|&`'\")$<>/\n\r").find(s[e]) != std::string_view::npos)
        return true;
    }
  }
  return false;
}

std::string attack_kind(std::string_view target, std::string_view user_agent) {
  auto d = url_decode_lower(target);
  /* Inline comments ("union" slash-star star-slash "select") and runs of
     white space become one space. */
  std::string n;
  n.reserve(d.size());
  for (std::size_t i = 0; i < d.size(); ++i) {
    if (d.compare(i, 4, "/**/") == 0) {
      i += 3;
      if (n.empty() || n.back() != ' ') n.push_back(' ');
      continue;
    }
    char c = d[i];
    if (c == '\t' || c == '\r' || c == '\n') c = ' ';
    if (c == ' ' && !n.empty() && n.back() == ' ') continue;
    n.push_back(c);
  }
  const auto ua = lower(user_agent);
  const auto path = n.substr(0, n.find_first_of("?#"));

  auto any = [](std::string_view hay, std::initializer_list<std::string_view> list) {
    for (auto p : list) {
      if (contains(hay, p)) return true;
    }
    return false;
  };

  if (any(n, {"${jndi:", "${${", "jndi:ldap", "jndi:rmi", "jndi:dns"}) || any(ua, {"${jndi:", "jndi:ldap"})) {
    return "jndi";
  }
  if (any(n, {";wget ", "|wget ", "&wget ", ";curl ", "|curl ", "&curl ", "$(", "`", ";cat /", "|cat /", "/bin/sh",
              "/bin/bash", "cmd.exe", "powershell", "nc -e", ";id;", "|id;", "&&id", "?cmd=", "&cmd=",
              "allow_url_include", "auto_prepend_file", "eval-stdin.php", "invokefunction", "call_user_func_array",
              "() {"}) ||
      contains(ua, "() {") || shell_chain(d)) {
    return "cmd_injection";
  }
  if (any(n, {"union select", "union all select", "information_schema", "' or '1'='1", "\" or \"1\"=\"1", " or 1=1",
              "' or 1=1", "sleep(", "benchmark(", "waitfor delay", "extractvalue(", "updatexml(", "load_file(",
              "into outfile", "'--", "' --", "concat(0x", "group_concat(", "pg_sleep("})) {
    return "sqli";
  }
  if (any(n, {"php://", "phar://", "zip://", "expect://", "data://", "file://", "glob://", "compress.zlib://",
              "data:text/plain;base64,"})) {
    return "file_inclusion";
  }
  if (auto k = url_kind(n); !k.empty()) return k;
  if (any(n, {"../", "..\\", "/etc/passwd", "/etc/shadow", "/proc/self/", "win.ini", "c:\\windows", "boot.ini",
              "web-inf/web.xml"})) {
    return "traversal";
  }
  if (any(n, {"<script", "javascript:", "onerror=", "onload=", "<svg", "<img", "<iframe", "alert(",
              "document.cookie"})) {
    return "xss";
  }
  if (any(path, {"/.env", "/.git/", "/.svn/", "/.aws/", "/.ssh/", "/.htpasswd", "/.htaccess", "/.ds_store", "/id_rsa",
                 "wp-config.php.", "/phpinfo.php", "/web.config", "/actuator/", "/manager/html", "/server-status",
                 "/fpm-status"}) ||
      ends_with(path, ".bak") || ends_with(path, ".old") || ends_with(path, ".swp") || ends_with(path, ".sql")) {
    return "sensitive_file";
  }
  if (any(ua, {"sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "wpscan", "dirbuster", "gobuster",
               "feroxbuster", "ffuf", "wfuzz", "acunetix", "netsparker", "nessus", "openvas", "w3af", "havij",
               "commix", "whatweb", "jaeles", "zmeu"})) {
    return "scanner";
  }
  return {};
}

bool parse_error_line(std::string_view line, ErrorLine& out) {
  out = ErrorLine{};
  if (line.empty() || line.front() == ' ' || line.front() == '\t') return false;
  if (starts_with(line, "Caused by") || starts_with(line, "at ") || starts_with(line, "...")) return false;
  const auto msg_of = [](std::string_view m) { return printable(m, 512); };

  /* Apache: [Tue Nov 10 12:34:56.123456 2026] [core:error] [pid 1] [client 1.2.3.4:5] AH00037: msg */
  std::string level;
  std::string_view message = line;
  if (line.front() == '[') {
    auto first = line.find(']');
    if (first == std::string_view::npos || first + 2 >= line.size() || line[first + 2] != '[') return false;
    auto close = line.find(']', first + 2);
    if (close == std::string_view::npos) return false;
    auto tag = line.substr(first + 3, close - first - 3);
    auto colon = tag.rfind(':');
    level = lower(colon == std::string_view::npos ? tag : tag.substr(colon + 1));
    std::size_t pos = close + 1;
    while (pos + 1 < line.size() && line[pos] == ' ' && line[pos + 1] == '[') {
      auto end = line.find(']', pos + 1);
      if (end == std::string_view::npos) break;
      auto group = line.substr(pos + 2, end - pos - 2);
      if (starts_with(group, "client ")) out.client = printable(strip_port(group.substr(7)), 64);
      pos = end + 1;
    }
    message = line.substr(std::min(pos, line.size()));
    while (!message.empty() && message.front() == ' ') message.remove_prefix(1);
  } else if (line.size() > 21 && line[4] == '/' && line[7] == '/' && line[19] == ' ' && line[20] == '[') {
    /* nginx: 2026/11/10 12:34:56 [error] 12#12: *3 msg, client: 1.2.3.4, server: x */
    auto close = line.find(']', 20);
    if (close == std::string_view::npos) return false;
    level = lower(line.substr(21, close - 21));
    message = line.substr(close + 1);
    while (!message.empty() && message.front() == ' ') message.remove_prefix(1);
    auto c = message.find(", client: ");
    if (c != std::string_view::npos) {
      auto rest = message.substr(c + 10);
      out.client = printable(rest.substr(0, rest.find(',')), 64);
    }
  } else {
    /* Tomcat (JUL): 10-Nov-2026 12:34:56.789 SEVERE [main] org.x.Y.z msg */
    auto rest = line;
    take_word(rest);
    take_word(rest);
    auto lvl = take_word(rest);
    if (lvl == "SEVERE") {
      level = "severe";
      skip_spaces(rest);
      message = rest;
    }
  }

  if (contains(line, "OutOfMemoryError")) {
    out.level = "oom";
    out.kind = "oom";
    out.severity = 9;
    out.message = msg_of(message);
    return true;
  }
  if (contains(line, "PHP Fatal error") || contains(line, "PHP Parse error")) {
    out.level = "fatal";
    out.kind = "php_fatal";
    out.severity = contains(line, "PHP Fatal error") ? 6 : 5;
    auto p = line.find("PHP ");
    out.message = msg_of(line.substr(p));
    return true;
  }
  int sev = 0;
  if (level == "error" || level == "severe") sev = 4;
  if (level == "crit") sev = 6;
  if (level == "alert") sev = 7;
  if (level == "emerg") sev = 8;
  if (sev == 0) return false;
  out.level = level;
  out.kind = "server";
  out.severity = sev;
  out.message = msg_of(message);
  return true;
}

/* ------------------------------------------------------------- collector */

WebLogCollector::WebLogCollector(std::string mode, WebConfig cfg, StateStore* state)
    : mode_(std::move(mode)),
      cfg_(std::move(cfg)),
      state_(state),
      det_(SpikeDetector::Params{cfg_.z, cfg_.consecutive, cfg_.warmup, cfg_.min_rps, 0}) {}

void WebLogCollector::resolve_logs(std::int64_t mono) {
  if (resolved_at_ >= 0 && mono - resolved_at_ < 30000) return;
  resolved_at_ = mono;
  std::vector<std::string> access, errors;
  const std::string tomcat_logs = cfg_.catalina_base + "/logs";
  if (!cfg_.access_log.empty()) {
    access.push_back(cfg_.access_log);
  } else if (mode_ == "php-apache") {
    access.push_back("/var/log/apache2/access.log");
    if (fs::exists("/var/log/apache2/other_vhosts_access.log")) {
      access.push_back("/var/log/apache2/other_vhosts_access.log");
    }
  } else if (mode_ == "php-nginx") {
    access.push_back("/var/log/nginx/access.log");
  } else if (mode_ == "java-tomcat") {
    auto p = newest(tomcat_logs, "localhost_access_log", ".txt");
    if (!p.empty()) access.push_back(p);
  }
  if (!cfg_.error_log.empty()) {
    errors.push_back(cfg_.error_log);
  } else if (mode_ == "php-apache") {
    errors.push_back("/var/log/apache2/error.log");
  } else if (mode_ == "php-nginx") {
    errors.push_back("/var/log/nginx/error.log");
  } else if (mode_ == "java-tomcat") {
    if (fs::exists(tomcat_logs + "/catalina.out")) {
      errors.push_back(tomcat_logs + "/catalina.out");
    } else {
      auto p = newest(tomcat_logs, "catalina.", ".log");
      if (!p.empty()) errors.push_back(p);
    }
  }

  std::vector<Log> next;
  auto add = [&](const std::string& role, const std::vector<std::string>& paths) {
    for (std::size_t i = 0; i < paths.size(); ++i) {
      Log l;
      l.role = role;
      l.path = paths[i];
      l.key = "web_" + role + "_" + std::to_string(i);
      for (const auto& old : logs_) {
        if (old.key == l.key) l.lines = old.lines;
      }
      next.push_back(std::move(l));
    }
  };
  add("access", access);
  add("error", errors);
  logs_ = std::move(next);
}

void WebLogCollector::tail(Log& log, std::int64_t wall_ms, Sink& sink) {
  if (!state_) return;
  auto probe = read_slice(log.path, ~0ull, 0);
  log.ok = probe.ok;
  if (!probe.ok) return;
  auto handle = [&](std::string_view line) {
    ++log.lines;
    if (log.role == "access") {
      handle_access(line, wall_ms, sink);
    } else {
      handle_error(line, log.path, wall_ms, sink);
    }
  };
  json cursor = state_->get(log.key);
  std::uint64_t offset = probe.size; /* first run: start at the end */
  /* A cursor of the wrong type (a damaged state file) counts as none. */
  if (cursor.is_object() && cursor.contains("inode") && cursor.contains("offset") &&
      cursor["inode"].is_number_unsigned() && cursor["offset"].is_number_unsigned()) {
    const auto ino = cursor["inode"].get<std::uint64_t>();
    const auto off = cursor["offset"].get<std::uint64_t>();
    const auto old_path = cursor.value("path", log.path);
    if (old_path != log.path) {
      /* A dated log (Tomcat) moved on to a new file: finish the old one,
         unless load level 3 skips it (D157). */
      auto old = read_slice(old_path, ~0ull, 0);
      if (old.ok && old.inode == ino && off <= old.size) {
        if (load::level() >= 3) {
          load::count_shed("weblog_bytes", old.size - off);
        } else {
          auto o = off;
          read_lines(old_path, old.size, o, handle);
        }
      }
      offset = 0;
    } else {
      offset = ino == probe.inode && off <= probe.size ? off : 0;
    }
  }
  /* Under load (D157): level 3 skips to the end; level 2 reads at most 4
     chunks a tick and skips ahead when more than 64 MiB behind; levels 0
     and 1 never skip. Skipped bytes are counted in agent.shed. */
  int rounds = 16;
  const int lvl = load::level();
  if (lvl >= 3 && offset < probe.size) {
    load::count_shed("weblog_bytes", probe.size - offset);
    offset = probe.size;
  } else if (lvl == 2) {
    rounds = 4;
    if (probe.size - offset > kMaxBehind) {
      auto to = probe.size - 4 * std::uint64_t{kLogChunk};
      /* Resume at the start of a line. */
      auto head = read_slice(log.path, to, std::size_t{64} * 1024);
      auto nl = head.ok ? head.data.find('\n') : std::string::npos;
      to = nl == std::string::npos ? probe.size : to + nl + 1;
      load::count_shed("weblog_bytes", to - offset);
      offset = to;
    }
  }
  read_lines(log.path, probe.size, offset, handle, rounds);
  state_->set(log.key, {{"path", log.path}, {"inode", probe.inode}, {"offset", offset}});
}

bool WebLogCollector::own_request(const AccessLine& a) const {
  if (!loopback_client(a.client)) return false;
  const auto path = strip_query(a.target, 300);
  if (starts_with(path, "/server-status") || starts_with(path, "/manager/")) return true;
  if (!cfg_.fpm_status_path.empty() && path == cfg_.fpm_status_path) return true;
  if (starts_with(cfg_.apache_status_url, "http://")) {
    http::Url u;
    if (http::parse_url(cfg_.apache_status_url, u) && path == strip_query(u.target, 300)) return true;
  }
  if (starts_with(cfg_.fpm_status_url, "http://")) {
    http::Url u;
    if (http::parse_url(cfg_.fpm_status_url, u) && path == strip_query(u.target, 300)) return true;
  }
  return false;
}

void WebLogCollector::handle_access(std::string_view line, std::int64_t wall_ms, Sink& sink) {
  AccessLine a;
  if (!parse_access_line(line, a)) {
    ++unparsed_;
    return;
  }
  if (own_request(a)) return;
  if (minute_start_ == 0) minute_start_ = wall_ms - wall_ms % kMinuteMs;
  if (bucket_start_ == 0) bucket_start_ = wall_ms - wall_ms % kBucketMs;
  ++requests_;
  ++bucket_requests_;
  bytes_ += a.bytes;
  const int cls = std::clamp(a.status / 100, 1, 5);
  ++status_[cls];

  Client* client = nullptr;
  if (auto it = clients_.find(a.client); it != clients_.end()) {
    client = &it->second;
  } else if (clients_.size() < kMaxClients) {
    client = &clients_[a.client];
  } else {
    ++clients_overflow_;
  }
  if (client) {
    ++client->requests;
    if ((a.status == 401 || a.status == 403) && login_path(lower(strip_query(a.target, 120)))) {
      ++client->auth_fail;
      auto p = strip_query(a.target, 120);
      if (client->paths_auth.size() < 3 &&
          std::find(client->paths_auth.begin(), client->paths_auth.end(), p) == client->paths_auth.end()) {
        client->paths_auth.push_back(std::move(p));
      }
    }
    if (cls == 4) {
      ++client->c4xx;
      auto p = strip_query(a.target, 120);
      if (client->paths_4xx.size() < 5 &&
          std::find(client->paths_4xx.begin(), client->paths_4xx.end(), p) == client->paths_4xx.end()) {
        client->paths_4xx.push_back(std::move(p));
      }
    }
  }
  if (cls == 5) {
    auto p = strip_query(a.target, 200);
    if (auto it = paths_5xx_.find(p); it != paths_5xx_.end()) {
      ++it->second;
    } else if (paths_5xx_.size() < kMaxPaths5xx) {
      paths_5xx_[p] = 1;
    }
  }

  const auto kind = attack_kind(a.target, a.user_agent);
  if (kind.empty()) return;
  ++attacks_;
  const auto key = std::make_pair(a.client, kind);
  if (auto it = attack_seen_.find(key); it != attack_seen_.end()) {
    ++it->second.extra;
    return;
  }
  if (attack_seen_.size() >= kMaxAttackKeys) return;
  attack_seen_[key] = Attack{0, strip_query(a.target, 200)};
  Event e;
  e.ts = a.ts ? a.ts : wall_ms;
  e.category = "web";
  e.type = "web.attack";
  e.severity = attack_severity(kind);
  e.fields = {{"src_ip", a.client},
              {"kind", kind},
              {"method", a.method},
              {"path", strip_query(a.target, 300)},
              {"target", printable(a.target, 512)},
              {"status", a.status},
              {"user_agent", printable(a.user_agent, 200)},
              {"count", 1}};
  if (!a.vhost.empty()) e.fields["vhost"] = a.vhost;
  e.raw = printable(line, 2048);
  sink.event(std::move(e));
}

void WebLogCollector::handle_error(std::string_view line, std::string_view source, std::int64_t wall_ms, Sink& sink) {
  ErrorLine el;
  if (!parse_error_line(line, el)) return;
  ++errors_;
  if (error_events_ >= kMaxErrorEvents) {
    ++errors_suppressed_;
    return;
  }
  ++error_events_;
  Event e;
  e.ts = wall_ms;
  e.category = "web";
  e.type = "web.error";
  e.severity = el.severity;
  e.fields = {{"level", el.level}, {"kind", el.kind}, {"message", el.message}, {"log", printable(source, 256)}};
  if (!el.client.empty()) e.fields["src_ip"] = el.client;
  e.raw = printable(line, 2048);
  sink.event(std::move(e));
}

void WebLogCollector::close_bucket(std::int64_t wall_ms, Sink& sink) {
  const double rps = static_cast<double>(bucket_requests_) / (kBucketMs / 1000.0);
  bucket_requests_ = 0;
  bucket_start_ = wall_ms - wall_ms % kBucketMs;
  const double mean = det_.mean();
  const double sd = det_.stddev();
  const auto change = det_.update(rps);
  if (change == SpikeDetector::Change::Start) {
    spike_started_ = wall_ms;
    std::map<std::string, std::uint64_t> tally;
    for (const auto& [ip, c] : clients_) tally[ip] = c.requests;
    Event e;
    e.ts = wall_ms;
    e.category = "web";
    e.type = "web.spike.start";
    e.severity = 8;
    e.fields = {{"rps", rps},
                {"mean", std::round(mean * 100.0) / 100.0},
                {"stddev", std::round(sd * 100.0) / 100.0},
                {"z", std::round(det_.last_z() * 100.0) / 100.0},
                {"floor", cfg_.min_rps},
                {"top_clients", top_sources(tally, 10)}};
    sink.event(std::move(e));
  } else if (change == SpikeDetector::Change::End) {
    Event e;
    e.ts = wall_ms;
    e.category = "web";
    e.type = "web.spike.end";
    e.severity = 3;
    e.fields = {{"peak_rps", det_.peak()}, {"duration_sec", spike_started_ ? (wall_ms - spike_started_) / 1000 : 0}};
    sink.event(std::move(e));
    spike_started_ = 0;
  }
}

void WebLogCollector::close_minute(std::int64_t wall_ms, Sink& sink) {
  const auto ts = wall_ms;
  sink.sample(ts, "web.requests", static_cast<double>(requests_));
  sink.sample(ts, "web.rps", std::round(static_cast<double>(requests_) / 60.0 * 100.0) / 100.0);
  sink.sample(ts, "web.status_2xx", static_cast<double>(status_[2]));
  sink.sample(ts, "web.status_3xx", static_cast<double>(status_[3]));
  sink.sample(ts, "web.status_4xx", static_cast<double>(status_[4]));
  sink.sample(ts, "web.status_5xx", static_cast<double>(status_[5]));
  sink.sample(ts, "web.bytes_out", static_cast<double>(bytes_));
  sink.sample(ts, "web.clients", static_cast<double>(clients_.size() + (clients_overflow_ ? 1 : 0)));
  sink.sample(ts, "web.log_errors", static_cast<double>(errors_));
  sink.sample(ts, "web.attacks", static_cast<double>(attacks_));

  json top5xx = tally_json(paths_5xx_, 10, "path");
  const bool burst = status_[5] >= static_cast<std::uint64_t>(cfg_.min_5xx) && requests_ > 0 &&
                     static_cast<double>(status_[5]) / static_cast<double>(requests_) >= cfg_.ratio_5xx;
  if (burst) {
    Event e;
    e.ts = ts;
    e.category = "web";
    e.type = "web.5xx.burst";
    e.severity = 8;
    e.fields = {{"count", status_[5]},
                {"requests", requests_},
                {"ratio", std::round(static_cast<double>(status_[5]) / static_cast<double>(requests_) * 1000.0) / 1000.0},
                {"top_paths", top5xx}};
    sink.event(std::move(e));
  }

  std::vector<std::pair<std::string, const Client*>> scanners;
  std::map<std::string, std::uint64_t> requests_by, c4xx_by;
  for (const auto& [ip, c] : clients_) {
    requests_by[ip] = c.requests;
    if (c.c4xx > 0) c4xx_by[ip] = c.c4xx;
    if (c.c4xx >= static_cast<std::uint64_t>(cfg_.scan_4xx)) scanners.emplace_back(ip, &c);
  }
  std::sort(scanners.begin(), scanners.end(),
            [](const auto& a, const auto& b) { return a.second->c4xx > b.second->c4xx; });
  for (std::size_t i = 0; i < scanners.size() && i < kMaxScanEvents; ++i) {
    Event e;
    e.ts = ts;
    e.category = "web";
    e.type = "web.scan";
    e.severity = 7;
    e.fields = {{"src_ip", scanners[i].first},
                {"count", scanners[i].second->c4xx},
                {"requests", scanners[i].second->requests},
                {"sample_paths", scanners[i].second->paths_4xx}};
    sink.event(std::move(e));
  }

  std::vector<std::pair<std::string, const Client*>> auth;
  for (const auto& [ip, c] : clients_) {
    if (c.auth_fail >= static_cast<std::uint64_t>(cfg_.auth_fail)) auth.emplace_back(ip, &c);
  }
  std::sort(auth.begin(), auth.end(),
            [](const auto& a, const auto& b) { return a.second->auth_fail > b.second->auth_fail; });
  for (std::size_t i = 0; i < auth.size() && i < kMaxScanEvents; ++i) {
    Event e;
    e.ts = ts;
    e.category = "web";
    e.type = "web.auth.burst";
    e.severity = 7;
    e.fields = {{"src_ip", auth[i].first},
                {"count", auth[i].second->auth_fail},
                {"requests", auth[i].second->requests},
                {"sample_paths", auth[i].second->paths_auth}};
    sink.event(std::move(e));
  }

  for (const auto& [key, at] : attack_seen_) {
    if (at.extra == 0) continue;
    Event e;
    e.ts = ts;
    e.category = "web";
    e.type = "web.attack";
    e.severity = attack_severity(key.second);
    e.fields = {{"src_ip", key.first}, {"kind", key.second}, {"path", at.sample}, {"count", at.extra},
                {"continued", true}};
    sink.event(std::move(e));
  }

  json logs = json::array();
  std::string sources;
  for (const auto& l : logs_) {
    logs.push_back({{"role", l.role}, {"path", l.path}, {"ok", l.ok}, {"lines", l.lines}});
    sources += l.role + ' ' + l.path + (l.ok ? " ok;" : " missing;");
  }
  /* A log that appears, rotates or goes away also sends the minute early,
     so the source list does not wait for the inventory timer. */
  const bool sources_changed = sources != sources_sent_;
  sources_sent_ = std::move(sources);
  json section = {{"window_start", minute_start_},
                  {"window_end", ts},
                  {"requests", requests_},
                  {"rps", std::round(static_cast<double>(requests_) / 60.0 * 100.0) / 100.0},
                  {"bytes_out", bytes_},
                  {"status", {{"1xx", status_[1]}, {"2xx", status_[2]}, {"3xx", status_[3]}, {"4xx", status_[4]},
                              {"5xx", status_[5]}}},
                  {"clients", clients_.size()},
                  {"clients_overflow", clients_overflow_},
                  {"top_clients", tally_json(requests_by, 10, "ip")},
                  {"top_4xx_clients", tally_json(c4xx_by, 10, "ip")},
                  {"top_5xx_paths", top5xx},
                  {"attacks", attacks_},
                  {"errors", errors_},
                  {"errors_suppressed", errors_suppressed_},
                  {"unparsed", unparsed_},
                  {"spike", {{"active", det_.active()},
                             {"baseline_rps", std::round(det_.mean() * 100.0) / 100.0},
                             {"warmed_up", det_.warmed_up()}}},
                  {"logs", logs}};
  /* The inventory goes out on a slow timer. A minute with a burst, a scan,
     attack patterns or a running spike is sent early, so the client and
     path tables the analyst opens from the alert show that minute. */
  const bool notable = burst || !scanners.empty() || attacks_ > 0 || det_.active() || sources_changed;
  sink.set_section("web_traffic", std::move(section), notable);

  requests_ = bytes_ = errors_ = attacks_ = 0;
  for (auto& s : status_) s = 0;
  clients_.clear();
  paths_5xx_.clear();
  attack_seen_.clear();
  error_events_ = errors_suppressed_ = clients_overflow_ = unparsed_ = 0;
  minute_start_ = wall_ms - wall_ms % kMinuteMs;
}

void WebLogCollector::tick(std::int64_t wall_ms, Sink& sink) {
  resolve_logs(mono_now_ms());
  if (minute_start_ == 0) minute_start_ = wall_ms - wall_ms % kMinuteMs;
  if (bucket_start_ == 0) bucket_start_ = wall_ms - wall_ms % kBucketMs;
  for (auto& l : logs_) tail(l, wall_ms, sink);
  if (wall_ms >= bucket_start_ + kBucketMs) close_bucket(wall_ms, sink);
  if (wall_ms >= minute_start_ + kMinuteMs) close_minute(wall_ms, sink);
}

}
