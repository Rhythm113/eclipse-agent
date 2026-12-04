/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * SSH collector implementation. Parsing reads the client address from the
 * end of each line, because user names come from the network and could
 * contain text that looks like "from 1.2.3.4 port 22".
 */

#include "collectors/ssh.hpp"

#include <unistd.h>
#include <utmp.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <regex>

#include "core/fsutil.hpp"
#include "core/log.hpp"

namespace eclipse::collectors {

namespace {

using nlohmann::json;

constexpr std::size_t kMaxBuffer = 4u << 20;
constexpr std::size_t kAuthLogChunk = 1u << 20;
constexpr std::int64_t kMinuteMs = 60000;
constexpr std::size_t kRecentLogins = 20;

bool starts_with(std::string_view s, std::string_view p) { return s.substr(0, p.size()) == p; }

bool consume(std::string_view& s, std::string_view p) {
  if (!starts_with(s, p)) return false;
  s.remove_prefix(p.size());
  return true;
}

bool valid_ip(std::string_view ip) {
  if (ip.empty() || ip.size() > 45) return false;
  for (char c : ip) {
    const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '.' || c == ':';
    if (!ok) return false;
  }
  return true;
}

struct Tail {
  std::string_view head;
  std::string ip;
  int port = 0;
  std::string_view after;
};

/* Splits "<head> [from] <ip> port <n><after>" from the right. */
bool split_tail(std::string_view s, Tail& t) {
  auto p = s.rfind(" port ");
  if (p == std::string_view::npos) return false;
  std::size_t q = p + 6, e = q;
  while (e < s.size() && s[e] >= '0' && s[e] <= '9' && e - q < 6) ++e;
  if (e == q) return false;
  t.port = std::stoi(std::string(s.substr(q, e - q)));
  t.after = s.substr(e);
  auto before = s.substr(0, p);
  auto sp = before.rfind(' ');
  auto ip = sp == std::string_view::npos ? before : before.substr(sp + 1);
  if (!valid_ip(ip)) return false;
  t.ip = std::string(ip);
  t.head = sp == std::string_view::npos ? std::string_view() : before.substr(0, sp);
  if (t.head.size() >= 5 && t.head.substr(t.head.size() - 5) == " from") t.head.remove_suffix(5);
  else if (t.head == "from") t.head = {};
  return true;
}

Event make(const char* type, int sev, std::int64_t ts) {
  Event e;
  e.ts = ts;
  e.category = "ssh";
  e.type = type;
  e.severity = sev;
  return e;
}

void put_addr(Event& e, const Tail& t) {
  e.fields["src_ip"] = t.ip;
  e.fields["src_port"] = t.port;
}

/* "invalid user bob" or "bob" */
std::string user_of(std::string_view head, bool& invalid) {
  invalid = consume(head, "invalid user ");
  if (!invalid && head == "invalid user") {
    invalid = true;
    head = {};
  }
  return printable(head, 128);
}

std::int64_t days_from_civil(int y, unsigned m, unsigned d) {
  y -= m <= 2;
  const int era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = static_cast<unsigned>(y - era * 400);
  const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return static_cast<std::int64_t>(era) * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

int digits(std::string_view s, std::size_t pos, std::size_t n) {
  if (pos + n > s.size()) return -1;
  int v = 0;
  for (std::size_t i = pos; i < pos + n; ++i) {
    if (s[i] < '0' || s[i] > '9') return -1;
    v = v * 10 + (s[i] - '0');
  }
  return v;
}

bool parse_rfc3339(std::string_view s, std::int64_t& ts) {
  /* 2026-11-10T12:34:56[.ffffff](Z|+hh:mm) */
  int Y = digits(s, 0, 4), M = digits(s, 5, 2), D = digits(s, 8, 2);
  int h = digits(s, 11, 2), mi = digits(s, 14, 2), sec = digits(s, 17, 2);
  if (Y < 0 || M < 1 || M > 12 || D < 1 || D > 31 || h < 0 || mi < 0 || sec < 0 || s.size() < 20) return false;
  if (s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != ' ') || s[13] != ':' || s[16] != ':') return false;
  std::size_t i = 19;
  std::int64_t ms = 0;
  if (i < s.size() && s[i] == '.') {
    ++i;
    int n = 0;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
      if (n < 3) ms = ms * 10 + (s[i] - '0');
      ++n;
      ++i;
    }
    for (; n < 3; ++n) ms *= 10;
  }
  std::int64_t offset = 0;
  if (i < s.size() && (s[i] == '+' || s[i] == '-')) {
    int oh = digits(s, i + 1, 2), om = digits(s, i + 4, 2);
    if (oh < 0 || om < 0) return false;
    offset = (std::int64_t{oh} * 60 + om) * 60 * (s[i] == '-' ? -1 : 1);
  } else if (i >= s.size() || s[i] != 'Z') {
    return false;
  }
  const std::int64_t days = days_from_civil(Y, static_cast<unsigned>(M), static_cast<unsigned>(D));
  ts = ((days * 86400 + std::int64_t{h} * 3600 + std::int64_t{mi} * 60 + sec) - offset) * 1000 + ms;
  return true;
}

bool parse_classic(std::string_view s, std::int64_t now_ms, std::int64_t& ts) {
  static const char* kMonths[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  if (s.size() < 15) return false;
  int mon = -1;
  for (int i = 0; i < 12; ++i) {
    if (s.substr(0, 3) == kMonths[i]) mon = i;
  }
  if (mon < 0 || s[3] != ' ') return false;
  int day = s[4] == ' ' ? digits(s, 5, 1) : digits(s, 4, 2);
  int h = digits(s, 7, 2), mi = digits(s, 10, 2), sec = digits(s, 13, 2);
  if (day < 1 || h < 0 || mi < 0 || sec < 0) return false;
  std::time_t now = static_cast<std::time_t>(now_ms / 1000);
  std::tm cur{};
  ::localtime_r(&now, &cur);
  std::tm tm{};
  tm.tm_year = cur.tm_year;
  tm.tm_mon = mon;
  tm.tm_mday = day;
  tm.tm_hour = h;
  tm.tm_min = mi;
  tm.tm_sec = sec;
  tm.tm_isdst = -1;
  std::time_t t = std::mktime(&tm);
  if (t == static_cast<std::time_t>(-1)) return false;
  if (t > now + 86400) {
    /* December lines read in January. */
    tm.tm_year -= 1;
    tm.tm_isdst = -1;
    t = std::mktime(&tm);
  }
  ts = static_cast<std::int64_t>(t) * 1000;
  return true;
}

std::string field_string(const json& j) {
  if (j.is_string()) return j.get<std::string>();
  if (j.is_array()) {
    /* journald sends non UTF-8 messages as a byte array. */
    std::string out;
    for (const auto& b : j) {
      if (b.is_number_unsigned() || b.is_number_integer()) out.push_back(static_cast<char>(b.get<int>() & 0xff));
      if (out.size() >= 8192) break;
    }
    return out;
  }
  return {};
}

}

std::optional<Event> parse_sshd_message(std::string_view msg, std::int64_t ts) {
  std::uint64_t count = 1;
  if (starts_with(msg, "message repeated ")) {
    auto rest = msg.substr(17);
    auto sp = rest.find(' ');
    std::uint64_t n = 0;
    auto open = rest.find('[');
    auto close = rest.rfind(']');
    if (sp == std::string_view::npos || !parse_u64(rest.substr(0, sp), n) || open == std::string_view::npos ||
        close == std::string_view::npos || close <= open) {
      return std::nullopt;
    }
    count = n;
    msg = rest.substr(open + 1, close - open - 1);
    while (!msg.empty() && msg.front() == ' ') msg.remove_prefix(1);
  }

  Tail t;
  std::string_view s = msg;

  if (consume(s, "Accepted ")) {
    auto sp = s.find(' ');
    if (sp == std::string_view::npos) return std::nullopt;
    auto method = s.substr(0, sp);
    s.remove_prefix(sp + 1);
    if (!consume(s, "for ") || !split_tail(s, t)) return std::nullopt;
    const std::string user = printable(t.head, 128);
    const bool root = user == "root";
    const bool password = method == "password" || starts_with(method, "keyboard-interactive");
    auto e = make("ssh.login.success", root ? (password ? 7 : 6) : 3, ts);
    e.fields = {{"user", user}, {"method", printable(method, 64)}};
    put_addr(e, t);
    auto key = t.after.find(": ");
    if (key != std::string_view::npos) {
      auto w = words(t.after.substr(key + 2));
      if (w.size() >= 2) {
        e.fields["key_type"] = printable(w[0], 32);
        e.fields["key_fp"] = printable(w[1], 128);
      }
    }
    if (count > 1) e.fields["count"] = count;
    return e;
  }

  if (consume(s, "Failed ")) {
    auto sp = s.find(' ');
    if (sp == std::string_view::npos) return std::nullopt;
    auto method = s.substr(0, sp);
    s.remove_prefix(sp + 1);
    if (!consume(s, "for ") || !split_tail(s, t)) return std::nullopt;
    bool invalid = false;
    auto user = user_of(t.head, invalid);
    auto e = make("ssh.login.failure", 5, ts);
    e.fields = {{"user", user}, {"method", printable(method, 64)}, {"invalid_user", invalid}, {"count", count}};
    put_addr(e, t);
    return e;
  }

  if (consume(s, "Invalid user ")) {
    if (!split_tail(s, t)) return std::nullopt;
    auto e = make("ssh.invalid_user", 4, ts);
    e.fields = {{"user", printable(t.head, 128)}};
    put_addr(e, t);
    return e;
  }

  if (consume(s, "error: maximum authentication attempts exceeded for ")) {
    if (!split_tail(s, t)) return std::nullopt;
    bool invalid = false;
    auto user = user_of(t.head, invalid);
    auto e = make("ssh.max_attempts", 7, ts);
    e.fields = {{"user", user}, {"invalid_user", invalid}};
    put_addr(e, t);
    return e;
  }

  for (std::string_view p : {"Connection closed by authenticating user ", "Disconnected from authenticating user ",
                             "Connection reset by authenticating user "}) {
    if (consume(s, p)) {
      if (!split_tail(s, t)) return std::nullopt;
      auto e = make("ssh.login.abort", 4, ts);
      e.fields = {{"user", printable(t.head, 128)}, {"invalid_user", false}};
      put_addr(e, t);
      return e;
    }
  }
  for (std::string_view p : {"Connection closed by invalid user ", "Disconnected from invalid user ",
                             "Connection reset by invalid user "}) {
    if (consume(s, p)) {
      if (!split_tail(s, t)) return std::nullopt;
      auto e = make("ssh.login.abort", 4, ts);
      e.fields = {{"user", printable(t.head, 128)}, {"invalid_user", true}};
      put_addr(e, t);
      return e;
    }
  }

  if (consume(s, "Disconnected from user ")) {
    if (!split_tail(s, t)) return std::nullopt;
    auto e = make("ssh.session.close", 2, ts);
    e.fields = {{"user", printable(t.head, 128)}};
    put_addr(e, t);
    return e;
  }

  struct Scan {
    std::string_view prefix;
    const char* reason;
    bool preauth_only;
  };
  static const Scan kScans[] = {
      {"Did not receive identification string from ", "no identification string", false},
      {"banner exchange: Connection from ", "invalid banner", false},
      {"Unable to negotiate with ", "no matching algorithms", false},
      {"Connection closed by ", "closed before authentication", true},
      {"Connection reset by ", "reset before authentication", true},
      {"Disconnected from ", "disconnected before authentication", true},
  };
  for (const auto& sc : kScans) {
    std::string_view r = s;
    if (!consume(r, sc.prefix)) continue;
    if (sc.preauth_only && msg.find("[preauth]") == std::string_view::npos) return std::nullopt;
    if (!split_tail(r, t) || !t.head.empty()) return std::nullopt;
    auto e = make("ssh.scan", 3, ts);
    e.fields = {{"reason", sc.reason}};
    put_addr(e, t);
    return e;
  }

  if (starts_with(s, "Server listening on ")) {
    auto e = make("ssh.daemon.start", 3, ts);
    return e;
  }
  if (starts_with(s, "Received signal 15; terminating")) {
    auto e = make("ssh.daemon.stop", 4, ts);
    return e;
  }
  return std::nullopt;
}

bool parse_syslog_line(std::string_view line, std::int64_t now_ms, SyslogLine& out) {
  std::string_view rest;
  if (line.size() > 20 && line[4] == '-' && line[10] == 'T') {
    auto sp = line.find(' ');
    if (sp == std::string_view::npos || !parse_rfc3339(line.substr(0, sp), out.ts)) return false;
    rest = line.substr(sp + 1);
  } else {
    if (!parse_classic(line, now_ms, out.ts)) return false;
    rest = line.substr(15);
    while (!rest.empty() && rest.front() == ' ') rest.remove_prefix(1);
  }
  auto sp = rest.find(' '); /* host */
  if (sp == std::string_view::npos) return false;
  rest = rest.substr(sp + 1);
  /* busybox syslogd writes "authpriv.info" between the host and the tag. */
  sp = rest.find(' ');
  if (sp != std::string_view::npos) {
    auto word = rest.substr(0, sp);
    auto dot = word.find('.');
    bool facility = dot != std::string_view::npos && dot > 0 && dot + 1 < word.size();
    for (char c : word) {
      if (c != '.' && (c < 'a' || c > 'z') && (c < '0' || c > '9')) facility = false;
    }
    if (facility) rest = rest.substr(sp + 1);
  }
  auto colon = rest.find(": ");
  if (colon == std::string_view::npos) return false;
  auto tag = rest.substr(0, colon);
  auto br = tag.find('[');
  if (br != std::string_view::npos) tag = tag.substr(0, br);
  out.tag = tag;
  out.message = rest.substr(colon + 2);
  return true;
}

std::vector<UtmpEntry> parse_utmp(std::string_view bytes) {
  std::vector<UtmpEntry> out;
  const std::size_t n = bytes.size() / sizeof(struct utmp);
  for (std::size_t i = 0; i < n; ++i) {
    struct utmp u;
    std::memcpy(&u, bytes.data() + i * sizeof(struct utmp), sizeof u);
    if (u.ut_type != USER_PROCESS) continue;
    auto field = [](const char* p, std::size_t max) { return printable(std::string(p, ::strnlen(p, max)), max); };
    UtmpEntry e;
    e.user = field(u.ut_user, sizeof u.ut_user);
    e.line = field(u.ut_line, sizeof u.ut_line);
    e.host = field(u.ut_host, sizeof u.ut_host);
    e.ts = static_cast<std::int64_t>(u.ut_tv.tv_sec) * 1000 + u.ut_tv.tv_usec / 1000;
    if (!e.user.empty()) out.push_back(std::move(e));
  }
  return out;
}

SshCollector::SshCollector(SshOptions opt, StateStore* state, std::string utmp, std::string wtmp)
    : opt_(std::move(opt)), state_(state), utmp_(std::move(utmp)), wtmp_(std::move(wtmp)) {}

std::string pick_auth_log(const std::string& configured, const std::string& root) {
  if (fs::exists(root + configured)) return root + configured;
  if (configured != "/var/log/auth.log") return "";
  for (const char* p : {"/var/log/secure", "/var/log/messages"}) {
    if (fs::exists(root + p)) return root + p;
  }
  return "";
}

void SshCollector::choose_source() {
  last_choose_ = mono_now_ms();
  const bool journal_ok = ::access("/usr/bin/journalctl", X_OK) == 0 && fs::exists("/run/systemd/journal/socket");
  auth_path_ = pick_auth_log(opt_.auth_log);
  const bool authlog_ok = !auth_path_.empty();
  std::string next = "none";
  if (opt_.source == "journal") next = journal_ok ? "journal" : "none";
  else if (opt_.source == "auth.log") next = authlog_ok ? "auth.log" : "none";
  else if (journal_ok) next = "journal";
  else if (authlog_ok) next = "auth.log";
  if (next != source_) log::info("ssh collector source: ", next == "auth.log" ? next + " (" + auth_path_ + ")" : next);
  source_ = next;
}

void SshCollector::start_journal() {
  static const std::regex kCursor("^[A-Za-z0-9=;_-]{1,512}$");
  std::vector<std::string> argv = {"/usr/bin/journalctl", "-f", "-q", "-o", "json", "--no-pager",
                                   "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_PID"};
  std::string cursor;
  if (state_) {
    auto c = state_->get("ssh_journal_cursor");
    if (c.is_string()) cursor = c.get<std::string>();
  }
  if (!cursor.empty() && std::regex_match(cursor, kCursor)) argv.push_back("--after-cursor=" + cursor);
  else argv.push_back("--lines=0");
  argv.push_back("SYSLOG_IDENTIFIER=sshd");
  argv.push_back("SYSLOG_IDENTIFIER=sshd-session");
  std::string err;
  child_ = proc::Child::spawn(argv, err);
  buf_.clear();
  if (!child_) {
    log::warn("ssh collector: cannot start journalctl: ", err);
    restart_at_ = mono_now_ms() + backoff_ms_;
    backoff_ms_ = std::min<std::int64_t>(backoff_ms_ * 2, 60000);
  }
}

void SshCollector::on_readable(std::int64_t wall_ms, Sink& sink) {
  (void)wall_ms;
  if (!child_) return;
  const bool alive = child_->read_some(buf_, kMaxBuffer);
  std::size_t pos = 0;
  while (true) {
    auto nl = buf_.find('\n', pos);
    if (nl == std::string::npos) break;
    handle_journal_line(std::string_view(buf_).substr(pos, nl - pos), sink);
    pos = nl + 1;
  }
  buf_.erase(0, pos);
  if (buf_.size() >= kMaxBuffer) buf_.clear();
  if (!alive) {
    child_.reset();
    log::warn("ssh collector: journalctl exited, restarting in ", backoff_ms_ / 1000, " s");
    restart_at_ = mono_now_ms() + backoff_ms_;
    backoff_ms_ = std::min<std::int64_t>(backoff_ms_ * 2, 60000);
  } else {
    backoff_ms_ = 5000;
  }
}

void SshCollector::handle_journal_line(std::string_view line, Sink& sink) {
  auto j = json::parse(line, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return;
  std::string msg = j.contains("MESSAGE") ? field_string(j["MESSAGE"]) : std::string();
  std::int64_t ts = wall_now_ms();
  if (j.contains("__REALTIME_TIMESTAMP") && j["__REALTIME_TIMESTAMP"].is_string()) {
    std::int64_t us = 0;
    if (parse_i64(j["__REALTIME_TIMESTAMP"].get<std::string>(), us)) ts = us / 1000;
  }
  if (!msg.empty()) handle_message(msg, ts, msg, sink);
  if (state_ && j.contains("__CURSOR") && j["__CURSOR"].is_string()) {
    auto c = j["__CURSOR"].get<std::string>();
    if (c.size() <= 512) state_->set("ssh_journal_cursor", c);
  }
}

void SshCollector::tail_auth_log(Sink& sink) {
  json cursor = state_ ? state_->get("ssh_authlog") : json();
  auto probe = read_slice(auth_path_, ~0ull, 0);
  if (!probe.ok) return;
  std::uint64_t offset = probe.size; /* first run: start at the end */
  /* A cursor of the wrong type (a damaged state file) counts as none, and
     so does one for another file (the fallback changed). A cursor from
     before Phase 22d has no path and was for the configured file. */
  const std::string cpath = cursor.is_object() && cursor.contains("path") && cursor["path"].is_string()
                                ? cursor["path"].get<std::string>()
                                : opt_.auth_log;
  if (cpath == auth_path_ && cursor.is_object() && cursor.contains("inode") && cursor.contains("offset") &&
      cursor["inode"].is_number_unsigned() && cursor["offset"].is_number_unsigned()) {
    const auto ino = cursor["inode"].get<std::uint64_t>();
    const auto off = cursor["offset"].get<std::uint64_t>();
    offset = ino == probe.inode && off <= probe.size ? off : 0;
  }
  const auto now = wall_now_ms();
  for (int round = 0; round < 16 && offset < probe.size; ++round) {
    auto slice = read_slice(auth_path_, offset, kAuthLogChunk);
    if (!slice.ok || slice.data.empty()) break;
    std::string_view data = slice.data;
    auto last_nl = data.rfind('\n');
    if (last_nl == std::string_view::npos) {
      if (data.size() >= kAuthLogChunk) offset += data.size();
      break;
    }
    for (auto line : lines(data.substr(0, last_nl))) {
      SyslogLine sl;
      if (!parse_syslog_line(line, now, sl)) continue;
      if (sl.tag != "sshd" && sl.tag != "sshd-session") continue;
      handle_message(sl.message, sl.ts, line, sink);
    }
    offset += last_nl + 1;
  }
  if (state_) state_->set("ssh_authlog", {{"path", auth_path_}, {"inode", probe.inode}, {"offset", offset}});
}

void SshCollector::handle_message(std::string_view msg, std::int64_t ts, std::string_view raw, Sink& sink) {
  auto e = parse_sshd_message(msg, ts);
  if (!e) return;
  if (e->type == "ssh.login.success") ++successes_;
  if (e->type == "ssh.login.failure") failures_ += e->fields.value("count", 1u);
  if (e->type == "ssh.daemon.start") {
    /* sshd logs one line per listening address. */
    if (last_daemon_start_ && std::llabs(ts - last_daemon_start_) < 5000) return;
    last_daemon_start_ = ts;
  }
  e->raw = printable(raw, 8192);
  sink.event(std::move(*e));
}

void SshCollector::report_minute(std::int64_t wall_ms, Sink& sink) {
  json sessions = json::array();
  std::size_t remote = 0;
  std::string signature = source_ + ";";
  if (auto data = fs::read_file(utmp_, 4u << 20)) {
    for (const auto& u : parse_utmp(*data)) {
      if (!u.host.empty()) ++remote;
      sessions.push_back({{"user", u.user}, {"line", u.line}, {"host", u.host}, {"since", u.ts}});
      signature += u.user + "@" + u.line + "@" + u.host + ";";
    }
  }
  json recent = json::array();
  const std::size_t rec = sizeof(struct utmp);
  auto probe = read_slice(wtmp_, ~0ull, 0);
  if (probe.ok && probe.size >= rec) {
    const std::uint64_t whole = probe.size - probe.size % rec;
    const std::uint64_t want = std::min<std::uint64_t>(whole, rec * 400);
    auto slice = read_slice(wtmp_, whole - want, static_cast<std::size_t>(want));
    auto entries = parse_utmp(slice.data);
    for (auto it = entries.rbegin(); it != entries.rend() && recent.size() < kRecentLogins; ++it) {
      recent.push_back({{"ts", it->ts}, {"user", it->user}, {"line", it->line}, {"host", it->host}});
    }
  }
  sink.sample(wall_ms, "ssh.sessions", static_cast<double>(remote));
  sink.sample(wall_ms, "ssh.successes", static_cast<double>(successes_));
  sink.sample(wall_ms, "ssh.failures", static_cast<double>(failures_));
  successes_ = failures_ = 0;

  const bool notify = signature != last_signature_;
  last_signature_ = signature;
  sink.set_section("logins", {{"source", source_}, {"sessions", std::move(sessions)}, {"recent", std::move(recent)}},
                   notify);
}

void SshCollector::tick(std::int64_t wall_ms, Sink& sink) {
  const auto now = mono_now_ms();
  if (!opt_.enabled) return;
  if (last_choose_ == 0 || (source_ == "none" && now - last_choose_ >= kMinuteMs)) choose_source();

  if (source_ == "journal") {
    if (!child_ && now >= restart_at_) start_journal();
  } else if (source_ == "auth.log") {
    tail_auth_log(sink);
  }

  if (last_minute_ == 0 || now - last_minute_ >= kMinuteMs) {
    last_minute_ = now;
    report_minute(wall_ms, sink);
  }
}

}
