/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Interactive setup, see wizard.hpp.
 *
 * Every question is a row of one table: the agent.conf key it sets (or an
 * "x." name for answers that are not config keys, such as passwords and
 * the advanced gates), its section, kind, prompt, help and the condition
 * under which it is asked. The defaults are the values of the current
 * agent.conf, so running setup again on a configured host starts from
 * what is there. On a host that was never set up, a few defaults come
 * from what is installed (web server, database sockets).
 *
 * The finished file is checked with parse_config before anything is
 * written. The old agent.conf is kept as agent.conf.bak.
 */

#include "setup/wizard.hpp"

#include <openssl/crypto.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <exception>
#include <istream>
#include <map>
#include <nlohmann/json.hpp>
#include <optional>
#include <ostream>
#include <sstream>
#include <utility>
#include <vector>

#include "collectors/php.hpp"
#include "core/fsutil.hpp"
#include "core/process.hpp"
#include "embedded.hpp"
#include "ssh/master.hpp"
#include "transport/ws.hpp"

namespace eclipse::setup {
namespace {

using ojson = nlohmann::ordered_json;

constexpr int kDraftVersion = 1;
constexpr int kSections = 9;
const char* const kSectionNames[kSections + 1] = {"",
                                                  "Basics",
                                                  "Host health",
                                                  "Web server",
                                                  "MySQL",
                                                  "PostgreSQL",
                                                  "Database events",
                                                  "Activity watch",
                                                  "Emergency SSH",
                                                  "Review and apply"};

const char* const kCommands =
    "  Enter keeps the value in [ ]. b = back, p = pause and exit, r = review, ? = help";

enum class Kind { Choice, Bool, Int, Num, Path, Text, List, Secret, Apply };

struct Wizard;
using Cond = std::function<bool(const Wizard&)>;

struct Q {
  std::string id;
  int sec = 1;
  Kind kind = Kind::Bool;
  std::string prompt;
  std::string help;
  bool adv = false;
  bool may_empty = false;
  std::vector<std::string> choices;
  double lo = 0;
  double hi = 0;
  Cond when;
  /* Extra check of a parsed answer; returns an error text or "". */
  std::function<std::string(const ojson&)> check;
  /* Line shown above the prompt, such as what was found on the host. */
  std::function<std::string(const Wizard&)> note;
};

/* ---- small helpers ---- */

std::string now_iso() {
  std::time_t t = std::time(nullptr);
  std::tm tm {};
  gmtime_r(&t, &tm);
  char buf[32];
  (void)std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
  return buf;
}

std::string lower(std::string s) {
  for (auto& ch : s) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  return s;
}

const ojson* get_path(const ojson& doc, const std::string& id) {
  const ojson* cur = &doc;
  std::size_t start = 0;
  while (true) {
    const auto dot = id.find('.', start);
    const std::string key = id.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
    if (!cur->is_object()) return nullptr;
    auto it = cur->find(key);
    if (it == cur->end()) return nullptr;
    cur = &*it;
    if (dot == std::string::npos) return cur;
    start = dot + 1;
  }
}

void set_path(ojson& doc, const std::string& id, const ojson& v) {
  ojson* cur = &doc;
  std::size_t start = 0;
  while (true) {
    const auto dot = id.find('.', start);
    const std::string key = id.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
    if (!cur->is_object()) *cur = ojson::object();
    if (dot == std::string::npos) {
      (*cur)[key] = v;
      return;
    }
    cur = &(*cur)[key];
    start = dot + 1;
  }
}

std::string fmt_num(double v) {
  if (std::fabs(v) < 1e15 && v == std::floor(v)) return std::to_string(static_cast<long long>(v));
  char buf[64];
  (void)std::snprintf(buf, sizeof buf, "%g", v);
  return buf;
}

std::string dir_of(const std::string& path) {
  const auto slash = path.find_last_of('/');
  if (slash == std::string::npos || slash == 0) return "/";
  return path.substr(0, slash);
}

/* The effective values of a parsed config, every key. */
ojson to_json(const Config& c) {
  const auto& w = c.web;
  const auto& d = c.databases;
  const auto& k = c.collectors;
  const auto& e = c.emergency_ssh;
  auto db = [](const DbCommon& x) {
    ojson o;
    o["enabled"] = x.enabled;
    o["socket"] = x.socket;
    o["host"] = x.host;
    o["port"] = x.port;
    o["user"] = x.user;
    o["password_file"] = x.password_file;
    o["tables"] = x.tables;
    o["ignore_tables"] = x.ignore_tables;
    o["redact_columns"] = x.redact_columns;
    o["users"] = x.users;
    o["ignore_users"] = x.ignore_users;
    return o;
  };
  ojson j;
  j["server"] = c.server;
  j["transport"] = c.transport;
  j["ws_url"] = c.ws_url;
  j["ws_ca_file"] = c.ws_ca_file;
  j["state_dir"] = c.state_dir;
  j["log_level"] = c.log_level;
  j["mode"] = c.mode;
  ojson& wj = j["web"];
  wj["webroot"] = w.webroot;
  wj["php_session_path"] = w.php_session_path;
  wj["session_lifetime_sec"] = w.session_lifetime_sec;
  wj["php_versions"] = w.php_versions;
  wj["access_log"] = w.access_log;
  wj["error_log"] = w.error_log;
  wj["apache_status_url"] = w.apache_status_url;
  wj["fpm_status_url"] = w.fpm_status_url;
  wj["fpm_status_path"] = w.fpm_status_path;
  wj["catalina_base"] = w.catalina_base;
  wj["manager_url"] = w.manager_url;
  wj["manager_user"] = w.manager_user;
  wj["manager_password_file"] = w.manager_password_file;
  wj["status_interval_sec"] = w.status_interval_sec;
  wj["scan_interval_sec"] = w.scan_interval_sec;
  wj["max_files"] = w.max_files;
  wj["min_rps"] = w.min_rps;
  wj["z"] = w.z;
  wj["consecutive"] = w.consecutive;
  wj["warmup"] = w.warmup;
  wj["min_5xx"] = w.min_5xx;
  wj["ratio_5xx"] = w.ratio_5xx;
  wj["scan_4xx"] = w.scan_4xx;
  wj["auth_fail"] = w.auth_fail;
  ojson& dj = j["databases"];
  dj["max_rows"] = d.max_rows;
  dj["max_value_bytes"] = d.max_value_bytes;
  dj["bulk_rows"] = d.bulk_rows;
  dj["burst_per_minute"] = d.burst_per_minute;
  dj["discover_hours"] = d.discover_hours;
  dj["mysql"] = db(d.mysql);
  dj["mysql"]["server_id"] = d.mysql.server_id;
  dj["mysql"]["thread_poll_ms"] = d.mysql.thread_poll_ms;
  dj["postgresql"] = db(d.postgresql);
  dj["postgresql"]["databases"] = d.postgresql.databases;
  dj["postgresql"]["publication"] = d.postgresql.publication;
  dj["postgresql"]["slot_prefix"] = d.postgresql.slot_prefix;
  dj["postgresql"]["sync_publication"] = d.postgresql.sync_publication;
  ojson& ej = j["emergency_ssh"];
  ej["enabled"] = e.enabled;
  ej["shell"] = e.shell;
  ej["systemd_run"] = e.systemd_run;
  ej["max_sessions"] = e.max_sessions;
  ej["initial_from_server"] = e.initial_from_server;
  ej["max_failures"] = e.max_failures;
  ej["failure_window_sec"] = e.failure_window_sec;
  ej["lockout_sec"] = e.lockout_sec;
  ojson& cj = j["collectors"];
  cj["disk"] = {{"enabled", k.disk.enabled}, {"interval_sec", k.disk.interval_sec}, {"ignore_mounts", k.disk.ignore_mounts}};
  cj["smart"] = {{"enabled", k.smart.enabled}, {"interval_sec", k.smart.interval_sec}};
  cj["updates"] = {{"enabled", k.updates.enabled}, {"interval_sec", k.updates.interval_sec}};
  cj["kernel_modules"] = {{"enabled", k.kernel_modules.enabled},
                          {"interval_sec", k.kernel_modules.interval_sec},
                          {"audit", k.kernel_modules.audit}};
  cj["ssh"] = {{"enabled", k.ssh.enabled}, {"source", k.ssh.source}, {"auth_log", k.ssh.auth_log}};
  ojson& nj = cj["network"];
  nj["enabled"] = k.network.enabled;
  nj["interval_sec"] = k.network.interval_sec;
  nj["ignore_interfaces"] = k.network.ignore_interfaces;
  nj["z"] = k.network.z;
  nj["consecutive"] = k.network.consecutive;
  nj["warmup"] = k.network.warmup;
  nj["min_bps"] = k.network.min_bps;
  nj["min_pps"] = k.network.min_pps;
  nj["min_syn_recv"] = k.network.min_syn_recv;
  nj["max_bps"] = k.network.max_bps;
  nj["max_pps"] = k.network.max_pps;
  nj["max_syn_recv"] = k.network.max_syn_recv;
  cj["memsec"] = {{"enabled", k.memsec.enabled},
                  {"interval_sec", k.memsec.interval_sec},
                  {"max_binaries", k.memsec.max_binaries}};
  cj["crashes"] = {{"enabled", k.crashes.enabled}, {"source", k.crashes.source}};
  cj["packages"] = {{"enabled", k.packages.enabled}, {"interval_sec", k.packages.interval_sec}};
  cj["scripts"] = {{"enabled", k.scripts.enabled}, {"dir", k.scripts.dir}, {"max_parallel", k.scripts.max_parallel}};
  cj["edr"] = {{"enabled", k.edr.enabled}, {"alerts_per_minute", k.edr.alerts_per_minute}};
  cj["dns"] = {{"enabled", k.dns.enabled}};
  return j;
}

/* Names that go into SQL: the same rule as config.cpp. */
bool plain_name(const std::string& s) {
  if (s.empty() || s.size() > 63) return false;
  return std::all_of(s.begin(), s.end(), [](char ch) {
    return std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '_' || ch == '-' || ch == '.' || ch == '$';
  });
}

/* ---- the wizard ---- */

enum class Step { Next, Pause, Done, Fail };

struct Wizard {
  std::istream& in;
  std::ostream& out;
  const Options& opt;
  std::vector<Q> qs;
  ojson base;                      /* current agent.conf with every key filled in */
  ojson answers = ojson::object(); /* id -> answer; passwords only as "entered" */
  std::map<std::string, std::string> secrets;
  std::vector<std::size_t> history;
  std::string state_dir;
  std::string draft_path;
  std::string started;
  bool fresh = false; /* never set up: suggest defaults from the host */
  bool draft_warned = false;
  int shown_sec = 0;

  Wizard(std::istream& i, std::ostream& o, const Options& op) : in(i), out(o), opt(op) {}
  Wizard(const Wizard&) = delete;
  Wizard& operator=(const Wizard&) = delete;

  ~Wizard() {
    for (auto& [k, v] : secrets) OPENSSL_cleanse(v.data(), v.size());
  }

  bool host_has(const std::string& path) const { return fs::exists(opt.root + path); }

  /* What setup suggests on a host that was never set up. */
  std::optional<ojson> detected(const std::string& id) const {
    if (id == "mode") {
      if (host_has("/etc/apache2/apache2.conf")) return ojson("php-apache");
      if (host_has("/etc/nginx/nginx.conf")) return ojson("php-nginx");
      if (!tomcat_base().empty()) return ojson("java-tomcat");
    }
    if (id == "web.catalina_base") {
      const std::string b = tomcat_base();
      if (!b.empty()) return ojson(b);
    }
    if (id == "databases.mysql.enabled" && !mysql_socket().empty()) return ojson(true);
    if (id == "databases.mysql.socket" && !mysql_socket().empty()) return ojson(mysql_socket());
    if (id == "databases.postgresql.enabled" && !pg_socket().empty()) return ojson(true);
    if (id == "databases.postgresql.socket" && !pg_socket().empty()) return ojson(pg_socket());
    if (id == "collectors.ssh.source" && !host_has("/var/log/auth.log")) return ojson("auto");
    return std::nullopt;
  }

  std::string tomcat_base() const {
    for (const char* b : {"/opt/tomcat", "/var/lib/tomcat10", "/var/lib/tomcat9", "/var/lib/tomcat8"}) {
      if (host_has(std::string(b) + "/conf/server.xml")) return b;
    }
    return "";
  }
  std::string mysql_socket() const {
    /* Debian and Ubuntu, then RHEL, Fedora and SUSE (Phase 22d). */
    for (const char* s : {"/run/mysqld/mysqld.sock", "/var/run/mysqld/mysqld.sock", "/var/lib/mysql/mysql.sock",
                          "/run/mysql/mysql.sock"}) {
      if (host_has(s)) return s;
    }
    return "";
  }
  std::string mysql_client() const {
    for (const char* p : {"/usr/bin/mysql", "/usr/bin/mariadb"}) {
      if (host_has(p)) return p;
    }
    return "";
  }
  std::string runuser() const {
    for (const char* p : {"/usr/sbin/runuser", "/sbin/runuser"}) {
      if (host_has(p)) return p;
    }
    return "";
  }
  std::string pg_socket() const {
    /* RHEL's postgresql package also puts one in /tmp (Phase 22d). */
    for (const char* s : {"/run/postgresql/.s.PGSQL.5432", "/var/run/postgresql/.s.PGSQL.5432", "/tmp/.s.PGSQL.5432"}) {
      if (host_has(s)) return s;
    }
    return "";
  }
  /* PHP on this host, read once. */
  mutable std::optional<std::vector<collectors::php::Install>> php_cache;
  const std::vector<collectors::php::Install>& php_installs() const {
    if (!php_cache) php_cache = collectors::php::discover(opt.root);
    return *php_cache;
  }
  std::string php_found() const {
    std::string s;
    for (const auto& pi : php_installs()) {
      s += s.empty() ? "Found: PHP " : ", PHP ";
      s += pi.version;
      std::string parts;
      if (!pi.pools.empty()) parts += "php-fpm pools " + std::to_string(pi.pools.size());
      if (pi.apache_enabled) parts += std::string(parts.empty() ? "" : ", ") + "Apache module";
      if (!parts.empty()) s += " (" + parts + ")";
    }
    return s.empty() ? "No PHP was found under /etc/php or /etc/php.ini." : s + ".";
  }

  std::string web_found() const {
    if (host_has("/etc/apache2/apache2.conf")) return "Found: Apache is installed on this host.";
    if (host_has("/etc/nginx/nginx.conf")) return "Found: nginx is installed on this host.";
    const std::string b = tomcat_base();
    if (!b.empty()) return "Found: Tomcat in " + b + ".";
    return "No web server was found on this host.";
  }

  ojson value(const std::string& id) const {
    if (auto it = answers.find(id); it != answers.end()) return *it;
    if (id.rfind("x.adv.", 0) == 0) return false;
    if (id == "x.set_master") return !fs::exists(state_dir + "/master.hash");
    if (id == "x.apply") return true;
    if (id == "x.mysql_prepare") return !mysql_client().empty();
    if (id == "x.pg_prepare") return !runuser().empty() && host_has("/usr/bin/psql");
    if (id.rfind("x.", 0) == 0) return "";
    if (fresh) {
      if (auto d = detected(id)) return *d;
    }
    if (const ojson* v = get_path(base, id)) return *v;
    return nullptr;
  }
  bool on(const std::string& id) const {
    const ojson v = value(id);
    return v.is_boolean() && v.get<bool>();
  }
  std::string str(const std::string& id) const {
    const ojson v = value(id);
    return v.is_string() ? v.get<std::string>() : "";
  }

  bool active(std::size_t i, bool ignore_gate = false) const {
    const Q& q = qs[i];
    if (q.when && !q.when(*this)) return false;
    if (q.adv && !ignore_gate && !on("x.adv." + std::to_string(q.sec))) return false;
    return true;
  }
  bool section_has_adv(int sec) const {
    for (std::size_t i = 0; i < qs.size(); ++i) {
      if (qs[i].sec == sec && qs[i].adv && active(i, true)) return true;
    }
    return false;
  }
  std::size_t next_active(std::size_t from) const {
    for (std::size_t i = from; i < qs.size(); ++i) {
      if (active(i)) return i;
    }
    return qs.size() - 1; /* x.apply is always active */
  }
  std::size_t index_of(const std::string& id) const {
    for (std::size_t i = 0; i < qs.size(); ++i) {
      if (qs[i].id == id) return i;
    }
    return 0;
  }

  /* ---- display ---- */

  std::string show(const Q& q, const ojson& v) const {
    switch (q.kind) {
      case Kind::Bool:
        return v.is_boolean() && v.get<bool>() ? "yes" : "no";
      case Kind::Num:
        return v.is_number() ? fmt_num(v.get<double>()) : "";
      case Kind::Int:
        return v.is_number() ? std::to_string(v.get<long long>()) : "";
      case Kind::List: {
        if (!v.is_array() || v.empty()) return "";
        std::string s;
        for (const auto& x : v) {
          if (!s.empty()) s += ", ";
          s += x.is_string() ? x.get<std::string>() : x.dump();
        }
        return s;
      }
      case Kind::Secret: {
        if (secrets.count(q.id) != 0) return "(typed, kept in memory only)";
        if (v.is_string() && v.get<std::string>() == "entered") return "(typed before the pause; asked again)";
        return q.id == "x.master" ? "(not now)" : "(keep the current file)";
      }
      default:
        return v.is_string() ? v.get<std::string>() : v.dump();
    }
  }

  void section_header(int sec) {
    if (sec == shown_sec) return;
    shown_sec = sec;
    out << "\n[" << sec << "/" << kSections << "] " << kSectionNames[sec] << "\n" << kCommands << "\n";
  }

  void print_help(const Q& q) {
    out << "\n";
    std::istringstream h(q.help);
    for (std::string line; std::getline(h, line);) out << "  " << line << "\n";
    if (!q.id.empty() && q.id.rfind("x.", 0) != 0) out << "  (agent.conf key: " << q.id << ")\n";
    out << "\n  Commands, at any question:\n"
           "    Enter  keep the value in [ ]\n"
           "    b      go back to the previous question\n"
           "    p      pause: save the answers so far and exit. Run \"sudo eclipse-agent setup\"\n"
           "           later to continue. Passwords are not saved and are asked again.\n"
           "    r      review the answers and jump to any part\n"
           "    ?      this help\n"
           "  To answer with a plain b, p, r or ?, type a backslash first, such as \\b.\n\n";
  }

  void print_review() {
    out << "\nYour answers so far:\n";
    for (int s = 1; s < kSections; ++s) {
      bool any = false;
      for (std::size_t i = 0; i < qs.size(); ++i) {
        const Q& q = qs[i];
        if (q.sec != s || q.id.rfind("x.adv.", 0) == 0 || !active(i)) continue;
        if (!any) out << "  [" << s << "] " << kSectionNames[s] << "\n";
        any = true;
        const std::string v = show(q, value(q.id));
        out << "      " << q.prompt << " " << (v.empty() ? "(empty)" : v) << "\n";
      }
      if (any && section_has_adv(s) && !on("x.adv." + std::to_string(s))) {
        out << "      Advanced settings: kept as they are\n";
      }
    }
  }

  /* ---- draft ---- */

  void save_draft(std::size_t pos) {
    ojson h = ojson::array();
    for (auto i : history) h.push_back(qs[i].id);
    ojson d;
    d["version"] = kDraftVersion;
    d["config"] = opt.config_path;
    d["pos"] = qs[pos].id;
    d["history"] = h;
    d["answers"] = answers;
    d["started"] = started;
    d["updated"] = now_iso();
    try {
      if (!fs::exists(dir_of(draft_path))) fs::ensure_dir(dir_of(draft_path), 0700);
      fs::write_file_atomic(draft_path, d.dump(2) + "\n", 0600);
    } catch (const std::exception& e) {
      if (!draft_warned) {
        out << "  (cannot save the answers to " << draft_path << ": " << e.what()
            << "; a pause will not keep them)\n";
      }
      draft_warned = true;
    }
  }

  void drop_draft() const { (void)::unlink(draft_path.c_str()); }

  /* Loads a draft; returns the position to resume at, or nullopt. */
  std::optional<std::size_t> load_draft() {
    auto text = fs::read_file(draft_path, 1u << 20);
    if (!text) return std::nullopt;
    ojson d;
    try {
      d = ojson::parse(*text);
    } catch (const std::exception&) {
      out << "The saved setup in " << draft_path << " is damaged; starting over.\n";
      drop_draft();
      return std::nullopt;
    }
    if (!d.is_object() || d.value("version", 0) != kDraftVersion || d.value("config", "") != opt.config_path ||
        !d.contains("answers") || !d["answers"].is_object()) {
      return std::nullopt;
    }
    std::size_t n = 0;
    for (auto it = d["answers"].begin(); it != d["answers"].end(); ++it) ++n;
    out << "A paused setup was found (started " << d.value("started", "?") << ", saved " << d.value("updated", "?")
        << ", " << n << " answers).\n"
        << "Continue where you left off? [Y/n] (n = start over): " << std::flush;
    std::string line;
    if (!std::getline(in, line)) return std::nullopt;
    line = lower(fs::trim(line));
    if (line == "n" || line == "no") {
      drop_draft();
      out << "Starting over.\n";
      return std::nullopt;
    }
    answers = d["answers"];
    started = d.value("started", now_iso());
    if (d.contains("history") && d["history"].is_array()) {
      for (const auto& id : d["history"]) {
        if (id.is_string()) history.push_back(index_of(id.get<std::string>()));
      }
    }
    std::size_t pos = index_of(d.value("pos", ""));
    if (!active(pos)) pos = next_active(pos);
    return pos;
  }

  /* ---- input ---- */

  /* Retry: a password was refused (too short, no match); ask again. */
  enum class Cmd { None, Back, Pause, Review, Help, Retry, Eof };

  Cmd read_line(std::string& line) {
    if (!std::getline(in, line)) return Cmd::Eof;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    line = fs::trim(line);
    if (line == "b" || line == "B") return Cmd::Back;
    if (line == "p" || line == "P") return Cmd::Pause;
    if (line == "r" || line == "R") return Cmd::Review;
    if (line == "?") return Cmd::Help;
    if (!line.empty() && line.front() == '\\') line.erase(0, 1);
    return Cmd::None;
  }

  std::optional<ojson> parse(const Q& q, const std::string& s, std::string& err) const {
    ojson v;
    switch (q.kind) {
      case Kind::Bool: {
        const std::string l = lower(s);
        if (l == "y" || l == "yes") v = true;
        else if (l == "n" || l == "no") v = false;
        else {
          err = "answer y or n";
          return std::nullopt;
        }
        break;
      }
      case Kind::Choice: {
        char* end = nullptr;
        errno = 0;
        const long n = std::strtol(s.c_str(), &end, 10);
        if (errno == 0 && end != s.c_str() && *end == '\0' && n >= 1 && n <= static_cast<long>(q.choices.size())) {
          v = q.choices[static_cast<std::size_t>(n - 1)];
        } else if (std::find(q.choices.begin(), q.choices.end(), s) != q.choices.end()) {
          v = s;
        } else {
          err = "type a number from 1 to " + std::to_string(q.choices.size());
          return std::nullopt;
        }
        break;
      }
      case Kind::Int: {
        char* end = nullptr;
        errno = 0;
        const long long n = std::strtoll(s.c_str(), &end, 10);
        if (errno != 0 || end == s.c_str() || *end != '\0' || n < static_cast<long long>(q.lo) ||
            n > static_cast<long long>(q.hi)) {
          err = "type a whole number from " + fmt_num(q.lo) + " to " + fmt_num(q.hi);
          return std::nullopt;
        }
        v = n;
        break;
      }
      case Kind::Num: {
        char* end = nullptr;
        errno = 0;
        const double n = std::strtod(s.c_str(), &end);
        if (errno != 0 || end == s.c_str() || *end != '\0' || !std::isfinite(n) || n < q.lo || n > q.hi) {
          err = "type a number from " + fmt_num(q.lo) + " to " + fmt_num(q.hi);
          return std::nullopt;
        }
        v = n;
        break;
      }
      case Kind::Path:
        if (s == "-" && q.may_empty) {
          v = "";
          break;
        }
        if (s.front() != '/' || s.size() > 1024) {
          err = "type a full path that starts with /";
          return std::nullopt;
        }
        v = s;
        break;
      case Kind::Text:
        if (s == "-" && q.may_empty) {
          v = "";
          break;
        }
        if (s.size() > 1024) {
          err = "that is too long";
          return std::nullopt;
        }
        v = s;
        break;
      case Kind::List: {
        v = ojson::array();
        if (s == "-") break;
        std::size_t start = 0;
        while (start <= s.size()) {
          const auto comma = s.find(',', start);
          const std::string item =
              fs::trim(s.substr(start, comma == std::string::npos ? std::string::npos : comma - start));
          if (!item.empty()) {
            if (item.size() > 128) {
              err = "each entry must be at most 128 characters";
              return std::nullopt;
            }
            v.push_back(item);
          }
          if (comma == std::string::npos) break;
          start = comma + 1;
        }
        if (v.size() > 64) {
          err = "at most 64 entries";
          return std::nullopt;
        }
        break;
      }
      default:
        return std::nullopt;
    }
    if (q.check) {
      err = q.check(v);
      if (!err.empty()) return std::nullopt;
    }
    return v;
  }

  std::string prompt_line(const Q& q) const {
    const ojson v = value(q.id);
    std::string p = "  " + q.prompt;
    switch (q.kind) {
      case Kind::Bool:
        return p + (v.is_boolean() && v.get<bool>() ? " [Y/n]: " : " [y/N]: ");
      case Kind::Choice: {
        std::string list = "\n    ";
        std::size_t def = 0;
        for (std::size_t i = 0; i < q.choices.size(); ++i) {
          list += std::to_string(i + 1) + ") " + q.choices[i] + "  ";
          if (v.is_string() && v.get<std::string>() == q.choices[i]) def = i + 1;
        }
        return p + list + "\n  Answer [" + (def != 0 ? std::to_string(def) : show(q, v)) + "]: ";
      }
      case Kind::Int:
      case Kind::Num:
        return p + " (" + fmt_num(q.lo) + "-" + fmt_num(q.hi) + ") [" + show(q, v) + "]: ";
      case Kind::List:
        return p + " (comma separated, - = none) [" + show(q, v) + "]: ";
      default:
        return p + (q.may_empty ? " (- = empty)" : "") + " [" + show(q, v) + "]: ";
    }
  }

  /* ---- passwords ---- */

  /* Asks one password (twice for the master). Empty means skip. */
  Cmd ask_secret(const Q& q, std::string& got) {
    got.clear();
    std::string a;
    if (!opt.read_secret || !opt.read_secret("  " + q.prompt + " (Enter = " +
                                                 (q.id == "x.master" ? std::string("not now") : "keep the current file") +
                                                 "): ",
                                             a)) {
      return Cmd::Eof;
    }
    if (a == "b") return Cmd::Back;
    if (a == "p") return Cmd::Pause;
    if (a == "r") return Cmd::Review;
    if (a == "?") return Cmd::Help;
    if (!a.empty() && a.front() == '\\') a.erase(0, 1);
    if (a.empty() || q.id != "x.master") {
      got = std::move(a);
      return Cmd::None;
    }
    if (a.size() < 12) {
      OPENSSL_cleanse(a.data(), a.size());
      out << "  ! The master password must be at least 12 characters.\n";
      return Cmd::Retry;
    }
    std::string b;
    if (!opt.read_secret("  Repeat the master password: ", b)) {
      OPENSSL_cleanse(a.data(), a.size());
      return Cmd::Eof;
    }
    const bool same = a == b;
    OPENSSL_cleanse(b.data(), b.size());
    if (!same) {
      OPENSSL_cleanse(a.data(), a.size());
      out << "  ! The two passwords do not match.\n";
      return Cmd::Retry;
    }
    got = std::move(a);
    return Cmd::None;
  }

  /* ---- the main loop ---- */

  Step pause(std::size_t pos, bool eof) {
    save_draft(pos);
    out << "\n" << (eof ? "Input ended. " : "") << "Setup paused. Your answers are saved in " << draft_path
        << " (passwords are not saved).\n"
           "Continue any time with: sudo eclipse-agent setup\n";
    return Step::Pause;
  }

  /* The review screen. Returns the question to go to. */
  std::size_t review(std::size_t pos, bool& paused) {
    print_review();
    while (true) {
      out << "\n  Type a part number (1-" << kSections - 1
          << ") to change it, Enter to go on, p = pause and exit: " << std::flush;
      std::string line;
      if (!std::getline(in, line)) {
        paused = true;
        return pos;
      }
      line = lower(fs::trim(line));
      if (line.empty()) return pos;
      if (line == "p") {
        paused = true;
        return pos;
      }
      char* end = nullptr;
      const long s = std::strtol(line.c_str(), &end, 10);
      if (end != line.c_str() && *end == '\0' && s >= 1 && s < kSections) {
        for (std::size_t i = 0; i < qs.size(); ++i) {
          if (qs[i].sec == s && active(i)) {
            history.push_back(pos);
            shown_sec = 0;
            return i;
          }
        }
        out << "  ! Nothing is asked in that part with the answers so far.\n";
        continue;
      }
      out << "  ! Type a number from 1 to " << kSections - 1 << ".\n";
    }
  }

  int loop(std::size_t pos) {
    while (true) {
      const Q& q = qs[pos];
      section_header(q.sec);
      Cmd cmd = Cmd::None;
      std::optional<ojson> answer;

      if (q.kind == Kind::Apply) {
        print_review();
        out << "\n  " << q.prompt << " [Y/n]: " << std::flush;
        std::string line;
        cmd = read_line(line);
        if (cmd == Cmd::None) {
          const std::string l = lower(line);
          if (l.empty() || l == "y" || l == "yes") {
            const int rc = apply();
            if (rc != 2) return rc;
            cmd = Cmd::Review;
          } else if (l == "n" || l == "no") {
            cmd = Cmd::Review;
          } else {
            out << "  ! Answer y or n.\n";
            continue;
          }
        }
      } else if (q.kind == Kind::Secret) {
        if (q.note) out << "  " << q.note(*this) << "\n";
        std::string got;
        cmd = ask_secret(q, got);
        if (cmd == Cmd::None) {
          if (got.empty()) {
            auto it = secrets.find(q.id);
            if (it != secrets.end()) {
              answer = ojson("entered"); /* Enter keeps what was typed earlier */
            } else {
              answer = ojson("");
            }
          } else {
            auto& slot = secrets[q.id];
            OPENSSL_cleanse(slot.data(), slot.size());
            slot = std::move(got);
            answer = ojson("entered");
          }
        }
      } else {
        if (q.note) {
          const std::string n = q.note(*this);
          if (!n.empty()) out << "  " << n << "\n";
        }
        out << prompt_line(q) << std::flush;
        std::string line;
        cmd = read_line(line);
        if (cmd == Cmd::None) {
          if (line.empty()) {
            answer = value(q.id);
          } else {
            std::string err;
            answer = parse(q, line, err);
            if (!answer) {
              out << "  ! " << err << " (? = help)\n";
              continue;
            }
          }
        }
      }

      switch (cmd) {
        case Cmd::Eof:
          (void)pause(pos, true);
          return kExitPaused;
        case Cmd::Pause:
          (void)pause(pos, false);
          return kExitPaused;
        case Cmd::Help:
          print_help(q);
          continue;
        case Cmd::Retry:
          continue;
        case Cmd::Back:
          if (history.empty()) {
            out << "  ! This is the first question.\n";
            continue;
          }
          pos = history.back();
          history.pop_back();
          save_draft(pos);
          continue;
        case Cmd::Review: {
          bool paused = false;
          const std::size_t to = review(pos, paused);
          if (paused) {
            (void)pause(pos, false);
            return kExitPaused;
          }
          shown_sec = 0;
          pos = to;
          save_draft(pos);
          continue;
        }
        case Cmd::None:
          break;
      }
      if (!answer) continue;
      answers[q.id] = *answer;
      history.push_back(pos);
      pos = next_active(pos + 1);
      save_draft(pos);
    }
  }

  /* ---- writing the result ---- */

  /* Passwords typed before a pause are not in the draft: ask again. */
  bool reask_secrets() {
    for (std::size_t i = 0; i < qs.size(); ++i) {
      const Q& q = qs[i];
      if (q.kind != Kind::Secret || !active(i) || secrets.count(q.id) != 0) continue;
      if (str(q.id) != "entered") continue;
      out << "\n  The answer to \"" << q.prompt << "\" was typed before the pause. Passwords are not kept\n"
          << "  in the saved answers, so type it again.\n";
      while (true) {
        std::string got;
        const Cmd c = ask_secret(q, got);
        if (c == Cmd::Eof) return false;
        if (c == Cmd::Retry) continue;
        if (c != Cmd::None) {
          out << "  ! Type the password, or press Enter to skip it.\n";
          continue;
        }
        if (got.empty()) {
          answers[q.id] = "";
        } else {
          secrets[q.id] = std::move(got);
        }
        break;
      }
    }
    return true;
  }

  std::string secret_file(ojson& doc, const std::string& key, const char* fallback) {
    const ojson* p = get_path(doc, key);
    std::string f = p != nullptr && p->is_string() ? p->get<std::string>() : "";
    if (f.empty()) {
      f = fallback;
      set_path(doc, key, f);
    }
    return f;
  }

  /* 0 written, 1 failed, 2 not written (back to the review). */
  int apply() {
    if (!reask_secrets()) {
      (void)pause(qs.size() - 1, true);
      return kExitPaused;
    }
    ojson doc = base;
    for (std::size_t i = 0; i < qs.size(); ++i) {
      const Q& q = qs[i];
      if (q.id.rfind("x.", 0) == 0 || !active(i)) continue;
      set_path(doc, q.id, value(q.id));
    }
    if (doc.contains("web") && doc["web"].is_object()) doc["web"].erase("mode");
    std::vector<std::pair<std::string, std::string>> files; /* path, secret id */
    auto want = [&](const char* id, const char* key, const char* fallback) {
      for (std::size_t i = 0; i < qs.size(); ++i) {
        if (qs[i].id == id && active(i) && secrets.count(id) != 0) {
          files.emplace_back(secret_file(doc, key, fallback), id);
        }
      }
    };
    want("x.tomcat_password", "web.manager_password_file", "/etc/eclipse-agent/tomcat-manager.pass");
    want("x.mysql_password", "databases.mysql.password_file", "/etc/eclipse-agent/mysql.pass");
    want("x.pg_password", "databases.postgresql.password_file", "/etc/eclipse-agent/postgres.pass");
    doc["setup"] = {{"completed", now_iso()}};

    const std::string text = std::string("/*\n"
                                         " * Eclipse - Security Operations Center\n"
                                         " * Author: Rhythm113\n"
                                         " *\n"
                                         " * eclipse-agent configuration, written by \"eclipse-agent setup\" on ") +
                             now_iso() +
                             ".\n"
                             " * Run \"sudo eclipse-agent setup\" again to change it, or edit it by hand.\n"
                             " * Every key is explained in /usr/share/eclipse-agent/agent.conf.example.\n"
                             " */\n" +
                             doc.dump(2) + "\n";
    try {
      (void)parse_config(text);
    } catch (const std::exception& e) {
      out << "\n  ! The configuration is not valid: " << e.what()
          << "\n  Nothing was written. Pick the part to fix.\n";
      return 2;
    }

    try {
      const std::string& path = opt.config_path;
      if (!fs::exists(dir_of(path))) fs::ensure_dir(dir_of(path), 0700);
      bool backed_up = false;
      if (auto old = fs::read_file(path, 1u << 20)) {
        fs::write_file_atomic(path + ".bak", *old, 0600);
        backed_up = true;
      }
      for (const auto& [file, id] : files) {
        if (!fs::exists(dir_of(file))) fs::ensure_dir(dir_of(file), 0700);
        fs::write_file_atomic(file, secrets[id], 0600);
        out << "  Password written to " << file << " (mode 0600).\n";
      }
      fs::write_file_atomic(path, text, 0600);
      out << "\nConfiguration written to " << path;
      if (backed_up) out << " (the old one is " << path << ".bak)";
      out << ".\n";
      if (auto it = secrets.find("x.master"); it != secrets.end() && on("emergency_ssh.enabled")) {
        if (!ssh::sodium_ready()) throw std::runtime_error("libsodium failed to initialise");
        const ssh::MasterRecord rec = ssh::make_record(it->second);
        if (rec.hash.empty()) throw std::runtime_error("hashing the master password failed");
        if (!fs::exists(state_dir)) fs::ensure_dir(state_dir, 0700);
        ssh::MasterStore(state_dir + "/master.hash").set(rec);
        out << "Emergency SSH master password stored (only its Argon2id hash).\n";
      }
    } catch (const std::exception& e) {
      out << "\n  ! Writing failed: " << e.what() << "\n";
      save_draft(qs.size() - 1);
      return 1;
    }
    drop_draft();
    prepare_databases(doc);
    start_agent();
    return 0;
  }

  bool asked_yes(const std::string& id) const {
    for (std::size_t i = 0; i < qs.size(); ++i) {
      if (qs[i].id == id) return active(i) && on(id);
    }
    return false;
  }

  /* The password typed now, else the one in the password file. */
  std::string db_password(const ojson& doc, const char* secret_id, const char* file_key) const {
    if (auto it = secrets.find(secret_id); it != secrets.end()) return it->second;
    const ojson* p = get_path(doc, file_key);
    if (p == nullptr || !p->is_string() || p->get<std::string>().empty()) return "";
    std::string pw = fs::read_file(p->get<std::string>(), 4096).value_or("");
    while (!pw.empty() && (pw.back() == '\n' || pw.back() == '\r')) pw.pop_back();
    return pw;
  }

  /* The database step: never fatal, the configuration is already written. */
  void prepare_databases(const ojson& doc) {
    const bool my = on("databases.mysql.enabled") && asked_yes("x.mysql_prepare");
    const bool pg = on("databases.postgresql.enabled") && asked_yes("x.pg_prepare");
    if (!my && !pg) return;
    const dbprep::Runner run_tool = opt.run_tool ? opt.run_tool : dbprep::system_runner();
    bool restart = false;
    auto show = [&](const dbprep::Report& r) {
      for (const auto& l : r.lines) out << "  " << l << "\n";
      restart = restart || r.restart_needed;
    };
    if (my) {
      out << "\nPreparing MySQL for the agent...\n";
      dbprep::MysqlInput mi;
      mi.client = mysql_client().empty() ? "/usr/bin/mysql" : mysql_client();
      mi.socket = str("databases.mysql.socket");
      mi.user = str("databases.mysql.user");
      if (mi.user.empty()) mi.user = "eclipse";
      mi.password = db_password(doc, "x.mysql_password", "databases.mysql.password_file");
      mi.setup_sql = embedded::kMysqlSetup;
      show(dbprep::prepare_mysql(run_tool, mi));
    }
    if (pg) {
      out << "\nPreparing PostgreSQL for the agent...\n";
      dbprep::PgInput pi;
      pi.runuser = runuser().empty() ? "/usr/sbin/runuser" : runuser();
      const ojson dbs = value("databases.postgresql.databases");
      if (dbs.is_array()) {
        for (const auto& d : dbs) {
          if (d.is_string()) pi.databases.push_back(d.get<std::string>());
        }
      }
      pi.role = str("databases.postgresql.user");
      if (pi.role.empty()) pi.role = "eclipse";
      pi.password = db_password(doc, "x.pg_password", "databases.postgresql.password_file");
      pi.socket = !str("databases.postgresql.socket").empty();
      pi.setup_sql = embedded::kPostgresSetup;
      show(dbprep::prepare_postgres(run_tool, pi));
    }
    if (restart) {
      out << "\n  A database setting waits for a restart of the database. Restart it when it suits you;\n"
             "  the agent never restarts a database and reports what is still missing on the DB tab.\n";
    }
  }

  void start_agent() {
    const bool enrolled = fs::exists(state_dir + "/enrollment.json");
    if (!opt.start_service) {
      return;
    }
    if (!fs::exists("/run/systemd/system")) {
      out << "systemd is not running here; start the agent with: eclipse-agent run\n";
      return;
    }
    if (!enrolled) {
      out << "This host is not enrolled yet. Enroll it from the dashboard (Agents, Add agent);\n"
             "the agent starts after that.\n";
      return;
    }
    const std::string ctl = fs::exists("/usr/bin/systemctl") ? "/usr/bin/systemctl" : "/bin/systemctl";
    (void)proc::run({ctl, "enable", "eclipse-agent"}, 30000);
    const auto r = proc::run({ctl, "restart", "eclipse-agent"}, 60000);
    if (r.exit_code == 0) {
      out << "The agent was (re)started with the new settings.\n";
    } else {
      out << "! Restarting eclipse-agent failed; see: journalctl -u eclipse-agent -n 50\n";
    }
  }
};

/* ---- the questions ---- */

Cond mode_is(std::initializer_list<const char*> modes) {
  std::vector<std::string> m(modes.begin(), modes.end());
  return [m](const Wizard& w) {
    const std::string cur = w.str("mode");
    return std::find(m.begin(), m.end(), cur) != m.end();
  };
}
Cond is_on(const std::string& id) {
  return [id](const Wizard& w) { return w.on(id); };
}
Cond both(Cond a, Cond b) {
  return [a = std::move(a), b = std::move(b)](const Wizard& w) { return a(w) && b(w); };
}

std::string check_loopback_url(const ojson& v, const char* also) {
  const std::string s = v.get<std::string>();
  if (s.empty() || s.rfind("http://", 0) == 0 || (also != nullptr && s.rfind(also, 0) == 0)) return "";
  return std::string("the address must start with http://") + (also != nullptr ? std::string(" or ") + also : "");
}

std::vector<Q> build() {
  std::vector<Q> qs;
  auto add = [&qs](Q q) { qs.push_back(std::move(q)); };
  auto gate = [&qs](int sec, const std::string& what, Cond when = nullptr) {
    Q q;
    q.id = "x.adv." + std::to_string(sec);
    q.sec = sec;
    q.kind = Kind::Bool;
    q.prompt = "Change the advanced " + what + " settings?";
    q.help = "The advanced settings are tuning numbers and less common paths. Their current values\n"
             "are fine for most hosts. Answer y to go through them, or press Enter to keep them.";
    q.when = [sec, when](const Wizard& w) { return (!when || when(w)) && w.section_has_adv(sec); };
    qs.push_back(std::move(q));
  };
  auto bool_q = [&add](const char* id, int sec, const char* prompt, const char* help, Cond when = nullptr,
                       bool adv = false) {
    Q q;
    q.id = id;
    q.sec = sec;
    q.kind = Kind::Bool;
    q.prompt = prompt;
    q.help = help;
    q.when = std::move(when);
    q.adv = adv;
    add(std::move(q));
  };
  auto int_q = [&add](const char* id, int sec, const char* prompt, double lo, double hi, const char* help,
                      Cond when = nullptr, bool adv = true) {
    Q q;
    q.id = id;
    q.sec = sec;
    q.kind = Kind::Int;
    q.prompt = prompt;
    q.lo = lo;
    q.hi = hi;
    q.help = help;
    q.when = std::move(when);
    q.adv = adv;
    add(std::move(q));
  };
  auto num_q = [&add](const char* id, int sec, const char* prompt, double lo, double hi, const char* help,
                      Cond when = nullptr) {
    Q q;
    q.id = id;
    q.sec = sec;
    q.kind = Kind::Num;
    q.prompt = prompt;
    q.lo = lo;
    q.hi = hi;
    q.help = help;
    q.when = std::move(when);
    q.adv = true;
    add(std::move(q));
  };
  auto text_q = [&add](const char* id, int sec, Kind kind, const char* prompt, const char* help, Cond when = nullptr,
                       bool adv = false, bool may_empty = false) {
    Q q;
    q.id = id;
    q.sec = sec;
    q.kind = kind;
    q.prompt = prompt;
    q.help = help;
    q.when = std::move(when);
    q.adv = adv;
    q.may_empty = may_empty;
    add(std::move(q));
  };
  auto choice_q = [&add](const char* id, int sec, const char* prompt, std::vector<std::string> choices,
                         const char* help, Cond when = nullptr, bool adv = false) {
    Q q;
    q.id = id;
    q.sec = sec;
    q.kind = Kind::Choice;
    q.prompt = prompt;
    q.choices = std::move(choices);
    q.help = help;
    q.when = std::move(when);
    q.adv = adv;
    add(std::move(q));
  };
  auto secret_q = [&add](const char* id, int sec, const char* prompt, const char* help, Cond when,
                         std::function<std::string(const Wizard&)> note = nullptr) {
    Q q;
    q.id = id;
    q.sec = sec;
    q.kind = Kind::Secret;
    q.prompt = prompt;
    q.help = help;
    q.when = std::move(when);
    q.note = std::move(note);
    add(std::move(q));
  };

  /* 1 Basics */
  choice_q("log_level", 1, "How much should the agent write to its own log?", {"info", "warn", "error", "debug"},
           "info is normal. warn and error write less; debug writes a lot and is only for\n"
           "finding a problem. Read the log with: journalctl -u eclipse-agent");
  gate(1, "basic");
  text_q("server", 1, Kind::Text, "Server address as host:port",
         "Empty uses the address saved when this host was enrolled, which is right in almost\n"
         "every case. Set it only when the Eclipse server moved to another name or port.",
         nullptr, true, true);
  choice_q("transport", 1, "How should the agent reach the server?", {"tls", "wss", "auto"},
           "tls connects to port 8443 of the server (the normal case on a LAN). wss goes through\n"
           "the WebSocket of the dashboard (wss://HOST/agent), for a server behind a proxy such\n"
           "as Cloudflare. auto tries the one that last worked and switches after a failure,\n"
           "for a laptop that leaves the LAN. wss needs an enrollment with --ws-url, or one\n"
           "connection over 8443 first, so the agent knows the server's link key.",
           nullptr, true);
  const Cond ws_on = [](const Wizard& w) { return w.str("transport") != "tls"; };
  {
    Q q;
    q.id = "ws_url";
    q.sec = 1;
    q.kind = Kind::Text;
    q.may_empty = true;
    q.adv = true;
    q.prompt = "WebSocket address as wss://HOST/agent";
    q.help = "Empty uses the address saved at enrollment (enroll --ws-url). Type - to clear it.";
    q.when = ws_on;
    q.check = [](const ojson& v) {
      const auto& t = v.get_ref<const std::string&>();
      return t.empty() || ws::parse_url(t) ? std::string() : std::string("the address must start with wss://");
    };
    add(std::move(q));
  }
  text_q("ws_ca_file", 1, Kind::Path, "CA bundle for the WebSocket address (empty = the system store)",
         "Only for a private certificate on the WebSocket address; a public one (such as\n"
         "Cloudflare's) is checked against the system store. Type - to clear it.",
         ws_on, true, true);

  /* 2 Host health */
  bool_q("collectors.disk.enabled", 2, "Watch disk space and inodes?",
         "Reports how full every disk is, so the dashboard can warn before one fills up.");
  bool_q("collectors.smart.enabled", 2, "Read disk health (SMART)?",
         "Reads the SMART health data of the physical disks (needs smartmontools). Virtual\n"
         "machines usually have none; the agent then reports that there is nothing to read.");
  bool_q("collectors.updates.enabled", 2, "Count pending updates?",
         "Reports how many package updates and security updates are waiting, and whether a\n"
         "reboot is needed.");
  bool_q("collectors.packages.enabled", 2, "Send the list of installed packages?",
         "The server matches the installed packages against the Ubuntu security notices (CVEs)\n"
         "and shows which ones are vulnerable.");
  bool_q("collectors.kernel_modules.enabled", 2, "Watch kernel modules?",
         "Reports kernel modules that are loaded or removed, a common sign of a rootkit.");
  bool_q("collectors.memsec.enabled", 2, "Check the hardening of running programs?",
         "Checks the programs that run for memory protections (PIE, RELRO, stack canary, NX)\n"
         "and lists the weak ones.");
  bool_q("collectors.crashes.enabled", 2, "Report program crashes?",
         "Reports segfaults, aborts and core dumps. A program that crashes again and again can\n"
         "be under attack.");
  gate(2, "host health");
  int_q("collectors.disk.interval_sec", 2, "Seconds between disk checks", 5, 3600, "How often disk use is read.",
        is_on("collectors.disk.enabled"));
  text_q("collectors.disk.ignore_mounts", 2, Kind::List, "Mount points to skip (prefixes)",
         "Mounts that start with one of these are not reported, such as snap images and\n"
         "container layers.",
         is_on("collectors.disk.enabled"), true);
  int_q("collectors.smart.interval_sec", 2, "Seconds between SMART reads", 300, 86400,
        "Disk health changes slowly; once an hour is plenty.", is_on("collectors.smart.enabled"));
  int_q("collectors.updates.interval_sec", 2, "Seconds between update counts", 300, 86400,
        "How often pending updates are counted.", is_on("collectors.updates.enabled"));
  int_q("collectors.packages.interval_sec", 2, "Seconds between package list checks", 10, 86400,
        "How often the package database is checked for changes. Only changes are sent.",
        is_on("collectors.packages.enabled"));
  int_q("collectors.kernel_modules.interval_sec", 2, "Seconds between kernel module checks", 2, 600,
        "How often the loaded modules are compared.", is_on("collectors.kernel_modules.enabled"));
  bool_q("collectors.kernel_modules.audit", 2, "Also use the kernel audit log for module loads?",
         "Catches modules that are loaded and removed again between two checks.",
         is_on("collectors.kernel_modules.enabled"), true);
  int_q("collectors.memsec.interval_sec", 2, "Seconds between hardening checks", 30, 86400,
        "How often running programs are checked.", is_on("collectors.memsec.enabled"));
  int_q("collectors.memsec.max_binaries", 2, "Programs kept in the hardening list", 10, 5000,
        "The most programs listed in one report.", is_on("collectors.memsec.enabled"));
  choice_q("collectors.crashes.source", 2, "Where should crashes be read from?", {"auto", "journal", "kmsg"},
           "auto uses the systemd journal when there is one, else the kernel log (kmsg).",
           is_on("collectors.crashes.enabled"), true);

  /* 3 Web server */
  {
    Q q;
    q.id = "mode";
    q.sec = 3;
    q.kind = Kind::Choice;
    q.prompt = "Which web stack runs on this host?";
    q.choices = {"none", "php-apache", "php-nginx", "java-tomcat"};
    q.help = "With a web stack set, the agent follows the access and error logs, reads the local\n"
             "status pages, counts PHP sessions and watches the webroot for new or changed\n"
             ".php/.jsp/.war files (web shells). Pick none on a host without a website.";
    q.note = [](const Wizard& w) { return w.web_found(); };
    add(std::move(q));
  }
  const Cond web = [](const Wizard& w) { return w.str("mode") != "none"; };
  const Cond php = mode_is({"php-apache", "php-nginx"});
  const Cond tomcat = mode_is({"java-tomcat"});
  text_q("web.webroot", 3, Kind::Path, "Webroot to watch",
         "New and changed .php/.jsp/.war files under this folder are reported. For java-tomcat\n"
         "the default /var/www means catalina_base/webapps.",
         web);
  text_q("web.php_session_path", 3, Kind::Path, "PHP session folder",
         "Watched when no PHP is found, or when changed from the default. The folders of the PHP\n"
         "versions found (session.save_path of each php-fpm pool and the Apache module) are\n"
         "watched as well. The PHP Sessions window shows a short hash of each session id, its\n"
         "size and times and the names of its variables, never the id or the values.",
         php);
  {
    Q q;
    q.id = "web.php_versions";
    q.sec = 3;
    q.kind = Kind::List;
    q.prompt = "PHP versions whose sessions are listed (- = every version found)";
    q.help = "This host has more than one PHP. Name the versions to watch, such as 8.3 or 7.4,\n"
             "or system on RHEL. The others are still shown on the agent page, without sessions.";
    q.when = both(php, [](const Wizard& w) { return w.php_installs().size() >= 2; });
    q.note = [](const Wizard& w) { return w.php_found(); };
    q.check = [](const ojson& v) {
      for (const auto& x : v) {
        const std::string s = x.get<std::string>();
        bool good = !s.empty() && s.size() <= 8;
        for (char ch : s) good = good && ((ch >= '0' && ch <= '9') || ch == '.' || (ch >= 'a' && ch <= 'z'));
        if (!good) return "\"" + s + "\" is not a version such as 8.3 or system";
      }
      return std::string();
    };
    add(std::move(q));
  }
  text_q("web.access_log", 3, Kind::Path, "Access log (empty = the default of the web stack)",
         "Empty means /var/log/apache2/access.log, /var/log/nginx/access.log or the newest\n"
         "localhost_access_log in catalina_base/logs. The combined and common formats work.",
         web, false, true);
  text_q("web.error_log", 3, Kind::Path, "Error log (empty = the default of the web stack)",
         "Empty means /var/log/apache2/error.log, /var/log/nginx/error.log or catalina.out.", web, false, true);
  {
    Q q;
    q.id = "web.apache_status_url";
    q.sec = 3;
    q.kind = Kind::Text;
    q.may_empty = true;
    q.prompt = "Apache status page (empty = http://127.0.0.1/server-status?auto)";
    q.help = "mod_status, which Ubuntu enables for local requests. Loopback addresses only.";
    q.when = mode_is({"php-apache"});
    q.check = [](const ojson& v) { return check_loopback_url(v, nullptr); };
    add(std::move(q));
  }
  {
    Q q;
    q.id = "web.fpm_status_url";
    q.sec = 3;
    q.kind = Kind::Text;
    q.may_empty = true;
    q.prompt = "php-fpm status (empty = ask the sockets in /run/php)";
    q.help = "Needs \"pm.status_path = /status\" in the pool file (/etc/php/<ver>/fpm/pool.d/www.conf).\n"
             "Other forms: http://127.0.0.1/status, fcgi:/run/php/php8.3-fpm.sock or\n"
             "fcgi:127.0.0.1:9000.";
    q.when = php;
    q.check = [](const ojson& v) { return check_loopback_url(v, "fcgi:"); };
    add(std::move(q));
  }
  text_q("web.catalina_base", 3, Kind::Path, "Tomcat folder (CATALINA_BASE)",
         "The folder with conf/, logs/ and webapps/, such as /opt/tomcat or /var/lib/tomcat10.", tomcat);
  {
    Q q;
    q.id = "web.manager_url";
    q.sec = 3;
    q.kind = Kind::Text;
    q.prompt = "Tomcat manager text API";
    q.help = "Lists the applications and their sessions. Loopback address only.";
    q.when = tomcat;
    q.check = [](const ojson& v) {
      return v.get<std::string>().empty() ? std::string("the address cannot be empty") : check_loopback_url(v, nullptr);
    };
    add(std::move(q));
  }
  {
    Q q;
    q.id = "web.manager_user";
    q.sec = 3;
    q.kind = Kind::Text;
    q.may_empty = true;
    q.prompt = "Tomcat manager user (empty = do not read the manager)";
    q.help = "A user in tomcat-users.xml with the roles manager-script and manager-status.";
    q.when = tomcat;
    q.check = [](const ojson& v) {
      return v.get<std::string>().find(':') != std::string::npos ? std::string("the user name cannot contain ':'")
                                                                  : std::string();
    };
    add(std::move(q));
  }
  secret_q("x.tomcat_password", 3, "Tomcat manager password",
           "Written to the manager password file with mode 0600. It is never saved in the\n"
           "paused setup answers.",
           both(tomcat, [](const Wizard& w) { return !w.str("web.manager_user").empty(); }));
  gate(3, "web", web);
  text_q("web.manager_password_file", 3, Kind::Path, "File that holds the Tomcat manager password",
         "Mode 0600, owner root.", tomcat, true);
  int_q("web.session_lifetime_sec", 3, "PHP session lifetime in seconds (0 = from php.ini)", 0, 30 * 86400,
        "0 reads session.gc_maxlifetime from php.ini, else 1440.", php);
  text_q("web.fpm_status_path", 3, Kind::Text, "pm.status_path of the php-fpm pool",
         "Must match pm.status_path in the pool file.", php, true);
  int_q("web.status_interval_sec", 3, "Seconds between status page reads", 10, 3600, "", web);
  int_q("web.scan_interval_sec", 3, "Seconds between webroot scans", 10, 86400, "", web);
  int_q("web.max_files", 3, "Most files in the webroot to track", 1000, 2000000,
        "A larger webroot is only partly watched; the agent says so.", web);
  num_q("web.min_rps", 3, "Request spike floor (requests per second)", 0, 1e9,
        "Traffic below this is never called a spike, however unusual.", web);
  num_q("web.z", 3, "Spike sensitivity (standard deviations)", 2, 50,
        "How far above normal traffic must go. Higher means fewer alerts.", web);
  int_q("web.consecutive", 3, "10 second samples in a row before a spike alert", 1, 100, "", web);
  int_q("web.warmup", 3, "Samples to learn normal traffic first", 5, 100000, "", web);
  int_q("web.min_5xx", 3, "Server errors (5xx) per minute before an alert", 1, 1000000, "", web);
  num_q("web.ratio_5xx", 3, "Share of answers that are 5xx before an alert (0-1)", 0, 1, "", web);
  int_q("web.scan_4xx", 3, "Not-found answers (4xx) to one client per minute = a scan", 1, 1000000, "", web);
  int_q("web.auth_fail", 3, "Failed logins (401/403) from one client per minute", 1, 1000000, "", web);

  /* 4 MySQL */
  const Cond my = is_on("databases.mysql.enabled");
  {
    Q q;
    q.id = "databases.mysql.enabled";
    q.sec = 4;
    q.kind = Kind::Bool;
    q.prompt = "Watch a MySQL server on this host?";
    q.help = "Reports every change to the data (INSERT, UPDATE, DELETE) with the user and client\n"
             "that made it, from the binary log. MySQL 8.0 or 8.4 on this host.";
    q.note = [](const Wizard& w) {
      const std::string s = w.mysql_socket();
      return s.empty() ? std::string() : "Found: a MySQL socket at " + s + ".";
    };
    add(std::move(q));
  }
  {
    Q q;
    q.id = "databases.mysql.socket";
    q.sec = 4;
    q.kind = Kind::Path;
    q.may_empty = true;
    q.prompt = "MySQL socket (empty = connect over TCP)";
    q.help = "Usually /run/mysqld/mysqld.sock.";
    q.when = my;
    q.note = [](const Wizard&) {
      return std::string("After the password, the setup can prepare MySQL for you (or see docs/INSTALL.md,\n"
                         "  section 3.2).");
    };
    q.check = [](const ojson& v) {
      return v.get<std::string>().size() > 100 ? std::string("at most 100 characters") : std::string();
    };
    add(std::move(q));
  }
  const Cond my_tcp = both(my, [](const Wizard& w) { return w.str("databases.mysql.socket").empty(); });
  auto loopback = [](const ojson& v) {
    const std::string s = v.get<std::string>();
    return s == "127.0.0.1" || s == "::1" || s == "localhost" ? std::string()
                                                              : std::string("use 127.0.0.1, ::1 or localhost");
  };
  auto plain = [](const ojson& v) {
    return plain_name(v.get<std::string>()) ? std::string()
                                            : std::string("letters, digits, _ - . and $ only, at most 63");
  };
  {
    Q q;
    q.id = "databases.mysql.host";
    q.sec = 4;
    q.kind = Kind::Text;
    q.prompt = "MySQL address (this host only)";
    q.help = "The agent only talks to a database on this host.";
    q.when = my_tcp;
    q.check = loopback;
    add(std::move(q));
  }
  int_q("databases.mysql.port", 4, "MySQL port (0 = 3306)", 0, 65535, "", my_tcp, false);
  {
    Q q;
    q.id = "databases.mysql.user";
    q.sec = 4;
    q.kind = Kind::Text;
    q.prompt = "MySQL user of the agent";
    q.help = "The setup file creates the rights for the user eclipse.";
    q.when = my;
    q.check = plain;
    add(std::move(q));
  }
  secret_q("x.mysql_password", 4, "Password of that MySQL user",
           "Written to the password file with mode 0600 (owner root). Never saved in the paused\n"
           "setup answers.",
           my);
  {
    Q q;
    q.id = "x.mysql_prepare";
    q.sec = 4;
    q.kind = Kind::Bool;
    q.prompt = "Prepare MySQL for the agent now?";
    q.help = "Runs as the MySQL root user over the socket, once the configuration is written: creates\n"
             "the account (or sets its password), grants replication and performance_schema reads and\n"
             "sets the binlog row settings with SET PERSIST. A setting that needs a MySQL restart is\n"
             "reported; the agent never restarts MySQL. Answer n to do it by hand (docs/INSTALL.md).";
    q.when = my;
    q.note = [](const Wizard& w) {
      return w.mysql_client().empty() ? std::string("The mysql client was not found, so this would fail.")
                                      : std::string();
    };
    add(std::move(q));
  }
  text_q("databases.mysql.tables", 4, Kind::List, "Tables to watch as db.table (* allowed, - = every table)",
         "Such as shop.*, shop.orders. Empty watches every table.", my);
  text_q("databases.mysql.ignore_tables", 4, Kind::List, "Tables to skip as db.table (* allowed)",
         "Changes to these are not reported, such as cache or session tables.", my);
  text_q("databases.mysql.redact_columns", 4, Kind::List, "Columns whose values are hidden (* allowed)",
         "Column names only, such as *password*, card_number. Their values are replaced\n"
         "before anything leaves the host.",
         my);
  gate(4, "MySQL", my);
  text_q("databases.mysql.password_file", 4, Kind::Path, "File that holds the MySQL password",
         "Mode 0600, owner root.", my, true, true);
  int_q("databases.mysql.server_id", 4, "Replica server_id of the agent (0 = pick one)", 0, 0x7fffffff,
        "Set it when the server has real replicas, to an id none of them uses.", my);
  int_q("databases.mysql.thread_poll_ms", 4, "Milliseconds between reads of who is connected", 200, 60000,
        "Ties each change to the user and client address.", my);

  /* 5 PostgreSQL */
  const Cond pg = is_on("databases.postgresql.enabled");
  {
    Q q;
    q.id = "databases.postgresql.enabled";
    q.sec = 5;
    q.kind = Kind::Bool;
    q.prompt = "Watch a PostgreSQL server on this host?";
    q.help = "Reports every change to the data through logical replication. PostgreSQL 14 or\n"
             "newer, with wal_level = logical.";
    q.note = [](const Wizard& w) {
      const std::string s = w.pg_socket();
      return s.empty() ? std::string() : "Found: a PostgreSQL socket at " + s + ".";
    };
    add(std::move(q));
  }
  {
    Q q;
    q.id = "databases.postgresql.databases";
    q.sec = 5;
    q.kind = Kind::List;
    q.prompt = "Databases to watch (at least one, at most 16)";
    q.help = "Each one needs the setup file run in it. The setup can do that for you after the\n"
             "password question, or by hand:\n"
             "  sudo -u postgres psql -d NAME -f /usr/share/eclipse-agent/postgres-setup.sql\n"
             "docs/INSTALL.md section 3.2 has every step.";
    q.when = pg;
    q.check = [](const ojson& v) {
      if (v.empty()) return std::string("name at least one database");
      if (v.size() > 16) return std::string("at most 16 databases");
      for (const auto& x : v) {
        if (!plain_name(x.get<std::string>())) return "\"" + x.get<std::string>() + "\" is not a plain name";
      }
      return std::string();
    };
    add(std::move(q));
  }
  {
    Q q;
    q.id = "databases.postgresql.socket";
    q.sec = 5;
    q.kind = Kind::Path;
    q.may_empty = true;
    q.prompt = "PostgreSQL socket (empty = connect over TCP)";
    q.help = "Usually /run/postgresql/.s.PGSQL.5432.";
    q.when = pg;
    q.check = [](const ojson& v) {
      return v.get<std::string>().size() > 100 ? std::string("at most 100 characters") : std::string();
    };
    add(std::move(q));
  }
  const Cond pg_tcp = both(pg, [](const Wizard& w) { return w.str("databases.postgresql.socket").empty(); });
  {
    Q q;
    q.id = "databases.postgresql.host";
    q.sec = 5;
    q.kind = Kind::Text;
    q.prompt = "PostgreSQL address (this host only)";
    q.help = "The agent only talks to a database on this host.";
    q.when = pg_tcp;
    q.check = loopback;
    add(std::move(q));
  }
  int_q("databases.postgresql.port", 5, "PostgreSQL port (0 = 5432)", 0, 65535, "", pg_tcp, false);
  {
    Q q;
    q.id = "databases.postgresql.user";
    q.sec = 5;
    q.kind = Kind::Text;
    q.prompt = "PostgreSQL role of the agent";
    q.help = "The setup file creates the role eclipse.";
    q.when = pg;
    q.check = plain;
    add(std::move(q));
  }
  secret_q("x.pg_password", 5, "Password of that role",
           "Written to the password file with mode 0600 (owner root). Not needed when pg_hba.conf\n"
           "trusts the role on the socket. Never saved in the paused setup answers.",
           pg);
  {
    Q q;
    q.id = "x.pg_prepare";
    q.sec = 5;
    q.kind = Kind::Bool;
    q.prompt = "Prepare PostgreSQL for the agent now?";
    q.help = "Runs as the postgres user, once the configuration is written: the setup file in every\n"
             "database above (role eclipse, publication, identity trigger), the role's password (sent\n"
             "as a SCRAM verifier), wal_level = logical and max_slot_wal_keep_size, and a check of\n"
             "pg_hba.conf. wal_level needs a PostgreSQL restart, which is reported; the agent never\n"
             "restarts PostgreSQL. Answer n to do it by hand (docs/INSTALL.md).";
    q.when = both(pg, [](const Wizard& w) {
      const std::string r = w.str("databases.postgresql.user");
      return r.empty() || r == "eclipse";
    });
    q.note = [](const Wizard& w) {
      return w.runuser().empty() || !w.host_has("/usr/bin/psql")
                 ? std::string("runuser or psql was not found, so this would fail.")
                 : std::string();
    };
    add(std::move(q));
  }
  text_q("databases.postgresql.tables", 5, Kind::List, "Tables to watch as db.table (* allowed, - = every table)",
         "Such as shop.public.*. Empty watches every table in the publication.", pg);
  text_q("databases.postgresql.ignore_tables", 5, Kind::List, "Tables to skip (* allowed)", "", pg);
  text_q("databases.postgresql.redact_columns", 5, Kind::List, "Columns whose values are hidden (* allowed)",
         "Column names only, such as *password*.", pg);
  gate(5, "PostgreSQL", pg);
  text_q("databases.postgresql.password_file", 5, Kind::Path, "File that holds the PostgreSQL password",
         "Mode 0600, owner root. Empty means no password.", pg, true, true);
  {
    Q q;
    q.id = "databases.postgresql.publication";
    q.sec = 5;
    q.kind = Kind::Text;
    q.prompt = "Publication name";
    q.help = "The publication the setup file creates.";
    q.when = pg;
    q.adv = true;
    q.check = plain;
    add(std::move(q));
  }
  {
    Q q;
    q.id = "databases.postgresql.slot_prefix";
    q.sec = 5;
    q.kind = Kind::Text;
    q.prompt = "Replication slot prefix";
    q.help = "a-z, 0-9 and _ only, at most 20.";
    q.when = pg;
    q.adv = true;
    q.check = [](const ojson& v) {
      const std::string s = v.get<std::string>();
      const bool ok = s.size() <= 20 && std::all_of(s.begin(), s.end(), [](char ch) {
                        return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_';
                      });
      return ok ? std::string() : std::string("a-z, 0-9 and _ only, at most 20");
    };
    add(std::move(q));
  }

  /* 6 Database events: only tuning, shared by both engines */
  const Cond any_db = [](const Wizard& w) {
    return w.on("databases.mysql.enabled") || w.on("databases.postgresql.enabled");
  };
  gate(6, "database event", any_db);
  int_q("databases.max_rows", 6, "Rows with their changes in one event", 1, 100, "", any_db);
  int_q("databases.max_value_bytes", 6, "Longest value sent, in bytes (longer is cut)", 16, 4096, "", any_db);
  int_q("databases.bulk_rows", 6, "Rows in one statement that make it a bulk change", 2, 100000000,
        "A statement that touches this many rows raises a bulk change alert.", any_db);
  int_q("databases.burst_per_minute", 6, "Changes sent one by one per table and operation in a minute", 0, 1000000,
        "Past it the rest of the minute is counted into one burst event. Bulk, schema and\n"
        "privilege changes and a new account always go one by one. 0 sends every change\n"
        "below load level 3.",
        any_db);

  /* 7 Activity watch */
  bool_q("collectors.ssh.enabled", 7, "Watch SSH logins?",
         "Reports successful and failed SSH logins, so brute force attempts show up.");
  bool_q("collectors.network.enabled", 7, "Watch network traffic levels?",
         "Learns the normal traffic of each network card and reports floods and SYN storms.");
  bool_q("collectors.scripts.enabled", 7, "Allow custom check scripts?",
         "Runs the scripts placed in the scripts folder by root and the ones the server sends\n"
         "(docs/SCRIPTS.md). They run as the unprivileged user eclipse-script.");
  bool_q("collectors.edr.enabled", 7, "Turn on the endpoint detection (EDR)?",
         "Learns which programs normally run and talk to the network, then reports what is new\n"
         "(docs/EDR.md). Learning is switched on from the dashboard.");
  bool_q("collectors.dns.enabled", 7, "Log the DNS queries of each program?",
         "Reports which program looked up which name (not the answers), once per name every\n"
         "10 minutes. Needs the same kernel as EDR. The dashboard can switch it later.");
  gate(7, "activity");
  choice_q("collectors.ssh.source", 7, "Where should SSH logins be read from?", {"auto", "journal", "auth.log"},
           "auto uses the systemd journal when there is one, else the auth log file.",
           is_on("collectors.ssh.enabled"), true);
  text_q("collectors.ssh.auth_log", 7, Kind::Path, "Auth log file", "Used when the source is auth.log (or auto without a journal).",
         is_on("collectors.ssh.enabled"), true);
  const Cond net = is_on("collectors.network.enabled");
  int_q("collectors.network.interval_sec", 7, "Seconds between traffic samples", 1, 300, "", net);
  text_q("collectors.network.ignore_interfaces", 7, Kind::List, "Network cards to skip (* allowed)",
         "Such as lo, veth* (container links).", net, true);
  num_q("collectors.network.z", 7, "Traffic spike sensitivity (standard deviations)", 2, 50,
        "Higher means fewer alerts.", net);
  int_q("collectors.network.consecutive", 7, "Samples in a row before a traffic alert", 1, 100, "", net);
  int_q("collectors.network.warmup", 7, "Samples to learn normal traffic first", 5, 100000, "", net);
  num_q("collectors.network.min_bps", 7, "Bytes per second below which nothing is a spike", 0, 1e15, "", net);
  num_q("collectors.network.min_pps", 7, "Packets per second below which nothing is a spike", 0, 1e15, "", net);
  num_q("collectors.network.min_syn_recv", 7, "Half-open connections below which nothing is a SYN flood", 0, 1e15,
        "", net);
  num_q("collectors.network.max_bps", 7, "Bytes per second that always alert (0 = off)", 0, 1e15, "", net);
  num_q("collectors.network.max_pps", 7, "Packets per second that always alert (0 = off)", 0, 1e15, "", net);
  num_q("collectors.network.max_syn_recv", 7, "Half-open connections that always alert (0 = off)", 0, 1e15, "",
        net);
  {
    Q q;
    q.id = "collectors.scripts.dir";
    q.sec = 7;
    q.kind = Kind::Path;
    q.prompt = "Scripts folder";
    q.help = "Owned by root, mode 0700.";
    q.when = is_on("collectors.scripts.enabled");
    q.adv = true;
    q.check = [](const ojson& v) {
      const std::string d = v.get<std::string>();
      const bool ok = d.size() >= 2 && d.back() != '/' && d.size() <= 255 && d.find("/.") == std::string::npos &&
                      d.find("//") == std::string::npos;
      return ok ? std::string() : std::string("a full path without . or .. parts and no / at the end");
    };
    add(std::move(q));
  }
  int_q("collectors.scripts.max_parallel", 7, "Scripts that may run at the same time", 1, 16, "",
        is_on("collectors.scripts.enabled"));
  int_q("collectors.edr.alerts_per_minute", 7, "EDR events per minute (the rest are counted)", 1, 1000, "",
        is_on("collectors.edr.enabled"));

  /* 8 Emergency SSH */
  const Cond essh = is_on("emergency_ssh.enabled");
  bool_q("emergency_ssh.enabled", 8, "Allow emergency SSH through the agent?",
         "Lets an admin open a root shell on this host through the Eclipse server when normal\n"
         "SSH is broken, with the master password of this host. The agent still opens no port.");
  {
    Q q;
    q.id = "x.set_master";
    q.sec = 8;
    q.kind = Kind::Bool;
    q.prompt = "Set the emergency SSH master password now?";
    q.help = "Emergency SSH logins need this password. You can also set it later with:\n"
             "  sudo eclipse-agent master set";
    q.when = essh;
    q.note = [](const Wizard& w) {
      return fs::exists(w.state_dir + "/master.hash")
                 ? std::string("A master password is already set; answer y only to replace it.")
                 : std::string("No master password is set yet.");
    };
    add(std::move(q));
  }
  secret_q("x.master", 8, "New master password (at least 12 characters)",
           "Only its Argon2id hash is stored on this host. Keep the password somewhere safe:\n"
           "nobody can read it back. It is never saved in the paused setup answers.",
           both(essh, is_on("x.set_master")));
  bool_q("emergency_ssh.initial_from_server", 8, "Let the server set the first master password?",
         "Only used while no master password is set. With yes, whoever controls the Eclipse\n"
         "server can give itself root on this host. Leave it at no unless you understand that.",
         essh);
  gate(8, "emergency SSH", essh);
  text_q("emergency_ssh.shell", 8, Kind::Path, "Shell for emergency sessions", "", essh, true);
  choice_q("emergency_ssh.systemd_run", 8, "Start the shell through systemd-run?", {"auto", "yes", "no"},
           "systemd-run keeps the shell out of the agent's own sandbox. auto uses it when systemd\n"
           "runs the host.",
           essh, true);
  int_q("emergency_ssh.max_sessions", 8, "Emergency sessions at the same time", 1, 32, "", essh);
  int_q("emergency_ssh.max_failures", 8, "Wrong passwords before a lockout", 1, 100, "", essh);
  int_q("emergency_ssh.failure_window_sec", 8, "Seconds in which those failures count", 10, 86400, "", essh);
  int_q("emergency_ssh.lockout_sec", 8, "Seconds every login is refused after a lockout", 10, 86400, "", essh);

  /* 9 Review and apply */
  {
    Q q;
    q.id = "x.apply";
    q.sec = 9;
    q.kind = Kind::Apply;
    q.prompt = "Write this configuration and start the agent?";
    q.help = "y writes agent.conf (the old one is kept as agent.conf.bak), stores the passwords\n"
             "and starts the agent. n opens the review, where you can change any part.";
    add(std::move(q));
  }
  return qs;
}

}

int run(std::istream& in, std::ostream& out, const Options& opt) {
  Wizard w(in, out, opt);
  std::string raw_text;
  if (auto t = fs::read_file(opt.config_path, 1u << 20)) {
    raw_text = *t;
  } else {
    raw_text = embedded::kDefaultConfig;
  }
  Config cfg;
  ojson raw;
  try {
    cfg = parse_config(raw_text);
    raw = ojson::parse(raw_text, nullptr, true, true);
  } catch (const std::exception& e) {
    out << "The current " << opt.config_path << " cannot be read: " << e.what()
        << "\nFix it or move it away, then run setup again.\n";
    return 1;
  }
  raw.merge_patch(to_json(cfg));
  w.base = std::move(raw);
  w.fresh = !w.base.contains("setup");
  w.state_dir = cfg.state_dir;
  w.draft_path = opt.draft_path.empty() ? cfg.state_dir + "/setup-draft.json" : opt.draft_path;
  w.qs = build();
  if (!opt.start_service) w.qs.back().prompt = "Write this configuration?";

  out << "Eclipse agent setup\n"
         "This goes through every part of the agent. Each part asks its main questions first;\n"
         "the advanced numbers only come if you ask for them.\n"
         "Enter keeps the value in [ ]. At any question type b to go back, p to pause and exit,\n"
         "r to review your answers or ? for help. Answers are saved after each question in\n"
      << w.draft_path << " (passwords excepted), so you can stop at any time and continue\n"
                         "later with: sudo eclipse-agent setup\n";

  std::size_t pos = 0;
  if (auto resumed = w.load_draft()) {
    pos = *resumed;
  } else {
    w.started = now_iso();
    pos = w.next_active(0);
  }
  return w.loop(pos);
}

}
