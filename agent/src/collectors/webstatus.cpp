/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Status page parsers and the WebStatusCollector: Apache mod_status,
 * php-fpm status, the Tomcat manager, PHP session counts and the webroot
 * scan for new or changed executable files.
 */

#include <dirent.h>
#include <sys/stat.h>

#include <openssl/evp.h>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

#include "collectors/db.hpp"
#include "collectors/web.hpp"
#include "core/fsutil.hpp"
#include "core/http.hpp"
#include "core/log.hpp"
#include "core/privops.hpp"

namespace eclipse::collectors {

using nlohmann::json;

namespace {

constexpr int kHttpTimeoutMs = 3000;
constexpr std::size_t kMaxSessions = 500000;
constexpr std::size_t kMaxListedSessions = 200;     /* rows in the PHP Sessions window */
constexpr std::size_t kMaxSessionRead = 64u << 10;  /* bytes read for the variable names */
constexpr std::size_t kContentScan = std::size_t{256} * 1024;
constexpr std::uint64_t kMaxHashBytes = 64ull << 20;
constexpr std::size_t kMaxFileEvents = 100;
constexpr std::size_t kRecentChanges = 20;
constexpr std::size_t kMaxAppMetrics = 20;
constexpr int kMaxDepth = 32;

bool starts_with(std::string_view s, std::string_view p) { return s.substr(0, p.size()) == p; }

bool ends_with(std::string_view s, std::string_view suffix) {
  return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

std::string lower(std::string_view s) {
  std::string out(s);
  for (auto& c : out) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

double round2(double v) { return std::round(v * 100.0) / 100.0; }

std::uint64_t fnv1a(std::string_view s) {
  std::uint64_t h = 1469598103934665603ull;
  for (unsigned char c : s) {
    h ^= c;
    h *= 1099511628211ull;
  }
  return h;
}

bool to_double(std::string_view s, double& out) {
  std::string t = fs::trim(s);
  if (t.empty()) return false;
  char* end = nullptr;
  out = std::strtod(t.c_str(), &end);
  return end && *end == '\0' && std::isfinite(out);
}

/* Value of name='...' or name="..." inside one XML tag. */
bool xml_attr(std::string_view tag, std::string_view name, double& out) {
  std::size_t pos = 0;
  while ((pos = tag.find(name, pos)) != std::string_view::npos) {
    const bool word_start = pos == 0 || tag[pos - 1] == ' ' || tag[pos - 1] == '\t' || tag[pos - 1] == '\n';
    std::size_t eq = pos + name.size();
    if (word_start && eq + 1 < tag.size() && tag[eq] == '=' && (tag[eq + 1] == '\'' || tag[eq + 1] == '"')) {
      const char q = tag[eq + 1];
      auto close = tag.find(q, eq + 2);
      if (close == std::string_view::npos) return false;
      return to_double(tag.substr(eq + 2, close - eq - 2), out);
    }
    pos = eq;
  }
  return false;
}

/* All "<name ...>" tags of xml, without the angle brackets. */
std::vector<std::string_view> xml_tags(std::string_view xml, std::string_view name) {
  std::vector<std::string_view> out;
  std::string open = "<" + std::string(name);
  std::size_t pos = 0;
  while ((pos = xml.find(open, pos)) != std::string_view::npos) {
    const auto after = pos + open.size();
    if (after < xml.size() && (xml[after] == ' ' || xml[after] == '/' || xml[after] == '>' || xml[after] == '\t')) {
      auto close = xml.find('>', after);
      if (close == std::string_view::npos) break;
      out.push_back(xml.substr(pos + 1, close - pos - 1));
      pos = close;
    } else {
      pos = after;
    }
  }
  return out;
}

std::string sha256_file(const std::string& path, std::uint64_t size) {
  if (size > kMaxHashBytes) return {};
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) return {};
  std::uint64_t off = 0;
  for (;;) {
    auto slice = read_slice(path, off, 1u << 20);
    if (!slice.ok) return {};
    if (slice.data.empty()) break;
    EVP_DigestUpdate(ctx.get(), slice.data.data(), slice.data.size());
    off += slice.data.size();
    if (off > kMaxHashBytes) return {};
  }
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  if (EVP_DigestFinal_ex(ctx.get(), md, &len) != 1) return {};
  static const char* kHex = "0123456789abcdef";
  std::string out;
  for (unsigned int i = 0; i < len; ++i) {
    out.push_back(kHex[md[i] >> 4]);
    out.push_back(kHex[md[i] & 15]);
  }
  return out;
}

std::string mode_octal(mode_t m) {
  char buf[8];
  (void)std::snprintf(buf, sizeof buf, "%04o", static_cast<unsigned>(m & 07777));
  return buf;
}

std::vector<std::string> list_dir(const std::string& dir) {
  std::vector<std::string> out;
  DIR* d = ::opendir(dir.c_str());
  if (!d) return out;
  while (auto* ent = ::readdir(d)) {
    std::string n = ent->d_name;
    if (n != "." && n != "..") out.push_back(std::move(n));
  }
  ::closedir(d);
  std::sort(out.begin(), out.end());
  return out;
}

}

/* ---------------------------------------------------------------- parsers */

bool parse_apache_status(std::string_view text, ApacheStatus& out) {
  out = ApacheStatus{};
  for (auto line : lines(text)) {
    auto colon = line.find(':');
    if (colon == std::string_view::npos) continue;
    auto key = line.substr(0, colon);
    auto value = fs::trim(line.substr(colon + 1));
    double v = 0;
    if (key == "BusyWorkers" && to_double(value, v)) {
      out.busy = v;
      out.has_workers = true;
    } else if (key == "IdleWorkers" && to_double(value, v)) {
      out.idle = v;
    } else if (key == "ReqPerSec" && to_double(value, v)) {
      out.req_per_sec = v;
    } else if (key == "Scoreboard") {
      out.slots = static_cast<double>(value.size());
    }
  }
  if (out.slots < out.busy + out.idle) out.slots = out.busy + out.idle;
  return out.has_workers;
}

bool parse_fpm_status(std::string_view json_text, FpmStatus& out) {
  out = FpmStatus{};
  auto j = json::parse(json_text, nullptr, false);
  if (j.is_discarded() || !j.is_object() || !j.contains("active processes")) return false;
  auto num = [&](const char* k) -> double {
    auto it = j.find(k);
    return it != j.end() && it->is_number() ? it->get<double>() : 0.0;
  };
  auto u64 = [&](const char* k) -> std::uint64_t {
    auto it = j.find(k);
    return it != j.end() && it->is_number_unsigned() ? it->get<std::uint64_t>()
           : it != j.end() && it->is_number_integer() && it->get<std::int64_t>() > 0
               ? static_cast<std::uint64_t>(it->get<std::int64_t>())
               : 0;
  };
  if (auto it = j.find("pool"); it != j.end() && it->is_string()) out.pool = printable(it->get<std::string>(), 64);
  /* A Unix time; values outside 0..2^62 (or NaN) are dropped rather than
     cast, which would be undefined. */
  const double start = num("start time");
  out.start_time = start >= 0.0 && start < 4.6e18 ? static_cast<std::int64_t>(start) : 0;
  out.active = num("active processes");
  out.idle = num("idle processes");
  out.total = num("total processes");
  out.listen_queue = num("listen queue");
  out.accepted = u64("accepted conn");
  out.max_children_reached = u64("max children reached");
  out.slow_requests = u64("slow requests");
  return true;
}

bool parse_tomcat_list(std::string_view text, std::vector<TomcatApp>& out) {
  out.clear();
  auto ls = lines(text);
  if (ls.empty() || !starts_with(ls[0], "OK")) return false;
  for (std::size_t i = 1; i < ls.size(); ++i) {
    auto line = ls[i];
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.remove_suffix(1);
    auto c1 = line.find(':');
    if (c1 == std::string_view::npos || line.empty() || line.front() != '/') continue;
    auto c2 = line.find(':', c1 + 1);
    if (c2 == std::string_view::npos) continue;
    auto c3 = line.find(':', c2 + 1);
    TomcatApp app;
    app.path = printable(line.substr(0, c1), 200);
    app.state = printable(line.substr(c1 + 1, c2 - c1 - 1), 32);
    auto sessions = line.substr(c2 + 1, c3 == std::string_view::npos ? std::string_view::npos : c3 - c2 - 1);
    if (!parse_u64(sessions, app.sessions)) continue;
    if (c3 != std::string_view::npos) app.name = printable(line.substr(c3 + 1), 200);
    out.push_back(std::move(app));
  }
  return true;
}

bool parse_tomcat_status(std::string_view xml, TomcatStatus& out) {
  out = TomcatStatus{};
  for (auto tag : xml_tags(xml, "memory")) {
    double f = 0, t = 0, m = 0;
    if (xml_attr(tag, "free", f) && xml_attr(tag, "total", t) && xml_attr(tag, "max", m)) {
      out.heap_free = f;
      out.heap_total = t;
      out.heap_max = m;
      out.has_memory = true;
      break;
    }
  }
  for (auto tag : xml_tags(xml, "connector")) {
    auto n = tag.find("name=");
    if (n == std::string_view::npos || n + 6 >= tag.size()) continue;
    const char q = tag[n + 5];
    auto close = tag.find(q, n + 6);
    if (close == std::string_view::npos) continue;
    auto name = tag.substr(n + 6, close - n - 6);
    if (!name.empty() && name.front() == '"') name.remove_prefix(1);
    if (!name.empty() && name.back() == '"') name.remove_suffix(1);
    out.connectors.push_back(printable(name, 64));
  }
  for (auto tag : xml_tags(xml, "threadInfo")) {
    double mx = 0, cur = 0, busy = 0;
    if (!xml_attr(tag, "maxThreads", mx)) continue;
    xml_attr(tag, "currentThreadCount", cur);
    xml_attr(tag, "currentThreadsBusy", busy);
    /* maxThreads is -1 for connectors that share an executor. */
    if (mx > 0) out.threads_max += mx;
    out.threads_current += cur;
    out.threads_busy += busy;
    out.has_threads = true;
  }
  return out.has_memory || out.has_threads;
}

int parse_gc_maxlifetime(std::string_view ini) {
  int value = 0;
  for (auto raw : lines(ini)) {
    auto line = fs::trim(raw);
    if (line.empty() || line[0] == ';' || line[0] == '#' || line[0] == '[') continue;
    auto eq = line.find('=');
    if (eq == std::string::npos) continue;
    if (fs::trim(std::string_view(line).substr(0, eq)) != "session.gc_maxlifetime") continue;
    auto v = fs::trim(std::string_view(line).substr(eq + 1));
    if (v.size() >= 2 && v.front() == '"' && v.back() == '"') v = v.substr(1, v.size() - 2);
    std::int64_t n = 0;
    if (parse_i64(v, n) && n > 0 && n <= 30LL * 86400) value = static_cast<int>(n);
  }
  return value;
}

std::vector<std::string> shell_indicators(std::string_view content) {
  static const char* kPatterns[] = {
      "eval(base64_decode", "eval(gzinflate",  "eval(gzuncompress", "eval(str_rot13", "assert($_",
      "system($_",          "passthru(",       "shell_exec(",       "proc_open(",     "popen($_",
      "exec($_",            "base64_decode($_", "eval($_",          "create_function(", "preg_replace(\"/.*/e",
      "runtime.getruntime().exec(", "processbuilder(", "cmd.exe",   "/bin/sh",        "\\x65\\x76\\x61\\x6c"};
  std::string n;
  n.reserve(content.size());
  for (char ch : content) {
    char c = ch;
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    n.push_back(c);
  }
  std::vector<std::string> out;
  for (const char* p : kPatterns) {
    std::string pat;
    for (const char* q = p; *q; ++q) {
      if (*q != ' ') pat.push_back(*q);
    }
    if (n.find(pat) != std::string::npos) out.push_back(p);
  }
  return out;
}

bool watched_extension(std::string_view filename, std::string& ext) {
  static const char* kExt[] = {"php", "phtml", "php3", "php4", "php5", "php6", "php7", "php8",
                               "phar", "pht", "phps", "jsp", "jspx", "jspf", "war"};
  auto dot = filename.rfind('.');
  if (dot == std::string_view::npos || dot + 1 >= filename.size()) return false;
  auto e = lower(filename.substr(dot + 1));
  for (const char* k : kExt) {
    if (e == k) {
      ext = e;
      return true;
    }
  }
  return false;
}

/* ------------------------------------------------------------- collector */

WebStatusCollector::WebStatusCollector(std::string mode, WebConfig cfg, StateStore* state, std::string state_dir,
                                       std::string host_root)
    : mode_(std::move(mode)),
      cfg_(std::move(cfg)),
      state_(state),
      baseline_path_(state_dir.empty() ? std::string() : fs::join(state_dir, "webroot-baseline.json")),
      host_root_(std::move(host_root)) {}

void WebStatusCollector::refresh_php(std::int64_t mono) {
  if (discovered_at_ >= 0 && mono - discovered_at_ < 3600000) return;
  discovered_at_ = mono;
  installs_ = php::discover(host_root_);
}

json WebStatusCollector::php_inventory() const {
  return json{{"installs", php::discovery_json(installs_)}, {"watched", cfg_.php_versions}};
}

json WebStatusCollector::php_sessions(std::int64_t wall_ms, Sink& sink) {
  refresh_php(mono_now_ms());
  auto list = php::watch_list(installs_, cfg_.php_versions, cfg_.php_session_path,
                              cfg_.php_session_path != WebConfig{}.php_session_path);
  const bool from_config = cfg_.session_lifetime_sec > 0;
  const char* source = from_config ? "config" : installs_.empty() ? "default" : "php.ini";

  struct Found {
    std::uint64_t key = 0;
    std::size_t target = 0;
    std::string name;
    std::string file;
    std::uint64_t size = 0;
    std::int64_t mtime = 0;
  };
  std::vector<Found> found;
  std::unordered_map<std::uint64_t, std::int64_t> current;
  std::uint64_t active = 0;
  bool truncated = false, any_ok = false;
  int lifetime_max = 0;
  std::string first_error;
  json tlist = json::array();
  for (std::size_t ti = 0; ti < list.size(); ++ti) {
    const auto& t = list[ti];
    const int lifetime = from_config ? cfg_.session_lifetime_sec : t.lifetime;
    json tj = {{"path", t.path}, {"versions", t.versions}, {"pools", t.pools}, {"lifetime_sec", lifetime}};
    if (!t.note.empty()) {
      tj["ok"] = false;
      tj["note"] = t.note;
      tlist.push_back(std::move(tj));
      continue;
    }
    const std::string dir = host_root_ + t.path;
    /* Debian's 1733 and RHEL's 0770 folders are listed by the broker in
       the collect process (D314). */
    std::vector<privops::DirEntry> ents;
    if (!privops::list_dir(dir, ents)) {
      const std::string err = std::string("cannot open: ") + std::strerror(errno);
      if (first_error.empty()) first_error = err;
      tj["ok"] = false;
      tj["error"] = err;
      tlist.push_back(std::move(tj));
      continue;
    }
    any_ok = true;
    lifetime_max = std::max(lifetime_max, lifetime);
    const std::int64_t cutoff = wall_ms - static_cast<std::int64_t>(lifetime) * 1000;
    std::uint64_t here = 0;
    for (const auto& ent : ents) {
      std::string_view n = ent.name;
      if (!starts_with(n, "sess_")) continue;
      const struct stat& st = ent.st;
      const auto path = fs::join(dir, n);
      if (!ent.stat_ok || !S_ISREG(st.st_mode)) continue;
      const auto m = static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000 + st.st_mtim.tv_nsec / 1000000;
      if (m < cutoff) continue;
      ++here;
      if (current.size() >= kMaxSessions) {
        truncated = true;
        continue;
      }
      const auto key = fnv1a(t.path + "/" + std::string(n));
      if (!current.emplace(key, 0).second) continue;
      Found f;
      f.key = key;
      f.target = ti;
      f.name = std::string(n.substr(5));
      f.file = path;
      f.size = static_cast<std::uint64_t>(st.st_size);
      f.mtime = m;
      found.push_back(std::move(f));
    }
    active += here;
    tj["ok"] = true;
    tj["active"] = here;
    tlist.push_back(std::move(tj));
  }

  std::uint64_t created = 0, expired = 0;
  for (auto& [key, first] : current) {
    auto it = seen_.find(key);
    if (it != seen_.end()) {
      first = it->second;
    } else {
      first = sessions_primed_ ? wall_ms : 0;
      created += sessions_primed_ ? 1 : 0;
    }
  }
  if (sessions_primed_) {
    for (const auto& kv : seen_) expired += current.count(kv.first) ? 0 : 1;
  }
  seen_ = std::move(current);

  /* The most recently used sessions, with the names of their variables. */
  std::sort(found.begin(), found.end(), [](const Found& a, const Found& b) {
    return a.mtime != b.mtime ? a.mtime > b.mtime : a.key < b.key;
  });
  const std::size_t shown = std::min(found.size(), kMaxListedSessions);
  std::unordered_map<std::uint64_t, VarNames> names_next;
  json rows = json::array();
  for (std::size_t i = 0; i < shown; ++i) {
    const auto& f = found[i];
    const auto& t = list[f.target];
    VarNames v;
    auto cached = var_names_.find(f.key);
    if (cached != var_names_.end() && cached->second.mtime == f.mtime && cached->second.size == f.size) {
      v = cached->second;
    } else {
      v.mtime = f.mtime;
      v.size = f.size;
      if (auto data = php::read_prefix(f.file, kMaxSessionRead)) {
        v.ok = php::session_var_names(*data, t.serialize_handler, v.names) && f.size <= kMaxSessionRead;
      }
    }
    json row = {{"id", php::session_hash(f.name)},
                {"path", t.path},
                {"versions", t.versions},
                {"pools", t.pools},
                {"size", f.size},
                {"last_used_ms", f.mtime},
                {"vars", v.names},
                {"vars_ok", v.ok}};
    std::int64_t born = php::birth_time_ms(f.file);
    if (born <= 0) {
      auto s2 = seen_.find(f.key);
      born = s2 == seen_.end() ? 0 : s2->second;
    }
    if (born > 0) row["created_ms"] = born;
    rows.push_back(std::move(row));
    names_next.emplace(f.key, std::move(v));
  }
  var_names_ = std::move(names_next);

  sink.sample(wall_ms, "web.sessions.active", static_cast<double>(active));
  if (sessions_primed_) {
    sink.sample(wall_ms, "web.sessions.created", static_cast<double>(created));
    sink.sample(wall_ms, "web.sessions.expired", static_cast<double>(expired));
  }
  json out = {{"path", list.empty() ? cfg_.php_session_path : list.front().path}};
  out["ok"] = any_ok;
  if (!any_ok) out["error"] = first_error.empty() ? std::string("no session folder to watch") : first_error;
  out["active"] = active;
  out["created"] = created;
  out["expired"] = expired;
  out["primed"] = sessions_primed_;
  out["lifetime_sec"] = lifetime_max > 0 ? lifetime_max : (from_config ? cfg_.session_lifetime_sec : 1440);
  out["lifetime_source"] = source;
  out["truncated"] = truncated;
  out["targets"] = std::move(tlist);
  out["list"] = std::move(rows);
  out["listed"] = shown;
  out["list_truncated"] = found.size() > shown;
  if (any_ok) sessions_primed_ = true;
  return out;
}

json WebStatusCollector::apache(std::int64_t wall_ms, Sink& sink) {
  const auto url = cfg_.apache_status_url.empty() ? std::string("http://127.0.0.1/server-status?auto")
                                                  : cfg_.apache_status_url;
  json out = {{"url", url}};
  auto r = http::get(url, "", "", kHttpTimeoutMs);
  ApacheStatus st;
  if (!r.ok || r.status != 200 || !parse_apache_status(r.body, st)) {
    out["ok"] = false;
    out["error"] = !r.ok ? r.error : r.status != 200 ? "HTTP " + std::to_string(r.status) : "no BusyWorkers line";
    return out;
  }
  const double pct = st.slots > 0 ? round2(st.busy / st.slots * 100.0) : 0;
  sink.sample(wall_ms, "web.apache.busy_workers", st.busy);
  sink.sample(wall_ms, "web.apache.idle_workers", st.idle);
  sink.sample(wall_ms, "web.apache.max_workers", st.slots);
  sink.sample(wall_ms, "web.apache.busy_pct", pct);
  out["ok"] = true;
  out["busy"] = st.busy;
  out["idle"] = st.idle;
  out["slots"] = st.slots;
  out["busy_pct"] = pct;
  out["req_per_sec"] = round2(st.req_per_sec);
  return out;
}

json WebStatusCollector::fpm(std::int64_t wall_ms, Sink& sink) {
  std::vector<std::string> targets;
  if (!cfg_.fpm_status_url.empty()) {
    targets.push_back(cfg_.fpm_status_url);
  } else {
    for (const auto& n : list_dir("/run/php")) {
      if (!ends_with(n, ".sock")) continue;
      struct stat st {};
      const auto path = "/run/php/" + n;
      if (::lstat(path.c_str(), &st) != 0 || !S_ISSOCK(st.st_mode)) continue;
      targets.push_back("fcgi:" + path);
      if (targets.size() >= 4) break;
    }
  }
  if (targets.empty()) return json{{"ok", false}, {"error", "no php-fpm socket found and fpm_status_url not set"}};

  json pools = json::array();
  json errors = json::array();
  double active = 0, idle = 0, total = 0, queue = 0;
  std::uint64_t d_max = 0, d_slow = 0;
  for (const auto& t : targets) {
    http::Response r;
    if (starts_with(t, "http://")) {
      r = http::get(t + (t.find('?') == std::string::npos ? "?json" : "&json"), "", "", kHttpTimeoutMs);
    } else {
      r = http::fcgi_get(t, cfg_.fpm_status_path, "json", kHttpTimeoutMs);
    }
    FpmStatus st;
    if (!r.ok || r.status != 200 || !parse_fpm_status(r.body, st)) {
      errors.push_back({{"target", t},
                        {"error", !r.ok ? r.error
                                  : r.status != 200 ? "HTTP " + std::to_string(r.status) +
                                                          " (is pm.status_path set to " + cfg_.fpm_status_path + "?)"
                                                    : "not a php-fpm status reply"}});
      continue;
    }
    const auto key = st.pool.empty() ? t : st.pool;
    std::uint64_t dm = 0, ds = 0;
    if (auto it = fpm_prev_.find(key); it != fpm_prev_.end()) {
      const bool restarted = it->second.start_time != st.start_time;
      dm = restarted ? st.max_children_reached
           : st.max_children_reached >= it->second.max_children ? st.max_children_reached - it->second.max_children
                                                                 : st.max_children_reached;
      ds = restarted ? st.slow_requests
           : st.slow_requests >= it->second.slow ? st.slow_requests - it->second.slow
                                                 : st.slow_requests;
    }
    if (fpm_prev_.size() < 64 || fpm_prev_.count(key)) {
      fpm_prev_[key] = FpmPrev{st.start_time, st.max_children_reached, st.slow_requests};
    }
    if (dm > 0) {
      Event e;
      e.ts = wall_ms;
      e.category = "web";
      e.type = "web.fpm.max_children";
      e.severity = 6;
      e.fields = {{"pool", key}, {"count", dm}, {"active", st.active}, {"total", st.total},
                  {"listen_queue", st.listen_queue}};
      sink.event(std::move(e));
    }
    if (ds > 0) {
      Event e;
      e.ts = wall_ms;
      e.category = "web";
      e.type = "web.fpm.slow";
      e.severity = 4;
      e.fields = {{"pool", key}, {"count", ds}};
      sink.event(std::move(e));
    }
    active += st.active;
    idle += st.idle;
    total += st.total;
    queue += st.listen_queue;
    d_max += dm;
    d_slow += ds;
    pools.push_back({{"pool", key},
                     {"target", t},
                     {"active", st.active},
                     {"idle", st.idle},
                     {"total", st.total},
                     {"listen_queue", st.listen_queue},
                     {"accepted", st.accepted},
                     {"max_children_reached", st.max_children_reached},
                     {"slow_requests", st.slow_requests},
                     {"start_time", st.start_time}});
  }
  json out = {{"ok", !pools.empty()}, {"pools", pools}, {"errors", errors}};
  if (pools.empty()) return out;
  sink.sample(wall_ms, "web.fpm.active", active);
  sink.sample(wall_ms, "web.fpm.idle", idle);
  sink.sample(wall_ms, "web.fpm.total", total);
  sink.sample(wall_ms, "web.fpm.listen_queue", queue);
  sink.sample(wall_ms, "web.fpm.max_children_reached", static_cast<double>(d_max));
  sink.sample(wall_ms, "web.fpm.slow_requests", static_cast<double>(d_slow));
  return out;
}

json WebStatusCollector::tomcat_apps(const std::vector<TomcatApp>& apps, std::int64_t wall_ms, Sink& sink) {
  json now = json::object();
  json list = json::array();
  for (const auto& a : apps) {
    now[a.path] = {{"state", a.state}, {"name", a.name}};
    list.push_back({{"path", a.path}, {"state", a.state}, {"sessions", a.sessions}, {"name", a.name}});
  }
  json before = state_ ? state_->get("tomcat_apps") : json();
  if (before.is_object()) {
    auto emit = [&](const char* type, int sev, const std::string& path, json extra) {
      Event e;
      e.ts = wall_ms;
      e.category = "web";
      e.type = type;
      e.severity = sev;
      e.fields = {{"path", path}};
      e.fields.update(extra);
      sink.event(std::move(e));
      notify_ = true;
    };
    for (const auto& [path, v] : now.items()) {
      if (!before.contains(path)) {
        emit("web.tomcat.app.deployed", 6, path, {{"state", v["state"]}, {"name", v["name"]}});
      } else if (before[path].value("state", "") != v["state"].get<std::string>()) {
        emit("web.tomcat.app.state", 5, path, {{"state", v["state"]}, {"previous", before[path].value("state", "")}});
      }
    }
    for (const auto& [path, v] : before.items()) {
      if (!now.contains(path)) emit("web.tomcat.app.undeployed", 5, path, {{"name", v.value("name", "")}});
    }
  }
  if (state_ && before != now) state_->set("tomcat_apps", now);
  return list;
}

json WebStatusCollector::tomcat(std::int64_t wall_ms, Sink& sink) {
  json out = {{"manager_url", cfg_.manager_url}};
  if (cfg_.manager_user.empty()) {
    out["ok"] = false;
    out["configured"] = false;
    out["error"] = "web.manager_user is not set";
    return out;
  }
  /* Same rules as the database passwords: a regular file, no symlink,
     mode 0600 or tighter, first line only. */
  std::string password, perr;
  /* In the collect process the broker reads the file and writes the
     authenticated request itself (D314); the password never gets here. */
  if (!privops::broker() && (!db::read_password(cfg_.manager_password_file, password, perr) || password.empty())) {
    out["ok"] = false;
    out["error"] = perr.empty() ? std::string("manager_password_file is empty") : perr;
    return out;
  }
  auto r = http::get(cfg_.manager_url + "/list", cfg_.manager_user, password, kHttpTimeoutMs);
  std::vector<TomcatApp> apps;
  if (!r.ok || r.status != 200 || !parse_tomcat_list(r.body, apps)) {
    out["ok"] = false;
    out["error"] = !r.ok ? r.error : r.status != 200 ? "list: HTTP " + std::to_string(r.status) : "list: not OK";
    return out;
  }
  out["ok"] = true;
  out["apps"] = tomcat_apps(apps, wall_ms, sink);

  std::uint64_t sessions = 0;
  for (const auto& a : apps) sessions += a.sessions;
  sink.sample(wall_ms, "web.tomcat.sessions", static_cast<double>(sessions));
  std::vector<const TomcatApp*> by_sessions;
  for (const auto& a : apps) by_sessions.push_back(&a);
  std::sort(by_sessions.begin(), by_sessions.end(), [](const TomcatApp* a, const TomcatApp* b) {
    return a->sessions != b->sessions ? a->sessions > b->sessions : a->path < b->path;
  });
  for (std::size_t i = 0; i < by_sessions.size() && i < kMaxAppMetrics; ++i) {
    sink.sample(wall_ms, "web.tomcat.sessions." + slug(by_sessions[i]->path, 40),
                static_cast<double>(by_sessions[i]->sessions));
  }
  out["sessions"] = sessions;

  std::string status_url = cfg_.manager_url;
  if (ends_with(status_url, "/text")) status_url.resize(status_url.size() - 5);
  status_url += "/status?XML=true";
  auto s = http::get(status_url, cfg_.manager_user, password, kHttpTimeoutMs);
  TomcatStatus st;
  if (!s.ok || s.status != 200 || !parse_tomcat_status(s.body, st)) {
    out["status_error"] = !s.ok ? s.error
                          : s.status != 200 ? "status: HTTP " + std::to_string(s.status) +
                                                  " (the user needs the manager-status role)"
                                            : "status: unexpected reply";
    return out;
  }
  if (st.has_threads) {
    const double pct = st.threads_max > 0 ? round2(st.threads_busy / st.threads_max * 100.0) : 0;
    sink.sample(wall_ms, "web.tomcat.threads_busy", st.threads_busy);
    sink.sample(wall_ms, "web.tomcat.threads_max", st.threads_max);
    sink.sample(wall_ms, "web.tomcat.busy_pct", pct);
    out["threads"] = {{"busy", st.threads_busy}, {"current", st.threads_current}, {"max", st.threads_max},
                      {"busy_pct", pct}, {"connectors", st.connectors}};
  }
  if (st.has_memory && st.heap_max > 0) {
    const double used = st.heap_total - st.heap_free;
    const double pct = round2(used / st.heap_max * 100.0);
    sink.sample(wall_ms, "web.tomcat.heap_used_pct", pct);
    out["heap"] = {{"used", used}, {"total", st.heap_total}, {"max", st.heap_max}, {"used_pct", pct}};
  }
  return out;
}

std::string WebStatusCollector::scan_root() const {
  if (mode_ == "java-tomcat" && cfg_.webroot == "/var/www") return cfg_.catalina_base + "/webapps";
  return cfg_.webroot;
}

void WebStatusCollector::load_baseline() {
  baseline_loaded_ = true;
  if (baseline_path_.empty()) return;
  auto text = fs::read_file(baseline_path_, 256u << 20);
  if (!text) return;
  auto j = json::parse(*text, nullptr, false);
  if (j.is_discarded() || !j.is_object() || !j.contains("root") || !j["root"].is_string() || !j.contains("files") ||
      !j["files"].is_object()) {
    log::warn("webroot baseline unreadable, starting a new one");
    return;
  }
  baseline_root_ = j["root"].get<std::string>();
  for (const auto& [path, v] : j["files"].items()) {
    if (!v.is_array() || v.size() != 3 || !v[0].is_number_unsigned() || !v[1].is_number_integer() ||
        !v[2].is_number_unsigned()) {
      continue;
    }
    FileMeta m;
    m.size = v[0].get<std::uint64_t>();
    m.mtime = v[1].get<std::int64_t>();
    m.inode = v[2].get<std::uint64_t>();
    baseline_[path] = m;
  }
  has_baseline_ = true;
}

void WebStatusCollector::save_baseline() {
  if (baseline_path_.empty()) return;
  json files = json::object();
  for (const auto& [path, m] : baseline_) files[path] = json::array({m.size, m.mtime, m.inode});
  json j = {{"root", baseline_root_}, {"files", files}};
  try {
    fs::write_file_atomic(baseline_path_, j.dump(), 0600);
  } catch (const std::exception& e) {
    log::warn("cannot write webroot baseline: ", e.what());
  }
}

json WebStatusCollector::scan_webroot(std::int64_t wall_ms, Sink& sink) {
  if (!baseline_loaded_) load_baseline();
  const auto root = scan_root();
  const auto t0 = mono_now_ms();
  json out = {{"root", root}, {"scanned_at", wall_ms}};
  struct stat rst {};
  if (!privops::stat_path(root, rst) || !S_ISDIR(rst.st_mode)) {
    out["ok"] = false;
    out["error"] = "not a directory";
    return out;
  }

  struct Found {
    FileMeta meta;
    std::string ext;
    unsigned uid = 0;
    mode_t mode = 0;
  };
  std::map<std::string, Found> found;
  std::vector<std::pair<std::string, int>> stack{{root, 0}};
  std::uint64_t entries = 0;
  bool truncated = false;
  while (!stack.empty() && !truncated) {
    auto [dir, depth] = stack.back();
    stack.pop_back();
    /* A 0750 tree is listed by the broker in the collect process (D314). */
    std::vector<privops::DirEntry> ents;
    if (!privops::list_dir(dir, ents)) continue;
    for (const auto& ent : ents) {
      std::string_view n = ent.name;
      if (++entries > static_cast<std::uint64_t>(cfg_.max_files)) {
        truncated = true;
        break;
      }
      auto path = fs::join(dir, n);
      if (!ent.stat_ok) continue;
      const struct stat& st = ent.st;
      if (S_ISDIR(st.st_mode)) {
        if (depth + 1 < kMaxDepth) stack.emplace_back(std::move(path), depth + 1);
        continue;
      }
      std::string ext;
      if (!S_ISREG(st.st_mode) || !watched_extension(n, ext)) continue;
      Found f;
      f.meta.size = static_cast<std::uint64_t>(st.st_size);
      f.meta.mtime = static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000 + st.st_mtim.tv_nsec / 1000000;
      f.meta.inode = static_cast<std::uint64_t>(st.st_ino);
      f.ext = ext;
      f.uid = st.st_uid;
      f.mode = st.st_mode;
      found.emplace(std::move(path), std::move(f));
    }
  }

  out["ok"] = true;
  out["files"] = found.size();
  out["entries"] = entries;
  out["truncated"] = truncated;

  auto adopt = [&]() {
    baseline_.clear();
    for (const auto& [p, f] : found) baseline_[p] = f.meta;
    baseline_root_ = root;
    has_baseline_ = true;
    save_baseline();
  };

  if (!has_baseline_ || baseline_root_ != root) {
    adopt();
    Event e;
    e.ts = wall_ms;
    e.category = "web";
    e.type = "web.baseline.created";
    e.severity = 2;
    e.fields = {{"root", root}, {"files", found.size()}, {"truncated", truncated}};
    sink.event(std::move(e));
    out["baseline_created"] = true;
    out["new"] = out["modified"] = out["deleted"] = 0;
    out["duration_ms"] = mono_now_ms() - t0;
    notify_ = true;
    return out;
  }

  std::vector<std::string> added, modified, deleted;
  for (const auto& [p, f] : found) {
    auto it = baseline_.find(p);
    if (it == baseline_.end()) {
      added.push_back(p);
    } else if (it->second.size != f.meta.size || it->second.mtime != f.meta.mtime || it->second.inode != f.meta.inode) {
      modified.push_back(p);
    }
  }
  if (!truncated) {
    for (const auto& [p, m] : baseline_) {
      if (!found.count(p)) deleted.push_back(p);
    }
  }

  std::size_t emitted = 0;
  std::uint64_t suspicious_count = 0;
  auto remember = [&](const char* change, const std::string& path, bool suspicious) {
    recent_changes_.push_back({{"ts", wall_ms}, {"change", change}, {"path", printable(path, 300)},
                               {"suspicious", suspicious}});
    if (recent_changes_.size() > kRecentChanges) recent_changes_.erase(recent_changes_.begin());
  };
  auto file_event = [&](const char* change, const std::string& path, const Found& f) {
    bool suspicious = false;
    json indicators = json::array();
    if (f.ext != "war") {
      auto head = read_slice(path, 0, kContentScan);
      if (head.ok) {
        for (auto& i : shell_indicators(head.data)) indicators.push_back(i);
      }
      suspicious = !indicators.empty();
    }
    if (suspicious) ++suspicious_count;
    remember(change, path, suspicious);
    if (emitted >= kMaxFileEvents) return;
    ++emitted;
    const bool is_new = std::strcmp(change, "new") == 0;
    Event e;
    e.ts = wall_ms;
    e.category = "web";
    e.type = is_new ? "web.file.new" : "web.file.modified";
    e.severity = suspicious ? 10 : is_new ? 7 : 6;
    e.fields = {{"path", printable(path, 300)},
                {"ext", f.ext},
                {"size", f.meta.size},
                {"mtime", f.meta.mtime},
                {"uid", f.uid},
                {"mode", mode_octal(f.mode)},
                {"sha256", sha256_file(path, f.meta.size)},
                {"suspicious", suspicious},
                {"indicators", indicators},
                {"root", root}};
    if (!is_new) {
      const auto& old = baseline_[path];
      e.fields["previous_size"] = old.size;
      e.fields["previous_mtime"] = old.mtime;
    }
    sink.event(std::move(e));
  };
  for (const auto& p : added) file_event("new", p, found[p]);
  for (const auto& p : modified) file_event("modified", p, found[p]);
  for (const auto& p : deleted) {
    remember("deleted", p, false);
    if (emitted >= kMaxFileEvents) continue;
    ++emitted;
    Event e;
    e.ts = wall_ms;
    e.category = "web";
    e.type = "web.file.deleted";
    e.severity = 3;
    e.fields = {{"path", printable(p, 300)}, {"root", root}};
    sink.event(std::move(e));
  }
  const auto changes = added.size() + modified.size() + deleted.size();
  if (changes > kMaxFileEvents) {
    Event e;
    e.ts = wall_ms;
    e.category = "web";
    e.type = "web.file.bulk";
    e.severity = 5;
    e.fields = {{"root", root},
                {"new", added.size()},
                {"modified", modified.size()},
                {"deleted", deleted.size()},
                {"suspicious", suspicious_count},
                {"reported", kMaxFileEvents}};
    sink.event(std::move(e));
  }
  if (changes > 0) {
    if (truncated) {
      /* Keep baseline entries the walk did not reach. */
      for (const auto& [p, f] : found) baseline_[p] = f.meta;
      save_baseline();
    } else {
      adopt();
    }
    notify_ = true;
  }
  out["new"] = added.size();
  out["modified"] = modified.size();
  out["deleted"] = deleted.size();
  out["suspicious"] = suspicious_count;
  out["duration_ms"] = mono_now_ms() - t0;
  return out;
}

void WebStatusCollector::tick(std::int64_t wall_ms, Sink& sink) {
  notify_ = false;
  json web = {{"mode", mode_}, {"updated_at", wall_ms}};
  const bool php = mode_ == "php-apache" || mode_ == "php-nginx";
  if (php) {
    web["sessions"] = php_sessions(wall_ms, sink);
    web["php"] = php_inventory();
  }
  if (mode_ == "php-apache") web["apache"] = apache(wall_ms, sink);
  if (mode_ == "php-nginx" || (mode_ == "php-apache" && (!cfg_.fpm_status_url.empty() || fs::exists("/run/php")))) {
    web["fpm"] = fpm(wall_ms, sink);
  }
  if (mode_ == "java-tomcat") web["tomcat"] = tomcat(wall_ms, sink);

  const auto mono = mono_now_ms();
  if (next_scan_ == 0 || mono >= next_scan_) {
    last_scan_ = scan_webroot(wall_ms, sink);
    next_scan_ = mono + cfg_.scan_interval_sec * 1000LL;
  }
  json webroot = last_scan_;
  webroot["recent_changes"] = recent_changes_;
  web["webroot"] = webroot;

  /* Status changes alone (busy workers and so on) are not worth an early
     inventory; deployments and file changes are. */
  const bool notify = notify_;
  last_ = web;
  sink.set_section("web", std::move(web), notify);
}

}
