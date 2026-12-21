/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Configuration parsing. nlohmann::json is used with ignore_comments so
 * the file can carry block comments.
 */

#include "core/config.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <iterator>

#include <nlohmann/json.hpp>

#include "core/fsutil.hpp"
#include "core/load.hpp"
#include "core/log.hpp"
#include "transport/endpoint.hpp"
#include "transport/ws.hpp"

namespace eclipse {

namespace {

using nlohmann::json;

void get_string(const json& obj, const char* key, std::string& out) {
  auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return;
  if (!it->is_string()) throw ConfigError(std::string("config: \"") + key + "\" must be a string");
  out = it->get<std::string>();
}

std::string where(const char* section, const char* key) {
  return std::string("config: \"collectors.") + section + "." + key + "\"";
}

void get_bool(const json& obj, const char* section, const char* key, bool& out) {
  auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return;
  if (!it->is_boolean()) throw ConfigError(where(section, key) + " must be true or false");
  out = it->get<bool>();
}

void get_int(const json& obj, const char* section, const char* key, int lo, int hi, int& out) {
  auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return;
  if (!it->is_number_integer()) throw ConfigError(where(section, key) + " must be an integer");
  auto v = it->get<long long>();
  if (v < lo || v > hi) {
    throw ConfigError(where(section, key) + " must be between " + std::to_string(lo) + " and " + std::to_string(hi));
  }
  out = static_cast<int>(v);
}

void get_double(const json& obj, const char* section, const char* key, double lo, double hi, double& out) {
  auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return;
  if (!it->is_number()) throw ConfigError(where(section, key) + " must be a number");
  auto v = it->get<double>();
  if (!(v >= lo && v <= hi)) throw ConfigError(where(section, key) + " is out of range");
  out = v;
}

void get_list(const json& obj, const char* section, const char* key, std::vector<std::string>& out) {
  auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return;
  if (!it->is_array() || it->size() > 64) throw ConfigError(where(section, key) + " must be a list of strings");
  std::vector<std::string> v;
  for (const auto& x : *it) {
    if (!x.is_string() || x.get<std::string>().empty() || x.get<std::string>().size() > 256) {
      throw ConfigError(where(section, key) + " must be a list of non-empty strings");
    }
    v.push_back(x.get<std::string>());
  }
  out = std::move(v);
}

const json* section(const json& collectors, const char* name) {
  auto it = collectors.find(name);
  if (it == collectors.end() || it->is_null()) return nullptr;
  if (!it->is_object()) throw ConfigError(std::string("config: \"collectors.") + name + "\" must be an object");
  return &*it;
}

std::string web_where(const char* key) { return std::string("config: \"web.") + key + "\""; }

void web_int(const json& obj, const char* key, int lo, int hi, int& out) {
  auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return;
  if (!it->is_number_integer()) throw ConfigError(web_where(key) + " must be an integer");
  auto v = it->get<long long>();
  if (v < lo || v > hi) {
    throw ConfigError(web_where(key) + " must be between " + std::to_string(lo) + " and " + std::to_string(hi));
  }
  out = static_cast<int>(v);
}

void web_double(const json& obj, const char* key, double lo, double hi, double& out) {
  auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return;
  if (!it->is_number()) throw ConfigError(web_where(key) + " must be a number");
  auto v = it->get<double>();
  if (!(v >= lo && v <= hi)) throw ConfigError(web_where(key) + " is out of range");
  out = v;
}

void web_path(const json& obj, const char* key, bool may_be_empty, std::string& out) {
  get_string(obj, key, out);
  if (out.empty() && may_be_empty) return;
  if (out.empty() || out.front() != '/' || out.size() > 1024) {
    throw ConfigError(web_where(key) + " must be an absolute path");
  }
}

void parse_web(const json& w, Config& c) {
  auto& o = c.web;
  /* PLAN.md 4.4 shows the mode inside "web"; the top level key wins. */
  if (auto m = w.find("mode"); m != w.end() && m->is_string() && c.mode == "none") c.mode = m->get<std::string>();
  web_path(w, "webroot", false, o.webroot);
  web_path(w, "php_session_path", false, o.php_session_path);
  web_int(w, "session_lifetime_sec", 0, 30 * 86400, o.session_lifetime_sec);
  get_list(w, "web", "php_versions", o.php_versions);
  for (const auto& v : o.php_versions) {
    bool good = !v.empty() && v.size() <= 8;
    for (char ch : v) good = good && ((ch >= '0' && ch <= '9') || ch == '.' || (ch >= 'a' && ch <= 'z'));
    if (!good) throw ConfigError(web_where("php_versions") + " holds versions such as 8.3 or system");
  }
  web_path(w, "access_log", true, o.access_log);
  web_path(w, "error_log", true, o.error_log);
  get_string(w, "apache_status_url", o.apache_status_url);
  get_string(w, "fpm_status_url", o.fpm_status_url);
  get_string(w, "fpm_status_path", o.fpm_status_path);
  web_path(w, "catalina_base", false, o.catalina_base);
  get_string(w, "manager_url", o.manager_url);
  get_string(w, "manager_user", o.manager_user);
  web_path(w, "manager_password_file", true, o.manager_password_file);
  web_int(w, "status_interval_sec", 10, 3600, o.status_interval_sec);
  web_int(w, "scan_interval_sec", 10, 86400, o.scan_interval_sec);
  web_int(w, "max_files", 1000, 2000000, o.max_files);
  web_double(w, "min_rps", 0, 1e9, o.min_rps);
  web_double(w, "z", 2.0, 50.0, o.z);
  web_int(w, "consecutive", 1, 100, o.consecutive);
  web_int(w, "warmup", 5, 100000, o.warmup);
  web_int(w, "min_5xx", 1, 1000000, o.min_5xx);
  web_double(w, "ratio_5xx", 0, 1, o.ratio_5xx);
  web_int(w, "scan_4xx", 1, 1000000, o.scan_4xx);
  web_int(w, "auth_fail", 1, 1000000, o.auth_fail);

  auto url_ok = [](const std::string& u) {
    return u.empty() || u.rfind("http://", 0) == 0;
  };
  if (!url_ok(o.apache_status_url)) throw ConfigError(web_where("apache_status_url") + " must be an http:// URL");
  if (!url_ok(o.manager_url) || o.manager_url.empty()) throw ConfigError(web_where("manager_url") + " must be an http:// URL");
  if (!o.fpm_status_url.empty() && o.fpm_status_url.rfind("http://", 0) != 0 && o.fpm_status_url.rfind("fcgi:", 0) != 0) {
    throw ConfigError(web_where("fpm_status_url") + " must start with http:// or fcgi:");
  }
  if (o.fpm_status_path.empty() || o.fpm_status_path.front() != '/' || o.fpm_status_path.size() > 256) {
    throw ConfigError(web_where("fpm_status_path") + " must start with /");
  }
  if (o.manager_user.size() > 128 || o.manager_user.find(':') != std::string::npos) {
    throw ConfigError(web_where("manager_user") + " must not contain ':'");
  }
}

std::string db_where(const char* engine, const char* key) {
  return std::string("config: \"databases.") + engine + "." + key + "\"";
}

void db_int(const json& obj, const char* engine, const char* key, int lo, int hi, int& out) {
  auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return;
  if (!it->is_number_integer()) throw ConfigError(db_where(engine, key) + " must be an integer");
  auto v = it->get<long long>();
  if (v < lo || v > hi) {
    throw ConfigError(db_where(engine, key) + " must be between " + std::to_string(lo) + " and " + std::to_string(hi));
  }
  out = static_cast<int>(v);
}

void db_list(const json& obj, const char* engine, const char* key, std::vector<std::string>& out) {
  auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return;
  if (!it->is_array() || it->size() > 256) throw ConfigError(db_where(engine, key) + " must be a list of strings");
  std::vector<std::string> v;
  for (const auto& x : *it) {
    if (!x.is_string() || x.get<std::string>().empty() || x.get<std::string>().size() > 128) {
      throw ConfigError(db_where(engine, key) + " must be a list of non-empty strings");
    }
    v.push_back(x.get<std::string>());
  }
  out = std::move(v);
}

/* Names that go into SQL or the startup packet: letters, digits, '_',
   '-', '.' and '$' only, so no quoting question ever comes up. */
bool db_name_ok(const std::string& s) {
  if (s.empty() || s.size() > 63) return false;
  for (char ch : s) {
    const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' ||
                    ch == '-' || ch == '.' || ch == '$';
    if (!ok) return false;
  }
  return true;
}

void parse_db_common(const json& o, const char* engine, DbCommon& d) {
  auto it = o.find("enabled");
  if (it != o.end() && !it->is_null()) {
    if (!it->is_boolean()) throw ConfigError(db_where(engine, "enabled") + " must be true or false");
    d.enabled = it->get<bool>();
  }
  get_string(o, "socket", d.socket);
  get_string(o, "host", d.host);
  db_int(o, engine, "port", 0, 65535, d.port);
  get_string(o, "user", d.user);
  get_string(o, "password_file", d.password_file);
  db_list(o, engine, "tables", d.tables);
  db_list(o, engine, "ignore_tables", d.ignore_tables);
  db_list(o, engine, "redact_columns", d.redact_columns);
  db_list(o, engine, "users", d.users);
  db_list(o, engine, "ignore_users", d.ignore_users);
  for (const auto& c : d.redact_columns) {
    if (c.find('.') != std::string::npos) {
      throw ConfigError(db_where(engine, "redact_columns") + " entry \"" + c +
                        "\" names a table; give column names only, such as \"*password*\"");
    }
  }
  if (!d.socket.empty() && (d.socket.front() != '/' || d.socket.size() > 100)) {
    throw ConfigError(db_where(engine, "socket") + " must be an absolute path of at most 100 bytes");
  }
  if (d.socket.empty() && d.host != "127.0.0.1" && d.host != "::1" && d.host != "localhost") {
    throw ConfigError(db_where(engine, "host") + " must be a loopback address (127.0.0.1, ::1 or localhost)");
  }
  if (!db_name_ok(d.user)) throw ConfigError(db_where(engine, "user") + " must be a plain name");
  if (!d.password_file.empty() && d.password_file.front() != '/') {
    throw ConfigError(db_where(engine, "password_file") + " must be an absolute path");
  }
}

void parse_databases(const json& j, DatabasesConfig& out) {
  auto top_int = [&](const char* key, int lo, int hi, int& v) {
    auto it = j.find(key);
    if (it == j.end() || it->is_null()) return;
    if (!it->is_number_integer() || it->get<long long>() < lo || it->get<long long>() > hi) {
      throw ConfigError(std::string("config: \"databases.") + key + "\" must be an integer between " +
                        std::to_string(lo) + " and " + std::to_string(hi));
    }
    v = static_cast<int>(it->get<long long>());
  };
  top_int("max_rows", 1, 100, out.max_rows);
  top_int("max_value_bytes", 16, 4096, out.max_value_bytes);
  top_int("bulk_rows", 2, 100000000, out.bulk_rows);
  top_int("burst_per_minute", 0, 1000000, out.burst_per_minute);
  top_int("discover_hours", 0, 720, out.discover_hours);

  auto engine = [&](const char* name) -> const json* {
    auto it = j.find(name);
    if (it == j.end() || it->is_null()) return nullptr;
    if (!it->is_object()) throw ConfigError(std::string("config: \"databases.") + name + "\" must be an object");
    return &*it;
  };
  if (auto m = engine("mysql")) {
    auto& o = out.mysql;
    parse_db_common(*m, "mysql", o);
    db_int(*m, "mysql", "server_id", 0, 0x7fffffff, o.server_id);
    db_int(*m, "mysql", "thread_poll_ms", 200, 60000, o.thread_poll_ms);
  }
  if (auto p = engine("postgresql")) {
    auto& o = out.postgresql;
    parse_db_common(*p, "postgresql", o);
    db_list(*p, "postgresql", "databases", o.databases);
    get_string(*p, "publication", o.publication);
    get_string(*p, "slot_prefix", o.slot_prefix);
    if (auto it = p->find("sync_publication"); it != p->end() && !it->is_null()) {
      if (!it->is_boolean()) throw ConfigError(db_where("postgresql", "sync_publication") + " must be true or false");
      o.sync_publication = it->get<bool>();
    }
    if (o.databases.size() > 16) throw ConfigError(db_where("postgresql", "databases") + " lists more than 16");
    for (const auto& d : o.databases) {
      if (!db_name_ok(d)) {
        throw ConfigError(db_where("postgresql", "databases") + " entry \"" + d + "\" is not a plain name");
      }
    }
    if (!db_name_ok(o.publication)) throw ConfigError(db_where("postgresql", "publication") + " must be a plain name");
    if (o.slot_prefix.size() > 20) throw ConfigError(db_where("postgresql", "slot_prefix") + " is too long");
    for (char ch : o.slot_prefix) {
      if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_')) {
        throw ConfigError(db_where("postgresql", "slot_prefix") + " may hold a-z, 0-9 and _ only");
      }
    }
    if (o.enabled && o.databases.empty()) {
      throw ConfigError(db_where("postgresql", "databases") + " must name at least one database");
    }
  }
}

void parse_emergency_ssh(const json& j, EmergencySshOptions& out) {
  auto w = [](const char* key) { return std::string("config: \"emergency_ssh.") + key + "\""; };
  auto get_b = [&](const char* key, bool& v) {
    auto it = j.find(key);
    if (it == j.end() || it->is_null()) return;
    if (!it->is_boolean()) throw ConfigError(w(key) + " must be true or false");
    v = it->get<bool>();
  };
  auto get_i = [&](const char* key, int lo, int hi, int& v) {
    auto it = j.find(key);
    if (it == j.end() || it->is_null()) return;
    if (!it->is_number_integer() || it->get<long long>() < lo || it->get<long long>() > hi) {
      throw ConfigError(w(key) + " must be an integer between " + std::to_string(lo) + " and " + std::to_string(hi));
    }
    v = static_cast<int>(it->get<long long>());
  };
  get_b("enabled", out.enabled);
  get_string(j, "shell", out.shell);
  get_string(j, "systemd_run", out.systemd_run);
  get_i("max_sessions", 1, 32, out.max_sessions);
  get_b("initial_from_server", out.initial_from_server);
  get_i("max_failures", 1, 100, out.max_failures);
  get_i("failure_window_sec", 10, 86400, out.failure_window_sec);
  get_i("lockout_sec", 10, 86400, out.lockout_sec);
  if (out.shell.empty() || out.shell.front() != '/' || out.shell.size() > 255) {
    throw ConfigError(w("shell") + " must be an absolute path");
  }
  const auto& sr = out.systemd_run;
  if (sr != "auto" && sr != "yes" && sr != "no") throw ConfigError(w("systemd_run") + " must be auto, yes or no");
}

void parse_memforensics(const json& j, MemforensicsOptions& out) {
  auto w = [](const char* key) { return std::string("config: \"memforensics.") + key + "\""; };
  auto get_i = [&](const char* key, int lo, int hi, int& v) {
    auto it = j.find(key);
    if (it == j.end() || it->is_null()) return;
    if (!it->is_number_integer() || it->get<long long>() < lo || it->get<long long>() > hi) {
      throw ConfigError(w(key) + " must be an integer between " + std::to_string(lo) + " and " + std::to_string(hi));
    }
    v = static_cast<int>(it->get<long long>());
  };
  auto get_l = [&](const char* key, std::vector<std::string>& v) {
    auto it = j.find(key);
    if (it == j.end() || it->is_null()) return;
    if (!it->is_array() || it->size() > 64) throw ConfigError(w(key) + " must be a list of at most 64 strings");
    std::vector<std::string> out_v;
    for (const auto& x : *it) {
      if (!x.is_string() || x.get<std::string>().empty() || x.get<std::string>().size() > 256) {
        throw ConfigError(w(key) + " must be a list of non-empty strings");
      }
      out_v.push_back(x.get<std::string>());
    }
    v = std::move(out_v);
  };
  get_string(j, "mode", out.mode);
  if (out.mode != "off" && out.mode != "shadow" && out.mode != "enforce") {
    throw ConfigError(w("mode") + " must be off, shadow or enforce");
  }
  get_i("freeze_max_ms", 20, 5000, out.freeze_max_ms);
  get_i("deadman_grace_sec", 10, 600, out.deadman_grace_sec);
  get_i("max_dump_bytes", 0, 1048576, out.max_dump_bytes);
  get_i("max_actions_per_minute", 1, 1000, out.max_actions_per_minute);
  get_i("scan_interval_sec", 1, 3600, out.scan_interval_sec);
  get_i("block_ttl_sec", 10, 86400, out.block_ttl_sec);
  get_i("learn_days", 0, 90, out.learn_days);
  get_l("allow_cidrs", out.allow_cidrs);
  get_l("protected", out.protected_names);
  get_l("jit", out.jit);
  get_l("s8_children", out.s8_children);
  get_l("web_users", out.web_users);
  get_l("kill_threaded", out.kill_threaded);
  get_l("payload_skip_cidrs", out.payload_skip_cidrs);
  get_l("egress_allow", out.egress_allow);
  for (const auto& line : out.egress_allow) {
    std::size_t words = 0;
    bool in = false;
    for (char c : line) {
      if (c == ' ' || c == '	') {
        in = false;
      } else if (!in) {
        in = true;
        ++words;
      }
    }
    if (words < 2 || words > 3) throw ConfigError(w("egress_allow") + " lines must be \"SERVICE DEST[/LEN] [PORTS]\"");
  }
  /* socket_exempt (PLAN 23d): {"/abs/path": [ports]}. {} turns it off; a
     key that is absent keeps the default (sshd on 22). */
  if (auto it = j.find("socket_exempt"); it != j.end() && !it->is_null()) {
    if (!it->is_object() || it->size() > 16) {
      throw ConfigError(w("socket_exempt") + " must be an object of at most 16 programs");
    }
    std::map<std::string, std::vector<std::uint16_t>> m;
    for (const auto& el : it->items()) {
      const std::string& path = el.key();
      const json& ports = el.value();
      if (path.empty() || path.front() != '/' || path.size() > 256) {
        throw ConfigError(w("socket_exempt") + " keys must be absolute paths of at most 256 bytes");
      }
      if (!ports.is_array() || ports.empty() || ports.size() > 8) {
        throw ConfigError(w("socket_exempt") + " values must be lists of 1 to 8 ports");
      }
      std::vector<std::uint16_t> v;
      for (const auto& p : ports) {
        if (!p.is_number_integer()) throw ConfigError(w("socket_exempt") + " ports must be whole numbers");
        const long long n = p.get<long long>();
        if (n < 1 || n > 65535) throw ConfigError(w("socket_exempt") + " ports must be 1 to 65535");
        const auto port = static_cast<std::uint16_t>(n);
        if (std::find(v.begin(), v.end(), port) == v.end()) v.push_back(port);
      }
      m[path] = std::move(v);
    }
    out.socket_exempt = std::move(m);
  }
  get_string(j, "under_load", out.under_load);
  if (out.under_load != "keep" && out.under_load != "shadow") {
    throw ConfigError(w("under_load") + " must be keep or shadow");
  }
  get_i("shadow_level", 1, 3, out.shadow_level);
  if (auto it = j.find("shadow_on_auto"); it != j.end() && !it->is_null()) {
    if (!it->is_boolean()) throw ConfigError(w("shadow_on_auto") + " must be true or false");
    out.shadow_on_auto = it->get<bool>();
  }
  for (const auto& p : out.jit) {
    if (p.front() != '/') throw ConfigError(w("jit") + " must hold absolute paths");
  }
  for (const auto& n : out.protected_names) {
    if (n.size() > 15 || n.find('/') != std::string::npos) {
      throw ConfigError(w("protected") + " must hold process names of at most 15 bytes");
    }
  }
}

void parse_load(const json& j, LoadOptions& out) {
  auto w = [](const std::string& key) { return std::string("config: \"load.") + key + "\""; };
  if (auto it = j.find("auto"); it != j.end() && !it->is_null()) {
    if (!it->is_boolean()) throw ConfigError(w("auto") + " must be true or false");
    out.automatic = it->get<bool>();
  }
  if (auto it = j.find("windows"); it != j.end() && !it->is_null()) {
    if (!it->is_array() || it->size() > 32) throw ConfigError(w("windows") + " must be a list of at most 32 strings");
    std::vector<std::string> v;
    for (const auto& x : *it) {
      if (!x.is_string()) throw ConfigError(w("windows") + " must be a list of strings");
      load::Window win;
      std::string err;
      if (!load::parse_window(x.get<std::string>(), win, err)) {
        throw ConfigError(w("windows") + ": \"" + x.get<std::string>().substr(0, 80) + "\": " + err);
      }
      v.push_back(x.get<std::string>());
    }
    out.windows = std::move(v);
  }
  get_string(j, "tz", out.tz);
  if (!out.tz.empty() && !load::valid_tz_name(out.tz)) {
    throw ConfigError(w("tz") + " must be a zone name such as Asia/Dhaka");
  }
  if (auto it = j.find("lower"); it != j.end() && !it->is_null()) {
    if (!it->is_number() || it->get<double>() < 0.1 || it->get<double>() > 1.0) {
      throw ConfigError(w("lower") + " must be a number between 0.1 and 1");
    }
    out.lower = it->get<double>();
  }
  auto it = j.find("marks");
  if (it == j.end() || it->is_null()) return;
  if (!it->is_object()) throw ConfigError(w("marks") + " must be an object");
  auto mark = [&](const char* key, double* v, double hi) {
    auto m = it->find(key);
    if (m == it->end() || m->is_null()) return;
    if (!m->is_array() || m->size() != 3) throw ConfigError(w(std::string("marks.") + key) + " must be a list of 3 numbers");
    double tmp[3];
    for (int i = 0; i < 3; ++i) {
      const auto& x = (*m)[static_cast<std::size_t>(i)];
      if (!x.is_number() || x.get<double>() <= 0 || x.get<double>() > hi) {
        throw ConfigError(w(std::string("marks.") + key) + " must hold numbers above 0 and at most " + std::to_string(hi));
      }
      tmp[i] = x.get<double>();
      if (i > 0 && tmp[i] < tmp[i - 1]) {
        throw ConfigError(w(std::string("marks.") + key) + " must not decrease from level 1 to 3");
      }
    }
    for (int i = 0; i < 3; ++i) v[i] = tmp[i];
  };
  mark("sink_eps", out.sink_eps, 1e9);
  mark("sink_fill", out.sink_fill, 1.0);
  mark("outbox", out.outbox, 1e6);
  mark("ring_drops", out.ring_drops, 1e9);
  mark("agent_cpu", out.agent_cpu, 64.0);
  mark("host_cpu", out.host_cpu, 100.0);
}

void parse_collectors(const json& c, CollectorsConfig& out) {
  constexpr double kBig = 1e15;
  if (auto s = section(c, "disk")) {
    get_bool(*s, "disk", "enabled", out.disk.enabled);
    get_int(*s, "disk", "interval_sec", 5, 3600, out.disk.interval_sec);
    get_list(*s, "disk", "ignore_mounts", out.disk.ignore_mounts);
  }
  if (auto s = section(c, "smart")) {
    get_bool(*s, "smart", "enabled", out.smart.enabled);
    get_int(*s, "smart", "interval_sec", 300, 86400, out.smart.interval_sec);
  }
  if (auto s = section(c, "updates")) {
    get_bool(*s, "updates", "enabled", out.updates.enabled);
    get_int(*s, "updates", "interval_sec", 300, 86400, out.updates.interval_sec);
  }
  if (auto s = section(c, "kernel_modules")) {
    get_bool(*s, "kernel_modules", "enabled", out.kernel_modules.enabled);
    get_int(*s, "kernel_modules", "interval_sec", 2, 600, out.kernel_modules.interval_sec);
    get_bool(*s, "kernel_modules", "audit", out.kernel_modules.audit);
  }
  if (auto s = section(c, "ssh")) {
    get_bool(*s, "ssh", "enabled", out.ssh.enabled);
    get_string(*s, "source", out.ssh.source);
    get_string(*s, "auth_log", out.ssh.auth_log);
    const auto& src = out.ssh.source;
    if (src != "auto" && src != "journal" && src != "auth.log") {
      throw ConfigError(where("ssh", "source") + " must be auto, journal or auth.log");
    }
    if (out.ssh.auth_log.empty() || out.ssh.auth_log.front() != '/') {
      throw ConfigError(where("ssh", "auth_log") + " must be an absolute path");
    }
  }
  if (auto s = section(c, "network")) {
    auto& n = out.network;
    get_bool(*s, "network", "enabled", n.enabled);
    get_int(*s, "network", "interval_sec", 1, 300, n.interval_sec);
    get_list(*s, "network", "ignore_interfaces", n.ignore_interfaces);
    get_double(*s, "network", "z", 2.0, 50.0, n.z);
    get_int(*s, "network", "consecutive", 1, 100, n.consecutive);
    get_int(*s, "network", "warmup", 5, 100000, n.warmup);
    get_double(*s, "network", "min_bps", 0, kBig, n.min_bps);
    get_double(*s, "network", "min_pps", 0, kBig, n.min_pps);
    get_double(*s, "network", "min_syn_recv", 0, kBig, n.min_syn_recv);
    get_double(*s, "network", "max_bps", 0, kBig, n.max_bps);
    get_double(*s, "network", "max_pps", 0, kBig, n.max_pps);
    get_double(*s, "network", "max_syn_recv", 0, kBig, n.max_syn_recv);
  }
  if (auto s = section(c, "memsec")) {
    get_bool(*s, "memsec", "enabled", out.memsec.enabled);
    get_int(*s, "memsec", "interval_sec", 30, 86400, out.memsec.interval_sec);
    get_int(*s, "memsec", "max_binaries", 10, 5000, out.memsec.max_binaries);
  }
  if (auto s = section(c, "crashes")) {
    get_bool(*s, "crashes", "enabled", out.crashes.enabled);
    get_string(*s, "source", out.crashes.source);
    const auto& src = out.crashes.source;
    if (src != "auto" && src != "journal" && src != "kmsg") {
      throw ConfigError(where("crashes", "source") + " must be auto, journal or kmsg");
    }
  }
  if (auto s = section(c, "packages")) {
    get_bool(*s, "packages", "enabled", out.packages.enabled);
    get_int(*s, "packages", "interval_sec", 10, 86400, out.packages.interval_sec);
  }
  if (auto s = section(c, "scripts")) {
    get_bool(*s, "scripts", "enabled", out.scripts.enabled);
    get_string(*s, "dir", out.scripts.dir);
    get_int(*s, "scripts", "max_parallel", 1, 16, out.scripts.max_parallel);
    const auto& d = out.scripts.dir;
    if (d.size() < 2 || d.front() != '/' || d.back() == '/' || d.size() > 255 || d.find("/.") != std::string::npos ||
        d.find("//") != std::string::npos) {
      throw ConfigError(where("scripts", "dir") + " must be an absolute path without . or .. parts");
    }
  }
  if (auto s = section(c, "edr")) {
    get_bool(*s, "edr", "enabled", out.edr.enabled);
    get_int(*s, "edr", "alerts_per_minute", 1, 1000, out.edr.alerts_per_minute);
  }
  if (auto s = section(c, "dns")) get_bool(*s, "dns", "enabled", out.dns.enabled);
  if (auto s = section(c, "commands")) {
    get_bool(*s, "commands", "enabled", out.commands.enabled);
    get_string(*s, "scope", out.commands.scope);
    if (out.commands.scope != "all" && out.commands.scope != "root") {
      throw ConfigError(where("commands", "scope") + " must be \"all\" or \"root\"");
    }
    get_int(*s, "commands", "max_per_minute", 10, 10000, out.commands.max_per_minute);
    get_list(*s, "commands", "ignore_services", out.commands.ignore_services);
  }
  if (auto s = section(c, "syslog")) {
    auto& y = out.syslog;
    get_bool(*s, "syslog", "enabled", y.enabled);
    get_string(*s, "source", y.source);
    if (y.source != "auto" && y.source != "journal" && y.source != "file") {
      throw ConfigError(where("syslog", "source") + " must be auto, journal or file");
    }
    get_list(*s, "syslog", "files", y.files);
    for (const auto& f : y.files) {
      if (f.empty() || f.front() != '/') throw ConfigError(where("syslog", "files") + " must hold absolute paths");
    }
    get_int(*s, "syslog", "min_priority", 0, 7, y.min_priority);
    get_list(*s, "syslog", "facilities", y.facilities);
    static const char* kFacilities[] = {"kern",   "user",   "mail",   "daemon", "auth",   "syslog", "lpr",
                                        "news",   "uucp",   "cron",   "authpriv", "ftp",  "ntp",    "security",
                                        "console", "clock", "local0", "local1", "local2", "local3", "local4",
                                        "local5", "local6", "local7"};
    for (const auto& f : y.facilities) {
      if (std::find(std::begin(kFacilities), std::end(kFacilities), f) == std::end(kFacilities)) {
        throw ConfigError(where("syslog", "facilities") + ": unknown facility \"" + f + "\"");
      }
    }
    get_list(*s, "syslog", "programs", y.programs);
    get_list(*s, "syslog", "ignore_programs", y.ignore_programs);
    get_int(*s, "syslog", "max_per_minute", 10, 10000, y.max_per_minute);
  }
}

}

Config parse_config(std::string_view text) {
  json root;
  try {
    root = json::parse(text.begin(), text.end(), nullptr, true, true);
  } catch (const json::exception& e) {
    /* parse_error for bad syntax, out_of_range for numbers too big to hold */
    throw ConfigError(std::string("config: ") + e.what());
  }
  if (!root.is_object()) throw ConfigError("config: top level must be an object");

  Config c;
  get_string(root, "server", c.server);
  get_string(root, "state_dir", c.state_dir);
  get_string(root, "log_level", c.log_level);
  get_string(root, "mode", c.mode);
  get_string(root, "transport", c.transport);
  get_string(root, "ws_url", c.ws_url);
  get_string(root, "ws_ca_file", c.ws_ca_file);
  get_string(root, "profile", c.profile);

  if (auto it = root.find("web"); it != root.end() && !it->is_null()) {
    if (!it->is_object()) throw ConfigError("config: \"web\" must be an object");
    parse_web(*it, c);
  }

  if (auto it = root.find("collectors"); it != root.end() && !it->is_null()) {
    if (!it->is_object()) throw ConfigError("config: \"collectors\" must be an object");
    parse_collectors(*it, c.collectors);
  }

  if (auto it = root.find("databases"); it != root.end() && !it->is_null()) {
    if (!it->is_object()) throw ConfigError("config: \"databases\" must be an object");
    parse_databases(*it, c.databases);
  }
  if (auto it = root.find("emergency_ssh"); it != root.end() && !it->is_null()) {
    if (!it->is_object()) throw ConfigError("config: \"emergency_ssh\" must be an object");
    parse_emergency_ssh(*it, c.emergency_ssh);
  }
  if (auto it = root.find("memforensics"); it != root.end() && !it->is_null()) {
    if (!it->is_object()) throw ConfigError("config: \"memforensics\" must be an object");
    parse_memforensics(*it, c.memforensics);
  }
  if (auto it = root.find("load"); it != root.end() && !it->is_null()) {
    if (!it->is_object()) throw ConfigError("config: \"load\" must be an object");
    parse_load(*it, c.load);
  }

  if (!c.server.empty() && !parse_endpoint(c.server)) {
    throw ConfigError("config: \"server\" must be host:port");
  }
  if (c.transport != "tls" && c.transport != "wss" && c.transport != "auto") {
    throw ConfigError("config: \"transport\" must be tls, wss or auto");
  }
  if (!c.ws_url.empty() && !ws::parse_url(c.ws_url)) {
    throw ConfigError("config: \"ws_url\" must be a wss:// URL");
  }
  if (!c.ws_ca_file.empty() && c.ws_ca_file.front() != '/') {
    throw ConfigError("config: \"ws_ca_file\" must be an absolute path");
  }
  if (c.state_dir.empty() || c.state_dir.front() != '/') {
    throw ConfigError("config: \"state_dir\" must be an absolute path");
  }
  if (c.log_level != "debug" && c.log_level != "info" && c.log_level != "warn" && c.log_level != "error") {
    throw ConfigError("config: \"log_level\" must be debug, info, warn or error");
  }
  if (c.profile != "auto" && c.profile != "minimal" && c.profile != "standard" && c.profile != "full") {
    throw ConfigError("config: \"profile\" must be auto, minimal, standard or full");
  }
  if (c.mode != "none" && c.mode != "php-apache" && c.mode != "php-nginx" && c.mode != "java-tomcat") {
    throw ConfigError("config: \"mode\" must be php-apache, php-nginx, java-tomcat or none");
  }
  return c;
}

Config load_config(const std::string& path) {
  struct stat st {};
  if (::stat(path.c_str(), &st) != 0) {
    log::warn("config ", path, " not found, using defaults");
    return Config{};
  }
  if ((st.st_mode & 0077) != 0) {
    log::warn("config ", path, " is readable by group or others; chmod 0600 recommended");
  }
  auto text = fs::read_file(path, 1u << 20);
  if (!text) throw ConfigError("config: cannot read " + path);
  return parse_config(*text);
}

}
