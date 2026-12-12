/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * PHP discovery and session file reading (docs/WEB.md, PHP sessions).
 */

#include "collectors/php.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include "collectors/scripts.hpp"
#include "core/fsutil.hpp"
#include "core/privops.hpp"

namespace eclipse::collectors::php {

using nlohmann::json;

namespace {

constexpr std::size_t kMaxIni = 1u << 20;
constexpr std::size_t kMaxName = 64;
constexpr int kMaxDepth = 32;
constexpr int kDefaultLifetime = 1440;
constexpr std::size_t npos = std::string_view::npos;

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

bool ends_with(std::string_view s, std::string_view tail) {
  return s.size() >= tail.size() && s.substr(s.size() - tail.size()) == tail;
}

bool starts_with(std::string_view s, std::string_view head) { return s.substr(0, head.size()) == head; }

bool is_digit(char c) { return c >= '0' && c <= '9'; }

/* "8.3", "7.4": the folder names under /etc/php. */
bool is_version(const std::string& v) {
  const auto dot = v.find('.');
  if (dot == std::string::npos || dot == 0 || dot + 1 == v.size() || v.size() > 8) return false;
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (i != dot && !is_digit(v[i])) return false;
  }
  return true;
}

bool parse_int(std::string_view s, int& out) {
  if (s.empty() || s.size() > 9) return false;
  int v = 0;
  for (char c : s) {
    if (!is_digit(c)) return false;
    v = v * 10 + (c - '0');
  }
  out = v;
  return true;
}

template <typename F>
void each_line(std::string_view text, F&& f) {
  std::size_t pos = 0;
  while (pos < text.size()) {
    auto nl = text.find('\n', pos);
    if (nl == npos) nl = text.size();
    f(text.substr(pos, nl - pos));
    pos = nl + 1;
  }
}

/* "key = value" with the value unquoted; an unquoted ';' starts a comment,
   as in PHP's own ini parser. */
bool ini_pair(std::string_view line, std::string& key, std::string& value) {
  const std::string t = fs::trim(line);
  if (t.empty() || t[0] == ';' || t[0] == '#' || t[0] == '[') return false;
  const auto eq = t.find('=');
  if (eq == std::string::npos) return false;
  key = fs::trim(std::string_view(t).substr(0, eq));
  std::string v = fs::trim(std::string_view(t).substr(eq + 1));
  if (!v.empty() && (v[0] == '"' || v[0] == '\'')) {
    const auto end = v.find(v[0], 1);
    v = end == std::string::npos ? v.substr(1) : v.substr(1, end - 1);
  } else if (const auto sc = v.find(';'); sc != std::string::npos) {
    v = fs::trim(std::string_view(v).substr(0, sc));
  }
  value = std::move(v);
  return !key.empty();
}

bool apply_session(const std::string& key, const std::string& value, SessionIni& s) {
  if (key == "session.save_handler") {
    s.save_handler = value;
  } else if (key == "session.save_path") {
    s.save_path = value;
  } else if (key == "session.serialize_handler") {
    s.serialize_handler = value;
  } else if (key == "session.gc_maxlifetime") {
    int v = 0;
    if (parse_int(value, v) && v > 0) s.lifetime = v;
  } else {
    return false;
  }
  return true;
}

void overlay(SessionIni& base, const SessionIni& over) {
  if (!over.save_handler.empty()) base.save_handler = over.save_handler;
  if (!over.save_path.empty()) base.save_path = over.save_path;
  if (!over.serialize_handler.empty()) base.serialize_handler = over.serialize_handler;
  if (over.lifetime > 0) base.lifetime = over.lifetime;
}

void fill_defaults(SessionIni& s, const std::string& path) {
  if (s.save_handler.empty()) s.save_handler = "files";
  if (s.save_path.empty()) s.save_path = path;
  if (s.serialize_handler.empty()) s.serialize_handler = "php";
  if (s.lifetime <= 0) s.lifetime = kDefaultLifetime;
}

/* php.ini, then every conf.d file (.ini) in name order, as PHP reads them. */
bool read_ini_dir(const std::string& ini, const std::string& conf_d, SessionIni& s) {
  auto text = fs::read_file(ini, kMaxIni);
  if (!text) return false;
  parse_ini_session(*text, s);
  for (const auto& n : list_dir(conf_d)) {
    if (!ends_with(n, ".ini")) continue;
    if (auto more = fs::read_file(conf_d + "/" + n, kMaxIni)) parse_ini_session(*more, s);
  }
  return true;
}

std::vector<Pool> read_pools(const std::string& dir, const SessionIni& fpm) {
  std::vector<Pool> out;
  for (const auto& n : list_dir(dir)) {
    if (!ends_with(n, ".conf")) continue;
    auto text = fs::read_file(dir + "/" + n, kMaxIni);
    if (!text) continue;
    for (auto& p : parse_pool_conf(*text)) {
      SessionIni s = fpm;
      overlay(s, p.session);
      p.session = std::move(s);
      out.push_back(std::move(p));
    }
  }
  return out;
}

std::string first_existing(const std::string& root, std::initializer_list<std::string> paths) {
  for (const auto& p : paths) {
    if (fs::exists(root + p)) return p;
  }
  return "";
}

/* For a pool, inherited is the handler of php-fpm itself, which applies
   when the pool does not set one. */
json ini_json(const SessionIni& s, const std::string& inherited = "files") {
  json j = {{"save_handler", s.save_handler},
            {"serialize_handler", s.serialize_handler},
            {"lifetime_sec", s.lifetime}};
  /* Another handler's save_path is a connection string that may hold a
     password (redis "tcp://host:6379?auth=..."), so only folders are sent. */
  if ((s.save_handler.empty() ? inherited : s.save_handler) == "files") j["save_path"] = s.save_path;
  return j;
}

void add_unique(std::vector<std::string>& v, const std::string& s) {
  if (std::find(v.begin(), v.end(), s) == v.end()) v.push_back(s);
}

/* ---- serialized values ---- */

bool read_len(std::string_view d, std::size_t& pos, std::size_t& out) {
  std::size_t v = 0;
  const std::size_t start = pos;
  while (pos < d.size() && is_digit(d[pos])) {
    if (pos - start >= 10) return false;
    v = v * 10 + static_cast<std::size_t>(d[pos] - '0');
    ++pos;
  }
  out = v;
  return pos > start;
}

bool expect(std::string_view d, std::size_t& pos, char c) {
  if (pos >= d.size() || d[pos] != c) return false;
  ++pos;
  return true;
}

/* At "X:len:\"" (any type letter X): the quoted bytes, pos after the
   closing quote. */
bool read_quoted(std::string_view d, std::size_t& pos, std::string_view& out) {
  std::size_t len = 0;
  pos += 2;
  if (!read_len(d, pos, len) || !expect(d, pos, ':') || !expect(d, pos, '"')) return false;
  if (len > d.size() - pos) return false;
  out = d.substr(pos, len);
  pos += len;
  return expect(d, pos, '"');
}

bool skip_value(std::string_view d, std::size_t& pos, int depth);

/* "count:{" then 2 * count values then "}". */
bool skip_pairs(std::string_view d, std::size_t& pos, int depth) {
  std::size_t n = 0;
  if (!read_len(d, pos, n) || !expect(d, pos, ':') || !expect(d, pos, '{')) return false;
  for (std::size_t i = 0; i < 2 * n; ++i) {
    if (!skip_value(d, pos, depth + 1)) return false;
  }
  return expect(d, pos, '}');
}

bool skip_value(std::string_view d, std::size_t& pos, int depth) {
  if (depth > kMaxDepth || pos + 1 >= d.size()) return false;
  const char t = d[pos];
  if (t == 'N') {
    if (d[pos + 1] != ';') return false;
    pos += 2;
    return true;
  }
  if (d[pos + 1] != ':') return false;
  std::string_view s;
  switch (t) {
    case 'b':
    case 'i':
    case 'd':
    case 'r':
    case 'R': {
      const auto e = d.find(';', pos + 2);
      if (e == npos) return false;
      pos = e + 1;
      return true;
    }
    case 's':
    case 'E':
      return read_quoted(d, pos, s) && expect(d, pos, ';');
    case 'a':
      pos += 2;
      return skip_pairs(d, pos, depth);
    case 'O':
      return read_quoted(d, pos, s) && expect(d, pos, ':') && skip_pairs(d, pos, depth);
    case 'C': {
      std::size_t len = 0;
      if (!read_quoted(d, pos, s) || !expect(d, pos, ':') || !read_len(d, pos, len) || !expect(d, pos, ':') ||
          !expect(d, pos, '{') || len > d.size() - pos)
        return false;
      pos += len;
      return expect(d, pos, '}');
    }
    default:
      return false;
  }
}

void add_name(std::vector<std::string>& names, std::string_view raw) {
  if (names.size() >= kMaxVars) return;
  std::string n;
  for (char c : raw.substr(0, kMaxName)) {
    const auto u = static_cast<unsigned char>(c);
    n.push_back(u >= 0x20 && u < 0x7f ? c : '?');
  }
  names.push_back(std::move(n));
}

/* name|value name|value ... ("!name|" is an unset name, no value). */
bool parse_php(std::string_view d, std::vector<std::string>& names) {
  std::size_t pos = 0;
  while (pos < d.size()) {
    const auto bar = d.find('|', pos);
    if (bar == npos || bar == pos) return false;
    const bool unset = d[pos] == '!';
    add_name(names, d.substr(unset ? pos + 1 : pos, bar - pos - (unset ? 1 : 0)));
    pos = bar + 1;
    if (!unset && !skip_value(d, pos, 0)) return false;
  }
  return true;
}

/* a:N:{key;value...}: serialize($_SESSION). */
bool parse_php_serialize(std::string_view d, std::vector<std::string>& names) {
  std::size_t pos = 0, n = 0;
  if (!starts_with(d, "a:")) return false;
  pos = 2;
  if (!read_len(d, pos, n) || !expect(d, pos, ':') || !expect(d, pos, '{')) return false;
  for (std::size_t i = 0; i < n; ++i) {
    if (pos + 1 >= d.size()) return false;
    if (d[pos] == 's' && d[pos + 1] == ':') {
      std::string_view key;
      if (!read_quoted(d, pos, key) || !expect(d, pos, ';')) return false;
      add_name(names, key);
    } else if (d[pos] == 'i' && d[pos + 1] == ':') {
      const auto e = d.find(';', pos + 2);
      if (e == npos) return false;
      add_name(names, d.substr(pos + 2, e - pos - 2));
      pos = e + 1;
    } else {
      return false;
    }
    if (!skip_value(d, pos, 1)) return false;
  }
  return expect(d, pos, '}') && pos == d.size();
}

/* <length byte><name><value>; a length with the high bit set is unset. */
bool parse_php_binary(std::string_view d, std::vector<std::string>& names) {
  std::size_t pos = 0;
  while (pos < d.size()) {
    const auto b = static_cast<unsigned char>(d[pos]);
    const bool unset = (b & 0x80) != 0;
    const std::size_t len = b & 0x7f;
    ++pos;
    if (len == 0 || len > d.size() - pos) return false;
    add_name(names, d.substr(pos, len));
    pos += len;
    if (!unset && !skip_value(d, pos, 0)) return false;
  }
  return true;
}

bool parse_with(std::string_view d, const std::string& handler, std::vector<std::string>& names) {
  if (handler == "php") return parse_php(d, names);
  if (handler == "php_serialize") return parse_php_serialize(d, names);
  if (handler == "php_binary") return parse_php_binary(d, names);
  return false;
}

}

void parse_ini_session(std::string_view ini, SessionIni& s) {
  std::string key, value;
  each_line(ini, [&](std::string_view line) {
    if (ini_pair(line, key, value)) (void)apply_session(key, value, s);
  });
}

std::vector<Pool> parse_pool_conf(std::string_view text) {
  std::vector<Pool> out;
  bool in_pool = false;
  std::string key, value;
  each_line(text, [&](std::string_view line) {
    const std::string t = fs::trim(line);
    if (!t.empty() && t[0] == '[') {
      const auto end = t.find(']');
      const std::string name = end == std::string::npos ? std::string() : fs::trim(std::string_view(t).substr(1, end - 1));
      in_pool = !name.empty() && name != "global";
      if (in_pool) {
        Pool p;
        p.name = name;
        out.push_back(std::move(p));
      }
      return;
    }
    if (!in_pool || !ini_pair(t, key, value)) return;
    Pool& p = out.back();
    if (key == "listen") {
      p.listen = value;
      return;
    }
    for (std::string_view prefix : {"php_value[", "php_admin_value["}) {
      if (starts_with(key, prefix) && ends_with(key, "]")) {
        const std::string inner = key.substr(prefix.size(), key.size() - prefix.size() - 1);
        (void)apply_session(fs::trim(inner), value, p.session);
      }
    }
  });
  for (auto& p : out) {
    for (std::string* v : {&p.listen, &p.session.save_path}) {
      for (auto at = v->find("$pool"); at != std::string::npos; at = v->find("$pool", at + p.name.size())) {
        v->replace(at, 5, p.name);
      }
    }
  }
  return out;
}

std::vector<Install> discover(const std::string& root) {
  std::vector<Install> out;
  /* Debian and Ubuntu (ondrej/php too): one folder per version. */
  const std::string etc = root + "/etc/php";
  for (const auto& v : list_dir(etc)) {
    if (!is_version(v)) continue;
    Install in;
    in.version = v;
    const std::string base = etc + "/" + v;
    const std::string def = "/var/lib/php/sessions";
    SessionIni* slots[] = {&in.fpm, &in.apache2, &in.cli};
    const char* sapis[] = {"fpm", "apache2", "cli"};
    for (std::size_t i = 0; i < 3; ++i) {
      const std::string dir = base + "/" + sapis[i];
      if (read_ini_dir(dir + "/php.ini", dir + "/conf.d", *slots[i])) in.sapis.push_back(sapis[i]);
      fill_defaults(*slots[i], def);
    }
    if (fs::exists(root + "/usr/sbin/php-fpm" + v)) in.fpm_binary = "/usr/sbin/php-fpm" + v;
    if (fs::exists(root + "/usr/bin/php" + v)) in.cli_binary = "/usr/bin/php" + v;
    const std::string mod = "/usr/lib/apache2/modules/libphp" + v + ".so";
    if (fs::exists(root + mod)) in.apache_module = mod;
    in.apache_enabled = !in.apache_module.empty() && fs::exists(root + "/etc/apache2/mods-enabled/php" + v + ".load");
    in.pools = read_pools(base + "/fpm/pool.d", in.fpm);
    if (in.sapis.empty() && in.fpm_binary.empty() && in.cli_binary.empty() && in.apache_module.empty()) continue;
    out.push_back(std::move(in));
  }
  /* RHEL and its rebuilds: one PHP, its php.ini shared by every SAPI. */
  if (fs::exists(root + "/etc/php.ini")) {
    Install in;
    in.version = "system";
    SessionIni s;
    (void)read_ini_dir(root + "/etc/php.ini", root + "/etc/php.d", s);
    fill_defaults(s, "/var/lib/php/session");
    in.fpm = in.apache2 = in.cli = s;
    in.fpm_binary = first_existing(root, {"/usr/sbin/php-fpm"});
    in.cli_binary = first_existing(root, {"/usr/bin/php"});
    in.apache_module = first_existing(root, {"/usr/lib64/httpd/modules/libphp.so", "/usr/lib64/httpd/modules/libphp8.so",
                                             "/usr/lib64/httpd/modules/libphp7.so"});
    if (!in.apache_module.empty()) {
      for (const auto& n : list_dir(root + "/etc/httpd/conf.modules.d")) {
        if (n.find("php") != std::string::npos) in.apache_enabled = true;
      }
    }
    if (!in.fpm_binary.empty()) in.sapis.push_back("fpm");
    if (!in.apache_module.empty()) in.sapis.push_back("apache2");
    in.sapis.push_back("cli");
    in.pools = read_pools(root + "/etc/php-fpm.d", in.fpm);
    out.push_back(std::move(in));
  }
  /* SUSE: /etc/php8 (or php7) with one folder per SAPI, like Debian
     (Phase 22d). */
  for (const char* major : {"8", "7"}) {
    const std::string base = root + "/etc/php" + major;
    if (!fs::exists(base)) continue;
    Install in;
    in.version = major;
    const std::string def = std::string("/var/lib/php") + major + "/sessions";
    SessionIni* slots[] = {&in.fpm, &in.apache2, &in.cli};
    const char* sapis[] = {"fpm", "apache2", "cli"};
    for (std::size_t i = 0; i < 3; ++i) {
      const std::string dir = base + "/" + sapis[i];
      if (read_ini_dir(dir + "/php.ini", dir + "/conf.d", *slots[i])) in.sapis.push_back(sapis[i]);
      fill_defaults(*slots[i], def);
    }
    in.fpm_binary = first_existing(root, {"/usr/sbin/php-fpm"});
    in.cli_binary = first_existing(root, {std::string("/usr/bin/php") + major, "/usr/bin/php"});
    in.apache_module = first_existing(root, {std::string("/usr/lib64/apache2/mod_php") + major + ".so"});
    if (!in.apache_module.empty()) {
      auto sys = fs::read_file(root + "/etc/sysconfig/apache2", 1u << 16);
      in.apache_enabled = sys && sys->find(std::string("php") + major) != std::string::npos;
    }
    in.pools = read_pools(base + "/fpm/php-fpm.d", in.fpm);
    if (in.sapis.empty() && in.fpm_binary.empty() && in.cli_binary.empty() && in.apache_module.empty()) continue;
    out.push_back(std::move(in));
  }
  /* Alpine: /etc/php83 and its siblings, one php.ini shared by every SAPI
     (Phase 22d). PHP's own default session folder is /tmp. */
  for (const auto& n : list_dir(root + "/etc")) {
    if (n.size() != 5 || n.compare(0, 3, "php") != 0 || n[3] < '5' || n[3] > '9' || n[4] < '0' || n[4] > '9') continue;
    const std::string tag = n.substr(3); /* "83" */
    const std::string base = root + "/etc/" + n;
    if (!fs::exists(base + "/php.ini")) continue;
    Install in;
    in.version = tag.substr(0, 1) + "." + tag.substr(1);
    SessionIni sess;
    (void)read_ini_dir(base + "/php.ini", base + "/conf.d", sess);
    fill_defaults(sess, "/tmp");
    in.fpm = in.apache2 = in.cli = sess;
    in.fpm_binary = first_existing(root, {"/usr/sbin/php-fpm" + tag});
    in.cli_binary = first_existing(root, {"/usr/bin/php" + tag});
    in.apache_module = first_existing(root, {"/usr/lib/apache2/mod_php" + tag + ".so"});
    in.apache_enabled = !in.apache_module.empty() && fs::exists(root + "/etc/apache2/conf.d/php" + tag + "-module.conf");
    if (!in.fpm_binary.empty()) in.sapis.push_back("fpm");
    if (!in.apache_module.empty()) in.sapis.push_back("apache2");
    in.sapis.push_back("cli");
    in.pools = read_pools(base + "/php-fpm.d", in.fpm);
    out.push_back(std::move(in));
  }
  return out;
}

json discovery_json(const std::vector<Install>& installs) {
  json arr = json::array();
  for (const auto& in : installs) {
    json j = {{"version", in.version},
              {"sapis", in.sapis},
              {"fpm_binary", in.fpm_binary},
              {"cli_binary", in.cli_binary},
              {"apache_module", in.apache_module},
              {"apache_enabled", in.apache_enabled}};
    json sess = json::object();
    for (const auto& sapi : in.sapis) {
      sess[sapi] = ini_json(sapi == "fpm" ? in.fpm : sapi == "apache2" ? in.apache2 : in.cli);
    }
    j["session"] = std::move(sess);
    json pools = json::array();
    for (const auto& p : in.pools) {
      pools.push_back({{"name", p.name}, {"listen", p.listen}, {"session", ini_json(p.session, in.fpm.save_handler)}});
    }
    j["pools"] = std::move(pools);
    arr.push_back(std::move(j));
  }
  return arr;
}

std::string save_dir(const std::string& save_path, int& depth) {
  depth = 0;
  const auto last = save_path.rfind(';');
  if (last == std::string::npos) return save_path;
  int n = 0;
  if (parse_int(fs::trim(std::string_view(save_path).substr(0, save_path.find(';'))), n)) depth = n;
  return fs::trim(std::string_view(save_path).substr(last + 1));
}

std::vector<Target> targets(const std::vector<Install>& installs, const std::vector<std::string>& versions) {
  std::vector<Target> out;
  auto add = [&out](const std::string& version, const std::string& label, const SessionIni& s) {
    Target t;
    if (s.save_handler != "files") {
      t.note = "save handler " + s.save_handler + ": sessions are not files on this host";
    } else {
      int depth = 0;
      t.path = save_dir(s.save_path, depth);
      if (t.path.empty()) t.path = "/tmp";
      if (depth > 0) t.note = "sessions are kept " + std::to_string(depth) + " folders deep, which is not listed";
    }
    for (auto& o : out) {
      if (o.path == t.path && o.note == t.note) {
        add_unique(o.versions, version);
        add_unique(o.pools, label);
        o.lifetime = std::max(o.lifetime, s.lifetime);
        if (o.serialize_handler.empty()) o.serialize_handler = s.serialize_handler;
        return;
      }
    }
    t.versions = {version};
    t.pools = {label};
    t.lifetime = s.lifetime;
    t.serialize_handler = s.serialize_handler;
    out.push_back(std::move(t));
  };
  for (const auto& in : installs) {
    if (!versions.empty() && std::find(versions.begin(), versions.end(), in.version) == versions.end()) continue;
    for (const auto& p : in.pools) add(in.version, in.version + "/" + p.name, p.session);
    if (in.pools.empty() && !in.fpm_binary.empty()) add(in.version, in.version + "/fpm", in.fpm);
    if (in.apache_enabled) add(in.version, in.version + "/apache", in.apache2);
  }
  return out;
}

bool session_var_names(std::string_view data, const std::string& handler, std::vector<std::string>& names) {
  names.clear();
  if (data.empty()) return true;
  if (parse_with(data, handler, names)) return true;
  /* The data may come from another handler than the one configured (a
     pool override, an ini_set in the application). */
  std::vector<std::string> partial = std::move(names);
  for (const char* h : {"php", "php_serialize", "php_binary"}) {
    if (handler == h) continue;
    names.clear();
    if (parse_with(data, h, names)) return true;
  }
  names = std::move(partial);
  return false;
}

std::string session_hash(std::string_view id) { return scripts::sha256_hex(id).substr(0, 12); }

std::optional<std::string> read_prefix(const std::string& path, std::size_t max) {
  /* 0600 session files come from the broker in collect (D314). */
  const int fd = privops::open_read(path, O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) return std::nullopt;
  std::string out;
  out.resize(max);
  std::size_t got = 0;
  while (got < max) {
    const ssize_t n = ::read(fd, out.data() + got, max - got);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      return std::nullopt;
    }
    if (n == 0) break;
    got += static_cast<std::size_t>(n);
  }
  ::close(fd);
  out.resize(got);
  return out;
}

std::int64_t birth_time_ms(const std::string& path) {
#if defined(STATX_BTIME) && defined(__GLIBC__) && (__GLIBC__ > 2 || __GLIBC_MINOR__ >= 28)
  struct statx sx {};
  if (::statx(AT_FDCWD, path.c_str(), AT_SYMLINK_NOFOLLOW, STATX_BTIME, &sx) == 0 && (sx.stx_mask & STATX_BTIME) != 0) {
    return static_cast<std::int64_t>(sx.stx_btime.tv_sec) * 1000 + sx.stx_btime.tv_nsec / 1000000;
  }
#endif
  (void)path;
  return -1;
}

std::vector<Target> watch_list(const std::vector<Install>& installs, const std::vector<std::string>& versions,
                               const std::string& config_path, bool config_changed) {
  auto list = targets(installs, versions);
  int longest = 0;
  for (const auto& in : installs) {
    longest = std::max({longest, in.fpm.lifetime, in.apache2.lifetime});
    for (const auto& p : in.pools) longest = std::max(longest, p.session.lifetime);
  }
  bool listable = false, have_cfg = false;
  for (const auto& t : list) {
    listable = listable || t.note.empty();
    have_cfg = have_cfg || t.path == config_path;
  }
  if (!have_cfg && !config_path.empty() && (config_changed || !listable)) {
    Target t;
    t.path = config_path;
    t.pools = {"config"};
    t.lifetime = longest > 0 ? longest : 1440;
    t.serialize_handler = "php";
    list.push_back(std::move(t));
  }
  return list;
}

}
