/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Shared parts of the database change monitors, see db.hpp.
 */

#include "collectors/db.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include "core/fsutil.hpp"
#include "core/http.hpp"
#include "core/log.hpp"

namespace eclipse::collectors::db {

using nlohmann::json;

bool Conn::open(const std::string& socket_path, const std::string& host, int port, std::int64_t deadline,
                std::string& err) {
  close();
  fd_ = http::open_stream(socket_path, host, port, deadline, err);
  return fd_ >= 0;
}

void Conn::close() {
  if (fd_ >= 0) ::close(fd_);
  fd_ = -1;
}

void Conn::adopt(int fd) {
  close();
  fd_ = fd;
}

int Conn::release() {
  const int fd = fd_;
  fd_ = -1;
  return fd;
}

bool Conn::write_all(std::string_view data, std::int64_t deadline, std::string& err) {
  if (fd_ < 0) {
    err = "not connected";
    return false;
  }
  while (!data.empty()) {
    ssize_t n = ::send(fd_, data.data(), data.size(), MSG_NOSIGNAL);
    if (n > 0) {
      data.remove_prefix(static_cast<std::size_t>(n));
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (!http::wait_ready(fd_, POLLOUT, deadline)) {
        err = "send: timed out";
        return false;
      }
      continue;
    }
    err = std::string("send: ") + std::strerror(errno);
    return false;
  }
  return true;
}

bool Conn::read_exact(std::size_t n, std::string& out, std::int64_t deadline, std::string& err) {
  if (fd_ < 0) {
    err = "not connected";
    return false;
  }
  char buf[16384];
  while (n > 0) {
    ssize_t r = ::recv(fd_, buf, std::min(n, sizeof buf), 0);
    if (r > 0) {
      out.append(buf, static_cast<std::size_t>(r));
      n -= static_cast<std::size_t>(r);
      continue;
    }
    if (r == 0) {
      err = "connection closed by the server";
      return false;
    }
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      if (!http::wait_ready(fd_, POLLIN, deadline)) {
        err = "read: timed out";
        return false;
      }
      continue;
    }
    err = std::string("read: ") + std::strerror(errno);
    return false;
  }
  return true;
}

bool Conn::read_some(std::string& out, std::size_t max, std::string& err) {
  if (fd_ < 0) {
    err = "not connected";
    return false;
  }
  char buf[65536];
  std::size_t got = 0;
  while (got < max) {
    ssize_t r = ::recv(fd_, buf, std::min(max - got, sizeof buf), 0);
    if (r > 0) {
      out.append(buf, static_cast<std::size_t>(r));
      got += static_cast<std::size_t>(r);
      continue;
    }
    if (r == 0) {
      err = "connection closed by the server";
      return false;
    }
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
    err = std::string("read: ") + std::strerror(errno);
    return false;
  }
  return true;
}

bool read_password(const std::string& path, std::string& out, std::string& err) {
  out.clear();
  if (path.empty()) return true;
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    err = "cannot open " + path + ": " + std::strerror(errno);
    return false;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    err = path + " is not a regular file";
    return false;
  }
  if ((st.st_mode & 0077) != 0) {
    ::close(fd);
    err = path + " is readable by group or others; chmod 0600";
    return false;
  }
  char buf[1024];
  ssize_t n = ::read(fd, buf, sizeof buf);
  ::close(fd);
  if (n < 0) {
    err = "cannot read " + path;
    return false;
  }
  std::string s(buf, static_cast<std::size_t>(n));
  std::memset(buf, 0, sizeof buf);
  auto nl = s.find_first_of("\r\n");
  if (nl != std::string::npos) s.resize(nl);
  out = std::move(s);
  return true;
}

namespace {

char lc(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

std::string upper_words(std::string_view sql, std::size_t count) {
  /* The first count words in upper case, comments skipped. */
  std::string out;
  std::size_t i = 0, words_seen = 0;
  while (i < sql.size() && words_seen < count) {
    char c = sql[i];
    if (c == '/' && i + 1 < sql.size() && sql[i + 1] == '*') {
      auto end = sql.find("*/", i + 2);
      i = end == std::string_view::npos ? sql.size() : end + 2;
      continue;
    }
    if (c == '-' && i + 1 < sql.size() && sql[i + 1] == '-') {
      auto end = sql.find('\n', i);
      i = end == std::string_view::npos ? sql.size() : end + 1;
      continue;
    }
    if (c == '#') {
      auto end = sql.find('\n', i);
      i = end == std::string_view::npos ? sql.size() : end + 1;
      continue;
    }
    const bool word = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
    if (!word) {
      ++i;
      continue;
    }
    if (!out.empty()) out.push_back(' ');
    while (i < sql.size()) {
      char d = sql[i];
      if (!((d >= 'a' && d <= 'z') || (d >= 'A' && d <= 'Z') || d == '_')) break;
      out.push_back(d >= 'a' && d <= 'z' ? static_cast<char>(d - 'a' + 'A') : d);
      ++i;
    }
    ++words_seen;
  }
  return out;
}

bool starts(std::string_view s, std::string_view p) { return s.substr(0, p.size()) == p; }

}

bool glob(std::string_view p, std::string_view s) {
  /* Iterative matcher with one backtrack point. */
  std::size_t pi = 0, si = 0, star = std::string_view::npos, mark = 0;
  while (si < s.size()) {
    if (pi < p.size() && p[pi] == '*') {
      star = pi++;
      mark = si;
    } else if (pi < p.size() && lc(p[pi]) == lc(s[si])) {
      ++pi;
      ++si;
    } else if (star != std::string_view::npos) {
      pi = star + 1;
      si = ++mark;
    } else {
      return false;
    }
  }
  while (pi < p.size() && p[pi] == '*') ++pi;
  return pi == p.size();
}

const std::vector<std::string>& default_redactions() {
  static const std::vector<std::string> v = {
      "*password*", "*passwd*", "*pass_hash*", "*pwd*",    "*secret*", "*token*",       "*api_key*",
      "*apikey*",   "*private_key*", "*salt*",  "*card_number*", "*cvv*", "*ssn*", "authentication_string"};
  return v;
}

std::string mask_literals(std::string_view sql, std::size_t max) {
  std::string out;
  out.reserve(std::min(sql.size(), max));
  char quote = 0;
  for (std::size_t i = 0; i < sql.size() && out.size() < max; ++i) {
    char c = sql[i];
    if (quote != 0) {
      if (c == '\\' && i + 1 < sql.size()) {
        ++i;
        continue;
      }
      if (c == quote) {
        if (i + 1 < sql.size() && sql[i + 1] == quote) {
          ++i;
          continue;
        }
        out.push_back(c);
        quote = 0;
      }
      continue;
    }
    if (c == '\'' || c == '"') {
      quote = c;
      out.push_back(c);
      out.push_back('?');
      continue;
    }
    out.push_back(c >= 0x20 && c < 0x7f ? c : ' ');
  }
  return out;
}

std::string mask_secrets(std::string_view sql, std::size_t max) {
  /* Like mask_literals, but only literals that can hold a password: after
     BY, PASSWORD, AS, REPLACE or '='. Account names in GRANT, REVOKE and
     DROP USER stay readable. */
  std::string out;
  out.reserve(std::min(sql.size(), max));
  std::string word;
  std::string last;
  char last_sym = 0;
  char quote = 0;
  bool hide = false;
  for (std::size_t i = 0; i < sql.size() && out.size() < max; ++i) {
    char c = sql[i];
    if (quote != 0) {
      bool end = false;
      if (c == '\\' && quote != '`' && i + 1 < sql.size()) {
        if (!hide) {
          out.push_back(c);
          out.push_back(sql[i + 1] >= 0x20 && sql[i + 1] < 0x7f ? sql[i + 1] : ' ');
        }
        ++i;
        continue;
      }
      if (c == quote) {
        if (i + 1 < sql.size() && sql[i + 1] == quote) {
          if (!hide) {
            out.push_back(c);
            out.push_back(c);
          }
          ++i;
          continue;
        }
        end = true;
      }
      if (!hide || end) out.push_back(c >= 0x20 && c < 0x7f ? c : ' ');
      if (end) {
        quote = 0;
        last.clear();
        last_sym = 0;
      }
      continue;
    }
    const bool wordch = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
    if (wordch) {
      word.push_back(c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c);
      out.push_back(c);
      continue;
    }
    if (!word.empty()) {
      last = std::move(word);
      word.clear();
      last_sym = 0;
    }
    if (c == '\'' || c == '"' || c == '`') {
      quote = c;
      hide = c != '`' && (last_sym == '=' || last == "BY" || last == "PASSWORD" || last == "AS" || last == "REPLACE");
      out.push_back(c);
      if (hide) out.push_back('?');
      continue;
    }
    if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
      last_sym = c;
      last.clear();
    }
    out.push_back(c >= 0x20 && c < 0x7f ? c : ' ');
  }
  return out;
}

std::string show_value(std::string_view v, std::size_t max, bool binary) {
  static const char* hex = "0123456789abcdef";
  std::string out;
  if (binary) {
    out = "0x";
    for (unsigned char c : v) {
      if (out.size() + 2 > max) {
        out += "...";
        break;
      }
      out.push_back(hex[c >> 4]);
      out.push_back(hex[c & 15]);
    }
    return out;
  }
  /* UTF-8 is kept, control bytes become '?'. */
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (out.size() >= max) {
      /* Do not cut inside a UTF-8 sequence. */
      while (!out.empty() && (static_cast<unsigned char>(out.back()) & 0xC0) == 0x80) out.pop_back();
      if (!out.empty() && (static_cast<unsigned char>(out.back()) & 0x80) != 0) out.pop_back();
      out += "...";
      break;
    }
    unsigned char c = static_cast<unsigned char>(v[i]);
    out.push_back(c < 0x20 || c == 0x7f ? '?' : static_cast<char>(c));
  }
  return out;
}

Policy::Policy(const DbCommon& common, const DatabasesConfig& all)
    : tables_(common.tables),
      ignore_(common.ignore_tables),
      redact_(common.redact_columns.empty() ? default_redactions() : common.redact_columns),
      users_(common.users),
      ignore_users_(common.ignore_users),
      max_rows_(static_cast<std::size_t>(all.max_rows)),
      max_value_(static_cast<std::size_t>(all.max_value_bytes)),
      bulk_rows_(static_cast<std::uint64_t>(all.bulk_rows)) {}

bool Policy::watched(std::string_view full, std::string_view short_name) const {
  auto any = [&](const std::vector<std::string>& pats) {
    for (const auto& p : pats) {
      if (glob(p, full) || glob(p, short_name)) return true;
    }
    return false;
  };
  if (any(ignore_)) return false;
  return tables_.empty() || any(tables_);
}

bool Policy::user_watched(std::string_view user) const {
  if (user.empty()) return true;
  for (const auto& p : ignore_users_) {
    if (glob(p, user)) return false;
  }
  if (users_.empty()) return true;
  for (const auto& p : users_) {
    if (glob(p, user)) return true;
  }
  return false;
}

/* ---- the dashboard's choice ---- */

namespace {

bool choice_list(const json& v, const std::string& key, std::vector<std::string>& out, std::string& error) {
  if (!v.is_array() || v.size() > kMaxChoiceEntries) {
    error = key + " must be a list of at most " + std::to_string(kMaxChoiceEntries) + " names";
    return false;
  }
  std::vector<std::string> list;
  for (const auto& x : v) {
    bool ok = x.is_string() && !x.get<std::string>().empty() && x.get<std::string>().size() <= 128;
    if (ok) {
      for (unsigned char c : x.get<std::string>()) {
        if (c <= 0x20 || c == 0x7f || c == '"' || c == '\\' || c == '\'' || c == '`') ok = false;
      }
    }
    if (!ok) {
      error = key + " entries are names or globs of 1 to 128 characters without spaces or quotes";
      return false;
    }
    if (std::find(list.begin(), list.end(), x.get<std::string>()) == list.end()) list.push_back(x.get<std::string>());
  }
  out = std::move(list);
  return true;
}

bool engine_ok(const std::string& e) { return e == "mysql" || e == "postgresql"; }

std::string short_text(const std::string& s, std::size_t max) {
  std::string out;
  for (unsigned char c : s) {
    if (out.size() >= max) break;
    out.push_back(c < 0x20 || c == 0x7f ? '?' : static_cast<char>(c));
  }
  return out;
}

}

bool choice_merge(const json& args, WatchChoice& c, std::string& error) {
  if (!args.is_object()) {
    error = "arguments must be an object";
    return false;
  }
  WatchChoice n = c;
  bool reset = false;
  for (auto it = args.begin(); it != args.end(); ++it) {
    const auto& k = it.key();
    const auto& v = it.value();
    if (k == "engine") continue;
    if (k == "reset" || k == "managed") {
      if (!v.is_boolean()) {
        error = k + " must be true or false";
        return false;
      }
      if (k == "reset") reset = v.get<bool>();
      else n.managed = v.get<bool>();
    } else if (k == "tables" || k == "ignore_tables" || k == "users" || k == "ignore_users") {
      auto& dst = k == "tables" ? n.tables : k == "ignore_tables" ? n.ignore_tables : k == "users" ? n.users : n.ignore_users;
      if (!choice_list(v, k, dst, error)) return false;
      n.managed = true;
    } else {
      error = "unknown setting " + short_text(k, 64);
      return false;
    }
  }
  if (reset) n = WatchChoice{};
  c = std::move(n);
  return true;
}

json choice_json(const WatchChoice& c) {
  return {{"managed", c.managed},
          {"tables", c.tables},
          {"ignore_tables", c.ignore_tables},
          {"users", c.users},
          {"ignore_users", c.ignore_users}};
}

DbControl::DbControl(std::string path) : path_(std::move(path)) {}

void DbControl::load() {
  std::map<std::string, WatchChoice> m;
  if (auto t = fs::read_file(path_, 1u << 20)) {
    try {
      const auto j = json::parse(*t);
      for (const char* e : {"mysql", "postgresql"}) {
        auto it = j.find(e);
        if (it == j.end()) continue;
        WatchChoice c;
        std::string err;
        if (choice_merge(*it, c, err)) m[e] = std::move(c);
        else log::warn("databases: ignoring the saved ", e, " choice in ", path_, ": ", err);
      }
    } catch (const std::exception& e) {
      log::warn("databases: ignoring ", path_, ": ", e.what());
    }
  }
  std::lock_guard<std::mutex> lk(mu_);
  m_ = std::move(m);
  ++gen_;
}

json DbControl::apply(const json& args, std::string& error) {
  if (!args.is_object() || !args.contains("engine") || !args["engine"].is_string() ||
      !engine_ok(args["engine"].get<std::string>())) {
    error = "engine must be mysql or postgresql";
    return nullptr;
  }
  const auto engine = args["engine"].get<std::string>();
  std::lock_guard<std::mutex> lk(mu_);
  WatchChoice c = m_[engine];
  if (!choice_merge(args, c, error)) return nullptr;
  auto all = m_;
  all[engine] = c;
  json out = json::object();
  for (const auto& [e, v] : all) {
    if (v.managed) out[e] = choice_json(v);
  }
  try {
    fs::write_file_atomic(path_, out.dump(), 0600);
  } catch (const std::exception& e) {
    error = std::string("cannot save the choice: ") + e.what();
    return nullptr;
  }
  m_ = std::move(all);
  ++gen_;
  /* A new choice is worth a fresh look at what exists. */
  ++disc_[engine];
  return choice_json(c);
}

json DbControl::discover(const json& args, std::string& error) {
  std::string engine;
  if (args.is_object() && args.contains("engine")) {
    if (!args["engine"].is_string() || !engine_ok(args["engine"].get<std::string>())) {
      error = "engine must be mysql or postgresql";
      return nullptr;
    }
    engine = args["engine"].get<std::string>();
  } else if (!args.is_null() && !(args.is_object() && args.empty())) {
    error = "arguments must be {} or {\"engine\": ...}";
    return nullptr;
  }
  std::lock_guard<std::mutex> lk(mu_);
  json done = json::array();
  for (const char* e : {"mysql", "postgresql"}) {
    if (engine.empty() || engine == e) {
      ++disc_[e];
      done.push_back(e);
    }
  }
  return {{"discovering", done}};
}

WatchChoice DbControl::get(const std::string& engine) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = m_.find(engine);
  return it == m_.end() ? WatchChoice{} : it->second;
}

std::uint64_t DbControl::generation() const {
  std::lock_guard<std::mutex> lk(mu_);
  return gen_;
}

std::uint64_t DbControl::discover_generation(const std::string& engine) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = disc_.find(engine);
  return it == disc_.end() ? 0 : it->second;
}

void discovery_add(Discovery& d, const std::string& database, const std::string& table, std::int64_t rows) {
  if (database.empty()) return;
  d.databases.insert(database);
  if (table.empty()) return;
  auto& t = d.tables[database];
  if (auto it = t.find(table); it != t.end()) {
    if (it->second < 0) it->second = rows;
    return;
  }
  std::size_t n = 0;
  for (const auto& [db, list] : d.tables) n += list.size();
  if (n >= kMaxDiscoveredTables) {
    d.truncated = true;
    return;
  }
  t[table] = rows;
}

json discovery_json(const Discovery& d) {
  json dbs = json::array();
  for (const auto& name : d.databases) {
    json tables = json::array();
    if (auto it = d.tables.find(name); it != d.tables.end()) {
      for (const auto& [t, rows] : it->second) {
        json x = {{"name", short_text(t, 128)}};
        if (rows >= 0) x["rows"] = rows;
        tables.push_back(std::move(x));
      }
    }
    dbs.push_back({{"name", short_text(name, 128)}, {"tables", std::move(tables)}});
  }
  json users = json::array();
  bool truncated = d.truncated;
  for (const auto& u : d.users) {
    if (users.size() >= kMaxDiscoveredUsers) {
      truncated = true;
      break;
    }
    users.push_back(short_text(u, 128));
  }
  json j = {{"at", d.at}, {"databases", std::move(dbs)}, {"users", std::move(users)}};
  if (truncated) j["truncated"] = true;
  if (!d.error.empty()) j["error"] = d.error;
  return j;
}

bool Policy::redacted(std::string_view column) const {
  for (const auto& p : redact_) {
    if (glob(p, column)) return true;
  }
  return false;
}

namespace {

const char* kRedacted = "[redacted]";

json cell(const std::optional<std::string>& v, bool redact, const Policy& p) {
  if (!v) return nullptr;
  if (redact) return kRedacted;
  return show_value(*v, p.max_value(), false);
}

int base_severity(const std::string& op) {
  if (op == "insert") return 2;
  if (op == "update") return 3;
  if (op == "delete") return 4;
  if (op == "truncate") return 7;
  return 3;
}

std::string upper(std::string s) {
  for (auto& c : s) {
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
  }
  return s;
}

}

Event make_change_event(const TableChange& c, const Policy& p) {
  Event e;
  e.ts = c.ts;
  e.category = "db";
  e.type = "db.change";
  const std::string table = c.schema.empty() ? c.database + "." + c.table : c.schema + "." + c.table;

  std::vector<bool> redact(c.columns.size());
  for (std::size_t i = 0; i < c.columns.size(); ++i) redact[i] = p.redacted(c.columns[i]);

  json changes = json::array();
  std::vector<std::string> touched;
  std::vector<std::string> touched_redacted;
  auto note = [&](std::size_t i) {
    const auto& name = c.columns[i];
    auto& list = redact[i] ? touched_redacted : touched;
    if (std::find(list.begin(), list.end(), name) == list.end()) list.push_back(name);
  };
  bool cut = false;
  std::size_t budget = 10000;
  const std::size_t n = c.columns.size();
  for (std::size_t r = 0; r < c.rows.size(); ++r) {
    const auto& row = c.rows[r];
    json diff = json::object();
    json key = json::object();
    for (std::size_t i = 0; i < n; ++i) {
      const bool kb = row.has_before && i < row.before.size() && !(i < row.unknown_before.size() && row.unknown_before[i]);
      const bool ka = row.has_after && i < row.after.size() && !(i < row.unknown_after.size() && row.unknown_after[i]);
      std::optional<std::string> none;
      const auto& b = kb ? row.before[i] : none;
      const auto& a = ka ? row.after[i] : none;
      if (i < c.key.size() && c.key[i]) {
        const auto& kv = ka ? a : b;
        if (ka || kb) key[c.columns[i]] = cell(kv, redact[i], p);
      }
      bool changed = false;
      bool old_unknown = false;
      if (c.op == "update") {
        if (!row.has_before) continue; /* handled below */
        /* A minimal before image (binlog_row_image=MINIMAL) has only the
           key; a column in the after image is then reported with "?". */
        old_unknown = ka && !kb;
        changed = ka && (!kb || b != a);
        if (old_unknown && i < c.key.size() && c.key[i]) changed = false;
      } else if (c.op == "insert") {
        changed = ka && a.has_value();
      } else if (c.op == "delete") {
        changed = kb && b.has_value();
      }
      if (!changed) continue;
      note(i);
      json before = c.op == "insert" ? json(nullptr) : old_unknown ? json("?") : cell(b, redact[i], p);
      json after = c.op == "delete" ? json(nullptr) : cell(a, redact[i], p);
      diff[c.columns[i]] = json::array({std::move(before), std::move(after)});
    }
    if (c.op == "update" && !row.has_before) {
      /* Without the old row (PostgreSQL without REPLICA IDENTITY FULL) the
         new values are all that is known. */
      for (std::size_t i = 0; i < n && i < row.after.size(); ++i) {
        if (i < row.unknown_after.size() && row.unknown_after[i]) continue;
        if (i < c.key.size() && c.key[i]) continue;
        note(i);
        diff[c.columns[i]] = json::array({"?", cell(row.after[i], redact[i], p)});
      }
    }
    json item = json::object();
    if (!key.empty()) item["key"] = std::move(key);
    item["diff"] = std::move(diff);
    auto size = item.dump().size();
    if (r >= p.max_rows() || size > budget) {
      cut = true;
      /* Still count which columns the remaining rows touched. */
      continue;
    }
    budget -= size;
    changes.push_back(std::move(item));
  }

  auto& f = e.fields;
  f["engine"] = c.engine;
  f["database"] = c.database;
  if (!c.schema.empty()) f["schema"] = c.schema;
  f["table"] = table;
  f["op"] = c.op;
  f["rows"] = c.row_count;
  f["user"] = c.who.user.empty() ? "unknown" : c.who.user;
  if (!c.who.client.empty()) f["client"] = c.who.client;
  if (!c.who.app.empty()) f["app"] = show_value(c.who.app, 64, false);
  if (!c.who.conn.empty()) f["conn"] = c.who.conn;
  f["identity"] = c.who.source.empty() ? "unknown" : c.who.source;
  json cols = json::array();
  for (const auto& s : touched) cols.push_back(s);
  for (const auto& s : touched_redacted) cols.push_back(s);
  f["columns"] = std::move(cols);
  f["changes"] = std::move(changes);
  if (cut) f["truncated"] = true;
  const bool sensitive = !touched_redacted.empty();
  if (sensitive) {
    json r = json::array();
    for (const auto& s : touched_redacted) r.push_back(s);
    f["redacted"] = std::move(r);
    f["sensitive"] = true;
  }
  const bool bulk = c.row_count >= p.bulk_rows();
  if (bulk) f["bulk"] = true;
  std::string stmt = c.statement.empty() ? c.who.statement : c.statement;
  if (!stmt.empty()) f["statement"] = sensitive ? mask_literals(stmt, 1024) : show_value(stmt, 1024, false);
  if (!c.position.empty()) f["position"] = c.position;

  int sev = base_severity(c.op);
  if (bulk && (c.op == "update" || c.op == "delete")) sev = std::max(sev, 7);
  if (bulk && c.op == "insert") sev = std::max(sev, 4);
  if (sensitive) sev = std::max(sev, 5);
  e.severity = sev;

  std::string who = f["user"].get<std::string>();
  if (!c.who.client.empty()) who += "@" + c.who.client;
  std::string colsum;
  for (std::size_t i = 0; i < touched.size() + touched_redacted.size() && i < 8; ++i) {
    if (!colsum.empty()) colsum += ", ";
    colsum += i < touched.size() ? touched[i] : touched_redacted[i - touched.size()];
  }
  e.raw = upper(c.op) + " " + c.engine + " " + c.database + (c.schema.empty() ? "." : "." + c.schema + ".") + c.table +
          " by " + who + " (" + std::to_string(c.row_count) + (c.row_count == 1 ? " row" : " rows") + ")" +
          (colsum.empty() ? "" : ": " + colsum);
  e.raw = show_value(e.raw, 512, false);
  return e;
}

std::string classify_statement(std::string_view sql, int& severity) {
  const std::string w = upper_words(sql, 3);
  severity = 0;
  if (w.empty()) return "";
  for (const char* skip : {"BEGIN", "COMMIT", "ROLLBACK", "XA", "SAVEPOINT", "RELEASE", "SET TRANSACTION", "FLUSH",
                           "ANALYZE", "OPTIMIZE", "CHECK", "REPAIR", "INSERT", "UPDATE", "DELETE", "REPLACE",
                           "SET TIMESTAMP", "USE"}) {
    if (starts(w, skip)) return "";
  }
  for (const char* priv : {"GRANT", "REVOKE", "CREATE USER", "ALTER USER", "DROP USER", "RENAME USER", "SET PASSWORD",
                           "CREATE ROLE", "DROP ROLE", "SET DEFAULT ROLE"}) {
    if (starts(w, priv)) {
      severity = 7;
      return "db.privilege";
    }
  }
  if (starts(w, "DROP TABLE") || starts(w, "DROP DATABASE") || starts(w, "DROP SCHEMA")) {
    severity = 8;
    return "db.ddl";
  }
  if (starts(w, "TRUNCATE")) {
    severity = 7;
    return "db.ddl";
  }
  for (const char* code : {"CREATE TRIGGER", "CREATE DEFINER", "CREATE PROCEDURE", "CREATE FUNCTION", "CREATE EVENT",
                           "ALTER EVENT", "CREATE OR REPLACE"}) {
    if (starts(w, code)) {
      severity = 6;
      return "db.ddl";
    }
  }
  if (starts(w, "ALTER") || starts(w, "RENAME") || starts(w, "DROP")) {
    severity = 5;
    return "db.ddl";
  }
  if (starts(w, "CREATE")) {
    severity = 4;
    return "db.ddl";
  }
  severity = 3;
  return "db.ddl";
}

void Counters::add(const TableChange& c) {
  ++events;
  if (c.op == "insert") insert += c.row_count;
  else if (c.op == "update") update += c.row_count;
  else if (c.op == "delete") del += c.row_count;
  else if (c.op == "truncate") ++truncate;
}

void Counters::flush(std::int64_t ts, const std::string& prefix, Sink& sink) {
  sink.sample(ts, prefix + ".rows.insert", static_cast<double>(insert));
  sink.sample(ts, prefix + ".rows.update", static_cast<double>(update));
  sink.sample(ts, prefix + ".rows.delete", static_cast<double>(del));
  sink.sample(ts, prefix + ".statements", static_cast<double>(events));
  insert = update = del = truncate = events = 0;
}

/* ---- heavy load (D162) ---- */

std::uint64_t burst_limit(std::uint64_t per_minute, int level) {
  if (level >= 3) return 0;
  if (per_minute == 0) return 0;
  if (level >= 1) return std::max<std::uint64_t>(per_minute / 2, 1);
  return per_minute;
}

void BurstLimiter::send(const Window& w, std::int64_t wall, Sink& sink) {
  Event e;
  e.ts = wall;
  e.category = "db";
  e.type = "db.change.burst";
  e.severity = 4;
  json users = json::object();
  std::string names;
  std::size_t shown = 0;
  for (const auto& [u, n] : w.users) {
    users[u] = n;
    if (shown++ < 5) names += (names.empty() ? "" : ", ") + u;
  }
  const std::string table = w.schema.empty() ? w.database + "." + w.table : w.schema + "." + w.table;
  e.fields = {{"engine", w.engine},
              {"database", w.database},
              {"table", table},
              {"op", w.op},
              {"count", w.count},
              {"rows", w.rows},
              {"users", std::move(users)},
              {"first", w.first},
              {"last", w.last},
              {"limit", w.limit},
              {"load_level", w.level}};
  if (!w.schema.empty()) e.fields["schema"] = w.schema;
  if (w.other_users > 0) e.fields["other_users"] = w.other_users;
  const std::string where = w.schema.empty() ? table : w.database + "." + table;
  e.raw = show_value(std::to_string(w.count) + " more " + upper(w.op) + " changes on " + w.engine + " " + where +
                         " in one minute by " + (names.empty() ? "unknown" : names) +
                         " (" + std::to_string(w.rows) + " rows; one by one up to " + std::to_string(w.limit) +
                         " a minute)",
                     512, false);
  sink.event(std::move(e));
}

bool BurstLimiter::admit(const TableChange& c, bool bulk, int level, std::int64_t now, std::int64_t wall,
                         Sink& sink) {
  const std::string user = c.who.user.empty() ? "unknown" : c.who.user;
  bool new_user = false;
  if (users_.size() < kMaxUsers && users_.insert(user).second) new_user = true;
  if (bulk || c.op == "truncate") return true;
  if (level < 3 && (new_user || per_minute_ == 0)) return true;
  const std::uint64_t limit = burst_limit(per_minute_, level);

  std::string key = c.engine + '\x1f' + c.database + '\x1f' + c.schema + '\x1f' + c.table + '\x1f' + c.op;
  auto it = keys_.find(key);
  if (it != keys_.end() && now - it->second.start >= 60000) {
    if (it->second.count > 0) send(it->second, wall, sink);
    keys_.erase(it);
    it = keys_.end();
  }
  bool overflow = false;
  if (it == keys_.end() && keys_.size() >= kMaxKeys) {
    /* Too many tables at once: the rest share one window. */
    key = c.engine + '\x1f' + c.database + "\x1f\x1f*\x1f" + c.op;
    it = keys_.find(key);
    overflow = true;
  }
  if (it == keys_.end()) {
    Window w;
    w.start = now;
    w.engine = c.engine;
    w.database = c.database;
    w.schema = overflow ? "" : c.schema;
    w.table = overflow ? "*" : c.table;
    w.op = c.op;
    it = keys_.emplace(std::move(key), std::move(w)).first;
  }
  auto& w = it->second;
  if (w.sent < limit) {
    ++w.sent;
    return true;
  }
  ++w.count;
  w.rows += c.row_count;
  if (w.first == 0 || c.ts < w.first) w.first = c.ts;
  w.last = std::max(w.last, c.ts);
  w.limit = limit;
  w.level = std::max(w.level, level);
  if (auto u = w.users.find(user); u != w.users.end()) ++u->second;
  else if (w.users.size() < kMaxBurstUsers) w.users.emplace(user, 1);
  else ++w.other_users;
  ++folded_;
  return false;
}

std::uint64_t BurstLimiter::flush(std::int64_t now, std::int64_t wall, Sink& sink, bool all) {
  std::uint64_t n = 0;
  for (auto it = keys_.begin(); it != keys_.end();) {
    if (!all && now - it->second.start < 60000) {
      ++it;
      continue;
    }
    if (it->second.count > 0) {
      n += it->second.count;
      send(it->second, wall, sink);
    }
    it = keys_.erase(it);
  }
  return n;
}

int slot_high_severity(std::int64_t slot_bytes, std::int64_t limit_bytes) {
  if (limit_bytes <= 0 || slot_bytes <= 0) return 0;
  /* In long double, so no product of two int64 sizes can overflow. */
  const long double ratio = static_cast<long double>(slot_bytes) / static_cast<long double>(limit_bytes);
  if (ratio > 0.8L) return 8;
  if (ratio > 0.5L) return 6;
  return 0;
}

bool parse_pg_size(std::string_view s, std::int64_t& bytes) {
  while (!s.empty() && s.front() == ' ') s.remove_prefix(1);
  while (!s.empty() && s.back() == ' ') s.remove_suffix(1);
  if (s.empty()) return false;
  bool neg = false;
  if (s.front() == '-') {
    neg = true;
    s.remove_prefix(1);
  }
  std::int64_t v = 0;
  std::size_t i = 0;
  for (; i < s.size() && s[i] >= '0' && s[i] <= '9'; ++i) {
    if (v > (std::int64_t{1} << 40)) return false;
    v = v * 10 + (s[i] - '0');
  }
  if (i == 0) return false;
  s.remove_prefix(i);
  while (!s.empty() && s.front() == ' ') s.remove_prefix(1);
  if (neg) {
    if (!s.empty() || v != 1) return false;
    bytes = -1;
    return true;
  }
  /* A unit such as "8kB" (pg_settings) multiplies. */
  std::int64_t mul = 1;
  std::size_t j = 0;
  std::int64_t pre = 0;
  for (; j < s.size() && s[j] >= '0' && s[j] <= '9'; ++j) pre = pre * 10 + (s[j] - '0');
  if (j > 0) {
    if (pre <= 0 || pre > 1024) return false;
    mul = pre;
    s.remove_prefix(j);
  }
  std::int64_t unit = 0;
  if (s.empty() || s == "B") unit = 1;
  else if (s == "kB") unit = std::int64_t{1} << 10;
  else if (s == "MB") unit = std::int64_t{1} << 20;
  else if (s == "GB") unit = std::int64_t{1} << 30;
  else if (s == "TB") unit = std::int64_t{1} << 40;
  else return false;
  const long double r = static_cast<long double>(v) * static_cast<long double>(mul) * static_cast<long double>(unit);
  if (r > 9.0e18L) return false;
  bytes = v * mul * unit;
  return true;
}

}
