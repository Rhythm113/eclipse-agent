/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Database change monitors (Phase 5), the parts both engines share: a
 * socket with deadlines, table filters, redaction and the db.change event.
 *
 * MySQL is read as a replica: the agent asks for the row-based binlog and
 * decodes it (mysql.cpp). PostgreSQL is read through a logical replication
 * slot with the pgoutput plugin (postgres.cpp). Both speak the wire
 * protocol directly over OpenSSL, so the agent needs no client library.
 */

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "core/config.hpp"

namespace eclipse::collectors::db {

/* Bounds-checked reader over a wire message. Every read past the end
   returns zero or empty and sets bad, so a parser checks bad once at the
   end instead of before every field. */
struct Reader {
  std::string_view s;
  bool bad = false;

  explicit Reader(std::string_view in) : s(in) {}
  /* The reader only borrows its input; a temporary string would dangle. */
  explicit Reader(std::string&&) = delete;
  bool need(std::size_t n) {
    if (s.size() < n) {
      bad = true;
      s = {};
      return false;
    }
    return true;
  }
  std::uint64_t le(std::size_t n) {
    if (!need(n)) return 0;
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < n; ++i) v |= static_cast<std::uint64_t>(static_cast<unsigned char>(s[i])) << (8 * i);
    s.remove_prefix(n);
    return v;
  }
  std::uint64_t be(std::size_t n) {
    if (!need(n)) return 0;
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < n; ++i) v = (v << 8) | static_cast<unsigned char>(s[i]);
    s.remove_prefix(n);
    return v;
  }
  std::uint8_t u8() { return static_cast<std::uint8_t>(le(1)); }
  std::string_view take(std::size_t n) {
    if (!need(n)) return {};
    auto r = s.substr(0, n);
    s.remove_prefix(n);
    return r;
  }
  /* NUL-terminated string. */
  std::string_view cstr() {
    auto z = s.find('\0');
    if (z == std::string_view::npos) {
      bad = true;
      s = {};
      return {};
    }
    auto r = s.substr(0, z);
    s.remove_prefix(z + 1);
    return r;
  }
  /* MySQL length-encoded integer. 0xfb (NULL) sets is_null. */
  std::uint64_t lenenc(bool* is_null = nullptr) {
    if (!need(1)) return 0;
    auto c = static_cast<unsigned char>(s[0]);
    s.remove_prefix(1);
    if (c < 0xfb) return c;
    if (c == 0xfb) {
      if (is_null != nullptr) *is_null = true;
      else bad = true;
      return 0;
    }
    if (c == 0xfc) return le(2);
    if (c == 0xfd) return le(3);
    if (c == 0xfe) return le(8);
    bad = true;
    return 0;
  }
  std::string_view lenenc_str() { return take(static_cast<std::size_t>(std::min<std::uint64_t>(lenenc(), 1u << 30))); }
  bool empty() const { return s.empty(); }
};

/* A stream socket to a unix socket or a loopback TCP port. The descriptor
   is non-blocking; the blocking helpers wait at most until the deadline,
   a mono_now_ms() value. */
class Conn {
 public:
  Conn() = default;
  ~Conn() { close(); }
  Conn(const Conn&) = delete;
  Conn& operator=(const Conn&) = delete;

  bool open(const std::string& socket_path, const std::string& host, int port, std::int64_t deadline,
            std::string& err);
  void close();
  int fd() const { return fd_; }
  bool is_open() const { return fd_ >= 0; }
  /* A socket the broker logged in (D311), and the hand-over back. */
  void adopt(int fd);
  int release();

  bool write_all(std::string_view data, std::int64_t deadline, std::string& err);
  /* Appends exactly n bytes to out, waiting for them. */
  bool read_exact(std::size_t n, std::string& out, std::int64_t deadline, std::string& err);
  /* Appends whatever can be read now, at most max bytes. False on EOF or
     an error; true with nothing appended when no data is waiting. */
  bool read_some(std::string& out, std::size_t max, std::string& err);

 private:
  int fd_ = -1;
};

/* Reads the first line of a password file. It must be a regular file not
   readable by group or others. */
bool read_password(const std::string& path, std::string& out, std::string& err);

/* '*' matches any run of characters, case is ignored. */
bool glob(std::string_view pattern, std::string_view s);

/* Default column patterns whose values are never sent. */
const std::vector<std::string>& default_redactions();

/* Replaces the content of every quoted string in a statement with '?', so
   a password in "UPDATE users SET pw='x'" or "ALTER USER .. BY 'x'" does
   not leave the host. */
std::string mask_literals(std::string_view sql, std::size_t max);
/* Masks only the literals that can hold a password (after BY, PASSWORD,
   AS, REPLACE or '='); for GRANT, REVOKE and user statements. */
std::string mask_secrets(std::string_view sql, std::size_t max);

/* Cut, printable value for an event; binary data becomes hex. */
std::string show_value(std::string_view v, std::size_t max, bool binary);

/* One row change: old and new values by column, absent when not known
   (an insert has no old row, a delete no new one). */
struct RowChange {
  std::vector<std::optional<std::string>> before;
  std::vector<std::optional<std::string>> after;
  bool has_before = false;
  bool has_after = false;
  /* Columns whose value is unknown in this image (PostgreSQL unchanged
     TOAST); indexes into the column list. */
  std::vector<bool> unknown_before, unknown_after;
};

struct Identity {
  std::string user;          /* database account */
  std::string client;        /* client host or address, "local" for a socket */
  std::string app;           /* program or application_name */
  std::string conn;          /* thread id or backend pid */
  std::string source;        /* performance_schema | trigger | transaction | unknown */
  std::string statement;     /* from the identity source, if any */
};

/* Everything one statement did to one table. */
struct TableChange {
  std::string engine;        /* mysql | postgresql */
  std::string database;
  std::string schema;        /* PostgreSQL schema; empty for MySQL */
  std::string table;
  std::string op;            /* insert | update | delete | truncate */
  std::vector<std::string> columns;
  std::vector<bool> key;     /* primary or replica identity key columns */
  std::vector<RowChange> rows;
  std::uint64_t row_count = 0;  /* all rows, also those not kept */
  std::string statement;
  std::string position;      /* binlog file:pos or LSN */
  std::int64_t ts = 0;
  Identity who;
};

/* Table filter and redaction for one engine. */
class Policy {
 public:
  Policy(const DbCommon& common, const DatabasesConfig& all);
  /* name is "db.table" (MySQL) or "db.schema.table" (PostgreSQL); the
     filters are tried on both the full name and "schema.table". */
  bool watched(std::string_view full, std::string_view short_name) const;
  bool redacted(std::string_view column) const;
  /* Whether a change made by this account is sent (users and
     ignore_users); an unknown account (empty) always is. */
  bool user_watched(std::string_view user) const;
  std::size_t max_rows() const { return max_rows_; }
  std::size_t max_value() const { return max_value_; }
  std::uint64_t bulk_rows() const { return bulk_rows_; }

 private:
  std::vector<std::string> tables_, ignore_, redact_, users_, ignore_users_;
  std::size_t max_rows_, max_value_;
  std::uint64_t bulk_rows_;
};

/* ---- the dashboard's choice (Phase 20) ---- */

/* What the Database page chose for one engine. managed is false until a
   choice is made; agent.conf then decides. */
struct WatchChoice {
  bool managed = false;
  std::vector<std::string> tables, ignore_tables, users, ignore_users;
};

/* At most this many entries in one list of a choice. */
inline constexpr std::size_t kMaxChoiceEntries = 1000;

/* Checks and merges db.set arguments into c; false and error when they are
   not valid, and c is then unchanged. */
bool choice_merge(const nlohmann::json& args, WatchChoice& c, std::string& error);
nlohmann::json choice_json(const WatchChoice& c);

/* agent.conf settings with a dashboard choice laid over them. */
template <class T>
T with_choice(T conf, const WatchChoice& c) {
  if (c.managed) {
    conf.tables = c.tables;
    conf.ignore_tables = c.ignore_tables;
    conf.users = c.users;
    conf.ignore_users = c.ignore_users;
  }
  return conf;
}

/* The dashboard's choices of both engines, kept in state_dir/databases.json
   (0600), and the discovery requests. Commands arrive on the session
   thread, the collectors read on theirs. */
class DbControl {
 public:
  explicit DbControl(std::string path);
  void load();
  /* db.set {"engine": "mysql" | "postgresql", "tables", "ignore_tables",
     "users", "ignore_users"}; {"engine", "reset": true} goes back to
     agent.conf. Returns the engine's choice as saved. */
  nlohmann::json apply(const nlohmann::json& args, std::string& error);
  /* db.discover {"engine"?}: discover again soon. */
  nlohmann::json discover(const nlohmann::json& args, std::string& error);
  WatchChoice get(const std::string& engine) const;
  /* Bumps on every change of a choice. */
  std::uint64_t generation() const;
  /* Bumps on every db.discover (and db.set) for the engine. */
  std::uint64_t discover_generation(const std::string& engine) const;

 private:
  std::string path_;
  mutable std::mutex mu_;
  std::map<std::string, WatchChoice> m_;
  std::map<std::string, std::uint64_t> disc_;
  std::uint64_t gen_ = 1;
};

/* What discovery found, for the "discovery" key of a db_* section: the
   databases, their tables (name -> estimated rows, -1 when not known) and
   the accounts. */
struct Discovery {
  std::int64_t at = 0;
  std::set<std::string> databases;
  std::map<std::string, std::map<std::string, std::int64_t>> tables;
  std::set<std::string> users;
  bool truncated = false;
  std::string error;
};
inline constexpr std::size_t kMaxDiscoveredTables = 1000;
inline constexpr std::size_t kMaxDiscoveredUsers = 200;
/* Adds a database and, unless table is empty, one of its tables; past
   the limit the table is left out and truncated is set. */
void discovery_add(Discovery& d, const std::string& database, const std::string& table, std::int64_t rows);
nlohmann::json discovery_json(const Discovery& d);

/* Builds the db.change event, at most about 12 KB of fields. */
Event make_change_event(const TableChange& c, const Policy& p);

/* A DDL or account statement seen in the MySQL binlog. kind is db.ddl or
   db.privilege; empty when the statement is neither. */
std::string classify_statement(std::string_view sql, int& severity);

/* Per-minute row counters, reported as db.<prefix>.rows.<op>. */
struct Counters {
  std::uint64_t insert = 0, update = 0, del = 0, truncate = 0, events = 0;
  void add(const TableChange& c);
  void flush(std::int64_t ts, const std::string& prefix, Sink& sink);
};

/* ---- heavy load (PLAN 14.13, D162) ---- */

/* Limits db.change events per database, table and operation to
   burst_per_minute in a minute (halved at load level 1 and up); past it the
   rest of the minute is counted and sent as one db.change.burst when the
   minute closes. Bulk changes (and truncate) always go one by one, and so
   does the first change of an account not seen before, except at load
   level 3 where only bulk changes do. Schema and privilege changes are
   their own events and never pass through here. Reading the binlog or the
   slot never waits on it. One collector thread uses it. */
class BurstLimiter {
 public:
  explicit BurstLimiter(std::uint64_t per_minute) : per_minute_(per_minute) {}
  /* True when the change is sent as its own event; false when it was
     folded into the burst of its key. now is a mono_now_ms() value; a
     burst whose minute closed is sent to sink first. */
  bool admit(const TableChange& c, bool bulk, int level, std::int64_t now, std::int64_t wall, Sink& sink);
  /* Sends db.change.burst for every key whose minute closed (all keys when
     all is set) and returns how many changes those events folded. */
  std::uint64_t flush(std::int64_t now, std::int64_t wall, Sink& sink, bool all = false);
  /* Changes folded since start. */
  std::uint64_t folded() const { return folded_; }
  std::size_t keys() const { return keys_.size(); }

  static constexpr std::size_t kMaxKeys = 4096;
  static constexpr std::size_t kMaxUsers = 4096;
  static constexpr std::size_t kMaxBurstUsers = 20;

 private:
  struct Window {
    std::int64_t start = 0;
    std::uint64_t sent = 0;
    std::uint64_t count = 0;   /* folded changes */
    std::uint64_t rows = 0;    /* rows of the folded changes */
    std::int64_t first = 0, last = 0;
    std::string engine, database, schema, table, op;
    std::map<std::string, std::uint64_t> users;
    std::uint64_t other_users = 0;
    std::uint64_t limit = 0;
    int level = 0;
  };
  static void send(const Window& w, std::int64_t wall, Sink& sink);
  std::uint64_t per_minute_;
  std::map<std::string, Window> keys_;
  std::set<std::string> users_;
  std::uint64_t folded_ = 0;
};

/* The burst limit at a load level: halved at 1 and up (at least 1), 0 at
   level 3 (only bulk changes go one by one); per_minute 0 means no limit
   below level 3. */
std::uint64_t burst_limit(std::uint64_t per_minute, int level);

/* How full a replication slot is (D180): 0 below 50 % of the limit, 6 above
   50 %, 8 above 80 %; the db.slot.high severity. limit <= 0 (unbounded or
   unknown) gives 0. */
int slot_high_severity(std::int64_t slot_bytes, std::int64_t limit_bytes);

/* PostgreSQL size settings such as max_slot_wal_keep_size as SHOW prints
   them ("1GB", "512MB", "-1", "0"); false when not understood. */
bool parse_pg_size(std::string_view s, std::int64_t& bytes);

}
