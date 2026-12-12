/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * PostgreSQL change monitor (Phase 5). For each listed database the agent
 * opens a logical replication connection, keeps a replication slot with
 * the built-in pgoutput plugin and reads the row changes of the tables in
 * the publication: old and new value of every column, by table.
 *
 * Who made a change is not in the WAL. The setup script
 * (packaging/postgres-setup.sql) adds a statement trigger to each watched
 * table that writes the session user, client address, application name,
 * backend pid and statement into the WAL as a logical message with the
 * prefix "eclipse". pgoutput passes these messages on in transaction
 * order, so the message just before a change names who made it. Without
 * the trigger the user is reported as unknown.
 *
 * The slot keeps WAL on the server until the agent confirms it, so a
 * restart resumes where it stopped. A slot that was dropped or lost
 * (max_slot_wal_keep_size) is reported as a db.gap event and made again.
 * The agent reads max_slot_wal_keep_size on connect and every 10 minutes
 * and reports an unbounded one (db.slot.unbounded) and a slot holding
 * more than half of it (db.slot.high); it never changes the setting
 * (D180). Removing the package drops the slots (cleanup below).
 */

#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "collectors/db.hpp"
#include "core/config.hpp"
#include "core/state.hpp"

namespace eclipse::collectors::postgres {

/* SCRAM-SHA-256 (RFC 5802, RFC 7677) without channel binding. */
class Scram {
 public:
  /* PostgreSQL ignores the user name in SCRAM and expects it empty. */
  Scram(const std::string& user, std::string password, std::string client_nonce);
  std::string client_first() const;
  /* Computes the final message from the server-first message. */
  bool client_final(std::string_view server_first, std::string& out, std::string& err);
  /* Checks the server signature in the server-final message. */
  bool verify(std::string_view server_final) const;

 private:
  std::string user_, password_, nonce_;
  std::string server_signature_;
};

std::string md5_password(std::string_view user, std::string_view password, std::string_view salt);

/* The SCRAM-SHA-256 verifier PostgreSQL stores for a password, for ALTER
   ROLE ... PASSWORD, so the clear password never reaches the server's
   logs: SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>. Empty
   when the derivation fails. */
std::string scram_verifier(std::string_view password, std::string_view salt, int iterations = 4096);

/* LSN as PostgreSQL writes it: two hex halves, "16/B374D848". */
std::string lsn_text(std::uint64_t lsn);
bool parse_lsn(std::string_view s, std::uint64_t& out);

/* Microseconds since 2000-01-01 to Unix milliseconds. */
std::int64_t pg_time_ms(std::int64_t us);

/* One tuple of a pgoutput message. unknown marks unchanged TOAST values,
   which pgoutput does not send. */
struct Tuple {
  std::vector<std::optional<std::string>> values;
  std::vector<bool> unknown;
};
bool parse_tuple(db::Reader& r, Tuple& out);

/* A protocol v3 client: startup, password, simple queries, and the
   messages of a replication stream. */
class Client {
 public:
  struct Result {
    std::vector<std::string> names;
    std::vector<std::vector<std::optional<std::string>>> rows;
    std::string sqlstate;  /* set on a server error */
    std::string message;
  };

  /* replication adds replication=database to the startup packet. */
  bool connect(const PgOptions& o, const std::string& database, const std::string& password, bool replication,
               std::int64_t deadline, std::string& err);
  void close();
  bool is_open() const { return conn_.is_open(); }
  int fd() const { return conn_.fd(); }
  const std::string& server_version() const { return version_; }
  int server_version_num() const { return version_num_; }

  /* false on a transport error; a server error fills sqlstate/message. */
  bool query(const std::string& sql, Result& out, std::int64_t deadline, std::string& err);
  /* Sends START_REPLICATION and waits for the CopyBoth response. */
  bool start_copy(const std::string& sql, Result& out, std::int64_t deadline, std::string& err);

  bool send(char type, std::string_view payload, std::int64_t deadline, std::string& err);
  bool read_message(char& type, std::string& payload, std::int64_t deadline, std::string& err);

  db::Conn& conn() { return conn_; }

 private:
  bool authenticate(const PgOptions& o, const std::string& password, std::int64_t deadline, std::string& err);
  db::Conn conn_;
  std::string version_;
  int version_num_ = 0;
};

/* The broker's side of db_connect (PLAN 14.23.3, D311): reads the password
   file, logs in and returns the socket (facts: version, version_num), or
   -1 with err. */
int broker_login(const PgOptions& o, const std::string& database, bool replication, nlohmann::json& facts,
                 std::string& err);

/* Section data shared by the collectors of all databases; they run on one
   thread, the lock is for safety only. */
struct Shared {
  std::mutex mu;
  std::map<std::string, nlohmann::json> databases;
  /* what each collector's discovery found (Phase 20) */
  std::map<std::string, db::Discovery> found;
};

/* Drops the agent's replication slot in every database of o with the
   agent's own account (D180): package removal (not upgrade), forget and
   db-cleanup. With all it also stops watching every table
   (eclipse.sync_watch) and drops the publication and the eclipse schema,
   which needs their owner; it is never automatic. A dropped slot is marked
   in state, so a later install reports one db.gap "slot dropped at
   removal". Never throws and never blocks: each line of out is a result,
   or for a step that failed the SQL to run by hand. Returns the number of
   steps that failed. */
int cleanup(const PgOptions& o, bool all, StateStore* state, std::vector<std::string>& out);

class PostgresCollector : public Collector {
 public:
  /* control: the dashboard's choice and discovery requests (Phase 20);
     may be null, then agent.conf alone decides. */
  PostgresCollector(const PgOptions& o, const DatabasesConfig& all, std::string database, StateStore* state,
                    std::shared_ptr<Shared> shared, std::shared_ptr<db::DbControl> control = nullptr);
  ~PostgresCollector() override;
  const char* name() const override { return name_.c_str(); }
  std::int64_t interval_ms() const override { return 1000; }
  std::int64_t first_delay_ms() const override { return 2500; }
  void tick(std::int64_t wall_ms, Sink& sink) override;
  int fd() const override;
  void on_readable(std::int64_t wall_ms, Sink& sink) override;

 private:
  struct Relation {
    std::string schema, table;
    char identity = 'd';
    std::vector<std::string> columns;
    std::vector<bool> key;    /* primary key, for the event */
    std::vector<bool> ident;  /* replica identity columns, as sent */
    bool watched = true;
  };

  bool start(std::int64_t now, std::int64_t wall, Sink& sink);
  void stop(const std::string& why, std::int64_t now);
  bool ensure_slot(std::int64_t now, std::int64_t wall, Sink& sink, std::int64_t deadline);
  bool check_setup(std::int64_t now, std::int64_t deadline);
  bool control(std::int64_t deadline);
  void gap(std::int64_t wall, Sink& sink, const std::string& reason);
  void report(Sink& sink, bool notify);
  void primary_key(std::uint32_t oid, Relation& rel);
  void send_status(bool reply, std::int64_t now);
  void handle_copy(std::string_view m, std::int64_t wall, Sink& sink);
  void handle_logical(std::string_view m, std::int64_t wall, Sink& sink);
  void add_row(std::uint32_t oid, const std::string& op, db::RowChange row, Sink& sink);
  void flush_pending(Sink& sink);
  void apply_choice();
  void discover(std::int64_t now, std::int64_t wall);
  void sync_publication(std::int64_t deadline);
  void read_slot_limit(std::int64_t now, std::int64_t deadline);
  void slot_events(std::int64_t now, std::int64_t wall, Sink& sink);

  PgOptions conf_; /* as in agent.conf */
  PgOptions opt_;  /* with the dashboard's choice */
  DatabasesConfig all_;
  db::Policy policy_;
  std::shared_ptr<db::DbControl> control_;
  bool managed_ = false;
  std::uint64_t choice_gen_ = 0;
  std::uint64_t disc_gen_ = 0;
  std::int64_t last_discover_ = 0;
  bool discovered_ = false;
  /* this database's tables as (schema, table), for sync_watch */
  std::vector<std::pair<std::string, std::string>> rels_;
  bool rels_truncated_ = false;
  std::string sync_;      /* last sync result, for the section */
  std::uint64_t skipped_users_ = 0;
  std::string database_;
  std::string name_;
  std::string slot_;
  std::string key_;
  std::string metric_;
  StateStore* state_;
  std::shared_ptr<Shared> shared_;
  std::string password_;

  Client ctl_;
  Client repl_;
  bool streaming_ = false;
  std::int64_t next_try_ = 0;
  std::int64_t backoff_ = 5000;
  std::int64_t last_rx_ = 0;
  std::int64_t last_status_ = 0;
  std::int64_t last_minute_ = 0;
  std::int64_t last_report_ = 0;
  std::int64_t last_check_ = 0;

  /* stream framing */
  std::string in_;
  std::uint64_t skip_ = 0;
  std::uint64_t dropped_ = 0;

  /* positions */
  std::uint64_t saved_lsn_ = 0;
  std::uint64_t received_ = 0;
  std::uint64_t flushed_ = 0;
  bool had_slot_state_ = false;

  /* decoding */
  std::map<std::uint32_t, Relation> relations_;
  bool in_txn_ = false;
  bool txn_damaged_ = false;
  std::uint32_t xid_ = 0;
  std::int64_t commit_ts_ = 0;
  std::uint64_t final_lsn_ = 0;
  db::Identity who_;
  std::optional<db::TableChange> pending_;
  std::uint32_t pending_oid_ = 0;
  std::int64_t lag_sec_ = 0;

  /* inventory */
  std::string status_ = "starting";
  std::string error_;
  std::string reported_;
  /* last_event_wall_ as last sent; a newer one is sent within a minute. */
  std::int64_t reported_event_ = 0;
  std::string wal_level_;
  bool messages_ok_ = true;
  bool identity_installed_ = false;
  std::vector<std::string> problems_;
  std::uint64_t pub_tables_ = 0;
  std::vector<std::string> not_full_;
  std::vector<std::string> no_trigger_;
  std::int64_t slot_bytes_ = -1;
  db::Counters counters_;
  std::int64_t last_event_wall_ = 0;

  /* D180: the slot was dropped at package removal (state), and
     max_slot_wal_keep_size in bytes (-1 unbounded, 0 not known). */
  bool slot_dropped_ = false;
  std::int64_t slot_limit_ = 0;
  bool idle_timeout_off_ = false; /* PostgreSQL 18+: idle_replication_slot_timeout = 0 */
  std::int64_t last_limit_check_ = 0;
  std::int64_t last_unbounded_ = 0;
  std::int64_t last_high_ = 0;
  /* D162: changes past db.burst_per_minute fold into db.change.burst. */
  db::BurstLimiter burst_;
};

}
