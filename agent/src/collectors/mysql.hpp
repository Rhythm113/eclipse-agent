/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * MySQL change monitor (Phase 5). The agent connects like a replica,
 * asks for the row-based binary log with COM_BINLOG_DUMP and decodes the
 * row events itself: the old and new value of every column, by table.
 *
 * Who made a change is not in the binary log. The BEGIN of a transaction
 * carries the connection (thread) id, and the agent keeps a map of thread
 * id to account, client host and program from performance_schema, polled
 * every thread_poll_ms and looked up again on a miss. A connection that
 * is gone before the agent reads its commit is reported as unknown.
 *
 * The binlog position is saved after every commit, so a restart resumes
 * where it stopped. A position the server has purged is reported as a
 * db.gap event and the stream restarts at the current end.
 */

#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "collectors/collector.hpp"
#include "collectors/db.hpp"
#include "core/config.hpp"
#include "core/state.hpp"

namespace eclipse::collectors::mysql {

/* Authentication scrambles. nonce is the 20-byte server challenge. */
std::string native_scramble(std::string_view password, std::string_view nonce);
std::string sha2_scramble(std::string_view password, std::string_view nonce);

/* Column types used by the decoder. */
enum Type : std::uint8_t {
  kDecimal = 0,
  kTiny = 1,
  kShort = 2,
  kLong = 3,
  kFloat = 4,
  kDouble = 5,
  kNull = 6,
  kTimestamp = 7,
  kLongLong = 8,
  kInt24 = 9,
  kDate = 10,
  kTime = 11,
  kDatetime = 12,
  kYear = 13,
  kNewDate = 14,
  kVarchar = 15,
  kBit = 16,
  kTimestamp2 = 17,
  kDatetime2 = 18,
  kTime2 = 19,
  kVector = 242,
  kJson = 245,
  kNewDecimal = 246,
  kEnum = 247,
  kSet = 248,
  kTinyBlob = 249,
  kMediumBlob = 250,
  kLongBlob = 251,
  kBlob = 252,
  kVarString = 253,
  kString = 254,
  kGeometry = 255,
};

struct Column {
  std::uint8_t type = 0;
  std::uint8_t m0 = 0, m1 = 0;  /* table map metadata bytes */
  bool is_unsigned = false;
  bool binary = false;          /* binary collation (63) */
  bool charset_known = false;
  std::string name;
  bool key = false;
  std::vector<std::string> enum_values;  /* ENUM or SET names, if logged */
};

struct TableMap {
  std::uint64_t id = 0;
  std::string db;
  std::string table;
  std::vector<Column> cols;
  bool names_known = false;
  bool key_known = false;
};

/* body is the event after the 19-byte header and without a checksum;
   post_len is the TABLE_MAP post-header length from the format event. */
bool parse_table_map(std::string_view body, std::size_t post_len, TableMap& out);

/* Real type and length of a STRING column (ENUM and SET hide in it). */
void string_type(const Column& c, std::uint8_t& type, std::uint32_t& length);

/* Decimal in MySQL's binary format. */
bool decode_decimal(db::Reader& r, int precision, int scale, std::string& out);

/* MySQL binary JSON to text. */
bool decode_json(std::string_view data, std::string& out);

/* One column value, as text; binary data becomes 0x-hex. */
bool decode_value(db::Reader& r, const Column& c, std::string& out);

struct RowsEvent {
  std::uint64_t table_id = 0;
  std::uint16_t flags = 0;
  std::string op;  /* insert | update | delete */
  std::vector<db::RowChange> rows;
  std::uint64_t row_count = 0;
};

/* Decodes a rows event (v1 or v2) against its table map. At most
   keep rows are stored; row_count counts them all. */
bool parse_rows(std::string_view body, std::uint8_t type, std::size_t post_len, const TableMap& tm, std::size_t keep,
                RowsEvent& out, std::string& err);

/* A text-protocol client: enough for queries and a binlog stream. */
class Client {
 public:
  struct Result {
    std::vector<std::string> names;
    std::vector<std::vector<std::optional<std::string>>> rows;
    std::uint16_t error = 0;
    std::string message;
  };

  bool connect(const MysqlOptions& o, const std::string& password, std::int64_t deadline, std::string& err);
  void close();
  bool is_open() const { return conn_.is_open(); }
  int fd() const { return conn_.fd(); }
  std::uint32_t thread_id() const { return thread_id_; }
  const std::string& server_version() const { return version_; }

  /* false on a transport error; a server error fills error/message. */
  bool query(const std::string& sql, Result& out, std::int64_t deadline, std::string& err);
  bool command(std::uint8_t cmd, std::string_view arg, std::int64_t deadline, std::string& err);

  /* Packet layer. read_packet assembles packets split at 16 MB. */
  bool write_packet(std::string_view payload, std::int64_t deadline, std::string& err);
  bool read_packet(std::string& payload, std::int64_t deadline, std::string& err);

  db::Conn& conn() { return conn_; }

 private:
  bool authenticate(const MysqlOptions& o, const std::string& password, std::int64_t deadline, std::string& err);
  db::Conn conn_;
  std::uint8_t seq_ = 0;
  std::uint32_t thread_id_ = 0;
  std::string version_;
};

/* The broker's side of db_connect (PLAN 14.23.3, D311): reads the password
   file, logs in and returns the socket (facts: version, thread_id), or -1
   with err. */
int broker_login(const MysqlOptions& o, nlohmann::json& facts, std::string& err);

class MysqlCollector : public Collector {
 public:
  /* control: the dashboard's choice and discovery requests (Phase 20);
     may be null, then agent.conf alone decides. */
  MysqlCollector(const MysqlOptions& o, const DatabasesConfig& all, StateStore* state,
                 std::shared_ptr<db::DbControl> control = nullptr);
  ~MysqlCollector() override;
  const char* name() const override { return "mysql"; }
  std::int64_t interval_ms() const override { return 1000; }
  std::int64_t first_delay_ms() const override { return 2000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;
  int fd() const override;
  void on_readable(std::int64_t wall_ms, Sink& sink) override;

 private:
  struct Who {
    std::string user, host, program;
    std::int64_t seen = 0;
  };
  struct Pending {
    db::TableChange change;
    std::uint64_t table_id = 0;
  };

  bool start(std::int64_t now, Sink& sink);
  void stop(const std::string& why, std::int64_t now);
  void report(std::int64_t wall, Sink& sink, bool notify);
  void poll_threads(std::int64_t now, std::uint32_t only);
  db::Identity identity(std::uint32_t thread, std::int64_t now);
  void fill_names(TableMap& tm, std::int64_t now);
  void handle_packet(std::string_view p, std::int64_t wall, Sink& sink);
  void handle_event(std::string_view ev, std::int64_t wall, Sink& sink);
  void flush_statement(std::int64_t wall, Sink& sink);
  void save_position();
  void apply_choice();
  void discover(std::int64_t now, std::int64_t wall);

  MysqlOptions conf_; /* as in agent.conf */
  MysqlOptions opt_;  /* with the dashboard's choice */
  DatabasesConfig all_;
  db::Policy policy_;
  std::shared_ptr<db::DbControl> control_;
  bool managed_ = false;
  std::uint64_t choice_gen_ = 0;
  std::uint64_t disc_gen_ = 0;
  std::int64_t last_discover_ = 0;
  db::Discovery found_;
  /* tables and accounts seen in the change stream, for discovery */
  std::set<std::string> seen_tables_;
  std::set<std::string> seen_users_;
  std::uint64_t skipped_users_ = 0;
  StateStore* state_;
  std::string password_;

  Client ctl_;
  Client dump_;
  bool streaming_ = false;
  std::int64_t next_try_ = 0;
  std::int64_t backoff_ = 5000;
  std::int64_t last_rx_ = 0;
  std::int64_t last_threads_ = 0;
  std::int64_t last_lookup_ = 0;
  std::int64_t last_minute_ = 0;
  std::int64_t last_report_ = 0;

  /* stream framing */
  std::string in_;
  std::string payload_;
  bool dropping_ = false;
  std::uint64_t dropped_events_ = 0;

  /* binlog decoding */
  bool checksum_ = false;
  std::vector<std::uint8_t> post_len_;
  std::string file_;
  std::uint64_t pos_ = 0;
  std::string saved_file_;
  std::uint64_t saved_pos_ = 0;
  std::map<std::uint64_t, TableMap> maps_;
  std::uint32_t thread_ = 0;
  std::string rows_query_;
  std::vector<Pending> pending_;
  std::int64_t event_ts_ = 0;
  std::int64_t lag_sec_ = 0;
  bool warned_compressed_ = false;

  /* identity and names */
  std::map<std::uint32_t, Who> threads_;
  bool threads_ok_ = true;
  struct Names {
    std::vector<std::string> names;
    std::vector<bool> key;
    std::int64_t at = 0;
  };
  std::map<std::string, Names> names_;

  /* inventory */
  std::string status_ = "starting";
  std::string error_;
  std::string reported_;
  /* last_event_wall_ as last sent; a newer one is sent within a minute. */
  std::int64_t reported_event_ = 0;
  std::map<std::string, std::string> vars_;
  std::vector<std::string> problems_;
  db::Counters counters_;
  std::uint64_t tables_seen_ = 0;
  std::int64_t last_event_wall_ = 0;
  /* D162: changes past db.burst_per_minute fold into db.change.burst. */
  db::BurstLimiter burst_;
};

}
