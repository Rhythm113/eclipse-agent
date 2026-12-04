/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Tests for the database change monitors (Phase 5): the shared redaction
 * and event code, the MySQL binlog value decoders, the pgoutput tuple
 * parser, LSN text, SCRAM-SHA-256 and the "databases" config block; and
 * the Database page's choice and discovery (Phase 20); the change burst
 * limiter (D162) and the replication slot checks (D180).
 */

#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <string>
#include <vector>

#include "check.hpp"
#include "collectors/db.hpp"
#include "collectors/mysql.hpp"
#include "collectors/postgres.hpp"
#include "core/config.hpp"

using namespace eclipse;
using namespace eclipse::collectors;
using nlohmann::json;

namespace {

std::string bytes(std::initializer_list<int> v) {
  std::string s;
  for (int b : v) s.push_back(static_cast<char>(b));
  return s;
}

void put_be(std::string& s, std::uint64_t v, int n) {
  for (int i = n - 1; i >= 0; --i) s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

db::TableChange customer_update() {
  db::TableChange c;
  c.engine = "mysql";
  c.database = "shop";
  c.table = "customers";
  c.op = "update";
  c.columns = {"id", "name", "password_hash", "city"};
  c.key = {true, false, false, false};
  db::RowChange r;
  r.has_before = r.has_after = true;
  r.before = {std::string("7"), std::string("Ana"), std::string("old-hash"), std::string("Dhaka")};
  r.after = {std::string("7"), std::string("Ana B"), std::string("new-hash"), std::string("Dhaka")};
  c.rows.push_back(r);
  c.row_count = 1;
  c.statement = "UPDATE customers SET name='Ana B', password_hash='new-hash' WHERE id=7";
  c.ts = 1700000000000;
  c.who.user = "clerk";
  c.who.client = "127.0.0.1";
  c.who.source = "performance_schema";
  return c;
}

}

TEST_CASE("db: glob ignores case and matches runs") {
  CHECK(db::glob("*password*", "user_PASSWORD_hash"));
  CHECK(db::glob("ssn", "SSN"));
  CHECK(!db::glob("ssn", "ssn_last4"));
  CHECK(db::glob("shop.*", "shop.orders"));
  CHECK(!db::glob("shop.*", "shopx"));
}

TEST_CASE("db: default redactions cover password columns") {
  DbCommon common;
  DatabasesConfig all;
  db::Policy p(common, all);
  CHECK(p.redacted("password_hash"));
  CHECK(p.redacted("api_key"));
  CHECK(p.redacted("authentication_string"));
  CHECK(!p.redacted("name"));

  common.redact_columns = {"*ssn*"};
  db::Policy own(common, all);
  CHECK(own.redacted("ssn"));
  /* A list of one's own replaces the defaults. */
  CHECK(!own.redacted("password_hash"));
}

TEST_CASE("db: mask_literals hides every quoted value") {
  auto s = db::mask_literals("UPDATE u SET pw='hunter2', n=\"x\" WHERE id=1", 200);
  CHECK(s.find("hunter2") == std::string::npos);
  CHECK(s.find("\"x\"") == std::string::npos);
  CHECK(s.find("UPDATE u SET pw=") != std::string::npos);
}

TEST_CASE("db: mask_secrets keeps account names and hides passwords") {
  CHECK_EQ(db::mask_secrets("GRANT SELECT ON shop.* TO 'clerk'@'127.0.0.1'", 200),
           std::string("GRANT SELECT ON shop.* TO 'clerk'@'127.0.0.1'"));

  auto created = db::mask_secrets("CREATE USER 'ana'@'%' IDENTIFIED BY 'S3cret!'", 200);
  CHECK(created.find("'ana'@'%'") != std::string::npos);
  CHECK(created.find("S3cret") == std::string::npos);

  auto hashed = db::mask_secrets("ALTER USER 'ana'@'%' IDENTIFIED WITH caching_sha2_password AS 'abcdef'", 200);
  CHECK(hashed.find("abcdef") == std::string::npos);
  CHECK(hashed.find("'ana'") != std::string::npos);

  auto set = db::mask_secrets("SET PASSWORD FOR 'ana'@'%' = 'n3w'", 200);
  CHECK(set.find("n3w") == std::string::npos);
  CHECK(set.find("'ana'") != std::string::npos);

  /* A doubled quote does not end the literal early. */
  auto esc = db::mask_secrets("CREATE USER 'b'@'%' IDENTIFIED BY 'it''s'", 200);
  CHECK(esc.find("it''s") == std::string::npos);
  CHECK(esc.find("'b'@'%'") != std::string::npos);
}

TEST_CASE("db: change event carries user, diff and redaction") {
  DbCommon common;
  DatabasesConfig all;
  db::Policy p(common, all);
  auto e = db::make_change_event(customer_update(), p);
  CHECK_EQ(e.type, std::string("db.change"));
  CHECK_EQ(e.category, std::string("db"));
  const auto& f = e.fields;
  CHECK_EQ(f["user"].get<std::string>(), std::string("clerk"));
  CHECK_EQ(f["client"].get<std::string>(), std::string("127.0.0.1"));
  CHECK_EQ(f["table"].get<std::string>(), std::string("shop.customers"));
  CHECK_EQ(f["rows"].get<std::uint64_t>(), 1u);
  const auto& ch = f["changes"][0];
  CHECK_EQ(ch["key"]["id"].get<std::string>(), std::string("7"));
  CHECK(ch["diff"]["name"] == json::array({"Ana", "Ana B"}));
  CHECK(ch["diff"]["password_hash"] == json::array({"[redacted]", "[redacted]"}));
  /* Unchanged columns are left out. */
  CHECK(!ch["diff"].contains("city"));
  CHECK(f["sensitive"].get<bool>());
  CHECK(f["redacted"] == json::array({"password_hash"}));
  CHECK(e.severity >= 5);
  /* The statement of a sensitive change has its literals masked. */
  const auto stmt = f["statement"].get<std::string>();
  CHECK(stmt.find("new-hash") == std::string::npos);
  CHECK(e.raw.find("UPDATE mysql shop.customers by clerk@127.0.0.1") == 0);
  CHECK(e.raw.find("old-hash") == std::string::npos);
}

TEST_CASE("db: change event cuts rows and marks bulk") {
  DbCommon common;
  DatabasesConfig all;
  all.max_rows = 2;
  all.bulk_rows = 3;
  db::Policy p(common, all);
  auto c = customer_update();
  c.who = {};
  for (int i = 0; i < 4; ++i) c.rows.push_back(c.rows[0]);
  c.row_count = 5;
  auto e = db::make_change_event(c, p);
  CHECK_EQ(e.fields["changes"].size(), 2u);
  CHECK(e.fields["truncated"].get<bool>());
  CHECK(e.fields["bulk"].get<bool>());
  CHECK_EQ(e.fields["user"].get<std::string>(), std::string("unknown"));
  CHECK(e.severity >= 7);
}

TEST_CASE("db: insert and delete diffs") {
  DbCommon common;
  /* No sensitive column here, so the operation alone sets the severity. */
  common.redact_columns = {"*ssn*"};
  DatabasesConfig all;
  db::Policy p(common, all);
  auto c = customer_update();
  c.op = "insert";
  c.rows[0].has_before = false;
  c.rows[0].before.clear();
  auto ins = db::make_change_event(c, p);
  CHECK(ins.fields["changes"][0]["diff"]["name"] == json::array({nullptr, "Ana B"}));

  c = customer_update();
  c.op = "delete";
  c.rows[0].has_after = false;
  c.rows[0].after.clear();
  auto del = db::make_change_event(c, p);
  CHECK(del.fields["changes"][0]["diff"]["city"] == json::array({"Dhaka", nullptr}));
  CHECK(del.severity > ins.severity);
}

TEST_CASE("db: classify statements") {
  int sev = 0;
  CHECK_EQ(db::classify_statement("GRANT ALL ON *.* TO 'x'@'%'", sev), std::string("db.privilege"));
  CHECK_EQ(sev, 7);
  CHECK_EQ(db::classify_statement("drop table shop.orders", sev), std::string("db.ddl"));
  CHECK_EQ(sev, 8);
  CHECK_EQ(db::classify_statement("ALTER TABLE t ADD c INT", sev), std::string("db.ddl"));
  CHECK_EQ(sev, 5);
  CHECK_EQ(db::classify_statement("CREATE TRIGGER t BEFORE INSERT ON x FOR EACH ROW SET @a=1", sev),
           std::string("db.ddl"));
  CHECK_EQ(sev, 6);
  CHECK_EQ(db::classify_statement("BEGIN", sev), std::string());
  CHECK_EQ(db::classify_statement("INSERT INTO t VALUES (1)", sev), std::string());
}

TEST_CASE("mysql: decimal in binary format") {
  /* DECIMAL(10,2): four bytes for 8 integer digits, one for 2 fraction. */
  std::string text;
  const std::string pos_in = bytes({0x80, 0x00, 0x04, 0xd2, 0x38});
  db::Reader pos(pos_in);
  CHECK(mysql::decode_decimal(pos, 10, 2, text));
  CHECK_EQ(text, std::string("1234.56"));

  const std::string neg_in = bytes({0x7f, 0xff, 0xfb, 0x2d, 0xc7});
  db::Reader neg(neg_in);
  CHECK(mysql::decode_decimal(neg, 10, 2, text));
  CHECK_EQ(text, std::string("-1234.56"));

  const std::string zero_in = bytes({0x80, 0x00, 0x00, 0x00, 0x00});
  db::Reader zero(zero_in);
  CHECK(mysql::decode_decimal(zero, 10, 2, text));
  CHECK_EQ(text, std::string("0.00"));

  const std::string shortr_in = bytes({0x80, 0x00});
  db::Reader shortr(shortr_in);
  CHECK(!mysql::decode_decimal(shortr, 10, 2, text));
  const std::string any_in = bytes({0x80});
  db::Reader any(any_in);
  CHECK(!mysql::decode_decimal(any, 70, 2, text));
}

TEST_CASE("mysql: datetime2 with fraction") {
  const std::int64_t ym = 2024 * 13 + 3;
  const std::int64_t ymd = (ym << 5) | 15;
  const std::int64_t hms = (13 << 12) | (45 << 6) | 30;
  std::string raw;
  put_be(raw, static_cast<std::uint64_t>(((ymd << 17) | hms) + 0x8000000000LL), 5);
  put_be(raw, 1234, 2); /* fsp 3 and 4 use two bytes, in hundreds of microseconds */
  mysql::Column c;
  c.type = mysql::kDatetime2;
  c.m0 = 4;
  db::Reader r(raw);
  std::string out;
  CHECK(mysql::decode_value(r, c, out));
  CHECK_EQ(out, std::string("2024-03-15 13:45:30.1234"));
  CHECK(r.empty());
}

TEST_CASE("mysql: integers honour signedness") {
  mysql::Column c;
  c.type = mysql::kTiny;
  std::string out;
  const std::string a_in = bytes({0xff});
  db::Reader a(a_in);
  CHECK(mysql::decode_value(a, c, out));
  CHECK_EQ(out, std::string("-1"));
  c.is_unsigned = true;
  const std::string b_in = bytes({0xff});
  db::Reader b(b_in);
  CHECK(mysql::decode_value(b, c, out));
  CHECK_EQ(out, std::string("255"));
}

TEST_CASE("mysql: rows event decodes and rejects an empty column bitmap") {
  mysql::TableMap tm;
  tm.id = 1;
  mysql::Column c;
  c.type = mysql::kTiny;
  c.name = "c0";
  tm.cols.push_back(c);
  mysql::RowsEvent ev;
  std::string err;
  /* table id (6), flags (2), 1 column, bitmap 0x01, null bitmap 0, value 7 */
  const std::string good = bytes({1, 0, 0, 0, 0, 0, 0, 0, 1, 0x01, 0x00, 7});
  CHECK(mysql::parse_rows(good, 23, 8, tm, 4, ev, err));
  CHECK_EQ(ev.row_count, 1u);
  /* Found by fuzz_binlog: bitmap 0x00 selects no column, so each row image
     is zero bytes long and the parser used to loop forever. */
  const std::string empty_bm = bytes({1, 0, 0, 0, 0, 0, 0, 0, 1, 0x00, 0x08, 0x08});
  CHECK(!mysql::parse_rows(empty_bm, 23, 8, tm, 4, ev, err));
  CHECK(!err.empty());
}

TEST_CASE("postgres: lsn text") {
  CHECK_EQ(postgres::lsn_text(0x16B374D848ULL), std::string("16/B374D848"));
  CHECK_EQ(postgres::lsn_text(0), std::string("0/0"));
  std::uint64_t v = 0;
  CHECK(postgres::parse_lsn("16/B374D848", v));
  CHECK_EQ(v, 0x16B374D848ULL);
  CHECK(postgres::parse_lsn("0/1D65808", v));
  CHECK_EQ(v, 0x1D65808ULL);
  CHECK(!postgres::parse_lsn("16B374D848", v));
  CHECK(!postgres::parse_lsn("zz/1", v));
  CHECK(!postgres::parse_lsn("", v));
}

TEST_CASE("postgres: tuple with text, null and unchanged toast") {
  std::string raw;
  put_be(raw, 3, 2);
  raw += 't';
  put_be(raw, 2, 4);
  raw += "hi";
  raw += 'n';
  raw += 'u';
  db::Reader r(raw);
  postgres::Tuple t;
  CHECK(postgres::parse_tuple(r, t));
  CHECK_EQ(t.values.size(), 3u);
  CHECK(t.values[0] && *t.values[0] == "hi");
  CHECK(!t.values[1]);
  CHECK(!t.unknown[1]);
  CHECK(t.unknown[2]);

  std::string cut = raw.substr(0, 6);
  db::Reader bad(cut);
  CHECK(!postgres::parse_tuple(bad, t));
}

TEST_CASE("postgres: SCRAM-SHA-256 matches RFC 7677") {
  postgres::Scram s("user", "pencil", "rOprNGfwEbeRWgbNEkqO");
  CHECK_EQ(s.client_first(), std::string("n,,n=user,r=rOprNGfwEbeRWgbNEkqO"));
  std::string fin, err;
  CHECK(s.client_final("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", fin,
                       err));
  CHECK_EQ(fin, std::string("c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
                            "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="));
  CHECK(s.verify("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="));
  CHECK(!s.verify("v=AAAATRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="));

  /* A server nonce that does not extend ours is refused. */
  postgres::Scram other("user", "pencil", "rOprNGfwEbeRWgbNEkqO");
  CHECK(!other.client_final("r=somethingElse,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", fin, err));

  /* The iteration count is capped before any key derivation: a spoofed
     server cannot make a login cost CPU seconds. */
  const std::string server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=";
  postgres::Scram slow("user", "pencil", "rOprNGfwEbeRWgbNEkqO");
  CHECK(!slow.client_final(server_first + "1000001", fin, err));
  CHECK(!slow.client_final(server_first + "77777777777777777777777", fin, err));
  CHECK(!slow.client_final(server_first + "0", fin, err));
}

TEST_CASE("postgres: SCRAM verifier for ALTER ROLE") {
  /* Same password and salt as RFC 7677; its ServerKey gives the RFC's
     server signature above. */
  const std::string salt =
      bytes({0x5b, 0x6d, 0x99, 0x68, 0x9d, 0x12, 0x35, 0x8e, 0xec, 0xa0, 0x4b, 0x14, 0x12, 0x36, 0xfa, 0x81});
  CHECK_EQ(postgres::scram_verifier("pencil", salt),
           std::string("SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:"
                       "wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU="));
}

TEST_CASE("config: databases block") {
  Config c = parse_config(R"({
    "databases": {
      "max_rows": 5,
      "mysql": { "enabled": true, "password_file": "/etc/eclipse-agent/mysql.password",
                 "redact_columns": ["*ssn*"] },
      "postgresql": { "enabled": true, "password_file": "/etc/eclipse-agent/pg.password",
                      "databases": ["hr"] }
    }
  })");
  CHECK(c.databases.mysql.enabled);
  CHECK_EQ(c.databases.max_rows, 5);
  CHECK_EQ(c.databases.mysql.redact_columns.size(), 1u);
  CHECK_EQ(c.databases.postgresql.databases.size(), 1u);

  /* Redaction matches column names only, so a table prefix is an error. */
  CHECK_THROWS(parse_config(R"({"databases":{"mysql":{"redact_columns":["*.password_hash"]}}})"));
  CHECK_THROWS(parse_config(R"({"databases":{"mysql":{"host":"10.0.0.5"}}})"));
  CHECK_THROWS(parse_config(R"({"databases":{"postgresql":{"enabled":true,"databases":["a b"]}}})"));
}

/* ---- Phase 20: the Database page's choice and discovery ---- */

namespace {

std::string db_temp_dir() {
  char tmpl[] = "/tmp/eclipse-db-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? d : "/tmp";
}

}

TEST_CASE("db: users and ignore_users") {
  DatabasesConfig all;
  MysqlOptions o;
  CHECK(db::Policy(o, all).user_watched("anyone"));
  o.ignore_users = {"backup*"};
  db::Policy p(o, all);
  CHECK(!p.user_watched("backup_job"));
  CHECK(p.user_watched("clerk"));
  CHECK(p.user_watched("")); /* an unknown account is always sent */
  o.users = {"clerk", "app_*"};
  db::Policy q(o, all);
  CHECK(q.user_watched("APP_web"));
  CHECK(!q.user_watched("intern"));
  CHECK(!q.user_watched("backup_job"));
}

TEST_CASE("db: choice merge, with_choice and reset") {
  db::WatchChoice c;
  std::string err;
  CHECK(db::choice_merge({{"engine", "mysql"}, {"tables", {"shop.*", "hr.staff", "shop.*"}}}, c, err));
  CHECK(err.empty());
  CHECK(c.managed);
  CHECK_EQ(c.tables.size(), 2u); /* duplicates dropped */

  MysqlOptions conf;
  conf.ignore_tables = {"*.sessions"};
  conf.users = {"from_conf"};
  const auto mixed = db::with_choice(conf, c);
  CHECK_EQ(mixed.tables.size(), 2u);
  CHECK(mixed.ignore_tables.empty()); /* a choice replaces all four lists */
  CHECK(mixed.users.empty());
  CHECK_EQ(db::with_choice(conf, db::WatchChoice{}).ignore_tables.size(), 1u);

  for (const json& bad : {json{{"tables", "shop.*"}}, json{{"tables", {"has space"}}}, json{{"users", {"a'b"}}},
                          json{{"users", {""}}}, json{{"managed", 1}}, json{{"colour", "red"}}, json::array()}) {
    db::WatchChoice keep = c;
    err.clear();
    CHECK(!db::choice_merge(bad, keep, err));
    CHECK(!err.empty());
    CHECK_EQ(keep.tables.size(), 2u);
  }
  json many = json::array();
  for (int i = 0; i <= static_cast<int>(db::kMaxChoiceEntries); ++i) many.push_back("t" + std::to_string(i));
  err.clear();
  CHECK(!db::choice_merge({{"tables", many}}, c, err));

  CHECK(db::choice_merge({{"reset", true}}, c, err));
  CHECK(!c.managed);
  CHECK(c.tables.empty());
}

TEST_CASE("db: DbControl keeps the choice and counts discovery requests") {
  const std::string path = db_temp_dir() + "/databases.json";
  db::DbControl c(path);
  c.load(); /* no file yet */
  CHECK(!c.get("mysql").managed);
  const auto g = c.generation();
  const auto dm = c.discover_generation("mysql");
  const auto dp = c.discover_generation("postgresql");
  std::string err;
  auto r = c.apply({{"engine", "postgresql"}, {"ignore_users", {"replicator"}}}, err);
  CHECK(err.empty());
  CHECK(r["managed"].get<bool>());
  CHECK(c.generation() > g);
  CHECK(c.discover_generation("postgresql") > dp); /* a new choice is applied with a fresh discovery */
  CHECK_EQ(c.discover_generation("mysql"), dm);
  CHECK((std::filesystem::status(path).permissions() & std::filesystem::perms::others_read) ==
        std::filesystem::perms::none);

  db::DbControl c2(path);
  c2.load();
  const auto saved = c2.get("postgresql");
  CHECK(saved.managed);
  CHECK_EQ(saved.ignore_users.size(), 1u);
  CHECK_EQ(saved.ignore_users[0], std::string("replicator"));
  CHECK(!c2.get("mysql").managed);

  err.clear();
  CHECK(c.apply({{"tables", {"a"}}}, err).is_null()); /* engine is required */
  err.clear();
  CHECK(c.apply({{"engine", "oracle"}}, err).is_null());

  err.clear();
  auto d = c.discover(json::object(), err);
  CHECK(err.empty());
  CHECK_EQ(d["discovering"].size(), 2u);
  CHECK(c.discover_generation("mysql") > dm);
  err.clear();
  CHECK(c.discover({{"engine", "mysql"}}, err)["discovering"].size() == 1u);
  err.clear();
  CHECK(c.discover({{"other", 1}}, err).is_null());

  /* A damaged file is ignored, not fatal. */
  {
    std::FILE* f = std::fopen(path.c_str(), "w");
    std::fputs("{not json", f);
    std::fclose(f);
  }
  db::DbControl c3(path);
  c3.load();
  CHECK(!c3.get("postgresql").managed);
}

TEST_CASE("db: discovery list and its limits") {
  db::Discovery d;
  d.at = 1700000000000;
  db::discovery_add(d, "shop", "", -1);
  db::discovery_add(d, "shop", "orders", -1);
  db::discovery_add(d, "shop", "orders", 42); /* the row count fills in later */
  db::discovery_add(d, "hr", "public.staff", 7);
  db::discovery_add(d, "", "x", 1);
  d.users = {"clerk", "app"};
  auto j = db::discovery_json(d);
  CHECK_EQ(j["at"].get<std::int64_t>(), 1700000000000);
  CHECK_EQ(j["databases"].size(), 2u);
  CHECK_EQ(j["databases"][1]["name"].get<std::string>(), std::string("shop"));
  CHECK_EQ(j["databases"][1]["tables"][0]["rows"].get<int>(), 42);
  CHECK_EQ(j["users"][0].get<std::string>(), std::string("app"));
  CHECK(!j.contains("truncated"));

  db::Discovery big;
  for (std::size_t i = 0; i <= db::kMaxDiscoveredTables; ++i) db::discovery_add(big, "db", "t" + std::to_string(i), 1);
  CHECK(big.truncated);
  for (std::size_t i = 0; i <= db::kMaxDiscoveredUsers; ++i) big.users.insert("u" + std::to_string(i));
  auto bj = db::discovery_json(big);
  CHECK_EQ(bj["databases"][0]["tables"].size(), db::kMaxDiscoveredTables);
  CHECK_EQ(bj["users"].size(), db::kMaxDiscoveredUsers);
  CHECK(bj["truncated"].get<bool>());
}

TEST_CASE("config: Phase 20 database keys") {
  Config c = parse_config(R"({
    "databases": {
      "discover_hours": 6,
      "mysql": { "users": ["clerk"], "ignore_users": ["backup*"] },
      "postgresql": { "sync_publication": true, "ignore_users": ["replicator"] }
    }
  })");
  CHECK_EQ(c.databases.discover_hours, 6);
  CHECK_EQ(c.databases.mysql.users[0], std::string("clerk"));
  CHECK_EQ(c.databases.mysql.ignore_users[0], std::string("backup*"));
  CHECK(c.databases.postgresql.sync_publication);
  CHECK_EQ(parse_config("{}").databases.discover_hours, 24);
  CHECK_EQ(parse_config("{}").databases.burst_per_minute, 120);
  CHECK_EQ(parse_config(R"({"databases":{"burst_per_minute":30}})").databases.burst_per_minute, 30);
  CHECK_THROWS(parse_config(R"({"databases":{"burst_per_minute":-1}})"));
  CHECK_THROWS(parse_config(R"({"databases":{"discover_hours":721}})"));
  CHECK_THROWS(parse_config(R"({"databases":{"postgresql":{"sync_publication":"yes"}}})"));
  CHECK_THROWS(parse_config(R"({"databases":{"mysql":{"users":[""]}}})"));
}

/* ---- D162 burst limiter and D180 slot checks ---- */

namespace {

std::vector<Event> burst_events(Sink& sink) {
  std::vector<Sample> s;
  std::vector<Event> e;
  sink.drain(s, e);
  std::vector<Event> out;
  for (auto& ev : e) {
    if (ev.type == "db.change.burst") out.push_back(std::move(ev));
  }
  return out;
}

db::TableChange order_insert(const std::string& user, std::int64_t ts) {
  db::TableChange c;
  c.engine = "mysql";
  c.database = "shop";
  c.table = "orders";
  c.op = "insert";
  c.row_count = 1;
  c.ts = ts;
  c.who.user = user;
  return c;
}

}

TEST_CASE("db burst: limit by load level") {
  CHECK_EQ(db::burst_limit(120, 0), 120u);
  CHECK_EQ(db::burst_limit(120, 1), 60u);
  CHECK_EQ(db::burst_limit(120, 2), 60u);
  CHECK_EQ(db::burst_limit(120, 3), 0u);
  CHECK_EQ(db::burst_limit(1, 1), 1u);
  CHECK_EQ(db::burst_limit(0, 0), 0u);
}

TEST_CASE("db burst: past the limit a minute folds into one event") {
  const std::int64_t T = 1000000, W = 1700000000000;
  Sink sink;
  db::BurstLimiter b(3);
  CHECK(b.admit(order_insert("clerk", W), false, 0, T, W, sink)); /* new user */
  for (int i = 1; i <= 3; ++i) CHECK(b.admit(order_insert("clerk", W + i), false, 0, T + i, W + i, sink));
  CHECK(!b.admit(order_insert("clerk", W + 10), false, 0, T + 10, W + 10, sink));
  CHECK(!b.admit(order_insert("clerk", W + 20), false, 0, T + 20, W + 20, sink));
  /* A user not seen before, bulk and truncate always go one by one. */
  CHECK(b.admit(order_insert("mallory", W + 30), false, 0, T + 30, W + 30, sink));
  CHECK(b.admit(order_insert("clerk", W + 40), true, 0, T + 40, W + 40, sink));
  auto t = order_insert("clerk", W + 50);
  t.op = "truncate";
  CHECK(b.admit(t, false, 0, T + 50, W + 50, sink));
  CHECK(!b.admit(order_insert("mallory", W + 60), false, 0, T + 60, W + 60, sink));
  CHECK_EQ(b.folded(), 3u);

  /* The window opened at the first counted change, T + 1. */
  CHECK_EQ(b.flush(T + 60000, W + 60000, sink), 0u);
  CHECK(burst_events(sink).empty());
  CHECK_EQ(b.flush(T + 60001, W + 60001, sink), 3u);
  auto ev = burst_events(sink);
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    const auto& f = ev[0].fields;
    CHECK_EQ(ev[0].severity, 4);
    CHECK_EQ(f["count"].get<std::uint64_t>(), 3u);
    CHECK_EQ(f["rows"].get<std::uint64_t>(), 3u);
    CHECK_EQ(f["users"]["clerk"].get<std::uint64_t>(), 2u);
    CHECK_EQ(f["users"]["mallory"].get<std::uint64_t>(), 1u);
    CHECK_EQ(f["first"].get<std::int64_t>(), W + 10);
    CHECK_EQ(f["last"].get<std::int64_t>(), W + 60);
    CHECK_EQ(f["limit"].get<std::uint64_t>(), 3u);
    CHECK_EQ(f["op"].get<std::string>(), std::string("insert"));
    CHECK_EQ(f["table"].get<std::string>(), std::string("shop.orders"));
  }
  CHECK_EQ(b.keys(), 0u);
  /* The next minute starts afresh. */
  CHECK(b.admit(order_insert("clerk", W + 70000), false, 0, T + 70000, W + 70000, sink));
}

TEST_CASE("db burst: load levels") {
  const std::int64_t T = 1000000, W = 1700000000000;
  Sink sink;
  db::BurstLimiter half(4);
  CHECK(half.admit(order_insert("clerk", W), false, 1, T, W, sink)); /* new user */
  CHECK(half.admit(order_insert("clerk", W + 1), false, 1, T + 1, W + 1, sink));
  CHECK(half.admit(order_insert("clerk", W + 2), false, 1, T + 2, W + 2, sink));
  CHECK(!half.admit(order_insert("clerk", W + 3), false, 1, T + 3, W + 3, sink));

  db::BurstLimiter shed(10);
  CHECK(!shed.admit(order_insert("eve", W), false, 3, T, W, sink)); /* new user folds at 3 */
  CHECK(shed.admit(order_insert("eve", W + 1), true, 3, T + 1, W + 1, sink));
  auto t = order_insert("eve", W + 2);
  t.op = "truncate";
  CHECK(shed.admit(t, false, 3, T + 2, W + 2, sink));
  CHECK_EQ(shed.flush(T + 3, W + 3, sink, true), 1u);
  auto ev = burst_events(sink);
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["load_level"].get<int>(), 3);
  }

  db::BurstLimiter none(0);
  for (int i = 0; i < 500; ++i) CHECK(none.admit(order_insert("clerk", W + i), false, 0, T + i, W + i, sink));
  CHECK_EQ(none.folded(), 0u);
}

TEST_CASE("db slot: high-water severity and size parsing") {
  const std::int64_t G = std::int64_t{1} << 30;
  CHECK_EQ(db::slot_high_severity(0, 10 * G), 0);
  CHECK_EQ(db::slot_high_severity(5 * G, 10 * G), 0);
  CHECK_EQ(db::slot_high_severity(5 * G + 1, 10 * G), 6);
  CHECK_EQ(db::slot_high_severity(8 * G, 10 * G), 6);
  CHECK_EQ(db::slot_high_severity(8 * G + 1, 10 * G), 8);
  CHECK_EQ(db::slot_high_severity(20 * G, 10 * G), 8);
  CHECK_EQ(db::slot_high_severity(20 * G, -1), 0);
  CHECK_EQ(db::slot_high_severity(20 * G, 0), 0);

  std::int64_t b = 0;
  CHECK(db::parse_pg_size("-1", b));
  CHECK_EQ(b, -1);
  CHECK(db::parse_pg_size("1024 MB", b));
  CHECK_EQ(b, G);
  CHECK(db::parse_pg_size("1024 8kB", b));
  CHECK_EQ(b, 8 * 1024 * 1024);
  CHECK(db::parse_pg_size("10GB", b));
  CHECK_EQ(b, 10 * G);
  CHECK(db::parse_pg_size("4096", b));
  CHECK_EQ(b, 4096);
  CHECK(!db::parse_pg_size("", b));
  CHECK(!db::parse_pg_size("-2", b));
  CHECK(!db::parse_pg_size("10 XB", b));
  CHECK(!db::parse_pg_size("MB", b));
}
