/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * "eclipse-agent setup" tests: answers come from a string, passwords from
 * a function that answers by prompt, and everything lives in a temporary
 * directory (opt.root points the host checks there too).
 */

#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <system_error>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>

#include "check.hpp"
#include "core/config.hpp"
#include "core/fsutil.hpp"
#include "setup/dbprep.hpp"
#include "setup/wizard.hpp"

using namespace eclipse;

namespace {

struct SetupDir {
  std::string dir;
  std::string conf;
  std::string draft;
  std::string out;
  setup::dbprep::Runner tool; /* the database step's mysql and psql */

  explicit SetupDir(const std::string& extra = "") {
    char tmpl[] = "/tmp/eclipse-setup-XXXXXX";
    const char* d = ::mkdtemp(tmpl);
    dir = d != nullptr ? d : "/tmp";
    conf = dir + "/agent.conf";
    draft = dir + "/state/setup-draft.json";
    fs::write_file_atomic(conf,
                          "{ \"state_dir\": \"" + dir + "/state\", \"databases\": { \"mysql\": { \"password_file\": \"" +
                              dir + "/mysql.pass\" } }" + extra + " }\n",
                          0600);
  }
  ~SetupDir() {
    std::error_code ec;
    if (dir.rfind("/tmp/eclipse-setup-", 0) == 0) std::filesystem::remove_all(dir, ec);
  }
  SetupDir(const SetupDir&) = delete;
  SetupDir& operator=(const SetupDir&) = delete;

  /* Runs setup with the given lines; passwords come from secret(prompt). */
  int run(const std::string& input, std::function<std::string(const std::string&)> secret = nullptr) {
    std::istringstream in(input);
    std::ostringstream o;
    setup::Options opt;
    opt.config_path = conf;
    opt.root = dir;
    opt.start_service = false;
    opt.run_tool = tool;
    opt.read_secret = [secret](const std::string& prompt, std::string& v) {
      v = secret ? secret(prompt) : std::string();
      return true;
    };
    const int rc = setup::run(in, o, opt);
    out = o.str();
    return rc;
  }

  Config config() const { return load_config(conf); }
  nlohmann::json draft_json() const {
    auto t = fs::read_file(draft);
    return t ? nlohmann::json::parse(*t) : nlohmann::json();
  }
};

/* Enough Enter presses to reach the end from anywhere. */
std::string enters(int n = 400) { return std::string(static_cast<std::size_t>(n), '\n'); }

}

TEST_CASE("setup: Enter everywhere writes a valid default config") {
  SetupDir s;
  CHECK_EQ(s.run(enters()), 0);
  const Config c = s.config();
  CHECK_EQ(c.mode, std::string("none"));
  CHECK_EQ(c.log_level, std::string("info"));
  CHECK_EQ(c.state_dir, s.dir + "/state");
  CHECK(!fs::exists(s.draft));
  CHECK(fs::exists(s.conf + ".bak"));
  auto text = fs::read_file(s.conf);
  CHECK(text && text->find("Author: Rhythm113") != std::string::npos);
  CHECK(text && text->find("\"completed\"") != std::string::npos);
  struct stat st {};
  CHECK(::stat(s.conf.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
}

TEST_CASE("setup: pause keeps the answers and resume continues") {
  SetupDir s;
  /* r, 3 jumps to the web server part; 2 = php-apache; p pauses. */
  CHECK_EQ(s.run("r\n3\n2\np\n"), setup::kExitPaused);
  CHECK(s.out.find("[3/9] Web server") != std::string::npos);
  CHECK(s.out.find("Setup paused") != std::string::npos);
  const auto d = s.draft_json();
  CHECK(d.is_object());
  CHECK_EQ(d["answers"].value("mode", ""), std::string("php-apache"));
  CHECK_EQ(d.value("pos", ""), std::string("web.webroot"));
  /* Nothing written yet. */
  CHECK_EQ(s.config().mode, std::string("none"));

  CHECK_EQ(s.run("y\n" + enters()), 0);
  CHECK(s.out.find("A paused setup was found") != std::string::npos);
  CHECK_EQ(s.config().mode, std::string("php-apache"));
  CHECK(!fs::exists(s.draft));
}

TEST_CASE("setup: resume can start over") {
  SetupDir s;
  CHECK_EQ(s.run("r\n3\n2\np\n"), setup::kExitPaused);
  CHECK_EQ(s.run("n\n" + enters()), 0);
  CHECK_EQ(s.config().mode, std::string("none"));
}

TEST_CASE("setup: end of input pauses") {
  SetupDir s;
  CHECK_EQ(s.run("debug\n"), setup::kExitPaused);
  CHECK(s.out.find("Input ended") != std::string::npos);
  CHECK_EQ(s.draft_json()["answers"].value("log_level", ""), std::string("debug"));
}

TEST_CASE("setup: back goes to the previous question") {
  SetupDir s;
  CHECK_EQ(s.run("b\ndebug\nb\nwarn\n" + enters()), 0);
  CHECK(s.out.find("This is the first question") != std::string::npos);
  CHECK_EQ(s.config().log_level, std::string("warn"));
}

TEST_CASE("setup: bad answers are asked again") {
  SetupDir s;
  /* Emergency SSH: keep enabled, no master now, keep initial, open the
     advanced part, keep shell and systemd_run, then max_sessions. */
  CHECK_EQ(s.run("r\n8\n\nn\n\ny\n\n\n99\nabc\n8\n" + enters()), 0);
  CHECK(s.out.find("type a whole number from 1 to 32") != std::string::npos);
  CHECK_EQ(s.config().emergency_ssh.max_sessions, 8);
}

TEST_CASE("setup: help and the backslash escape") {
  SetupDir s;
  CHECK_EQ(s.run("?\n\\b\n" + enters()), 0);
  CHECK(s.out.find("pause: save the answers so far") != std::string::npos);
  CHECK(s.out.find("type a number from 1 to 4") != std::string::npos);
}

TEST_CASE("setup: database password never reaches the draft") {
  SetupDir s;
  const std::string pw = "Tr0ub4dor-setup-test";
  auto secret = [&pw](const std::string& prompt) {
    return prompt.find("MySQL") != std::string::npos ? pw : std::string();
  };
  /* MySQL part: enable, keep socket (empty), host, port, user, password,
     then pause at the tables question. */
  CHECK_EQ(s.run("r\n4\ny\n\n\n\n\np\n", secret), setup::kExitPaused);
  auto raw = fs::read_file(s.draft);
  CHECK(raw.has_value());
  CHECK(raw && raw->find(pw) == std::string::npos);
  CHECK_EQ(s.draft_json()["answers"].value("x.mysql_password", ""), std::string("entered"));

  CHECK_EQ(s.run("y\n" + enters(), secret), 0);
  CHECK(s.out.find("typed before the pause") != std::string::npos);
  const Config c = s.config();
  CHECK(c.databases.mysql.enabled);
  CHECK_EQ(c.databases.mysql.password_file, s.dir + "/mysql.pass");
  CHECK_EQ(fs::read_file(s.dir + "/mysql.pass").value_or(""), pw);
  struct stat st {};
  CHECK(::stat((s.dir + "/mysql.pass").c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
  auto conf = fs::read_file(s.conf);
  CHECK(conf && conf->find(pw) == std::string::npos);
}

TEST_CASE("setup: master password is stored as a hash") {
  SetupDir s;
  const std::string pw = "correct-horse-battery-x";
  int asked = 0;
  auto secret = [&](const std::string& prompt) {
    if (prompt.find("master") == std::string::npos) return std::string();
    ++asked;
    return asked == 1 ? std::string("short") : pw;
  };
  CHECK_EQ(s.run("r\n8\n\ny\n" + enters(), secret), 0);
  CHECK(s.out.find("at least 12 characters") != std::string::npos);
  auto hash = fs::read_file(s.dir + "/state/master.hash");
  CHECK(hash.has_value());
  CHECK(hash && hash->find(pw) == std::string::npos);
}

TEST_CASE("setup: suggests what is installed on a new host") {
  SetupDir s;
  fs::ensure_dir(s.dir + "/etc", 0755);
  fs::ensure_dir(s.dir + "/etc/apache2", 0755);
  fs::write_file_atomic(s.dir + "/etc/apache2/apache2.conf", "x", 0644);
  CHECK_EQ(s.run(enters()), 0);
  CHECK(s.out.find("Found: Apache") != std::string::npos);
  CHECK_EQ(s.config().mode, std::string("php-apache"));
  /* Later runs start from the written file, not from the host. */
  CHECK_EQ(s.run("r\n3\n1\n" + enters()), 0);
  CHECK_EQ(s.config().mode, std::string("none"));
  CHECK_EQ(s.run(enters()), 0);
  CHECK_EQ(s.config().mode, std::string("none"));
}

TEST_CASE("setup: a broken config is not overwritten") {
  SetupDir s;
  fs::write_file_atomic(s.conf, "{ \"mode\": \"iis\" }", 0600);
  CHECK_EQ(s.run(enters()), 1);
  CHECK_EQ(fs::read_file(s.conf).value_or(""), std::string("{ \"mode\": \"iis\" }"));
}

/* ---- the database step (dbprep) ---- */

namespace {

struct Call {
  std::vector<std::string> argv;
  std::string input;
};

/* A fake mysql/psql: records each call and answers from a list. */
struct FakeTool {
  std::vector<Call> calls;
  std::vector<setup::dbprep::ToolResult> answers;
  setup::dbprep::Runner runner() {
    return [this](const std::vector<std::string>& argv, const std::string& input) {
      calls.push_back({argv, input});
      if (calls.size() <= answers.size()) return answers[calls.size() - 1];
      setup::dbprep::ToolResult ok;
      ok.started = true;
      ok.exit_code = 0;
      return ok;
    };
  }
};

setup::dbprep::ToolResult answer(int code, const std::string& out) {
  setup::dbprep::ToolResult t;
  t.started = true;
  t.exit_code = code;
  t.out = out;
  return t;
}

bool has_line(const setup::dbprep::Report& r, const std::string& part) {
  for (const auto& l : r.lines) {
    if (l.find(part) != std::string::npos) return true;
  }
  return false;
}

bool in_argv(const std::vector<Call>& calls, const std::string& part) {
  for (const auto& c : calls) {
    for (const auto& a : c.argv) {
      if (a.find(part) != std::string::npos) return true;
    }
  }
  return false;
}

}

TEST_CASE("dbprep: quoting") {
  CHECK_EQ(setup::dbprep::my_quote("a'b\\c"), std::string("'a''b\\\\c'"));
  CHECK_EQ(setup::dbprep::pg_quote("a'b\\c"), std::string("'a''b\\c'"));
  CHECK_EQ(setup::dbprep::pg_quote(std::string("x\0y", 3)), std::string("'xy'"));
}

TEST_CASE("dbprep: MySQL script") {
  setup::dbprep::MysqlInput in;
  in.user = "watcher";
  in.password = "p'w";
  in.setup_sql = "GRANT REPLICATION SLAVE ON *.* TO 'eclipse'@'localhost';";
  const std::string s = setup::dbprep::mysql_script(in);
  CHECK(s.rfind("SET SESSION sql_mode", 0) == 0);
  CHECK(s.find("CREATE USER IF NOT EXISTS 'watcher'@'localhost' IDENTIFIED BY 'p''w';") != std::string::npos);
  CHECK(s.find("ALTER USER 'watcher'@'localhost' IDENTIFIED BY 'p''w';") != std::string::npos);
  CHECK(s.find("TO 'watcher'@'localhost';\n") != std::string::npos);
  CHECK(s.find("'eclipse'@'localhost'") == std::string::npos);
  CHECK(s.find("eclipse-check log_bin=") != std::string::npos);

  in.password.clear();
  CHECK(setup::dbprep::mysql_script(in).find("CREATE USER") == std::string::npos);
}

TEST_CASE("dbprep: MySQL report") {
  const std::string pw = "Hunter2-dbprep";
  setup::dbprep::MysqlInput in;
  in.socket = "/run/mysqld/mysqld.sock";
  in.password = pw;
  in.setup_sql = "SELECT 1;";

  FakeTool ok;
  ok.answers = {answer(0, "eclipse-check log_bin=1 performance_schema=1\n")};
  auto r = setup::dbprep::prepare_mysql(ok.runner(), in);
  CHECK(r.ok);
  CHECK(!r.restart_needed);
  CHECK_EQ(ok.calls.size(), 1u);
  CHECK(in_argv(ok.calls, "--socket=/run/mysqld/mysqld.sock"));
  CHECK(in_argv(ok.calls, "--user=root"));
  CHECK(!in_argv(ok.calls, pw));
  CHECK(!ok.calls.empty() && ok.calls[0].input.find(pw) != std::string::npos);

  FakeTool off;
  off.answers = {answer(0, "eclipse-check log_bin=0 performance_schema=1\n")};
  r = setup::dbprep::prepare_mysql(off.runner(), in);
  CHECK(r.ok);
  CHECK(r.restart_needed);
  CHECK(has_line(r, "binary log is off"));

  /* A failure shows the tool's output with the password masked. */
  FakeTool bad;
  bad.answers = {answer(1, "ERROR 1045: denied near '" + pw + "'\n")};
  r = setup::dbprep::prepare_mysql(bad.runner(), in);
  CHECK(!r.ok);
  CHECK(has_line(r, "exit code 1"));
  CHECK(has_line(r, "***"));
  CHECK(!has_line(r, pw));
  CHECK(has_line(r, "Do it by hand"));

  FakeTool none;
  none.answers = {setup::dbprep::ToolResult{}};
  r = setup::dbprep::prepare_mysql(none.runner(), in);
  CHECK(!r.ok);
  CHECK(has_line(r, "could not start"));
}

TEST_CASE("dbprep: PostgreSQL report") {
  const std::string pw = "Hunter2-dbprep";
  setup::dbprep::PgInput in;
  in.databases = {"hr", "shop"};
  in.password = pw;
  in.salt = std::string(16, 'k');
  in.setup_sql = "CREATE PUBLICATION x;";

  FakeTool t;
  t.answers = {answer(0, ""), answer(0, ""),
               answer(0, "eclipse-check wal_level=replica\neclipse-check slot_keep=-1\n"
                         "eclipse-check hba_0=scram-sha-256\neclipse-check hba_1=peer\n")};
  auto r = setup::dbprep::prepare_postgres(t.runner(), in);
  CHECK(r.ok);
  CHECK(r.restart_needed);
  CHECK_EQ(t.calls.size(), 4u);
  if (t.calls.size() == 4) {
    /* The setup file in each database, as postgres, from stdin. */
    CHECK(t.calls[0].argv.front() == "/usr/sbin/runuser");
    CHECK(t.calls[0].argv.back() == "-");
    CHECK(t.calls[0].input == in.setup_sql);
    CHECK(t.calls[1].argv.size() == 15 && t.calls[1].argv[12] == "shop");
    /* The password goes as a verifier, never in clear or on a command line. */
    CHECK(t.calls[2].input.find("ALTER ROLE eclipse PASSWORD 'SCRAM-SHA-256$4096:") != std::string::npos);
    CHECK(t.calls[2].input.find(pw) == std::string::npos);
    CHECK(t.calls[2].input.find("hba_1") != std::string::npos);
    CHECK(t.calls[3].input.find("ALTER SYSTEM SET wal_level = 'logical';") != std::string::npos);
    CHECK(t.calls[3].input.find("max_slot_wal_keep_size = '1GB'") != std::string::npos);
  }
  CHECK(!in_argv(t.calls, pw));
  CHECK(has_line(r, "sudo systemctl restart postgresql"));
  CHECK(has_line(r, "for shop (first match: peer)"));
  CHECK(has_line(r, "host  shop  eclipse  127.0.0.1/32  scram-sha-256"));
  CHECK(!has_line(r, "for hr "));

  /* Nothing to change: no settings call and no restart. */
  FakeTool fine;
  in.databases = {"hr"};
  in.socket = true;
  fine.answers = {answer(0, ""), answer(0, "eclipse-check wal_level=logical\neclipse-check slot_keep=1024MB\n"
                                           "eclipse-check hba_0=none\n")};
  r = setup::dbprep::prepare_postgres(fine.runner(), in);
  CHECK(r.ok);
  CHECK(!r.restart_needed);
  CHECK_EQ(fine.calls.size(), 2u);
  CHECK(fine.calls.size() == 2 && fine.calls[1].input.find("type = 'local'") != std::string::npos);
  CHECK(has_line(r, "local  hr  eclipse  scram-sha-256"));

  /* A failing database stops before the settings. */
  FakeTool bad;
  bad.answers = {answer(3, "psql: error: FATAL: database \"hr\" does not exist\n")};
  r = setup::dbprep::prepare_postgres(bad.runner(), in);
  CHECK(!r.ok);
  CHECK_EQ(bad.calls.size(), 1u);
  CHECK(has_line(r, "does not exist"));

  /* The setup file names the role eclipse, so another role is refused. */
  in.role = "other";
  FakeTool none;
  r = setup::dbprep::prepare_postgres(none.runner(), in);
  CHECK(!r.ok);
  CHECK(none.calls.empty());
}

TEST_CASE("setup: prepares MySQL when the client is installed") {
  SetupDir s;
  fs::ensure_dir(s.dir + "/usr", 0755);
  fs::ensure_dir(s.dir + "/usr/bin", 0755);
  fs::write_file_atomic(s.dir + "/usr/bin/mysql", "x", 0755);
  FakeTool tool;
  tool.answers = {answer(0, "eclipse-check log_bin=0 performance_schema=1\n")};
  s.tool = tool.runner();
  const std::string pw = "Tr0ub4dor-prepare-test";
  auto secret = [&pw](const std::string& prompt) {
    return prompt.find("MySQL") != std::string::npos ? pw : std::string();
  };
  CHECK_EQ(s.run("r\n4\ny\n" + enters(), secret), 0);
  CHECK(s.out.find("Prepare MySQL for the agent now?") != std::string::npos);
  CHECK(s.out.find("Preparing MySQL for the agent...") != std::string::npos);
  CHECK(s.out.find("binary log is off") != std::string::npos);
  CHECK(s.out.find("the agent never restarts a database") != std::string::npos);
  CHECK_EQ(tool.calls.size(), 1u);
  CHECK(!tool.calls.empty() && tool.calls[0].argv.front() == "/usr/bin/mysql");
  CHECK(!tool.calls.empty() && tool.calls[0].input.find(pw) != std::string::npos);
  CHECK(!in_argv(tool.calls, pw));
  CHECK(s.out.find(pw) == std::string::npos);
  CHECK(s.config().databases.mysql.enabled);
}

TEST_CASE("setup: no database step without the client") {
  SetupDir s;
  FakeTool tool;
  s.tool = tool.runner();
  CHECK_EQ(s.run("r\n4\ny\n" + enters(), [](const std::string&) { return std::string("Tr0ub4dor-no-client"); }), 0);
  CHECK(s.out.find("mysql client was not found") != std::string::npos);
  CHECK(tool.calls.empty());
}
