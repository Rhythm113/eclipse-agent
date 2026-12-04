/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Database preparation for the setup, see dbprep.hpp.
 */

#include "setup/dbprep.hpp"

#include <openssl/rand.h>

#include <cstddef>
#include <map>
#include <sstream>
#include <utility>

#include "collectors/postgres.hpp"
#include "core/process.hpp"

namespace eclipse::setup::dbprep {

namespace {

constexpr std::size_t kShownLines = 8;
constexpr std::size_t kLineMax = 200;

/* Hides the password in tool output, keeps printable ASCII and cuts long
   lines, at most kShownLines of them. */
std::vector<std::string> shown(const std::string& out, const std::string& password) {
  std::string text = out;
  if (password.size() >= 3) {
    for (std::size_t at = text.find(password); at != std::string::npos; at = text.find(password, at + 3)) {
      text.replace(at, password.size(), "***");
    }
  }
  std::vector<std::string> lines;
  std::istringstream ss(text);
  std::string line;
  while (std::getline(ss, line) && lines.size() < kShownLines) {
    std::string clean;
    for (char c : line) {
      if (c >= 0x20 && c < 0x7f) clean.push_back(c);
    }
    if (clean.empty()) continue;
    if (clean.size() > kLineMax) {
      clean.resize(kLineMax);
      clean += "...";
    }
    lines.push_back("    " + clean);
  }
  return lines;
}

/* The "eclipse-check k=v k=v" lines of a script's output. */
std::map<std::string, std::string> checks(const std::string& out) {
  std::map<std::string, std::string> kv;
  std::istringstream ss(out);
  std::string line;
  while (std::getline(ss, line)) {
    if (line.rfind("eclipse-check ", 0) != 0) continue;
    std::istringstream ws(line.substr(14));
    std::string tok;
    while (ws >> tok) {
      const auto eq = tok.find('=');
      if (eq != std::string::npos && eq > 0) kv[tok.substr(0, eq)] = tok.substr(eq + 1);
    }
  }
  return kv;
}

void failed(Report& r, const char* what, const ToolResult& t, const std::string& password) {
  r.ok = false;
  std::string head = std::string("! ") + what;
  if (!t.started) {
    head += ": " + (t.error.empty() ? std::string("could not start the tool") : t.error);
  } else if (!t.error.empty()) {
    head += ": " + t.error;
  } else {
    head += " (exit code " + std::to_string(t.exit_code) + "):";
  }
  r.lines.push_back(head);
  for (auto& l : shown(t.out, password)) r.lines.push_back(std::move(l));
}

void replace_all(std::string& s, const std::string& from, const std::string& to) {
  for (std::size_t at = s.find(from); at != std::string::npos; at = s.find(from, at + to.size())) {
    s.replace(at, from.size(), to);
  }
}

/* First pg_hba.conf rule that a connection of the role to db would match,
   as its auth_method, or "none". Rules are matched in file order. The
   agent's logical replication connections name a database, so they match
   the database's rules, not the "replication" keyword. */
std::string hba_query(const std::string& key, const std::string& db, const std::string& role, bool socket) {
  std::string q = "SELECT 'eclipse-check " + key + "=' || COALESCE((SELECT auth_method FROM pg_catalog.pg_hba_file_rules"
                  " WHERE error IS NULL AND ";
  if (socket) {
    q += "type = 'local'";
  } else {
    q += "type IN ('host', 'hostnossl') AND (address IN ('all', 'samehost', 'localhost') OR"
         " (address ~ '^[0-9.]+$' AND netmask ~ '^[0-9.]+$' AND"
         " ('127.0.0.1'::inet & netmask::inet) = (address::inet & netmask::inet)))";
  }
  q += " AND (" + pg_quote(db) + " = ANY(database) OR 'all' = ANY(database))";
  q += " AND (" + pg_quote(role) + " = ANY(user_name) OR 'all' = ANY(user_name))";
  q += " ORDER BY line_number LIMIT 1), 'none');\n";
  return q;
}

bool hba_usable(const std::string& method) {
  return method == "scram-sha-256" || method == "md5" || method == "password" || method == "trust";
}

}

Runner system_runner() {
  return [](const std::vector<std::string>& argv, const std::string& input) {
    const proc::Result p = proc::run_input(argv, input, 120000, true);
    ToolResult t;
    t.started = p.started;
    t.exit_code = p.exit_code;
    t.out = p.out;
    t.error = p.error;
    return t;
  };
}

std::string my_quote(std::string_view s) {
  std::string out = "'";
  for (char c : s) {
    if (c == '\0') continue;
    if (c == '\'' || c == '\\') out.push_back(c);
    out.push_back(c);
  }
  out.push_back('\'');
  return out;
}

std::string pg_quote(std::string_view s) {
  std::string out = "'";
  for (char c : s) {
    if (c == '\0') continue;
    if (c == '\'') out.push_back('\'');
    out.push_back(c);
  }
  out.push_back('\'');
  return out;
}

/* ---- MySQL ---- */

std::string mysql_script(const MysqlInput& in) {
  const std::string account = my_quote(in.user) + "@'localhost'";
  std::string s = "SET SESSION sql_mode = REPLACE(@@SESSION.sql_mode, 'NO_BACKSLASH_ESCAPES', '');\n";
  if (!in.password.empty()) {
    s += "CREATE USER IF NOT EXISTS " + account + " IDENTIFIED BY " + my_quote(in.password) + ";\n";
    s += "ALTER USER " + account + " IDENTIFIED BY " + my_quote(in.password) + ";\n";
  }
  std::string setup = in.setup_sql;
  if (in.user != "eclipse") replace_all(setup, "'eclipse'@'localhost'", account);
  s += setup;
  if (!s.empty() && s.back() != '\n') s.push_back('\n');
  s += "SELECT CONCAT('eclipse-check log_bin=', @@GLOBAL.log_bin, ' performance_schema=', "
       "@@GLOBAL.performance_schema);\n";
  return s;
}

Report prepare_mysql(const Runner& run, const MysqlInput& in) {
  Report r;
  std::vector<std::string> argv = {in.client, "--batch", "--skip-column-names", "--user=root"};
  if (!in.socket.empty()) argv.push_back("--socket=" + in.socket);
  const ToolResult t = run(argv, mysql_script(in));
  if (!t.started || t.exit_code != 0 || !t.error.empty()) {
    failed(r, "Preparing MySQL failed", t, in.password);
    r.lines.push_back("  Do it by hand: docs/INSTALL.md section 3.2.");
    return r;
  }
  r.ok = true;
  const std::string who = in.user + "@localhost";
  if (in.password.empty()) {
    r.lines.push_back("MySQL: rights granted to " + who + " (no password given, so the account was not changed).");
  } else {
    r.lines.push_back("MySQL: account " + who + " is ready with the password from the password file.");
  }
  r.lines.push_back("MySQL: replication and performance_schema rights granted; binlog row settings set with "
                    "SET PERSIST.");
  const auto kv = checks(t.out);
  const auto log_bin = kv.find("log_bin");
  const auto ps = kv.find("performance_schema");
  if (log_bin == kv.end() || ps == kv.end()) {
    r.lines.push_back("! MySQL: the check of log_bin and performance_schema gave no answer.");
    return r;
  }
  if (log_bin->second != "1") {
    r.restart_needed = true;
    r.lines.push_back("! MySQL: the binary log is off. Remove skip-log-bin (or disable_log_bin) from the MySQL\n"
                      "  configuration and restart MySQL. The agent never restarts a database.");
  }
  if (ps->second != "1") {
    r.restart_needed = true;
    r.lines.push_back("! MySQL: performance_schema is off, so changes cannot be tied to a user. Set\n"
                      "  performance_schema = ON in the MySQL configuration and restart MySQL.");
  }
  return r;
}

/* ---- PostgreSQL ---- */

Report prepare_postgres(const Runner& run, const PgInput& in) {
  Report r;
  if (in.databases.empty()) {
    r.lines.push_back("! PostgreSQL: no database to prepare.");
    return r;
  }
  if (in.role != "eclipse") {
    r.lines.push_back("! PostgreSQL: the setup file is written for the role eclipse, not " + in.role +
                      ".\n  Prepare the databases by hand: docs/INSTALL.md section 3.2.");
    return r;
  }
  auto psql = [&](const std::string& db) {
    return std::vector<std::string>{in.runuser, "-u", "postgres", "--", in.psql, "-X", "-q", "-A", "-t", "-v",
                                    "ON_ERROR_STOP=1", "-d", db, "-f", "-"};
  };

  r.ok = true;
  for (const auto& db : in.databases) {
    const ToolResult t = run(psql(db), in.setup_sql);
    if (!t.started || t.exit_code != 0 || !t.error.empty()) {
      failed(r, ("Preparing the PostgreSQL database " + db + " failed").c_str(), t, in.password);
    } else {
      r.lines.push_back("PostgreSQL: database " + db + " prepared (role eclipse, publication, identity trigger).");
    }
  }
  if (!r.ok) {
    r.lines.push_back("  Do it by hand: docs/INSTALL.md section 3.2.");
    return r;
  }

  const std::string& first = in.databases.front();
  std::string check;
  if (!in.password.empty()) {
    std::string salt = in.salt;
    if (salt.empty()) {
      unsigned char b[16];
      if (RAND_bytes(b, sizeof b) != 1) {
        r.ok = false;
        r.lines.push_back("! PostgreSQL: no random salt for the password.");
        return r;
      }
      salt.assign(reinterpret_cast<char*>(b), sizeof b);
    }
    const std::string verifier = collectors::postgres::scram_verifier(in.password, salt);
    if (verifier.empty()) {
      r.ok = false;
      r.lines.push_back("! PostgreSQL: the password could not be hashed.");
      return r;
    }
    check += "ALTER ROLE eclipse PASSWORD " + pg_quote(verifier) + ";\n";
  }
  check += "SELECT 'eclipse-check wal_level=' || pg_catalog.current_setting('wal_level');\n";
  check += "SELECT 'eclipse-check slot_keep=' || pg_catalog.current_setting('max_slot_wal_keep_size');\n";
  for (std::size_t i = 0; i < in.databases.size(); ++i) {
    check += hba_query("hba_" + std::to_string(i), in.databases[i], in.role, in.socket);
  }
  const ToolResult c = run(psql(first), check);
  if (!c.started || c.exit_code != 0 || !c.error.empty()) {
    failed(r, "Checking the PostgreSQL settings failed", c, in.password);
    return r;
  }
  if (!in.password.empty()) {
    r.lines.push_back("PostgreSQL: the eclipse role has the password from the password file (stored as a SCRAM\n"
                      "  verifier).");
  }

  const auto kv = checks(c.out);
  const auto get = [&](const char* k) {
    auto it = kv.find(k);
    return it == kv.end() ? std::string() : it->second;
  };
  std::string settings;
  const std::string wal = get("wal_level");
  if (wal != "logical") settings += "ALTER SYSTEM SET wal_level = 'logical';\n";
  const bool keep = get("slot_keep") == "-1";
  if (keep) settings += "ALTER SYSTEM SET max_slot_wal_keep_size = '1GB';\nSELECT pg_catalog.pg_reload_conf();\n";
  if (!settings.empty()) {
    const ToolResult s = run(psql(first), settings);
    if (!s.started || s.exit_code != 0 || !s.error.empty()) {
      failed(r, "Changing the PostgreSQL settings failed", s, in.password);
      return r;
    }
    if (keep) {
      r.lines.push_back("PostgreSQL: max_slot_wal_keep_size set to 1GB, so a stopped agent cannot fill the disk "
                        "with WAL.");
    }
    if (wal != "logical") {
      r.restart_needed = true;
      r.lines.push_back("! PostgreSQL: wal_level was " + (wal.empty() ? std::string("unknown") : wal) +
                        "; it is now set to logical, which applies after a restart:\n"
                        "    sudo systemctl restart postgresql\n"
                        "  The agent never restarts a database.");
    }
  }

  const char* how = in.socket ? "local" : "host";
  const char* from = in.socket ? "" : "  127.0.0.1/32";
  for (std::size_t i = 0; i < in.databases.size(); ++i) {
    const std::string& db = in.databases[i];
    const std::string m = get(("hba_" + std::to_string(i)).c_str());
    if (hba_usable(m)) continue;
    r.lines.push_back("! PostgreSQL: pg_hba.conf does not let the eclipse role in for " + db + " (first match: " +
                      (m.empty() ? std::string("unknown") : m) + "). Add this line above the others,\n"
                      "  then reload PostgreSQL (sudo systemctl reload postgresql):\n    " +
                      how + "  " + db + "  eclipse" + from + "  scram-sha-256");
  }
  return r;
}

}
