/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The setup's database step: with the engine, address and password the
 * admin gave, prepares MySQL or PostgreSQL for the change monitor so the
 * manual steps of INSTALL.md are not needed.
 *
 *   MySQL       creates the account (or sets its password), grants
 *               replication and performance_schema reads, sets the binlog
 *               row settings with SET PERSIST, and checks log_bin and
 *               performance_schema.
 *   PostgreSQL  runs the setup file in every database to watch (role,
 *               publication, identity trigger, sync_watch), gives the role
 *               its password as a SCRAM verifier, sets wal_level = logical
 *               and max_slot_wal_keep_size with ALTER SYSTEM, and checks
 *               that pg_hba.conf lets the role in.
 *
 * Settings that only apply after a database restart are reported; the
 * agent never restarts a database. The password stays on this host (D80):
 * it goes to the database tool on stdin, never on a command line, and is
 * masked in anything shown.
 */

#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace eclipse::setup::dbprep {

struct ToolResult {
  bool started = false;
  int exit_code = -1;
  std::string out; /* stdout and stderr */
  std::string error;
};

/* Runs argv (an absolute path first) with input on stdin. */
using Runner = std::function<ToolResult(const std::vector<std::string>& argv, const std::string& input)>;

/* The real runner: proc::run_input with a 2 minute timeout. */
Runner system_runner();

struct Report {
  bool ok = false;             /* every step worked */
  bool restart_needed = false; /* a setting waits for a database restart */
  std::vector<std::string> lines;
};

/* A quoted MySQL string. Backslashes are doubled too; the script turns
   NO_BACKSLASH_ESCAPES off for its session first. */
std::string my_quote(std::string_view s);
/* A quoted PostgreSQL string (standard_conforming_strings). */
std::string pg_quote(std::string_view s);

struct MysqlInput {
  std::string client = "/usr/bin/mysql";
  std::string socket; /* empty: the client's default */
  std::string user = "eclipse";
  std::string password; /* empty: the account is not created or changed */
  std::string setup_sql;
};

std::string mysql_script(const MysqlInput& in);
Report prepare_mysql(const Runner& run, const MysqlInput& in);

struct PgInput {
  std::string runuser = "/usr/sbin/runuser";
  std::string psql = "/usr/bin/psql";
  std::vector<std::string> databases;
  std::string role = "eclipse";
  std::string password; /* empty: the role's password is not changed */
  std::string salt;     /* 16 bytes; empty: random */
  bool socket = false;  /* the agent connects over the socket, else to 127.0.0.1 */
  std::string setup_sql;
};

Report prepare_postgres(const Runner& run, const PgInput& in);

}
