/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * PHP on the host (Phase 20, docs/WEB.md): every PHP version found from
 * the files the distribution packages install (no PHP binary is run), its
 * php-fpm pools and sockets, Apache module and CLI binary, and the session
 * settings of each (session.save_handler, save_path, gc_maxlifetime,
 * serialize_handler, with conf.d and pool overrides applied).
 *
 * Debian and Ubuntu: /etc/php/VERSION/{fpm,apache2,cli}/php.ini and
 * conf.d, /etc/php/VERSION/fpm/pool.d/NAME.conf, /usr/sbin/php-fpmVERSION,
 * /usr/bin/phpVERSION, /usr/lib/apache2/modules/libphpVERSION.so and
 * /etc/apache2/mods-enabled/phpVERSION.load. RHEL and SUSE: /etc/php.ini,
 * /etc/php.d and /etc/php-fpm.d, shown as the version "system".
 *
 * The session list (D82) carries a short hash of each session id, the PHP
 * versions and pools that write the folder, the size, the created and last
 * used times and the names of the variables in the session, never their
 * values. Ids and values never leave the host (D16).
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace eclipse::collectors::php {

/* The session settings that matter here. Empty or 0: not set. */
struct SessionIni {
  std::string save_handler;
  std::string save_path;
  std::string serialize_handler;
  int lifetime = 0;
};

/* Applies the session.* lines of php.ini text over s. */
void parse_ini_session(std::string_view ini, SessionIni& s);

struct Pool {
  std::string name;
  std::string listen;
  SessionIni session; /* php_value / php_admin_value overrides only */
};

/* The pools of a php-fpm pool file; [global] is skipped and $pool in
   listen is replaced by the pool name. */
std::vector<Pool> parse_pool_conf(std::string_view text);

struct Install {
  std::string version;            /* "8.3", or "system" */
  std::vector<std::string> sapis; /* fpm, apache2, cli: those with a php.ini */
  std::string fpm_binary;
  std::string cli_binary;
  std::string apache_module;
  bool apache_enabled = false;
  /* Per SAPI, php.ini and conf.d merged, and the defaults filled in. */
  SessionIni fpm, apache2, cli;
  std::vector<Pool> pools; /* with the fpm settings filled in */
};

/* Every PHP found under root ("" is the host). Where session.save_path is
   not set, the distribution's default is used: /var/lib/php/sessions on
   Debian and Ubuntu, /var/lib/php/session on RHEL. */
std::vector<Install> discover(const std::string& root);
nlohmann::json discovery_json(const std::vector<Install>& installs);

/* save_path without the "N;" or "N;MODE;" prefix; depth is N. */
std::string save_dir(const std::string& save_path, int& depth);

/* A folder of session files and who writes into it. */
struct Target {
  std::string path;
  std::vector<std::string> versions;
  std::vector<std::string> pools; /* "VERSION/POOL", "VERSION/apache" for mod_php */
  int lifetime = 0;
  std::string serialize_handler;
  std::string note; /* why it is not listed: not files, nested folders */
};

/* The folders of the watched versions (all when versions is empty), one
   per path. Versions that use another save handler are left out with a
   note. */
std::vector<Target> targets(const std::vector<Install>& installs, const std::vector<std::string>& versions);

/* targets() plus the folder from agent.conf (php_session_path), which is
   watched when it differs from the default or when no PHP folder can be
   listed. Its lifetime is the longest one found, else 1440 seconds. The
   PHP Sessions list and php.kill (Phase 21) both use this list. */
std::vector<Target> watch_list(const std::vector<Install>& installs, const std::vector<std::string>& versions,
                               const std::string& config_path, bool config_changed);

/* The names of the variables in a session file written with the php,
   php_serialize or php_binary handler. False when the data is not one of
   them (an encrypted or custom handler). Names are cut to printable ASCII
   and 64 characters, at most kMaxVars of them. */
inline constexpr std::size_t kMaxVars = 50;
bool session_var_names(std::string_view data, const std::string& handler, std::vector<std::string>& names);

/* First 12 hex digits of SHA-256 of the session id. */
std::string session_hash(std::string_view id);

/* At most max bytes from the start of a regular file (symlinks are not
   followed); nullopt when it cannot be opened. */
std::optional<std::string> read_prefix(const std::string& path, std::size_t max);

/* The birth time in ms (statx, glibc 2.28 and later on a file system that
   keeps it), else -1. */
std::int64_t birth_time_ms(const std::string& path);

}
