/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * eclipse-agent entry point.
 *
 *   eclipse-agent run [--config PATH]
 *   eclipse-agent enroll --server HOST:PORT --token TOKEN
 *                        --ca-fingerprint SHA256:HEX [--config PATH] [--force]
 *   eclipse-agent enroll --ws-url wss://HOST/agent --server-key ed25519:KEY
 *                        --token TOKEN --ca-fingerprint SHA256:HEX ...
 *   eclipse-agent enroll --transport tls|wss|auto [--server HOST:PORT]
 *                        [--ws-url URL] [--server-key KEY] --token ... ...
 *   eclipse-agent forget [--config PATH]
 *   eclipse-agent db-cleanup [--config PATH] [--all]
 *   eclipse-agent install-service
 *   eclipse-agent setup [--config PATH] [--no-start]
 *   eclipse-agent master status|set|clear [--config PATH] [--stdin]
 *   eclipse-agent status [--config PATH]
 *   eclipse-agent privsep-test [--config PATH]
 *   eclipse-agent version
 *
 * The agent opens no listening sockets. All traffic is an outbound TLS 1.3
 * connection to the Eclipse server with a client certificate, or (transport
 * wss) a WebSocket over HTTPS carrying an end-to-end secure channel.
 *
 * Since PLAN 14.23 "run" is the root broker; it starts the link as a
 * separate process ("child net", user eclipse-net) that holds no
 * capability, and acts only on commands the server signed. Since stage 2
 * (14.23.2) the eBPF programs are loaded by another ("child bpf", user
 * eclipse-bpf) that holds only the capabilities eBPF needs and has no
 * network. Since stage 3 (14.23.3) every collector runs in a third
 * ("child collect", user eclipse-collect) with no capability, no network
 * and no exec; it asks the broker for what an ordinary user cannot do.
 */

#include <openssl/crypto.h>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <signal.h>
#include <termios.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "collectors/distro.hpp"
#include "collectors/postgres.hpp"
#include "core/config.hpp"
#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "core/process.hpp"
#include "core/profile.hpp"
#include "core/state.hpp"
#include "embedded.hpp"
#include "enroll/enroll.hpp"
#include "memf/deadman.hpp"
#include "privsep/bpfproc.hpp"
#include "privsep/collectproc.hpp"
#include "privsep/collectwire.hpp"
#include "privsep/netproc.hpp"
#include "privsep/sandbox.hpp"
#include "privsep/selftest.hpp"
#include "setup/wizard.hpp"
#include "ssh/master.hpp"
#include "transport/session.hpp"
#include "version.hpp"

namespace {

std::atomic<bool> g_stop{false};

extern "C" void on_signal(int) { g_stop.store(true); }

void usage(FILE* out) {
  (void)std::fprintf(out,
               "usage:\n"
               "  eclipse-agent run [--config PATH]\n"
               "  eclipse-agent enroll --server HOST:PORT --token TOKEN --ca-fingerprint SHA256:HEX\n"
               "                       [--config PATH] [--force]\n"
               "  eclipse-agent enroll --ws-url wss://HOST/agent --server-key ed25519:KEY\n"
               "                       --token TOKEN --ca-fingerprint SHA256:HEX [--config PATH] [--force]\n"
               "  eclipse-agent enroll --transport tls|wss|auto [--server HOST:PORT] [--ws-url URL]\n"
               "                       [--server-key ed25519:KEY] --token TOKEN --ca-fingerprint SHA256:HEX ...\n"
               "  eclipse-agent forget [--config PATH]\n"
               "  eclipse-agent deadman [--config PATH]   (the dead-man switch, run by its timer)\n"
               "  eclipse-agent db-cleanup [--config PATH] [--all]\n"
               "  eclipse-agent install-service\n"
               "  eclipse-agent ensure-users   (creates the agent's system users; run by the unit)\n"
               "  eclipse-agent setup [--config PATH] [--no-start]\n"
               "  eclipse-agent master status|set|clear [--config PATH] [--stdin]\n"
               "  eclipse-agent status [--config PATH]\n"
               "  eclipse-agent privsep-test [--config PATH]\n"
               "  eclipse-agent version\n"
               "\n"
               "The enrollment token may also be given in ECLIPSE_ENROLL_TOKEN so it does not\n"
               "appear in the process list or shell history. --ws-url enrolls through the\n"
               "WebSocket of the dashboard (for a server behind a proxy such as Cloudflare)\n"
               "and sets transport wss and ws_url in the config.\n"
               "--transport auto takes --server, --ws-url and --server-key: it enrolls through\n"
               "port 8443, or through the WebSocket when 8443 cannot be reached, and sets\n"
               "transport auto and ws_url in the config. --transport tls enrolls through 8443\n"
               "and only records --ws-url and --server-key; --transport wss is --ws-url.\n"
               "\n"
               "master manages the emergency SSH master password on this host. set asks\n"
               "for the password twice on the terminal (or reads one line with --stdin)\n"
               "and stores only its Argon2id hash. The running agent uses it from the\n"
               "next login attempt on and reports the change to the server.\n"
               "\n"
               "status shows the broker (root) and the net process (eclipse-net): uid,\n"
               "capabilities, no-new-privs, seccomp and namespaces, the link and whether\n"
               "a server command key is pinned. privsep-test runs attacks from inside the\n"
               "net sandbox and exits 0 only when every one of them failed.\n"
               "\n"
               "setup asks about every setting of agent.conf, part by part, and writes it.\n"
               "Type p at any question to pause; the answers are kept (passwords excepted)\n"
               "and the next \"eclipse-agent setup\" continues there. Exit code 3 = paused.\n"
               "--no-start writes the file without restarting the agent.\n"
               "\n"
               "db-cleanup drops the agent's PostgreSQL replication slots with the account\n"
               "in agent.conf (removing the package and forget do this too). --all also\n"
               "stops watching every table and drops the publication and the eclipse schema;\n"
               "that is never done automatically. A step that fails prints the SQL to run\n"
               "by hand as a superuser.\n");
}

/* Minimal "--flag value" parser. Returns false on an unknown or incomplete flag. */
bool parse_flags(const std::vector<std::string>& args, const std::vector<std::string>& with_value,
                 const std::vector<std::string>& switches, std::vector<std::pair<std::string, std::string>>& out) {
  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& a = args[i];
    bool known = false;
    for (const auto& f : with_value) {
      if (a == f) {
        if (i + 1 >= args.size()) {
          (void)std::fprintf(stderr, "%s needs a value\n", a.c_str());
          return false;
        }
        out.emplace_back(a, args[++i]);
        known = true;
        break;
      }
      if (a.rfind(f + "=", 0) == 0) {
        out.emplace_back(f, a.substr(f.size() + 1));
        known = true;
        break;
      }
    }
    for (const auto& s : switches) {
      if (!known && a == s) {
        out.emplace_back(a, "1");
        known = true;
      }
    }
    if (!known) {
      (void)std::fprintf(stderr, "unknown argument: %s\n", a.c_str());
      return false;
    }
  }
  return true;
}

void install_signals() {
  struct sigaction sa {};
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGTERM, &sa, nullptr);
  sigaction(SIGINT, &sa, nullptr);
  struct sigaction ign {};
  ign.sa_handler = SIG_IGN;
  sigemptyset(&ign.sa_mask);
  sigaction(SIGPIPE, &ign, nullptr);
}

int cmd_run(const std::vector<std::string>& args) {
  std::vector<std::pair<std::string, std::string>> flags;
  if (!parse_flags(args, {"--config"}, {}, flags)) return 2;
  std::string path = eclipse::kDefaultConfigPath;
  for (const auto& [k, v] : flags) {
    if (k == "--config") path = v;
  }
  eclipse::Config cfg;
  try {
    cfg = eclipse::load_config(path);
  } catch (const std::exception& e) {
    eclipse::log::error("config: ", e.what());
    return 1;
  }
  eclipse::log::set_level(cfg.log_level);
  std::string err;
  auto id = eclipse::enroll::load_identity(cfg, err);
  if (!id) {
    eclipse::log::error(err);
    return 1;
  }
  install_signals();
  /* The collect process parses the same text itself (PLAN 14.23.3 D317). */
  std::string conf_text;
  if (auto t = eclipse::fs::read_file(path, 4u << 20)) conf_text = *t;
  eclipse::Session session(cfg, *id, std::move(conf_text));
  return session.run(g_stop);
}

int cmd_enroll(const std::vector<std::string>& args) {
  std::vector<std::pair<std::string, std::string>> flags;
  if (!parse_flags(args,
                   {"--server", "--ws-url", "--server-key", "--transport", "--token", "--ca-fingerprint", "--config"},
                   {"--force"}, flags))
    return 2;
  eclipse::enroll::Options o;
  for (const auto& [k, v] : flags) {
    if (k == "--server") o.server = v;
    else if (k == "--ws-url") o.ws_url = v;
    else if (k == "--server-key") o.server_key = v;
    else if (k == "--transport") o.transport = v;
    else if (k == "--token") o.token = v;
    else if (k == "--ca-fingerprint") o.ca_fingerprint = v;
    else if (k == "--config") o.config_path = v;
    else if (k == "--force") o.force = true;
  }
  if (o.token.empty()) {
    if (const char* t = std::getenv("ECLIPSE_ENROLL_TOKEN")) o.token = t;
  }
  std::string why;
  if ((o.server.empty() && o.ws_url.empty()) || o.token.empty() || o.ca_fingerprint.empty()) {
    (void)std::fprintf(stderr,
                       "enroll needs --server (or --ws-url with --server-key), --token (or ECLIPSE_ENROLL_TOKEN)"
                       " and --ca-fingerprint\n");
    return 2;
  }
  if (eclipse::enroll::enroll_order(o, why).empty()) {
    (void)std::fprintf(stderr, "enroll: %s\n", why.c_str());
    return 2;
  }
  if (::geteuid() != 0) (void)std::fprintf(stderr, "warning: not running as root; the state directory must be writable\n");
  int rc = eclipse::enroll::run(o);
  OPENSSL_cleanse(o.token.data(), o.token.size());
  return rc;
}

/* Drops the PostgreSQL replication slots (D180), and with all the
   publication and the eclipse schema. Prints each result; a failed step
   prints the SQL to run by hand. Returns 1 when a step failed. */
int db_cleanup(const eclipse::Config& cfg, bool all) {
  const auto& o = cfg.databases.postgresql;
  if (o.databases.empty()) {
    (void)std::printf("db-cleanup: no PostgreSQL databases in the configuration; nothing to drop\n");
    return 0;
  }
  std::unique_ptr<eclipse::StateStore> state;
  if (eclipse::fs::exists(cfg.state_dir)) {
    state = std::make_unique<eclipse::StateStore>(cfg.state_dir + "/collector-state.json");
  }
  std::vector<std::string> lines;
  const int failed = eclipse::collectors::postgres::cleanup(o, all, state.get(), lines);
  for (const auto& l : lines) (void)std::printf("db-cleanup: %s\n", l.c_str());
  if (state) state->flush();
  return failed == 0 ? 0 : 1;
}

int cmd_db_cleanup(const std::vector<std::string>& args) {
  std::vector<std::pair<std::string, std::string>> flags;
  if (!parse_flags(args, {"--config"}, {"--all"}, flags)) return 2;
  std::string path = eclipse::kDefaultConfigPath;
  bool all = false;
  for (const auto& [k, v] : flags) {
    if (k == "--config") path = v;
    if (k == "--all") all = true;
  }
  eclipse::Config cfg;
  try {
    cfg = eclipse::load_config(path);
  } catch (const std::exception& e) {
    (void)std::fprintf(stderr, "config: %s\n", e.what());
    return 1;
  }
  return db_cleanup(cfg, all);
}

int cmd_forget(const std::vector<std::string>& args) {
  std::vector<std::pair<std::string, std::string>> flags;
  if (!parse_flags(args, {"--config"}, {}, flags)) return 2;
  std::string path = eclipse::kDefaultConfigPath;
  for (const auto& [k, v] : flags) {
    if (k == "--config") path = v;
  }
  eclipse::Config cfg;
  try {
    cfg = eclipse::load_config(path);
  } catch (const std::exception& e) {
    (void)std::fprintf(stderr, "config: %s\n", e.what());
    return 1;
  }
  /* The slots go with the agent; a failure only prints the SQL. */
  (void)db_cleanup(cfg, false);
  return eclipse::enroll::forget(cfg);
}

/* The dead-man switch (PLAN 14.19 D248, docs/MEMFORENSICS.md 4.2). Run by
   eclipse-agent-deadman.timer every 10 s as root. It prints only when it
   resumed something, because a quiet run is the normal case. */
int cmd_deadman(const std::vector<std::string>& args) {
  std::vector<std::pair<std::string, std::string>> flags;
  if (!parse_flags(args, {"--config"}, {}, flags)) return 2;
  std::string path = eclipse::kDefaultConfigPath;
  for (const auto& [k, v] : flags) {
    if (k == "--config") path = v;
  }
  eclipse::Config cfg;
  try {
    cfg = eclipse::load_config(path);
  } catch (const std::exception& e) {
    (void)std::fprintf(stderr, "config: %s\n", e.what());
    return 1;
  }
  eclipse::memf::DeadmanInput in;
  in.state_dir = cfg.state_dir;
  /* Since PLAN 14.23.3 (D316) the collect process keeps the ledger and the
     heartbeat in its own folder; an older agent's are in state_dir. */
  const std::string collect_dir = cfg.state_dir + "/collect";
  struct stat cst {};
  const bool in_collect = ::lstat(collect_dir.c_str(), &cst) == 0 && S_ISDIR(cst.st_mode) &&
                          (eclipse::fs::exists(eclipse::memf::ledger_file(collect_dir)) ||
                           eclipse::fs::exists(eclipse::memf::heartbeat_file(collect_dir)));
  if (in_collect) in.state_dir = collect_dir;
  in.proc_root = "/proc";
  in.now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::system_clock::now().time_since_epoch())
                  .count();
  in.grace_ms = 1000LL * cfg.memforensics.deadman_grace_sec;
  const auto r = eclipse::memf::run_deadman(in);
  if (in_collect) {
    /* What this root run wrote stays readable and writable by collect. */
    for (const auto& f : {eclipse::memf::ledger_file(collect_dir), eclipse::memf::deadman_log_file(collect_dir)}) {
      /* A file this run did not write is not there (ENOENT); any other failure
         leaves a root-owned file collect cannot update, so it is logged. */
      if (::fchownat(AT_FDCWD, f.c_str(), cst.st_uid, cst.st_gid, AT_SYMLINK_NOFOLLOW) != 0) {
        const int e = errno;
        if (e != ENOENT) eclipse::log::warn("deadman: cannot give ", f, " back to the collect user: ", std::strerror(e));
      }
    }
  }
  if (r.released || r.parents || r.gone) {
    eclipse::log::warn("deadman: the agent stopped heartbeating; resumed ", r.released, " frozen process(es) and ",
                       r.parents, " parent(s), ", r.gone, " already gone");
  }
  return 0;
}

bool passwd_has(const std::string& user) { return eclipse::privsep::find_account(user).has_value(); }

int cmd_install_service() {
  /* OpenRC hosts (Alpine) get the init script, every other host the
     systemd unit (Phase 22d). */
  const bool openrc = eclipse::collectors::distro::host().init == "openrc";
  const std::string unit = openrc ? "/etc/init.d/eclipse-agent" : "/etc/systemd/system/eclipse-agent.service";
  const std::string conf_dir = "/etc/eclipse-agent";
  const std::string conf = conf_dir + "/agent.conf";
  try {
    if (openrc) eclipse::fs::write_file_atomic(unit, eclipse::embedded::kOpenrcScript, 0755);
    else eclipse::fs::write_file_atomic(unit, eclipse::embedded::kSystemdUnit, 0644);
    std::printf("wrote %s\n", unit.c_str());
    eclipse::fs::ensure_dir(conf_dir, 0700);
    if (!eclipse::fs::exists(conf)) {
      eclipse::fs::write_file_atomic(conf, eclipse::embedded::kDefaultConfig, 0600);
      std::printf("wrote %s\n", conf.c_str());
    } else {
      std::printf("kept existing %s\n", conf.c_str());
    }
    /* Setup files for the database monitors; rewritten on every install
       so they match this agent. */
    const std::string share = "/usr/share/eclipse-agent";
    eclipse::fs::ensure_dir(share, 0755);
    eclipse::fs::write_file_atomic(share + "/mysql-setup.sql", eclipse::embedded::kMysqlSetup, 0644);
    eclipse::fs::write_file_atomic(share + "/postgres-setup.sql", eclipse::embedded::kPostgresSetup, 0644);
    std::printf("wrote %s/mysql-setup.sql and postgres-setup.sql\n", share.c_str());
    /* The shipped agent.conf with every key explained, for reference once
       "eclipse-agent setup" has rewritten agent.conf. */
    eclipse::fs::write_file_atomic(share + "/agent.conf.example", eclipse::embedded::kDefaultConfig, 0644);
    std::printf("wrote %s/agent.conf.example\n", share.c_str());
    /* Custom scripts (docs/SCRIPTS.md): the directory root fills, and the
       unprivileged user they run as unless a sidecar names another. */
    eclipse::fs::ensure_dir(conf_dir + "/scripts.d", 0700);
    if (!passwd_has("eclipse-script")) {
      if (eclipse::privsep::create_system_user("eclipse-script", "Eclipse custom scripts")) {
        std::printf("created user eclipse-script\n");
      } else {
        (void)std::fprintf(stderr, "install-service: could not create user eclipse-script; scripts that run as it "
                                   "are refused until it exists\n");
      }
    }
    /* PLAN 14.23 D276: the users the link and the eBPF loader run as. */
    for (const auto& [user, comment] :
         {std::pair<const char*, const char*>{eclipse::privsep::kNetUser, "Eclipse agent network side"},
          {eclipse::privsep::kBpfUser, "Eclipse agent eBPF loader"},
          {eclipse::privsep::kCollectUser, "Eclipse agent collectors"}}) {
      if (passwd_has(user)) continue;
      if (eclipse::privsep::create_system_user(user, comment)) {
        std::printf("created user %s\n", user);
      } else {
        (void)std::fprintf(stderr, "install-service: could not create user %s; the agent tries again when it starts\n",
                           user);
      }
    }
  } catch (const std::exception& e) {
    (void)std::fprintf(stderr, "install-service: %s\n", e.what());
    return 1;
  }
  if (openrc) std::printf("next: rc-update add eclipse-agent default && rc-service eclipse-agent start\n");
  else std::printf("next: systemctl daemon-reload && systemctl enable --now eclipse-agent\n");
  return 0;
}

/* Reads one line without echo from /dev/tty, or from stdin when
   from_stdin is set. False on EOF or error. */
bool read_secret(const char* prompt, bool from_stdin, std::string& out) {
  out.clear();
  int fd = from_stdin ? STDIN_FILENO : ::open("/dev/tty", O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    (void)std::fprintf(stderr, "no terminal; use --stdin\n");
    return false;
  }
  termios old {};
  bool restore = false;
  if (!from_stdin) {
    (void)!::write(fd, prompt, std::strlen(prompt));
    if (::tcgetattr(fd, &old) == 0) {
      termios quiet = old;
      quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
      quiet.c_lflag |= ECHONL;
      restore = ::tcsetattr(fd, TCSAFLUSH, &quiet) == 0;
    }
  }
  bool ok = false;
  char ch;
  for (;;) {
    const ssize_t n = ::read(fd, &ch, 1);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    if (ch == '\n') {
      ok = true;
      break;
    }
    if (out.size() >= 1024) break;
    out += ch;
  }
  if (ok && !out.empty() && out.back() == '\r') out.pop_back();
  if (restore) ::tcsetattr(fd, TCSAFLUSH, &old);
  if (!from_stdin) ::close(fd);
  if (!ok) OPENSSL_cleanse(out.data(), out.size());
  return ok;
}

int cmd_master(const std::vector<std::string>& args) {
  if (args.empty()) {
    usage(stderr);
    return 2;
  }
  const std::string& sub = args[0];
  std::vector<std::pair<std::string, std::string>> flags;
  if (!parse_flags({args.begin() + 1, args.end()}, {"--config"}, {"--stdin"}, flags)) return 2;
  std::string path = eclipse::kDefaultConfigPath;
  bool from_stdin = false;
  for (const auto& [k, v] : flags) {
    if (k == "--config") path = v;
    else if (k == "--stdin") from_stdin = true;
  }
  eclipse::Config cfg;
  try {
    cfg = eclipse::load_config(path);
  } catch (const std::exception& e) {
    (void)std::fprintf(stderr, "config: %s\n", e.what());
    return 1;
  }
  eclipse::ssh::MasterStore store(cfg.state_dir + "/master.hash");

  if (sub == "status") {
    const auto info = store.info();
    std::printf("emergency ssh: %s\n", cfg.emergency_ssh.enabled ? "enabled" : "disabled in the config");
    if (info.value("set", false)) {
      std::printf("master password: set (argon2id m=%u KiB t=%u p=%u)\n", info.value("m", 0u), info.value("t", 0u),
                  info.value("p", 0u));
      if (!info.contains("sign_key")) {
        std::printf("rotation from the server: not possible, the stored master has no signing key;\n"
                    "  run \"eclipse-agent master set\" again to add one\n");
      }
    } else {
      std::printf("master password: not set%s\n",
                  cfg.emergency_ssh.initial_from_server ? " (the server may set the first one)" : "");
    }
    std::printf("hash file: %s\n", store.path().c_str());
    return 0;
  }
  if (::geteuid() != 0) (void)std::fprintf(stderr, "warning: not running as root\n");
  if (sub == "clear") {
    try {
      store.clear();
    } catch (const std::exception& e) {
      (void)std::fprintf(stderr, "master clear: %s\n", e.what());
      return 1;
    }
    std::printf("master password removed; emergency ssh logins are refused until a new one is set\n");
    return 0;
  }
  if (sub == "set") {
    if (!eclipse::ssh::sodium_ready()) {
      (void)std::fprintf(stderr, "libsodium failed to initialise\n");
      return 1;
    }
    std::string a, b;
    if (!read_secret("New master password: ", from_stdin, a)) return 1;
    if (!from_stdin && !read_secret("Repeat master password: ", false, b)) {
      OPENSSL_cleanse(a.data(), a.size());
      return 1;
    }
    const bool same = from_stdin || a == b;
    OPENSSL_cleanse(b.data(), b.size());
    if (!same) {
      OPENSSL_cleanse(a.data(), a.size());
      (void)std::fprintf(stderr, "the passwords do not match\n");
      return 1;
    }
    if (a.size() < 12) {
      OPENSSL_cleanse(a.data(), a.size());
      (void)std::fprintf(stderr, "the master password must be at least 12 characters\n");
      return 1;
    }
    const eclipse::ssh::MasterRecord rec = eclipse::ssh::make_record(a);
    OPENSSL_cleanse(a.data(), a.size());
    if (rec.hash.empty()) {
      (void)std::fprintf(stderr, "hashing failed\n");
      return 1;
    }
    try {
      eclipse::fs::ensure_dir(cfg.state_dir, 0700);
      store.set(rec);
    } catch (const std::exception& e) {
      (void)std::fprintf(stderr, "master set: %s\n", e.what());
      return 1;
    }
    std::printf("master password stored in %s\n", store.path().c_str());
    return 0;
  }
  usage(stderr);
  return 2;
}

/* Creates the users the agent runs parts of itself as (eclipse-net,
   eclipse-bpf, eclipse-collect, eclipse-script) when they are missing. The systemd unit runs it outside
   its sandbox before the agent starts, because /etc is read-only inside
   (PLAN 14.23 D276). */
int cmd_ensure_users() {
  if (::geteuid() != 0) {
    (void)std::fprintf(stderr, "ensure-users must run as root\n");
    return 2;
  }
  int rc = 0;
  for (const auto& [user, comment] : {std::pair<const char*, const char*>{eclipse::privsep::kNetUser, "Eclipse agent network side"},
                                      {eclipse::privsep::kBpfUser, "Eclipse agent eBPF loader"},
                                      {eclipse::privsep::kCollectUser, "Eclipse agent collectors"},
                                      {"eclipse-script", "Eclipse custom scripts"}}) {
    if (passwd_has(user)) continue;
    if (eclipse::privsep::create_system_user(user, comment)) {
      std::printf("created user %s\n", user);
    } else {
      (void)std::fprintf(stderr, "could not create user %s\n", user);
      rc = 1;
    }
  }
  return rc;
}

/* Commands that only read the config: status, privsep-test. */
bool config_from(const std::vector<std::string>& args, eclipse::Config& cfg) {
  std::vector<std::pair<std::string, std::string>> flags;
  if (!parse_flags(args, {"--config"}, {}, flags)) return false;
  std::string path = eclipse::kDefaultConfigPath;
  for (const auto& [k, v] : flags) {
    if (k == "--config") path = v;
  }
  try {
    cfg = eclipse::load_config(path);
  } catch (const std::exception& e) {
    (void)std::fprintf(stderr, "config: %s\n", e.what());
    return false;
  }
  return true;
}

/* The processes the broker starts (PLAN 14.23). Not for people: fd 3 must
   be the broker channel. */
int cmd_child(const std::vector<std::string>& args) {
  install_signals();
  if (args.size() == 2 && args[0] == "net") return eclipse::privsep::net_main(args[1], g_stop);
  if (args.size() == 4 && args[0] == "bpf") return eclipse::privsep::bpf_main(args[1], args[2], args[3] == "pins", g_stop);
  if (args.size() == 1 && args[0] == "attack") return eclipse::privsep::attack_main();
  if (args.size() == 2 && args[0] == "attack-bpf") return eclipse::privsep::attack_bpf_main(args[1]);
  if (args.size() == 2 && args[0] == "collect") return eclipse::privsep::collect_main(args[1], g_stop);
  if (args.size() == 1 && args[0] == "attack-collect") return eclipse::privsep::attack_collect_main();
  (void)std::fprintf(stderr, "child: started by the agent itself\n");
  return 2;
}

int cmd_setup(const std::vector<std::string>& args) {
  std::vector<std::pair<std::string, std::string>> flags;
  if (!parse_flags(args, {"--config"}, {"--no-start"}, flags)) return 2;
  eclipse::setup::Options o;
  for (const auto& [k, v] : flags) {
    if (k == "--config") o.config_path = v;
    if (k == "--no-start") o.start_service = false;
  }
  if (::geteuid() != 0) {
    (void)std::fprintf(stderr, "setup: not running as root; writing %s will probably fail (use sudo)\n",
                       o.config_path.c_str());
  }
  const bool tty = ::isatty(STDIN_FILENO) != 0;
  o.read_secret = [tty](const std::string& prompt, std::string& out) {
    std::cout << std::flush;
    if (tty) return read_secret(prompt.c_str(), false, out);
    /* Answers piped in: the password is the next line. */
    std::cout << prompt << std::flush;
    if (!std::getline(std::cin, out)) return false;
    if (!out.empty() && out.back() == '\r') out.pop_back();
    return true;
  };
  return eclipse::setup::run(std::cin, std::cout, o);
}

}

int main(int argc, char** argv) {
  /* Phase 26c: two malloc arenas for every agent process, so freed
     memory of many threads does not stay in arenas of their own. */
  eclipse::profile::limit_arenas();
  {
    /* The broker starts its children with execveat(fd, "", AT_EMPTY_PATH);
       kernels before 6.x name such a process after the fd number ("4" on
       18.04, PLAN 16.2.3 F9), which confuses admins and anything keyed on
       the name. */
    char comm[17] = {};
    if (::prctl(PR_GET_NAME, comm, 0, 0, 0) == 0 && comm[0] != '\0' &&
        std::strspn(comm, "0123456789") == std::strlen(comm))
      ::prctl(PR_SET_NAME, "eclipse-agent", 0, 0, 0);
  }
  if (argc < 2) {
    usage(stderr);
    return 2;
  }
  const std::string cmd = argv[1];
  std::vector<std::string> args(argv + 2, argv + argc);
  try {
    if (cmd == "run") return cmd_run(args);
    if (cmd == "enroll") return cmd_enroll(args);
    if (cmd == "forget") return cmd_forget(args);
    if (cmd == "deadman") return cmd_deadman(args);
    if (cmd == "db-cleanup") return cmd_db_cleanup(args);
    if (cmd == "install-service") return cmd_install_service();
    if (cmd == "master") return cmd_master(args);
    if (cmd == "setup") return cmd_setup(args);
    if (cmd == "child") return cmd_child(args);
    if (cmd == "ensure-users") return cmd_ensure_users();
    if (cmd == "status" || cmd == "privsep-test") {
      eclipse::Config cfg;
      if (!config_from(args, cfg)) return 1;
      return cmd == "status" ? eclipse::privsep::print_status(cfg) : eclipse::privsep::privsep_test(cfg);
    }
    if (cmd == "version" || cmd == "--version") {
      std::printf("eclipse-agent %s (protocol %d)\n", eclipse::kAgentVersion, eclipse::kProtocolVersion);
      return 0;
    }
    if (cmd == "help" || cmd == "--help" || cmd == "-h") {
      usage(stdout);
      return 0;
    }
  } catch (const std::exception& e) {
    eclipse::log::error("fatal: ", e.what());
    return 1;
  }
  usage(stderr);
  return 2;
}
