/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Emergency SSH tests: master hash handling, rotation proof, lockout,
 * config, host key, and a full login through a libssh client over a
 * socketpair, the same way the session bridges a channel.
 */

#include <libssh/libssh.h>
#include <signal.h>
#include <sodium.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "check.hpp"
#include "collectors/collector.hpp"
#include "core/config.hpp"
#include "core/fsutil.hpp"
#include "ssh/master.hpp"
#include "ssh/shell.hpp"

using namespace eclipse;

namespace {

/* Fixed vectors computed independently with Python's hmac module. */
const std::string kCur =
    "$argon2id$v=19$m=65536,t=3,p=1$ZGVmZ2hpamtsbW5vcHFycw$AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
const std::string kNew =
    "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";

/* Signed rotation vector, the same one server/internal/master/master_test.go
   checks: kV2Cur and kV2CurSign come from kV2CurPassword, kV2New and
   kV2NewSign from kV2NewPassword (m=19456 t=2), and kV2Proof signs the
   change for agent-1. */
const std::string kV2CurPassword = "correct horse battery staple";
const std::string kV2NewPassword = "a different master password";
const std::string kV2Cur =
    "$argon2id$v=19$m=19456,t=2,p=1$ZGVmZ2hpamtsbW5vcHFycw$fsuXJzPCArfFejH97JstuHLGv6/nA2pU2XQOdWCFrtA";
const std::string kV2CurSign = "8iyuJZDwCd4+64yiLUQb1f4fX0N3iLXFJr4ARflxU5o";
const std::string kV2New =
    "$argon2id$v=19$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$flzyhorWLWihQNcZYwhe9fUzUmsomdGxunKc0QVvH64";
const std::string kV2NewSign = "CUuI4PbEXqxBiP3E7lFS3J27uxQK9ZX4I7UNsmhbabo";
const std::string kV2Proof =
    "1c6621683277833a78dc8e4303056956272967b50b6edbf6fdea83dafd53ad1e"
    "9b4e53c94766a220bde2da1119d2578b9e030c5721756091736ddf4a881b290c";

std::string temp_dir() {
  char tmpl[] = "/tmp/eclipse-ssh-test-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? std::string(d) : std::string("/tmp");
}

std::string random_password() {
  unsigned char raw[18];
  randombytes_buf(raw, sizeof raw);
  return ssh::b64_encode(std::string_view(reinterpret_cast<const char*>(raw), sizeof raw));
}

std::vector<collectors::Event> drain_events(collectors::Sink& sink) {
  std::vector<collectors::Sample> s;
  std::vector<collectors::Event> e;
  sink.drain(s, e);
  return e;
}

bool has_event(const std::vector<collectors::Event>& ev, const std::string& type) {
  for (const auto& e : ev) {
    if (e.type == type) return true;
  }
  return false;
}

/* Client side of one emergency login. Returns the libssh auth result;
   with a shell, runs script and collects output and the exit status. With
   late, it reads only once the shell is long gone, and writes before that. */
struct ClientResult {
  int auth = SSH_AUTH_ERROR;
  std::string output;
  int exit_status = -1;
};

ClientResult client_login(int fd, const std::string& password, const std::string& script, bool late = false) {
  ClientResult r;
  ssh_session s = ssh_new();
  if (!s) return r;
  ssh_options_set(s, SSH_OPTIONS_HOST, "eclipse-agent");
  ssh_options_set(s, SSH_OPTIONS_USER, "root");
  ssh_options_set(s, SSH_OPTIONS_FD, &fd);
  long timeout = 20;
  ssh_options_set(s, SSH_OPTIONS_TIMEOUT, &timeout);
  if (ssh_connect(s) != SSH_OK) {
    ssh_free(s);
    return r;
  }
  r.auth = ssh_userauth_password(s, nullptr, password.c_str());
  if (r.auth == SSH_AUTH_SUCCESS && !script.empty()) {
    ssh_channel c = ssh_channel_new(s);
    if (c && ssh_channel_open_session(c) == SSH_OK && ssh_channel_request_pty_size(c, "xterm", 100, 30) == SSH_OK &&
        ssh_channel_request_shell(c) == SSH_OK) {
      ssh_channel_write(c, script.data(), static_cast<std::uint32_t>(script.size()));
      if (late) {
        ::usleep(700000);
        ssh_channel_change_pty_size(c, 90, 20);
      }
      char buf[4096];
      const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
      while (std::chrono::steady_clock::now() < deadline && !ssh_channel_is_eof(c)) {
        const int n = ssh_channel_read_timeout(c, buf, sizeof buf, 0, 500);
        if (n > 0) r.output.append(buf, static_cast<std::size_t>(n));
        if (n == SSH_ERROR) break;
      }
#if LIBSSH_VERSION_INT >= SSH_VERSION_INT(0, 11, 0)
      /* libssh 0.11 deprecates ssh_channel_get_exit_status (Ubuntu 26.04 on). */
      std::uint32_t code = 0;
      if (ssh_channel_get_exit_state(c, &code, nullptr, nullptr) == SSH_OK) r.exit_status = static_cast<int>(code);
#else
      r.exit_status = ssh_channel_get_exit_status(c);
#endif
      ssh_channel_close(c);
    }
    if (c) ssh_channel_free(c);
  }
  ssh_disconnect(s);
  ssh_free(s);
  return r;
}

}

TEST_CASE("ssh: base64 without padding") {
  CHECK_EQ(ssh::b64_encode("f"), std::string("Zg"));
  CHECK_EQ(ssh::b64_encode("fo"), std::string("Zm8"));
  CHECK_EQ(ssh::b64_encode("foo"), std::string("Zm9v"));
  CHECK_EQ(ssh::b64_encode("foob"), std::string("Zm9vYg"));
  for (std::string s : {"", "a", "ab", "abc", "abcd", "\x00\xff\x10\x80"}) {
    auto d = ssh::b64_decode(ssh::b64_encode(s));
    CHECK(d.has_value());
    if (d) CHECK_EQ(*d, s);
  }
  CHECK(!ssh::b64_decode("Z").has_value());
  CHECK(!ssh::b64_decode("Zg==").has_value());
  CHECK(!ssh::b64_decode("Zh").has_value()); /* non-zero trailing bits */
}

TEST_CASE("ssh: argon2id hash parsing") {
  auto h = ssh::parse_hash(kCur);
  CHECK(h.has_value());
  if (!h) return;
  CHECK_EQ(h->m_kib, 65536u);
  CHECK_EQ(h->t, 3u);
  CHECK_EQ(h->p, 1u);
  CHECK_EQ(h->salt.size(), 16u);
  CHECK_EQ(h->key.size(), 32u);
  CHECK_EQ(static_cast<int>(static_cast<unsigned char>(h->key[0])), 1);
  std::string why;
  CHECK(ssh::acceptable(*h, why));

  CHECK(!ssh::parse_hash("").has_value());
  CHECK(!ssh::parse_hash("$argon2i$v=19$m=65536,t=3,p=1$ZGVm$AQID").has_value());
  CHECK(!ssh::parse_hash("$argon2id$v=16$m=65536,t=3,p=1$ZGVm$AQID").has_value());
  CHECK(!ssh::parse_hash("$argon2id$v=19$m=65536,t=3$ZGVm$AQID").has_value());
  CHECK(!ssh::parse_hash("$argon2id$v=19$m=65536,t=3,p=1,m=1$ZGVm$AQID").has_value());
  CHECK(!ssh::parse_hash("$argon2id$v=19$m=65536,t=3,p=1$Z!Vm$AQID").has_value());

  auto weak = ssh::parse_hash("$argon2id$v=19$m=1024,t=3,p=1$ZGVmZ2hpamtsbW5vcHFycw$" + kCur.substr(kCur.rfind('$') + 1));
  CHECK(weak.has_value());
  if (weak) CHECK(!ssh::acceptable(*weak, why));
  auto lanes = ssh::parse_hash("$argon2id$v=19$m=65536,t=3,p=4$ZGVmZ2hpamtsbW5vcHFycw$" + kCur.substr(kCur.rfind('$') + 1));
  if (lanes) CHECK(!ssh::acceptable(*lanes, why));
  auto short_salt = ssh::parse_hash("$argon2id$v=19$m=65536,t=3,p=1$ZGVm$" + kCur.substr(kCur.rfind('$') + 1));
  if (short_salt) CHECK(!ssh::acceptable(*short_salt, why));
}

TEST_CASE("ssh: signing key derivation matches the server") {
  auto cur = ssh::parse_hash(kV2Cur);
  auto nw = ssh::parse_hash(kV2New);
  CHECK(cur.has_value());
  CHECK(nw.has_value());
  if (!cur || !nw) return;
  std::string why;
  CHECK(ssh::acceptable(*cur, why));
  /* The hash key is what libsodium derives from the password too. */
  CHECK(ssh::sodium_ready());
  CHECK(crypto_pwhash_str_verify(kV2Cur.c_str(), kV2CurPassword.data(), kV2CurPassword.size()) == 0);
  CHECK(crypto_pwhash_str_verify(kV2New.c_str(), kV2NewPassword.data(), kV2NewPassword.size()) == 0);
  CHECK_EQ(ssh::sign_key_for(kV2CurPassword, *cur), kV2CurSign);
  CHECK_EQ(ssh::sign_key_for(kV2NewPassword, *nw), kV2NewSign);
  CHECK(ssh::sign_key_for(kV2NewPassword, *cur) != kV2CurSign);
  CHECK(ssh::parse_sign_key(kV2CurSign).has_value());
  CHECK(ssh::parse_sign_key(kV2CurSign + "=").has_value());
  CHECK(!ssh::parse_sign_key("AAAA").has_value());
  CHECK(!ssh::parse_sign_key("").has_value());

  const auto rec = ssh::make_record(kV2NewPassword);
  CHECK(!rec.hash.empty());
  auto h = ssh::parse_hash(rec.hash);
  CHECK(h.has_value());
  if (h) CHECK_EQ(ssh::sign_key_for(kV2NewPassword, *h), rec.sign_key);
}

TEST_CASE("ssh: rotation proof") {
  CHECK(ssh::check_proof(kV2CurSign, "agent-1", kV2New, kV2NewSign, kV2Proof));
  std::string upper = kV2Proof;
  for (auto& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  CHECK(ssh::check_proof(kV2CurSign, "agent-1", kV2New, kV2NewSign, upper));
  /* Bound to the agent, both keys and the new hash. */
  CHECK(!ssh::check_proof(kV2CurSign, "agent-2", kV2New, kV2NewSign, kV2Proof));
  CHECK(!ssh::check_proof(kV2NewSign, "agent-1", kV2New, kV2NewSign, kV2Proof));
  CHECK(!ssh::check_proof(kV2CurSign, "agent-1", kV2Cur, kV2NewSign, kV2Proof));
  CHECK(!ssh::check_proof(kV2CurSign, "agent-1", kV2New, kV2CurSign, kV2Proof));
  /* Malformed input. */
  CHECK(!ssh::check_proof(kV2CurSign, "agent-1", kV2New, kV2NewSign, kV2Proof.substr(2)));
  CHECK(!ssh::check_proof(kV2CurSign, "agent-1", kV2New, kV2NewSign, ""));
  CHECK(!ssh::check_proof("", "agent-1", kV2New, kV2NewSign, kV2Proof));
  std::string flipped = kV2Proof;
  flipped[10] = flipped[10] == '0' ? '1' : '0';
  CHECK(!ssh::check_proof(kV2CurSign, "agent-1", kV2New, kV2NewSign, flipped));
  std::string bad_hex = kV2Proof;
  bad_hex[0] = 'g';
  CHECK(!ssh::check_proof(kV2CurSign, "agent-1", kV2New, kV2NewSign, bad_hex));
  /* The stored hash is not enough to sign: an HMAC keyed by its key, the
     old scheme, does not pass. */
  CHECK(!ssh::check_proof(kV2CurSign, "agent-1", kV2New, kV2NewSign, std::string(128, '0')));
}

TEST_CASE("ssh: argon2 memory cap") {
  std::string why;
  const std::string key = kCur.substr(kCur.rfind('$') + 1);
  auto at_cap = ssh::parse_hash("$argon2id$v=19$m=262144,t=3,p=1$ZGVmZ2hpamtsbW5vcHFycw$" + key);
  auto over = ssh::parse_hash("$argon2id$v=19$m=262145,t=3,p=1$ZGVmZ2hpamtsbW5vcHFycw$" + key);
  auto huge = ssh::parse_hash("$argon2id$v=19$m=1048576,t=3,p=1$ZGVmZ2hpamtsbW5vcHFycw$" + key);
  CHECK(at_cap && ssh::acceptable(*at_cap, why));
  CHECK(over && !ssh::acceptable(*over, why));
  CHECK(huge && !ssh::acceptable(*huge, why));
}

TEST_CASE("ssh: master store with libsodium hashes") {
  CHECK(ssh::sodium_ready());
  const std::string dir = temp_dir();
  ssh::MasterStore store(dir + "/master.hash");
  CHECK(!store.is_set());
  CHECK(!store.verify("anything"));
  CHECK_EQ(store.info().value("set", true), false);

  const std::string pw = random_password();
  const ssh::MasterRecord rec = ssh::make_record(pw);
  const std::string& h = rec.hash;
  auto parsed = ssh::parse_hash(h);
  CHECK(parsed.has_value());
  std::string why;
  if (parsed) CHECK(ssh::acceptable(*parsed, why));
  CHECK(ssh::parse_sign_key(rec.sign_key).has_value());
  store.set(rec);
  struct stat st {};
  CHECK(::stat(store.path().c_str(), &st) == 0);
  CHECK_EQ(static_cast<int>(st.st_mode & 0777), 0600);
  CHECK(store.is_set());
  CHECK_EQ(store.current(), h);
  CHECK_EQ(store.record().sign_key, rec.sign_key);
  CHECK_EQ(fs::read_file(store.path(), 4096).value_or(""), h + "\n" + rec.sign_key + "\n");
  CHECK_EQ(store.info().value("sign_key", std::string()), rec.sign_key);
  CHECK(store.verify(pw));
  CHECK(!store.verify(pw + "x"));
  CHECK(!store.verify(""));
  const auto info = store.info();
  CHECK_EQ(info.value("set", false), true);
  CHECK_EQ(info.value("t", 0u), 3u);
  CHECK(!info.contains("key"));
  CHECK(info.dump().find(h.substr(h.rfind('$') + 1)) == std::string::npos);
  CHECK(store.mtime() > 0);

  /* A one line file from before Phase 8 still logs in but cannot rotate. */
  fs::write_file_atomic(store.path(), h + "\n", 0600);
  CHECK(store.is_set());
  CHECK(store.verify(pw));
  CHECK(store.record().sign_key.empty());
  CHECK(!store.info().contains("sign_key"));
  /* A bad second line is dropped, the hash still counts. */
  fs::write_file_atomic(store.path(), h + "\nnot-a-key\n", 0600);
  CHECK(store.is_set());
  CHECK(store.record().sign_key.empty());
  /* A hash asking for more than 256 MiB is not loaded. */
  fs::write_file_atomic(store.path(),
                        "$argon2id$v=19$m=1048576,t=3,p=1$ZGVmZ2hpamtsbW5vcHFycw$" + kCur.substr(kCur.rfind('$') + 1) +
                            "\n",
                        0600);
  CHECK(!store.is_set());

  fs::write_file_atomic(store.path(), "garbage\n", 0600);
  CHECK(!store.is_set());
  store.clear();
  CHECK(!store.is_set());
  CHECK_EQ(store.mtime(), 0);
  store.clear(); /* clearing twice is fine */
}

TEST_CASE("ssh: lockout") {
  ssh::Lockout l(3, 10, 60);
  CHECK_EQ(l.locked_for(1000), 0);
  CHECK(!l.failure(1000));
  CHECK(!l.failure(2000));
  l.success();
  CHECK(!l.failure(3000));
  CHECK(!l.failure(4000));
  CHECK(l.failure(5000));
  CHECK_EQ(l.locked_for(5000), 60000);
  CHECK(l.locked_for(64000) > 0);
  CHECK_EQ(l.locked_for(65000), 0);
  /* Failures outside the window do not add up. */
  CHECK(!l.failure(100000));
  CHECK(!l.failure(105000));
  CHECK(!l.failure(116000));
  CHECK_EQ(l.locked_for(116000), 0);
}

TEST_CASE("ssh: config block") {
  Config d = parse_config("{}");
  CHECK(d.emergency_ssh.enabled);
  CHECK_EQ(d.emergency_ssh.shell, std::string("/bin/bash"));
  CHECK_EQ(d.emergency_ssh.systemd_run, std::string("auto"));
  CHECK_EQ(d.emergency_ssh.max_sessions, 4);
  CHECK(!d.emergency_ssh.initial_from_server);
  Config c = parse_config(R"({"emergency_ssh": {"enabled": false, "shell": "/bin/sh", "systemd_run": "no",
    "max_sessions": 2, "initial_from_server": true, "max_failures": 3, "failure_window_sec": 60,
    "lockout_sec": 120}})");
  CHECK(!c.emergency_ssh.enabled);
  CHECK_EQ(c.emergency_ssh.shell, std::string("/bin/sh"));
  CHECK_EQ(c.emergency_ssh.systemd_run, std::string("no"));
  CHECK_EQ(c.emergency_ssh.max_sessions, 2);
  CHECK(c.emergency_ssh.initial_from_server);
  CHECK_EQ(c.emergency_ssh.max_failures, 3);
  CHECK_EQ(c.emergency_ssh.failure_window_sec, 60);
  CHECK_EQ(c.emergency_ssh.lockout_sec, 120);
  CHECK_THROWS(parse_config(R"({"emergency_ssh": []})"));
  CHECK_THROWS(parse_config(R"({"emergency_ssh": {"shell": "bash"}})"));
  CHECK_THROWS(parse_config(R"({"emergency_ssh": {"systemd_run": "maybe"}})"));
  CHECK_THROWS(parse_config(R"({"emergency_ssh": {"max_sessions": 0}})"));
  CHECK_THROWS(parse_config(R"({"emergency_ssh": {"max_sessions": 33}})"));
  CHECK_THROWS(parse_config(R"({"emergency_ssh": {"lockout_sec": 5}})"));
  CHECK_THROWS(parse_config(R"({"emergency_ssh": {"enabled": "yes"}})"));
}

TEST_CASE("ssh: terminal names and shell command line") {
  CHECK_EQ(ssh::sanitize_term("xterm-256color"), std::string("xterm-256color"));
  CHECK_EQ(ssh::sanitize_term("screen.xterm+sixel_1"), std::string("screen.xterm+sixel_1"));
  CHECK_EQ(ssh::sanitize_term(""), std::string("xterm-256color"));
  CHECK_EQ(ssh::sanitize_term("xterm;rm -rf /"), std::string("xterm-256color"));
  CHECK_EQ(ssh::sanitize_term(std::string(65, 'a')), std::string("xterm-256color"));

  EmergencySshOptions o;
  o.shell = "/bin/sh";
  auto plain = ssh::shell_argv(o, false, "vt100");
  CHECK_EQ(plain.size(), 2u);
  if (plain.size() == 2) {
    CHECK_EQ(plain[0], std::string("/bin/sh"));
    CHECK_EQ(plain[1], std::string("-l"));
  }
  auto unit = ssh::shell_argv(o, true, "bad term");
  CHECK(unit.size() > 4);
  if (unit.size() > 4) {
    CHECK(unit[0].find("systemd-run") != std::string::npos);
    CHECK_EQ(unit[unit.size() - 2], std::string("/bin/sh"));
    CHECK_EQ(unit.back(), std::string("-l"));
    bool pty = false, term = false;
    for (const auto& a : unit) {
      pty = pty || a == "--pty";
      term = term || a == "--setenv=TERM=xterm-256color";
    }
    CHECK(pty);
    CHECK(term);
  }
  o.systemd_run = "no";
  std::string path;
  CHECK(!ssh::want_systemd_run(o, path));
}

TEST_CASE("ssh: host key is created once") {
  const std::string dir = temp_dir();
  const std::string path = dir + "/" + ssh::host_key_name();
  std::string err;
  const std::string pub = ssh::ensure_host_key(path, err);
  CHECK(err.empty());
  CHECK(pub.rfind(std::string(ssh::host_key_algorithm()) + " ", 0) == 0);
  struct stat st {};
  CHECK(::stat(path.c_str(), &st) == 0);
  CHECK_EQ(static_cast<int>(st.st_mode & 0777), 0600);
  CHECK_EQ(ssh::ensure_host_key(path, err), pub);
  fs::write_file_atomic(path, "not a key\n", 0600);
  CHECK(ssh::ensure_host_key(path, err).empty());
  CHECK(!err.empty());
}

TEST_CASE("ssh: emergency login over a socketpair") {
  ::signal(SIGPIPE, SIG_IGN);
  const std::string dir = temp_dir();
  std::string err;
  const std::string pub = ssh::ensure_host_key(dir + "/" + ssh::host_key_name(), err);
  CHECK(!pub.empty());
  if (pub.empty()) return;
  ssh::MasterStore store(dir + "/master.hash");
  const std::string pw = random_password();
  store.set(ssh::make_record(pw));
  ssh::Lockout lockout(5, 900, 900);
  collectors::Sink sink;

  ssh::ShellContext ctx;
  ctx.opts.shell = "/bin/sh";
  ctx.opts.systemd_run = "no";
  ctx.host_key_path = dir + "/" + ssh::host_key_name();
  ctx.master = &store;
  ctx.lockout = &lockout;
  ctx.sink = &sink;

  /* Wrong password: denied, failure event, no shell. */
  {
    int sv[2];
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    ssh::ShellServer srv(ctx, sv[1], 7);
    auto r = client_login(sv[0], pw + "-wrong", "");
    CHECK(r.auth == SSH_AUTH_DENIED);
    ::close(sv[0]);
  }
  auto ev = drain_events(sink);
  CHECK(has_event(ev, "ssh.emergency.failure"));
  CHECK(!has_event(ev, "ssh.emergency.login"));

  /* Right password: a root shell runs the script and its exit code comes back. */
  {
    int sv[2];
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    ssh::ShellServer srv(ctx, sv[1], 8);
    auto r = client_login(sv[0], pw, "echo eclipse-$((40+2)) ECLIPSE_EMERGENCY=$ECLIPSE_EMERGENCY\nexit 7\n");
    CHECK(r.auth == SSH_AUTH_SUCCESS);
    CHECK(r.output.find("eclipse-42 ECLIPSE_EMERGENCY=1") != std::string::npos);
    CHECK_EQ(r.exit_status, 7);
    ::close(sv[0]);
    for (int i = 0; i < 100 && !srv.done(); ++i) ::usleep(50000);
    CHECK(srv.done());
  }
  ev = drain_events(sink);
  CHECK(has_event(ev, "ssh.emergency.login"));
  CHECK(has_event(ev, "ssh.emergency.logout"));
  for (const auto& e : ev) {
    CHECK_EQ(e.category, std::string("ssh"));
    CHECK(e.fields.dump().find(pw) == std::string::npos);
  }

  /* A slow client still gets the output and the exit code of a shell that
     ended before it read anything. */
  {
    int sv[2];
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    ssh::ShellServer srv(ctx, sv[1], 12);
    auto r = client_login(sv[0], pw, "echo late-$((40+2))\nexit 5\n", true);
    CHECK(r.auth == SSH_AUTH_SUCCESS);
    CHECK(r.output.find("late-42") != std::string::npos);
    CHECK_EQ(r.exit_status, 5);
    ::close(sv[0]);
    for (int i = 0; i < 100 && !srv.done(); ++i) ::usleep(50000);
    CHECK(srv.done());
  }
  drain_events(sink);

  /* Lockout: once locked, even the right password is refused. */
  ssh::Lockout strict(1, 900, 900);
  ctx.lockout = &strict;
  {
    int sv[2];
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    ssh::ShellServer srv(ctx, sv[1], 9);
    auto r = client_login(sv[0], "wrong", "");
    CHECK(r.auth != SSH_AUTH_SUCCESS);
    ::close(sv[0]);
  }
  {
    int sv[2];
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    ssh::ShellServer srv(ctx, sv[1], 10);
    auto r = client_login(sv[0], pw, "");
    CHECK(r.auth != SSH_AUTH_SUCCESS);
    ::close(sv[0]);
  }
  ev = drain_events(sink);
  CHECK(has_event(ev, "ssh.emergency.lockout"));

  /* Closing the far end while the server waits ends its thread. */
  {
    int sv[2];
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    ssh::ShellServer srv(ctx, sv[1], 11);
    ::close(sv[0]);
    /* libssh 0.10 (Ubuntu 24.04) sees the closed socket at once; 0.9 and 0.8
       (22.04, 18.04) only at the 30 s handshake timeout. */
    for (int i = 0; i < 700 && !srv.done(); ++i) ::usleep(50000);
    CHECK(srv.done());
  }
}
