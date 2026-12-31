/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * libssh server on one end of a socketpair; see shell.hpp. The structure
 * follows libssh's callback based server: server callbacks for password
 * authentication and the session channel, channel callbacks for the pty,
 * the shell and terminal input, and the pty master added to the same
 * ssh_event so one thread moves data both ways.
 */

#include "ssh/shell.hpp"

#include <fcntl.h>
#include <libssh/callbacks.h>
#include <libssh/libssh.h>
#include <libssh/server.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <vector>

#include "core/fsutil.hpp"
#include "core/log.hpp"

namespace eclipse::ssh {

namespace {

constexpr int kAuthTimeoutMs = 60000;
constexpr int kMaxAuthPerConnection = 3;
constexpr int kCloseWaitMs = 2000;

std::int64_t mono() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

void emit(collectors::Sink* sink, const char* type, int severity, nlohmann::json fields, std::string raw) {
  if (!sink) return;
  collectors::Event e;
  e.ts = collectors::wall_now_ms();
  e.category = "ssh";
  e.type = type;
  e.severity = severity;
  e.fields = std::move(fields);
  e.raw = std::move(raw);
  sink->event(std::move(e));
}

bool is_executable(const std::string& p) { return ::access(p.c_str(), X_OK) == 0; }

/* State of one emergency connection, owned by the ShellServer thread. */
struct Conn {
  const ShellContext* ctx = nullptr;
  const std::atomic<bool>* stop = nullptr;
  std::uint16_t channel = 0;
  ssh_session session = nullptr;
  ssh_channel chan = nullptr;
  ssh_channel_callbacks_struct chan_cb{};
  bool authenticated = false;
  bool kick = false;
  int auth_failures = 0;
  std::string user;
  std::string term = "xterm-256color";
  winsize ws{24, 80, 0, 0};
  bool pty_requested = false;
  bool shell_started = false;
  bool systemd = false;
  int pty = -1;
  pid_t pid = -1;
  bool pty_eof = false;
  bool pty_added = false;
  bool peer_closed = false;
  std::int64_t started_ms = 0;
};

nlohmann::json base_fields(const Conn& c) {
  return {{"channel", c.channel}, {"user", c.user}, {"method", "password"}, {"via", "eclipse-server"}};
}

/* Writes all of data to the pty, waiting while it is full, unless the
   session is stopping. */
bool write_pty(Conn& c, const char* data, std::size_t len) {
  std::size_t off = 0;
  while (off < len) {
    ssize_t n = ::write(c.pty, data + off, len - off);
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && errno == EAGAIN) {
      if (c.stop->load()) return false;
      pollfd p{c.pty, POLLOUT, 0};
      ::poll(&p, 1, 200);
      continue;
    }
    return false;
  }
  return true;
}

int on_auth_password(ssh_session, const char* user, const char* password, void* ud) {
  auto& c = *static_cast<Conn*>(ud);
  c.user = collectors::printable(user ? user : "", 64);
  const std::int64_t now = collectors::wall_now_ms();
  const std::int64_t locked = c.ctx->lockout->locked_for(now);
  if (locked > 0) {
    auto f = base_fields(c);
    f["reason"] = "locked";
    f["locked_for_sec"] = (locked + 999) / 1000;
    emit(c.ctx->sink, "ssh.emergency.failure", 5, std::move(f), "emergency ssh login refused: locked out");
    c.kick = true;
    return SSH_AUTH_DENIED;
  }
  if (!c.ctx->master->is_set()) {
    auto f = base_fields(c);
    f["reason"] = "no master password";
    emit(c.ctx->sink, "ssh.emergency.failure", 4, std::move(f), "emergency ssh login refused: no master password set");
    c.kick = true;
    return SSH_AUTH_DENIED;
  }
  if (c.ctx->master->verify(password ? std::string_view(password) : std::string_view{})) {
    c.ctx->lockout->success();
    c.authenticated = true;
    return SSH_AUTH_SUCCESS;
  }
  ++c.auth_failures;
  auto f = base_fields(c);
  f["reason"] = "bad password";
  f["attempt"] = c.auth_failures;
  emit(c.ctx->sink, "ssh.emergency.failure", 5, std::move(f), "emergency ssh login failed: bad master password");
  if (c.ctx->lockout->failure(now)) {
    auto lf = base_fields(c);
    lf["lockout_sec"] = c.ctx->opts.lockout_sec;
    lf["max_failures"] = c.ctx->opts.max_failures;
    emit(c.ctx->sink, "ssh.emergency.lockout", 8, std::move(lf),
         "emergency ssh locked after repeated bad master passwords");
    c.kick = true;
  }
  if (c.auth_failures >= kMaxAuthPerConnection) c.kick = true;
  return SSH_AUTH_DENIED;
}

int on_pty_request(ssh_session, ssh_channel, const char* term, int cols, int rows, int px, int py, void* ud) {
  auto& c = *static_cast<Conn*>(ud);
  if (c.pty_requested || c.shell_started) return -1;
  c.pty_requested = true;
  c.term = sanitize_term(term ? term : "");
  c.ws.ws_col = static_cast<unsigned short>(cols > 0 && cols < 10000 ? cols : 80);
  c.ws.ws_row = static_cast<unsigned short>(rows > 0 && rows < 10000 ? rows : 24);
  c.ws.ws_xpixel = static_cast<unsigned short>(px > 0 && px < 65536 ? px : 0);
  c.ws.ws_ypixel = static_cast<unsigned short>(py > 0 && py < 65536 ? py : 0);
  return 0;
}

int on_window_change(ssh_session, ssh_channel, int cols, int rows, int px, int py, void* ud) {
  auto& c = *static_cast<Conn*>(ud);
  if (cols <= 0 || rows <= 0 || cols >= 10000 || rows >= 10000) return -1;
  c.ws.ws_col = static_cast<unsigned short>(cols);
  c.ws.ws_row = static_cast<unsigned short>(rows);
  c.ws.ws_xpixel = static_cast<unsigned short>(px > 0 && px < 65536 ? px : 0);
  c.ws.ws_ypixel = static_cast<unsigned short>(py > 0 && py < 65536 ? py : 0);
  if (c.pty >= 0) ::ioctl(c.pty, TIOCSWINSZ, &c.ws);
  return 0;
}

int on_shell_request(ssh_session, ssh_channel, void* ud) {
  auto& c = *static_cast<Conn*>(ud);
  if (c.shell_started || !c.authenticated) return -1;
  std::string sr;
  c.systemd = want_systemd_run(c.ctx->opts, sr);
  const auto argv_s = shell_argv(c.ctx->opts, c.systemd, c.term);
  if (!is_executable(argv_s[0])) {
    log::warn("emergency ssh: ", argv_s[0], " is not executable");
    return -1;
  }
  /* Everything the child needs is built before fork: only async signal
     safe calls are made between fork and exec. */
  std::vector<std::string> env_s = {"TERM=" + c.term,
                                    "HOME=/root",
                                    "USER=root",
                                    "LOGNAME=root",
                                    "SHELL=" + c.ctx->opts.shell,
                                    "LANG=C.UTF-8",
                                    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                                    "ECLIPSE_EMERGENCY=1"};
  std::vector<char*> argv, envp;
  for (auto& s : argv_s) argv.push_back(const_cast<char*>(s.c_str()));
  argv.push_back(nullptr);
  for (auto& s : env_s) envp.push_back(const_cast<char*>(s.c_str()));
  envp.push_back(nullptr);

  int master = -1;
  winsize ws = c.ws;
  pid_t pid = ::forkpty(&master, nullptr, nullptr, &ws);
  if (pid < 0) {
    log::warn("emergency ssh: forkpty failed: ", std::strerror(errno));
    return -1;
  }
  if (pid == 0) {
    struct sigaction dfl {};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    for (int sig : {SIGPIPE, SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGCHLD, SIGTSTP, SIGTTIN, SIGTTOU}) {
      ::sigaction(sig, &dfl, nullptr);
    }
    sigset_t none;
    sigemptyset(&none);
    ::sigprocmask(SIG_SETMASK, &none, nullptr);
#ifdef SYS_close_range
    /* The raw syscall: glibc before 2.34 (Ubuntu 18.04) has no wrapper, and
       kernels before 5.9 return ENOSYS, which falls back to the loop. */
    if (::syscall(SYS_close_range, 3U, ~0U, 0U) != 0) {
      for (int fd = 3; fd < 4096; ++fd) ::close(fd);
    }
#else
    for (int fd = 3; fd < 4096; ++fd) ::close(fd);
#endif
    if (::chdir("/root") != 0 && ::chdir("/") != 0) _exit(126);
    ::execve(argv[0], argv.data(), envp.data());
    _exit(127);
  }
  ::fcntl(master, F_SETFL, ::fcntl(master, F_GETFL) | O_NONBLOCK);
  ::fcntl(master, F_SETFD, FD_CLOEXEC);
  c.pty = master;
  c.pid = pid;
  c.shell_started = true;
  c.started_ms = mono();
  auto f = base_fields(c);
  f["term"] = c.term;
  f["systemd_run"] = c.systemd;
  f["pid"] = static_cast<long long>(pid);
  emit(c.ctx->sink, "ssh.emergency.login", 6, std::move(f), "emergency ssh root shell opened through the Eclipse server");
  return 0;
}

int on_data(ssh_session, ssh_channel, void* data, std::uint32_t len, int, void* ud) {
  auto& c = *static_cast<Conn*>(ud);
  if (c.pty < 0 || c.pty_eof) return static_cast<int>(len);
  if (!write_pty(c, static_cast<const char*>(data), len)) c.kick = true;
  return static_cast<int>(len);
}

void on_channel_close(ssh_session, ssh_channel, void* ud) { static_cast<Conn*>(ud)->peer_closed = true; }

ssh_channel on_channel_open(ssh_session session, void* ud) {
  auto& c = *static_cast<Conn*>(ud);
  if (c.chan != nullptr || !c.authenticated) return nullptr;
  c.chan = ssh_channel_new(session);
  if (!c.chan) return nullptr;
  c.chan_cb = {};
  c.chan_cb.userdata = &c;
  c.chan_cb.channel_data_function = on_data;
  c.chan_cb.channel_close_function = on_channel_close;
  c.chan_cb.channel_pty_request_function = on_pty_request;
  c.chan_cb.channel_shell_request_function = on_shell_request;
  c.chan_cb.channel_pty_window_change_function = on_window_change;
  ssh_callbacks_init(&c.chan_cb);
  ssh_set_channel_callbacks(c.chan, &c.chan_cb);
  return c.chan;
}

int on_pty_readable(socket_t fd, int revents, void* ud) {
  auto& c = *static_cast<Conn*>(ud);
  if (c.pty_eof) return 0;
  if (revents & POLLIN) {
    char buf[16384];
    for (int i = 0; i < 8; ++i) {
      ssize_t n = ::read(fd, buf, sizeof buf);
      if (n > 0) {
        if (ssh_channel_write(c.chan, buf, static_cast<std::uint32_t>(n)) == SSH_ERROR) {
          c.pty_eof = true;
          return 0;
        }
        continue;
      }
      if (n < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
      c.pty_eof = true; /* EIO once the last holder of the pty slave is gone */
      return 0;
    }
    return 0;
  }
  if (revents & (POLLHUP | POLLERR | POLLNVAL)) c.pty_eof = true;
  return 0;
}

/* Reads what is left in the pty after the shell has exited. */
void drain_pty(Conn& c) {
  if (c.pty < 0 || !c.chan) return;
  char buf[16384];
  for (int i = 0; i < 64; ++i) {
    ssize_t n = ::read(c.pty, buf, sizeof buf);
    if (n <= 0) return;
    if (ssh_channel_write(c.chan, buf, static_cast<std::uint32_t>(n)) == SSH_ERROR) return;
  }
}

/* Ends the child: SIGHUP to its process group, then SIGKILL after 2 s.
   Returns the exit code, or 128 + signal. */
int end_child(Conn& c, bool already_reaped, int status) {
  if (c.pid <= 0) return 0;
  if (!already_reaped) {
    ::kill(-c.pid, SIGHUP);
    ::kill(c.pid, SIGHUP);
    bool reaped = false;
    for (int i = 0; i < 20 && !reaped; ++i) {
      if (::waitpid(c.pid, &status, WNOHANG) == c.pid) reaped = true;
      else ::poll(nullptr, 0, 100);
    }
    if (!reaped) {
      ::kill(-c.pid, SIGKILL);
      ::kill(c.pid, SIGKILL);
      ::waitpid(c.pid, &status, 0);
    }
  }
  c.pid = -1;
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
  return 0;
}

}

std::string sanitize_term(const std::string& t) {
  if (t.empty() || t.size() > 64) return "xterm-256color";
  for (char ch : t) {
    const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' ||
                    ch == '+' || ch == '_' || ch == '-';
    if (!ok) return "xterm-256color";
  }
  return t;
}

bool want_systemd_run(const EmergencySshOptions& o, std::string& path) {
  path.clear();
  for (const char* p : {"/usr/bin/systemd-run", "/bin/systemd-run"}) {
    if (is_executable(p)) {
      path = p;
      break;
    }
  }
  if (o.systemd_run == "no") return false;
  if (o.systemd_run == "yes") return !path.empty();
  struct stat st {};
  return !path.empty() && ::stat("/run/systemd/system", &st) == 0 && S_ISDIR(st.st_mode);
}

std::vector<std::string> shell_argv(const EmergencySshOptions& o, bool use_systemd, const std::string& term) {
  if (!use_systemd) return {o.shell, "-l"};
  std::string sr;
  want_systemd_run(o, sr);
  if (sr.empty()) sr = "/usr/bin/systemd-run";
  return {sr,
          "--quiet",
          "--pty",
          "--collect",
          "--service-type=exec",
          "--description=Eclipse emergency shell",
          "--working-directory=/root",
          "--setenv=TERM=" + sanitize_term(term),
          "--setenv=HOME=/root",
          "--setenv=USER=root",
          "--setenv=LOGNAME=root",
          "--setenv=SHELL=" + o.shell,
          "--setenv=LANG=C.UTF-8",
          "--setenv=ECLIPSE_EMERGENCY=1",
          "--",
          o.shell,
          "-l"};
}

#if LIBSSH_VERSION_INT < SSH_VERSION_INT(0, 8, 0)
#define ECLIPSE_OLD_LIBSSH 1
#endif

const char* host_key_name() {
#ifdef ECLIPSE_OLD_LIBSSH
  return "ssh_host_ecdsa";
#else
  return "ssh_host_ed25519";
#endif
}

const char* host_key_algorithm() {
#ifdef ECLIPSE_OLD_LIBSSH
  return "ecdsa-sha2-nistp256";
#else
  return "ssh-ed25519";
#endif
}

std::string ensure_host_key(const std::string& path, std::string& err) {
  ssh_init();
  ssh_key key = nullptr;
  if (fs::exists(path)) {
    if (ssh_pki_import_privkey_file(path.c_str(), nullptr, nullptr, nullptr, &key) != SSH_OK || !key) {
      err = "cannot read host key " + path;
      return {};
    }
  } else {
#ifdef ECLIPSE_OLD_LIBSSH
    const int generated = ssh_pki_generate(SSH_KEYTYPE_ECDSA, 256, &key);
#elif LIBSSH_VERSION_INT >= SSH_VERSION_INT(0, 12, 0)
    /* libssh 0.12 (Ubuntu 26.10) deprecates ssh_pki_generate; the new call
       takes a context, here one with the defaults. */
    ssh_pki_ctx ctx = ssh_pki_ctx_new();
    const int generated = ctx ? ssh_pki_generate_key(SSH_KEYTYPE_ED25519, ctx, &key) : SSH_ERROR;
    if (ctx) ssh_pki_ctx_free(ctx);
#else
    const int generated = ssh_pki_generate(SSH_KEYTYPE_ED25519, 0, &key);
#endif
    if (generated != SSH_OK || !key) {
      err = std::string("cannot generate an ") + host_key_algorithm() + " host key";
      return {};
    }
    const std::string tmp = path + ".new";
    ::unlink(tmp.c_str());
    if (ssh_pki_export_privkey_file(key, nullptr, nullptr, nullptr, tmp.c_str()) != SSH_OK ||
        ::chmod(tmp.c_str(), 0600) != 0 || ::rename(tmp.c_str(), path.c_str()) != 0) {
      ::unlink(tmp.c_str());
      ssh_key_free(key);
      err = "cannot write host key " + path;
      return {};
    }
    log::info("emergency ssh: created host key ", path);
  }
  char* b64 = nullptr;
  std::string out;
#ifdef ECLIPSE_OLD_LIBSSH
  /* Old libssh names every ECDSA key "ssh-ecdsa"; only P-256 is served. */
  const char* type = ssh_key_type(key) == SSH_KEYTYPE_ECDSA ? host_key_algorithm() : nullptr;
#else
  const char* type = ssh_key_type_to_char(ssh_key_type(key));
#endif
  if (!type) {
    ssh_key_free(key);
    err = std::string("host key ") + path + " is not " + host_key_algorithm();
    return {};
  }
  if (ssh_pki_export_pubkey_base64(key, &b64) == SSH_OK && b64) {
    out = std::string(type) + " " + b64;
    ssh_string_free_char(b64);
  } else {
    err = "cannot export the host public key";
  }
  ssh_key_free(key);
  return out;
}

ShellServer::ShellServer(const ShellContext& ctx, int fd, std::uint16_t channel)
    : ctx_(ctx), channel_(channel), fd_(fd) {
  thread_ = std::thread([this] {
    log::name_thread("ecl-ssh");
    run();
  });
}

void ShellServer::request_stop() {
  stop_.store(true);
  std::lock_guard<std::mutex> lk(fd_mu_);
  if (fd_valid_) ::shutdown(fd_, SHUT_RDWR);
}

ShellServer::~ShellServer() {
  request_stop();
  if (thread_.joinable()) thread_.join();
}

void ShellServer::run() {
  Conn c;
  c.ctx = &ctx_;
  c.stop = &stop_;
  c.channel = channel_;

  ssh_bind bind = ssh_bind_new();
  ssh_session session = ssh_new();
  ssh_event event = nullptr;
  bool fd_owned_by_session = false;
  int exit_code = -1;
  bool reaped = false;
  int status = 0;
  ssh_server_callbacks_struct scb{};

  if (!bind || !session) goto out;
  if (ssh_bind_options_set(bind, SSH_BIND_OPTIONS_HOSTKEY, ctx_.host_key_path.c_str()) != SSH_OK) goto out;
  if (ssh_bind_accept_fd(bind, session, fd_) != SSH_OK) {
    log::warn("emergency ssh: accept failed: ", ssh_get_error(bind));
    goto out;
  }
  fd_owned_by_session = true;
  {
    long timeout = 30;
    ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout);
  }
  c.session = session;
  scb.userdata = &c;
  scb.auth_password_function = on_auth_password;
  scb.channel_open_request_session_function = on_channel_open;
  ssh_callbacks_init(&scb);
  ssh_set_server_callbacks(session, &scb);
  ssh_set_auth_methods(session, SSH_AUTH_METHOD_PASSWORD);
  if (ssh_handle_key_exchange(session) != SSH_OK) {
    log::warn("emergency ssh: key exchange failed: ", ssh_get_error(session));
    goto out;
  }

  event = ssh_event_new();
  if (!event || ssh_event_add_session(event, session) != SSH_OK) goto out;

  /* Authentication and the session channel. */
  {
    const std::int64_t deadline = mono() + kAuthTimeoutMs;
    while (!(c.authenticated && c.chan && c.shell_started)) {
      if (stop_.load() || c.kick || mono() > deadline) goto out;
      if (ssh_event_dopoll(event, 200) == SSH_ERROR) goto out;
    }
  }

  /* Interactive phase. */
  while (!stop_.load() && !c.kick && ssh_channel_is_open(c.chan) && !ssh_channel_is_eof(c.chan)) {
    if (!c.pty_added) {
      if (ssh_event_add_fd(event, c.pty, POLLIN, on_pty_readable, &c) != SSH_OK) break;
      c.pty_added = true;
    }
    if (ssh_event_dopoll(event, 200) == SSH_ERROR) break;
    if (c.pty_eof) break;
    if (::waitpid(c.pid, &status, WNOHANG) == c.pid) {
      reaped = true;
      drain_pty(c);
      break;
    }
  }

out:
  if (c.pty_added) ssh_event_remove_fd(event, c.pty);
  if (c.shell_started) {
    if (!reaped && c.pty_eof && ::waitpid(c.pid, &status, WNOHANG) == c.pid) reaped = true;
    exit_code = end_child(c, reaped, status);
  }
  if (c.pty >= 0) ::close(c.pty);
  c.pty = -1; /* callbacks still run below */
  if (c.chan) {
    if (ssh_channel_is_open(c.chan)) {
      if (exit_code >= 0) ssh_channel_request_send_exit_status(c.chan, exit_code);
      ssh_channel_send_eof(c.chan);
      ssh_channel_close(c.chan);
      /* The client answers with its own close once it has read everything.
         Without the wait a client that writes in between finds the socket
         closed and loses the last output and the exit status. */
      const std::int64_t deadline = mono() + kCloseWaitMs;
      while (event && !c.peer_closed && !stop_.load() && mono() < deadline && ssh_is_connected(session)) {
        if (ssh_event_dopoll(event, 50) == SSH_ERROR) break;
      }
    }
  }
  if (event) {
    ssh_event_remove_session(event, session);
    ssh_event_free(event);
  }
  if (c.shell_started) {
    auto f = base_fields(c);
    f["exit_code"] = exit_code;
    f["duration_sec"] = (mono() - c.started_ms) / 1000;
    emit(ctx_.sink, "ssh.emergency.logout", 3, std::move(f), "emergency ssh root shell closed");
  }
  /* fd_valid_ goes false before libssh closes the socket (in
     ssh_disconnect): from then on the number may belong to another
     thread's new descriptor, and request_stop must not shut it down. */
  {
    std::lock_guard<std::mutex> lk(fd_mu_);
    fd_valid_ = false;
    if (!fd_owned_by_session) ::close(fd_);
  }
  if (session && fd_owned_by_session) ssh_disconnect(session);
  if (session) ssh_free(session);
  if (bind) ssh_bind_free(bind);
  done_.store(true);
}

}
