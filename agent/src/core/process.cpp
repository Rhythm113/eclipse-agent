/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Child process helpers, built on posix_spawn so they are safe to call
 * from the collector threads.
 */

#include "core/process.hpp"


#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "core/privops.hpp"

namespace eclipse::proc {

namespace {

std::atomic<bool> g_cancel{false};

std::int64_t mono_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

#if !(defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 34)))
/* Sets FD_CLOEXEC on every open fd from lowfd up, so a child started with
   posix_spawn inherits only 0, 1 and 2. An fd closed meanwhile is skipped. */
void mark_cloexec_from(int lowfd) {
  DIR* d = ::opendir("/proc/self/fd");
  if (d == nullptr) return;
  int self = ::dirfd(d);
  while (struct dirent* e = ::readdir(d)) {
    char* end = nullptr;
    long fd = std::strtol(e->d_name, &end, 10);
    if (end == e->d_name || *end != '\0' || fd < lowfd || fd == self) continue;
    int fl = ::fcntl(static_cast<int>(fd), F_GETFD);
    if (fl >= 0 && (fl & FD_CLOEXEC) == 0) ::fcntl(static_cast<int>(fd), F_SETFD, fl | FD_CLOEXEC);
  }
  ::closedir(d);
}
#endif

/* Starts argv with stdout on a pipe. Returns the pid and the read end.
   With input, stdin is a pipe that already holds it; with merge_err,
   stderr goes to the stdout pipe. */
pid_t start(const std::vector<std::string>& argv, int& read_fd, std::string& err, const std::string* input = nullptr,
            bool merge_err = false) {
  read_fd = -1;
  if (argv.empty() || argv[0].empty() || argv[0][0] != '/') {
    err = "program must be an absolute path";
    return -1;
  }
  if (::access(argv[0].c_str(), X_OK) != 0) {
    err = argv[0] + " not found";
    return -1;
  }
  if (input != nullptr && input->size() > kMaxInput) {
    err = "input too large";
    return -1;
  }
  int in[2] = {-1, -1};
  if (input != nullptr) {
    if (::pipe2(in, O_CLOEXEC | O_NONBLOCK) != 0) {
      err = std::string("pipe: ") + std::strerror(errno);
      return -1;
    }
    std::size_t done = 0;
    while (done < input->size()) {
      const ssize_t n = ::write(in[1], input->data() + done, input->size() - done);
      if (n > 0) {
        done += static_cast<std::size_t>(n);
      } else if (n < 0 && errno == EINTR) {
        continue;
      } else {
        err = "input does not fit in a pipe";
        ::close(in[0]);
        ::close(in[1]);
        return -1;
      }
    }
    ::close(in[1]);
    in[1] = -1;
    /* The child reads stdin blocking. */
    int fl = ::fcntl(in[0], F_GETFL);
    ::fcntl(in[0], F_SETFL, fl & ~O_NONBLOCK);
  }
  int p[2];
  if (::pipe2(p, O_CLOEXEC) != 0) {
    err = std::string("pipe: ") + std::strerror(errno);
    if (in[0] >= 0) ::close(in[0]);
    return -1;
  }

  posix_spawn_file_actions_t fa;
  posix_spawnattr_t attr;
  posix_spawn_file_actions_init(&fa);
  posix_spawnattr_init(&attr);
  if (in[0] >= 0) {
    posix_spawn_file_actions_adddup2(&fa, in[0], 0);
  } else {
    posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
  }
  posix_spawn_file_actions_adddup2(&fa, p[1], 1);
  if (merge_err) {
    posix_spawn_file_actions_adddup2(&fa, p[1], 2);
  } else {
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
  }
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 34))
  posix_spawn_file_actions_addclosefrom_np(&fa, 3);
#else
  /* glibc before 2.34 (Ubuntu 18.04 and 20.04) has no closefrom action, and
     an addclose on an fd another thread closes meanwhile fails the spawn. The
     agent opens its fds with O_CLOEXEC; this marks any it missed instead. */
  mark_cloexec_from(3);
#endif

  sigset_t none, all;
  sigemptyset(&none);
  sigfillset(&all);
  posix_spawnattr_setsigmask(&attr, &none);
  posix_spawnattr_setsigdefault(&attr, &all);
  posix_spawnattr_setpgroup(&attr, 0);
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETPGROUP);

  std::vector<char*> args;
  for (const auto& a : argv) args.push_back(const_cast<char*>(a.c_str()));
  args.push_back(nullptr);
  char env_path[] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
  char env_lc[] = "LC_ALL=C";
  char env_lang[] = "LANG=C";
  char env_term[] = "TERM=dumb";
  char* envp[] = {env_path, env_lc, env_lang, env_term, nullptr};

  pid_t pid = -1;
  int rc = ::posix_spawn(&pid, argv[0].c_str(), &fa, &attr, args.data(), envp);
  posix_spawn_file_actions_destroy(&fa);
  posix_spawnattr_destroy(&attr);
  ::close(p[1]);
  if (in[0] >= 0) ::close(in[0]);
  if (rc != 0) {
    ::close(p[0]);
    err = argv[0] + ": " + std::strerror(rc);
    return -1;
  }
  int fl = ::fcntl(p[0], F_GETFL);
  ::fcntl(p[0], F_SETFL, fl | O_NONBLOCK);
  read_fd = p[0];
  return pid;
}

void kill_group(pid_t pid) {
  if (pid > 0) {
    ::kill(-pid, SIGKILL);
    ::kill(pid, SIGKILL);
  }
}

int reap(pid_t pid) {
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) return -1;
  }
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

}

namespace {

Result collect(const std::vector<std::string>& argv, int timeout_ms, std::size_t max_out, const std::string* input,
               bool merge_err) {
  Result r;
  if (g_cancel.load()) {
    r.error = "shutting down";
    return r;
  }
  int fd = -1;
  pid_t pid = -1;
  /* In the collect process the broker starts the program (D314). */
  privops::Broker* broker = input == nullptr ? privops::broker() : nullptr;
  privops::RunHandle h;
  if (broker) {
    if (!broker->run_start(argv, h, r.error)) return r;
    fd = h.fd;
  } else {
    pid = start(argv, fd, r.error, input, merge_err);
    if (pid < 0) return r;
  }
  r.started = true;

  const auto deadline = mono_ms() + timeout_ms;
  char buf[16384];
  for (;;) {
    const auto left = deadline - mono_ms();
    if (left <= 0) {
      r.timed_out = true;
      break;
    }
    if (g_cancel.load()) {
      r.error = "shutting down";
      break;
    }
    pollfd p{fd, POLLIN, 0};
    int pr = ::poll(&p, 1, static_cast<int>(left > 200 ? 200 : left));
    if (pr < 0) {
      if (errno == EINTR) continue;
      r.error = std::string("poll: ") + std::strerror(errno);
      break;
    }
    if (pr == 0) continue;
    ssize_t n = ::read(fd, buf, sizeof(buf));
    if (n > 0) {
      const auto room = max_out - r.out.size();
      if (static_cast<std::size_t>(n) > room) {
        r.out.append(buf, room);
        r.truncated = true;
        break;
      }
      r.out.append(buf, static_cast<std::size_t>(n));
      continue;
    }
    if (n == 0) break;
    if (errno == EAGAIN || errno == EINTR) continue;
    r.error = std::string("read: ") + std::strerror(errno);
    break;
  }
  ::close(fd);
  if (broker) {
    if (r.timed_out || r.truncated || !r.error.empty()) broker->run_kill(h.id);
    r.exit_code = -1;
    /* The broker reaps it; its exit code follows the end of its output. */
    const auto until = mono_ms() + 5000;
    for (;;) {
      bool done = false;
      int status = 0;
      if (!broker->run_wait(h.id, done, status)) break;
      if (done) {
        r.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        break;
      }
      if (mono_ms() >= until) {
        broker->run_kill(h.id);
        break;
      }
      ::poll(nullptr, 0, 20);
    }
  } else {
    if (r.timed_out || r.truncated || !r.error.empty()) kill_group(pid);
    r.exit_code = reap(pid);
  }
  if (r.timed_out) r.error = argv[0] + " timed out after " + std::to_string(timeout_ms / 1000) + " s";
  return r;
}

}

Result run(const std::vector<std::string>& argv, int timeout_ms, std::size_t max_out) {
  return collect(argv, timeout_ms, max_out, nullptr, false);
}

Result run_input(const std::vector<std::string>& argv, const std::string& input, int timeout_ms, bool merge_stderr,
                 std::size_t max_out) {
  return collect(argv, timeout_ms, max_out, &input, merge_stderr);
}

void cancel_all() { g_cancel.store(true); }

void reset_cancel() { g_cancel.store(false); }

pid_t spawn_piped(const std::vector<std::string>& argv, int& read_fd, std::string& err) {
  return start(argv, read_fd, err);
}

void kill_tree(pid_t pid) { kill_group(pid); }

std::unique_ptr<Child> Child::spawn(const std::vector<std::string>& argv, std::string& err) {
  if (privops::Broker* b = privops::broker()) {
    privops::RunHandle h;
    if (!b->run_start(argv, h, err)) return nullptr;
    (void)::fcntl(h.fd, F_SETFL, ::fcntl(h.fd, F_GETFL) | O_NONBLOCK);
    return std::unique_ptr<Child>(new Child(-1, h.fd, h.id));
  }
  int fd = -1;
  pid_t pid = start(argv, fd, err);
  if (pid < 0) return nullptr;
  return std::unique_ptr<Child>(new Child(pid, fd));
}

Child::~Child() {
  if (fd_ >= 0) ::close(fd_);
  if (remote_ != 0) {
    if (privops::Broker* b = privops::broker()) b->run_kill(remote_);
    return;
  }
  kill_group(pid_);
  reap(pid_);
}

bool Child::read_some(std::string& buf, std::size_t max) {
  char tmp[16384];
  for (;;) {
    if (buf.size() >= max) return true;
    ssize_t n = ::read(fd_, tmp, sizeof(tmp));
    if (n > 0) {
      buf.append(tmp, static_cast<std::size_t>(n));
      continue;
    }
    if (n == 0) return false;
    if (errno == EINTR) continue;
    return errno == EAGAIN;
  }
}

pid_t spawn_detached(const std::vector<std::string>& argv, const std::string& out_path, std::string& err) {
  if (argv.empty() || argv[0].empty() || argv[0][0] != '/') {
    err = "argv[0] must be an absolute path";
    return -1;
  }
  const int out = ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (out < 0) {
    err = out_path + ": " + std::strerror(errno);
    return -1;
  }
  posix_spawn_file_actions_t fa;
  posix_spawnattr_t attr;
  posix_spawn_file_actions_init(&fa);
  posix_spawnattr_init(&attr);
  posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_adddup2(&fa, out, 1);
  posix_spawn_file_actions_adddup2(&fa, out, 2);
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 34))
  posix_spawn_file_actions_addclosefrom_np(&fa, 3);
#else
  mark_cloexec_from(3);
#endif
  sigset_t none, all;
  sigemptyset(&none);
  sigfillset(&all);
  posix_spawnattr_setsigmask(&attr, &none);
  posix_spawnattr_setsigdefault(&attr, &all);
  /* Its own process group: cancel_all and the agent's own signals do not
     reach it. */
  posix_spawnattr_setpgroup(&attr, 0);
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETPGROUP);

  std::vector<char*> args;
  for (const auto& a : argv) args.push_back(const_cast<char*>(a.c_str()));
  args.push_back(nullptr);
  char env_path[] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
  char env_lc[] = "LC_ALL=C";
  char env_lang[] = "LANG=C";
  char env_term[] = "TERM=dumb";
  char* envp[] = {env_path, env_lc, env_lang, env_term, nullptr};
  pid_t pid = -1;
  const int rc = ::posix_spawn(&pid, argv[0].c_str(), &fa, &attr, args.data(), envp);
  posix_spawn_file_actions_destroy(&fa);
  posix_spawnattr_destroy(&attr);
  ::close(out);
  if (rc != 0) {
    err = argv[0] + ": " + std::strerror(rc);
    return -1;
  }
  return pid;
}

bool alive(pid_t pid, const std::string& marker, const std::string& proc_root) {
  if (pid <= 0) return false;
  int status = 0;
  const pid_t w = ::waitpid(pid, &status, WNOHANG);
  if (w == pid) return false; /* our child, now reaped */
  if (w == 0) return true;    /* our child, still running */
  /* Not our child (the agent restarted): the pid must still exist and
     still be the same program, not a reused pid. */
  if (::kill(pid, 0) != 0 && errno != EPERM) return false;
  const std::string path = proc_root + "/" + std::to_string(pid) + "/cmdline";
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  std::string cmd;
  char buf[8192];
  ssize_t n;
  while (cmd.size() < (256u << 10) && (n = ::read(fd, buf, sizeof(buf))) > 0) cmd.append(buf, static_cast<std::size_t>(n));
  ::close(fd);
  return marker.empty() || cmd.find(marker) != std::string::npos;
}

}
