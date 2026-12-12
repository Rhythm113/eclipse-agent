/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Privileged operations of the collectors: try locally, else ask the
 * broker (PLAN 14.23.3, D314).
 */

#include "core/privops.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <mutex>

#include "core/fsutil.hpp"

namespace eclipse::privops {

namespace {

std::atomic<Broker*> g_broker{nullptr};
thread_local bool t_limited = false;

bool refused(int e) { return e == EACCES || e == EPERM; }

std::string proc_path(const std::string& proc_root, int pid, const char* what) {
  return proc_root + "/" + std::to_string(pid) + "/" + what;
}

/* The broker only for the real /proc of a live process. */
Broker* proc_broker(const std::string& proc_root) { return proc_root == "/proc" ? g_broker.load() : nullptr; }

}

Broker* broker() { return g_broker.load(); }

void install(Broker* b) { g_broker.store(b); }

int open_read(const std::string& path, int flags) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY | flags);
  if (fd >= 0) return fd;
  const int e = errno;
  Broker* b = g_broker.load();
  if (!b || !refused(e)) {
    errno = e;
    return -1;
  }
  int err = 0;
  const int bfd = b->file_open(path, err);
  if (bfd < 0) {
    errno = err != 0 ? err : e;
    return -1;
  }
  if (flags & O_NONBLOCK) (void)::fcntl(bfd, F_SETFL, ::fcntl(bfd, F_GETFL) | O_NONBLOCK);
  return bfd;
}

bool list_dir(const std::string& path, std::vector<DirEntry>& out) {
  out.clear();
  DIR* d = ::opendir(path.c_str());
  if (!d) {
    const int e = errno;
    Broker* b = g_broker.load();
    if (!b || !refused(e)) {
      errno = e;
      return false;
    }
    int err = 0;
    if (!b->file_list(path, out, err)) {
      errno = err != 0 ? err : e;
      return false;
    }
    return true;
  }
  const int dfd = ::dirfd(d);
  while (dirent* de = ::readdir(d)) {
    if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0) continue;
    DirEntry ent;
    ent.name = de->d_name;
    ent.stat_ok = ::fstatat(dfd, de->d_name, &ent.st, AT_SYMLINK_NOFOLLOW) == 0;
    out.push_back(std::move(ent));
  }
  ::closedir(d);
  return true;
}

bool stat_path(const std::string& path, struct stat& st, bool follow) {
  if ((follow ? ::stat(path.c_str(), &st) : ::lstat(path.c_str(), &st)) == 0) return true;
  const int e = errno;
  Broker* b = g_broker.load();
  if (!b || !refused(e)) {
    errno = e;
    return false;
  }
  int err = 0;
  if (!b->file_stat(path, follow, st, err)) {
    errno = err != 0 ? err : e;
    return false;
  }
  return true;
}

namespace {

/* Field 9 (flags) and 22 (start time) of /proc/PID/stat; false when gone. */
bool stat_fields(const std::string& proc_root, int pid, std::uint64_t& flags, std::uint64_t& start) {
  flags = start = 0;
  if (pid <= 0) return false;
  auto t = fs::read_file(proc_path(proc_root, pid, "stat"), 4096);
  if (!t) return false;
  /* The name may hold spaces and parentheses: fields start after the
     last ')'. Field 3 (state) is the first after it. */
  const auto close = t->rfind(')');
  if (close == std::string::npos) return false;
  std::size_t at = close + 1;
  for (int field = 3; field <= 22; ++field) {
    while (at < t->size() && (*t)[at] == ' ') ++at;
    const std::size_t end = t->find(' ', at);
    if (field == 9 || field == 22) {
      const std::string v = t->substr(at, end == std::string::npos ? std::string::npos : end - at);
      if (v.empty() || v.find_first_not_of("0123456789") != std::string::npos || v.size() > 19) return false;
      (field == 9 ? flags : start) = std::stoull(v);
      if (field == 22) return true;
    }
    if (end == std::string::npos) return false;
    at = end;
  }
  return false;
}

/* PF_KTHREAD: a kernel thread has no exe, cwd, maps or fds to read. */
constexpr std::uint64_t kPfKthread = 0x00200000;

/* The start time for the broker, or 0 when the process is gone or a
   kernel thread (nothing the broker could open). */
std::uint64_t start_for_broker(const std::string& proc_root, int pid) {
  std::uint64_t flags = 0, start = 0;
  if (!stat_fields(proc_root, pid, flags, start)) return 0;
  return (flags & kPfKthread) ? 0 : start;
}

}

std::uint64_t proc_start(const std::string& proc_root, int pid) {
  std::uint64_t flags = 0, start = 0;
  return stat_fields(proc_root, pid, flags, start) ? start : 0;
}

std::string proc_link(const std::string& proc_root, int pid, const char* what) {
  t_limited = false;
  const std::string p = proc_path(proc_root, pid, what);
  char buf[4096];
  const ssize_t n = ::readlink(p.c_str(), buf, sizeof buf);
  if (n >= 0) return std::string(buf, static_cast<std::size_t>(n));
  const int e = errno;
  Broker* b = proc_broker(proc_root);
  if (!b || !refused(e)) return {};
  const std::uint64_t start = start_for_broker(proc_root, pid);
  if (start == 0) return {};
  int err = 0;
  std::string out = b->proc_link(pid, start, what, err);
  if (err == EAGAIN) t_limited = true;
  return out;
}

std::string readlink_path(const std::string& path) {
  char buf[4096];
  const ssize_t n = ::readlink(path.c_str(), buf, sizeof buf);
  if (n >= 0) return std::string(buf, static_cast<std::size_t>(n));
  if (!refused(errno) || !g_broker.load() || path.rfind("/proc/", 0) != 0) return {};
  /* /proc/PID/LEAF */
  const auto slash = path.find('/', 6);
  if (slash == std::string::npos || slash == 6 || slash - 6 > 9) return {};
  const std::string num = path.substr(6, slash - 6);
  if (num.find_first_not_of("0123456789") != std::string::npos) return {};
  const int pid = std::stoi(num);
  const std::string leaf = path.substr(slash + 1);
  if (leaf == "exe" || leaf == "cwd") return proc_link("/proc", pid, leaf.c_str());
  if (leaf.rfind("fd/", 0) == 0 && leaf.size() > 3 && leaf.size() <= 13 &&
      leaf.find_first_not_of("0123456789", 3) == std::string::npos) {
    const int want = std::stoi(leaf.substr(3));
    std::vector<std::pair<int, std::string>> links;
    if (!proc_fd_links("/proc", pid, links)) return {};
    for (const auto& [fd, link] : links) {
      if (fd == want) return link;
    }
  }
  return {};
}

int proc_open(const std::string& proc_root, int pid, const char* what) {
  t_limited = false;
  const std::string p = proc_path(proc_root, pid, what);
  const int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd >= 0) return fd;
  const int e = errno;
  Broker* b = proc_broker(proc_root);
  if (!b || !refused(e)) {
    errno = e;
    return -1;
  }
  const std::uint64_t start = start_for_broker(proc_root, pid);
  if (start == 0) {
    errno = ESRCH;
    return -1;
  }
  int err = 0;
  const int bfd = b->proc_open(pid, start, what, err);
  if (bfd < 0) {
    if (err == EAGAIN) t_limited = true;
    errno = err != 0 ? err : e;
  }
  return bfd;
}

std::optional<std::string> proc_read(const std::string& proc_root, int pid, const char* what, std::size_t max) {
  const int fd = proc_open(proc_root, pid, what);
  if (fd < 0) return std::nullopt;
  std::string out;
  char buf[16384];
  for (;;) {
    const ssize_t n = ::read(fd, buf, sizeof buf);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      return std::nullopt;
    }
    if (n == 0) break;
    if (out.size() + static_cast<std::size_t>(n) > max) {
      ::close(fd);
      return std::nullopt;
    }
    out.append(buf, static_cast<std::size_t>(n));
  }
  ::close(fd);
  return out;
}

bool proc_fd_links(const std::string& proc_root, int pid, std::vector<std::pair<int, std::string>>& out) {
  t_limited = false;
  out.clear();
  const std::string dir = proc_path(proc_root, pid, "fd");
  DIR* d = ::opendir(dir.c_str());
  if (!d) {
    const int e = errno;
    Broker* b = proc_broker(proc_root);
    if (!b || !refused(e)) return false;
    const std::uint64_t start = start_for_broker(proc_root, pid);
    if (start == 0) return false;
    int err = 0;
    const bool ok = b->proc_fds(pid, start, out, err);
    if (err == EAGAIN) t_limited = true;
    return ok;
  }
  const int dfd = ::dirfd(d);
  while (dirent* de = ::readdir(d)) {
    if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
    char buf[4096];
    const ssize_t n = ::readlinkat(dfd, de->d_name, buf, sizeof buf);
    if (n < 0) continue;
    int num = 0;
    for (const char* c = de->d_name; *c >= '0' && *c <= '9' && num < 100000000; ++c) num = num * 10 + (*c - '0');
    out.emplace_back(num, std::string(buf, static_cast<std::size_t>(n)));
  }
  ::closedir(d);
  return true;
}

namespace {
std::mutex g_pids_mu;
std::vector<int> g_pids;
}

std::vector<int> agent_pids() {
  {
    std::lock_guard<std::mutex> lk(g_pids_mu);
    if (!g_pids.empty()) return g_pids;
  }
  return {static_cast<int>(::getpid())};
}

void set_agent_pids(std::vector<int> pids) {
  std::lock_guard<std::mutex> lk(g_pids_mu);
  g_pids = std::move(pids);
}

bool is_agent_pid(int pid) {
  const auto pids = agent_pids();
  return pid == static_cast<int>(::getpid()) || std::find(pids.begin(), pids.end(), pid) != pids.end();
}

bool limited() { return t_limited; }

}
