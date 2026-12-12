/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * File helper implementation.
 */

#include "core/fsutil.hpp"


#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <random>
#include <system_error>

#include "core/privops.hpp"

namespace eclipse::fs {

namespace {

[[noreturn]] void throw_errno(const std::string& what) {
  throw std::system_error(errno, std::generic_category(), what);
}

struct Fd {
  int fd = -1;
  ~Fd() {
    if (fd >= 0) ::close(fd);
  }
};

}

std::optional<std::string> read_file(const std::string& path, std::size_t max) {
  Fd f;
  /* A root-only file comes from the broker in the collect process. */
  f.fd = privops::open_read(path);
  if (f.fd < 0) return std::nullopt;
  std::string out;
  char buf[8192];
  for (;;) {
    ssize_t n = ::read(f.fd, buf, sizeof buf);
    if (n < 0) {
      if (errno == EINTR) continue;
      return std::nullopt;
    }
    if (n == 0) break;
    if (out.size() + static_cast<std::size_t>(n) > max) return std::nullopt;
    out.append(buf, static_cast<std::size_t>(n));
  }
  return out;
}

void write_file_atomic(const std::string& path, std::string_view data, mode_t mode) {
  std::random_device rd;
  std::string tmp = path + ".tmp." + std::to_string(rd());
  Fd f;
  f.fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode);
  if (f.fd < 0) throw_errno("create " + tmp);
  if (::fchmod(f.fd, mode) != 0) {
    ::unlink(tmp.c_str());
    throw_errno("chmod " + tmp);
  }
  std::size_t off = 0;
  while (off < data.size()) {
    ssize_t n = ::write(f.fd, data.data() + off, data.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      int e = errno;
      ::unlink(tmp.c_str());
      errno = e;
      throw_errno("write " + tmp);
    }
    off += static_cast<std::size_t>(n);
  }
  if (::fsync(f.fd) != 0) {
    int e = errno;
    ::unlink(tmp.c_str());
    errno = e;
    throw_errno("fsync " + tmp);
  }
  ::close(f.fd);
  f.fd = -1;
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    int e = errno;
    ::unlink(tmp.c_str());
    errno = e;
    throw_errno("rename " + path);
  }
  /* The rename lives in the directory: without its fsync a power cut can
     bring back the old file (or none) after the new one was reported
     written. Best effort: some filesystems refuse fsync on a directory. */
  const auto slash = path.rfind('/');
  const std::string dir = slash == std::string::npos ? std::string(".") : slash == 0 ? std::string("/")
                                                                                     : path.substr(0, slash);
  Fd d;
  d.fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (d.fd >= 0) (void)::fsync(d.fd);
}

void ensure_dir(const std::string& path, mode_t mode) {
  if (path.empty()) throw std::system_error(EINVAL, std::generic_category(), "empty directory path");
  for (std::size_t pos = 1; pos <= path.size(); ++pos) {
    if (pos != path.size() && path[pos] != '/') continue;
    std::string part = path.substr(0, pos);
    if (::mkdir(part.c_str(), pos == path.size() ? mode : 0755) != 0 && errno != EEXIST) {
      throw_errno("mkdir " + part);
    }
  }
  struct stat st {};
  if (::lstat(path.c_str(), &st) != 0) throw_errno("stat " + path);
  if (!S_ISDIR(st.st_mode)) throw std::system_error(ENOTDIR, std::generic_category(), path);
  if ((st.st_mode & 07777) != mode && ::chmod(path.c_str(), mode) != 0) throw_errno("chmod " + path);
}

bool exists(const std::string& path) {
  struct stat st {};
  /* A file in a root-only folder is checked by the broker in collect. */
  return privops::stat_path(path, st);
}

std::string join(const std::string& dir, std::string_view name) {
  std::string out = dir;
  if (!out.empty() && out.back() != '/') out += '/';
  out += name;
  return out;
}

std::string trim(std::string_view s) {
  std::size_t b = 0, e = s.size();
  while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\n' || s[b] == '\r')) ++b;
  while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\n' || s[e - 1] == '\r')) --e;
  return std::string(s.substr(b, e - b));
}

}
