/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Host actions: processes, SSH sessions and TCP connections (Phase 21).
 * Processes come from /proc, sessions from the sshd process titles, and
 * connections from sock_diag, which also ends them (SOCK_DESTROY).
 */

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <set>

#include "actions/actions.hpp"
#include "core/fsutil.hpp"

#ifndef SOCK_DESTROY
#define SOCK_DESTROY 21
#endif

namespace eclipse::actions {

namespace {

bool starts_with(std::string_view s, std::string_view p) { return s.substr(0, p.size()) == p; }

bool ends_with(std::string_view s, std::string_view p) {
  return s.size() >= p.size() && s.substr(s.size() - p.size()) == p;
}

bool is_sshd(std::string_view comm) { return comm == "sshd" || comm == "sshd-session"; }

bool numeric(std::string_view s) {
  if (s.empty()) return false;
  return std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
}

std::string addr_text(const std::uint32_t* a, int family) {
  char buf[INET6_ADDRSTRLEN] = {0};
  if (family == AF_INET) {
    ::inet_ntop(AF_INET, a, buf, sizeof buf);
    return buf;
  }
  const auto* b = reinterpret_cast<const unsigned char*>(a);
  static const unsigned char kMapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  if (std::memcmp(b, kMapped, 12) == 0) {
    ::inet_ntop(AF_INET, b + 12, buf, sizeof buf);
    return buf;
  }
  ::inet_ntop(AF_INET6, a, buf, sizeof buf);
  return buf;
}

/* The text form of a connection address back to the 16 bytes of the
   socket id. An IPv4 text on an AF_INET6 socket is a mapped address. */
bool addr_bytes(const std::string& text, int family, std::uint32_t out[4]) {
  std::memset(out, 0, 16);
  if (family == AF_INET) return ::inet_pton(AF_INET, text.c_str(), out) == 1;
  if (::inet_pton(AF_INET6, text.c_str(), out) == 1) return true;
  in_addr v4{};
  if (::inet_pton(AF_INET, text.c_str(), &v4) != 1) return false;
  auto* b = reinterpret_cast<unsigned char*>(out);
  b[10] = 0xff;
  b[11] = 0xff;
  std::memcpy(b + 12, &v4, 4);
  return true;
}

int open_diag() {
  const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
  if (fd < 0) return -1;
  timeval tv{2, 0};
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  return fd;
}

struct Fd {
  int fd;
  explicit Fd(int f) : fd(f) {}
  ~Fd() {
    if (fd >= 0) ::close(fd);
  }
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
};

/* The effective uid from /proc/PID/status, 0 when unknown. */
std::uint32_t read_euid(const std::string& dir) {
  auto text = fs::read_file(dir + "/status", 1u << 16);
  if (!text) return 0;
  std::string_view v = *text;
  const auto at = v.find("\nUid:");
  if (at == std::string_view::npos) return 0;
  auto line = v.substr(at + 5, v.find('\n', at + 5) - (at + 5));
  auto w = collectors::words(line);
  std::uint64_t u = 0;
  if (w.size() >= 2 && collectors::parse_u64(w[1], u)) return static_cast<std::uint32_t>(u);
  return 0;
}

}

bool parse_stat(std::string_view text, ProcStat& out) {
  const auto open = text.find('(');
  const auto close = text.rfind(')');
  if (open == std::string_view::npos || close == std::string_view::npos || close < open) return false;
  out.comm = std::string(text.substr(open + 1, close - open - 1));
  auto w = collectors::words(text.substr(close + 1));
  /* After the comm: state ppid pgrp session tty tpgid flags minflt
     cminflt majflt cmajflt utime stime cutime cstime priority nice
     num_threads itrealvalue starttime: starttime is the 20th. */
  if (w.size() < 20 || w[0].empty()) return false;
  out.state = w[0][0];
  std::int64_t ppid = 0;
  if (!collectors::parse_i64(w[1], ppid)) return false;
  out.ppid = static_cast<int>(ppid);
  return collectors::parse_u64(w[19], out.start);
}

SshTitle parse_ssh_title(std::string_view comm, std::string_view cmdline) {
  SshTitle t;
  if (!is_sshd(comm)) return t;
  std::string_view rest;
  if (starts_with(cmdline, "sshd: ")) {
    rest = cmdline.substr(6);
  } else if (starts_with(cmdline, "sshd-session: ")) {
    rest = cmdline.substr(14);
  } else {
    /* An untitled daemon: "/usr/sbin/sshd -D". */
    if (comm == "sshd") t.role = SshRole::Listener;
    return t;
  }
  while (!rest.empty() && rest.back() == ' ') rest.remove_suffix(1);
  if (rest.empty()) return t;
  if (rest.front() == '/' || rest.find("[listener]") != std::string_view::npos) {
    t.role = SshRole::Listener;
    return t;
  }
  if (ends_with(rest, " [priv]")) {
    const auto user = rest.substr(0, rest.size() - 7);
    if (user.empty() || user == "unknown" || user.find(' ') != std::string_view::npos) return t;
    t.role = SshRole::Monitor;
    t.user = collectors::printable(user, 64);
    return t;
  }
  if (rest.find('[') != std::string_view::npos) return t;
  const auto at = rest.find('@');
  if (at == std::string_view::npos || at == 0) return t;
  auto tty = rest.substr(at + 1);
  if (const auto sp = tty.find(' '); sp != std::string_view::npos) tty = tty.substr(0, sp);
  if (tty.empty()) return t;
  t.role = SshRole::User;
  t.user = collectors::printable(rest.substr(0, at), 64);
  t.tty = collectors::printable(tty, 64);
  return t;
}

ProcTable read_procs(const std::string& proc_root) {
  ProcTable t;
  DIR* d = ::opendir(proc_root.c_str());
  if (!d) return t;
  while (auto* e = ::readdir(d)) {
    std::string_view n = e->d_name;
    if (!numeric(n) || n.size() > 9) continue;
    if (t.size() >= kMaxProcs) break;
    const std::string dir = fs::join(proc_root, n);
    auto st = fs::read_file(dir + "/stat", 4096);
    if (!st) continue;
    Proc p;
    if (!parse_stat(*st, p.st)) continue;
    p.euid = read_euid(dir);
    if (is_sshd(p.st.comm)) {
      if (auto c = fs::read_file(dir + "/cmdline", 4096)) {
        std::string s = *c;
        std::replace(s.begin(), s.end(), '\0', ' ');
        while (!s.empty() && s.back() == ' ') s.pop_back();
        p.cmdline = std::move(s);
      }
    }
    t.emplace(std::stoi(std::string(n)), std::move(p));
  }
  ::closedir(d);
  return t;
}

std::vector<int> process_tree(const ProcTable& t, int pid) {
  std::multimap<int, int> kids;
  for (const auto& [p, pr] : t) kids.emplace(pr.st.ppid, p);
  std::vector<int> out{pid};
  std::set<int> seen{pid};
  for (std::size_t i = 0; i < out.size(); ++i) {
    auto [a, b] = kids.equal_range(out[i]);
    for (auto it = a; it != b; ++it) {
      if (seen.insert(it->second).second) out.push_back(it->second);
    }
  }
  return out;
}

std::vector<SshSession> find_ssh_sessions(const ProcTable& t) {
  std::map<int, SshTitle> titles;
  for (const auto& [pid, p] : t) {
    if (!is_sshd(p.st.comm)) continue;
    auto title = parse_ssh_title(p.st.comm, p.cmdline);
    if (title.role == SshRole::Monitor || title.role == SshRole::User) titles.emplace(pid, std::move(title));
  }
  std::vector<SshSession> out;
  for (const auto& [pid, title] : titles) {
    /* A root has no session process above it. */
    const auto& p = t.at(pid);
    if (titles.count(p.st.ppid)) continue;
    const auto tree = process_tree(t, pid);
    int user_pid = title.role == SshRole::User ? pid : 0;
    for (int q : tree) {
      if (user_pid) break;
      auto it = titles.find(q);
      if (it != titles.end() && it->second.role == SshRole::User) user_pid = q;
    }
    if (!user_pid) continue; /* still logging in */
    const auto& u = titles.at(user_pid);
    SshSession s;
    s.pid = pid;
    s.start = p.st.start;
    s.user = u.user;
    s.tty = u.tty;
    s.user_pid = user_pid;
    s.processes = static_cast<int>(tree.size());
    s.root = u.user == "root";
    if (!s.root) {
      for (int q : process_tree(t, user_pid)) {
        if (q == user_pid) continue;
        const auto& qp = t.at(q);
        if (!is_sshd(qp.st.comm) && qp.euid == 0) {
          s.root = true;
          break;
        }
      }
    }
    out.push_back(std::move(s));
  }
  return out;
}

const char* tcp_state_name(int state) {
  static const char* const kNames[] = {"",          "established", "syn-sent",   "syn-recv", "fin-wait-1",
                                       "fin-wait-2", "time-wait",  "close",      "close-wait", "last-ack",
                                       "listen",     "closing",    "syn-recv"};
  if (state < 1 || state > 12) return "unknown";
  return kNames[state];
}

bool tcp_dump(std::vector<TcpConn>& out, std::string& err) {
  Fd fd(open_diag());
  if (fd.fd < 0) {
    err = std::string("sock_diag: ") + std::strerror(errno);
    return false;
  }
  std::uint32_t states = 0;
  for (int s = 1; s <= 12; ++s) {
    if (s != 6 && s != 7 && s != 10) states |= 1u << s;
  }
  std::vector<char> buf(std::size_t{64} * 1024);
  std::uint32_t seq = 100;
  for (int family : {AF_INET, AF_INET6}) {
    struct {
      nlmsghdr nlh;
      inet_diag_req_v2 req;
    } msg{};
    msg.nlh.nlmsg_len = sizeof msg;
    msg.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    msg.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    msg.nlh.nlmsg_seq = ++seq;
    msg.req.sdiag_family = static_cast<std::uint8_t>(family);
    msg.req.sdiag_protocol = IPPROTO_TCP;
    msg.req.idiag_states = states;
    sockaddr_nl sa{};
    sa.nl_family = AF_NETLINK;
    if (::sendto(fd.fd, &msg, sizeof msg, 0, reinterpret_cast<sockaddr*>(&sa), sizeof sa) < 0) {
      err = std::string("sock_diag: ") + std::strerror(errno);
      return false;
    }
    bool done = false;
    while (!done) {
      const ssize_t n = ::recv(fd.fd, buf.data(), buf.size(), 0);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) {
        err = "sock_diag: no answer";
        return false;
      }
      int len = static_cast<int>(n);
      for (auto* h = reinterpret_cast<nlmsghdr*>(buf.data()); NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
        if (h->nlmsg_seq != msg.nlh.nlmsg_seq) continue;
        if (h->nlmsg_type == NLMSG_DONE) {
          done = true;
          break;
        }
        if (h->nlmsg_type == NLMSG_ERROR) {
          err = "sock_diag: dump refused";
          return false;
        }
        if (h->nlmsg_type != SOCK_DIAG_BY_FAMILY || h->nlmsg_len < NLMSG_LENGTH(sizeof(inet_diag_msg))) continue;
        const auto* m = static_cast<const inet_diag_msg*>(NLMSG_DATA(h));
        TcpConn c;
        c.family = m->idiag_family;
        c.local = addr_text(m->id.idiag_src, c.family);
        c.remote = addr_text(m->id.idiag_dst, c.family);
        c.lport = ntohs(m->id.idiag_sport);
        c.rport = ntohs(m->id.idiag_dport);
        c.state = m->idiag_state;
        c.uid = m->idiag_uid;
        c.inode = m->idiag_inode;
        out.push_back(std::move(c));
      }
    }
  }
  return true;
}

bool tcp_destroy(const TcpConn& c, std::string& err) {
  struct {
    nlmsghdr nlh;
    inet_diag_req_v2 req;
  } msg{};
  msg.nlh.nlmsg_len = sizeof msg;
  msg.nlh.nlmsg_type = SOCK_DESTROY;
  msg.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  msg.nlh.nlmsg_seq = 7;
  msg.req.sdiag_family = static_cast<std::uint8_t>(c.family);
  msg.req.sdiag_protocol = IPPROTO_TCP;
  msg.req.idiag_states = ~0u;
  msg.req.id.idiag_sport = htons(static_cast<std::uint16_t>(c.lport));
  msg.req.id.idiag_dport = htons(static_cast<std::uint16_t>(c.rport));
  if (!addr_bytes(c.local, c.family, msg.req.id.idiag_src) || !addr_bytes(c.remote, c.family, msg.req.id.idiag_dst)) {
    err = "bad address";
    return false;
  }
  msg.req.id.idiag_cookie[0] = INET_DIAG_NOCOOKIE;
  msg.req.id.idiag_cookie[1] = INET_DIAG_NOCOOKIE;
  Fd fd(open_diag());
  if (fd.fd < 0) {
    err = std::string("sock_diag: ") + std::strerror(errno);
    return false;
  }
  sockaddr_nl sa{};
  sa.nl_family = AF_NETLINK;
  if (::sendto(fd.fd, &msg, sizeof msg, 0, reinterpret_cast<sockaddr*>(&sa), sizeof sa) < 0) {
    err = std::string("sock_diag: ") + std::strerror(errno);
    return false;
  }
  char buf[4096];
  for (;;) {
    const ssize_t n = ::recv(fd.fd, buf, sizeof buf, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      err = "sock_diag: no answer";
      return false;
    }
    int len = static_cast<int>(n);
    for (auto* h = reinterpret_cast<nlmsghdr*>(buf); NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
      if (h->nlmsg_type != NLMSG_ERROR || h->nlmsg_len < NLMSG_LENGTH(sizeof(nlmsgerr))) continue;
      const int e = -static_cast<const nlmsgerr*>(NLMSG_DATA(h))->error;
      if (e == 0) return true;
      if (e == EOPNOTSUPP) {
        err = "this kernel cannot end connections (CONFIG_INET_DIAG_DESTROY is not set)";
      } else if (e == ENOENT) {
        err = "the connection has already ended";
      } else if (e == EPERM) {
        err = "not permitted: the agent needs CAP_NET_ADMIN";
      } else {
        err = std::string("SOCK_DESTROY: ") + std::strerror(e);
      }
      return false;
    }
  }
}

std::vector<std::uint64_t> socket_inodes(const std::string& proc_root, int pid) {
  std::vector<std::uint64_t> out;
  const std::string dir = proc_root + "/" + std::to_string(pid) + "/fd";
  DIR* d = ::opendir(dir.c_str());
  if (!d) return out;
  char link[128];
  while (auto* e = ::readdir(d)) {
    if (!numeric(e->d_name)) continue;
    const ssize_t n = ::readlinkat(::dirfd(d), e->d_name, link, sizeof link - 1);
    if (n <= 0) continue;
    std::string_view v(link, static_cast<std::size_t>(n));
    if (!starts_with(v, "socket:[") || v.back() != ']') continue;
    std::uint64_t ino = 0;
    if (collectors::parse_u64(v.substr(8, v.size() - 9), ino)) out.push_back(ino);
    if (out.size() >= 4096) break;
  }
  ::closedir(d);
  return out;
}

std::map<std::uint64_t, Owner> socket_owners(const std::string& proc_root, std::size_t max_fds) {
  std::map<std::uint64_t, Owner> out;
  DIR* d = ::opendir(proc_root.c_str());
  if (!d) return out;
  std::size_t seen = 0;
  char link[128];
  while (auto* e = ::readdir(d)) {
    if (!numeric(e->d_name)) continue;
    const int pid = static_cast<int>(std::strtol(e->d_name, nullptr, 10));
    const std::string base = fs::join(proc_root, e->d_name);
    DIR* fd = ::opendir((base + "/fd").c_str());
    if (!fd) continue;
    std::string comm;
    while (auto* f = ::readdir(fd)) {
      if (!numeric(f->d_name)) continue;
      if (++seen > max_fds) break;
      const ssize_t n = ::readlinkat(::dirfd(fd), f->d_name, link, sizeof link - 1);
      if (n <= 0) continue;
      std::string_view v(link, static_cast<std::size_t>(n));
      if (!starts_with(v, "socket:[") || v.back() != ']') continue;
      std::uint64_t ino = 0;
      if (!collectors::parse_u64(v.substr(8, v.size() - 9), ino)) continue;
      if (out.count(ino)) continue;
      if (comm.empty()) {
        auto c = fs::read_file(base + "/comm", 64);
        comm = c ? collectors::printable(fs::trim(*c), 32) : "?";
      }
      out.emplace(ino, Owner{pid, comm});
    }
    ::closedir(fd);
    if (seen > max_fds) break;
  }
  ::closedir(d);
  return out;
}

bool normalize_address(std::string_view in, std::string& out, int& family, std::string& err) {
  const std::string s(in.substr(0, 64));
  if (s.empty() || in.size() > 64) {
    err = "address must be one IPv4 or IPv6 address";
    return false;
  }
  unsigned char b[16] = {0};
  char buf[INET6_ADDRSTRLEN] = {0};
  if (::inet_pton(AF_INET, s.c_str(), b) == 1) {
    family = AF_INET;
    if (b[0] == 127 || b[0] == 0 || b[0] >= 224) {
      err = "loopback, unspecified, multicast and reserved addresses cannot be blocked";
      return false;
    }
    ::inet_ntop(AF_INET, b, buf, sizeof buf);
    out = buf;
    return true;
  }
  if (::inet_pton(AF_INET6, s.c_str(), b) == 1) {
    family = AF_INET6;
    static const unsigned char kZero[16] = {0};
    static const unsigned char kMapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    unsigned char loop[16] = {0};
    loop[15] = 1;
    if (std::memcmp(b, kZero, 16) == 0 || std::memcmp(b, loop, 16) == 0 || b[0] == 0xff) {
      err = "loopback, unspecified and multicast addresses cannot be blocked";
      return false;
    }
    if (std::memcmp(b, kMapped, 12) == 0) {
      err = "give the IPv4 address instead of the IPv4-mapped one";
      return false;
    }
    ::inet_ntop(AF_INET6, b, buf, sizeof buf);
    out = buf;
    return true;
  }
  err = "address must be one IPv4 or IPv6 address, without a prefix length";
  return false;
}

}
