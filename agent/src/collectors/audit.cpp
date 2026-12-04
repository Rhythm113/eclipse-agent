/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Kernel audit netlink helpers, see audit.hpp.
 */

#include "collectors/audit.hpp"

#include <linux/audit.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include "core/log.hpp"

namespace eclipse::collectors::audit {

namespace {

int hexval(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string err_text(int e) { return std::strerror(e); }

}

std::vector<std::uint32_t> native_arches() {
#if defined(__x86_64__)
  return {kArchX86_64, kArchI386};
#elif defined(__i386__)
  return {kArchI386};
#elif defined(__aarch64__)
  return {kArchAarch64};
#else
  return {};
#endif
}

int request(int fd, std::uint16_t type, const void* data, std::size_t len, std::uint32_t seq, audit_status* reply) {
  std::vector<char> buf(NLMSG_SPACE(len));
  auto* h = reinterpret_cast<nlmsghdr*>(buf.data());
  h->nlmsg_len = NLMSG_LENGTH(len);
  h->nlmsg_type = type;
  h->nlmsg_flags = NLM_F_REQUEST | (reply ? 0 : NLM_F_ACK);
  h->nlmsg_seq = seq;
  h->nlmsg_pid = 0;
  if (len) std::memcpy(NLMSG_DATA(h), data, len);
  sockaddr_nl addr{};
  addr.nl_family = AF_NETLINK;
  if (::sendto(fd, buf.data(), h->nlmsg_len, 0, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0) return errno;

  alignas(nlmsghdr) char rbuf[8192];
  for (int tries = 0; tries < 8; ++tries) {
    auto n = ::recv(fd, rbuf, sizeof rbuf, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return errno;
    }
    int remaining = static_cast<int>(n);
    for (auto* m = reinterpret_cast<nlmsghdr*>(rbuf); NLMSG_OK(m, remaining); m = NLMSG_NEXT(m, remaining)) {
      if (m->nlmsg_seq != seq) continue;
      if (m->nlmsg_type == NLMSG_ERROR) {
        auto* e = reinterpret_cast<nlmsgerr*>(NLMSG_DATA(m));
        if (e->error == 0 && reply) continue;
        return -e->error;
      }
      if (reply && m->nlmsg_type == AUDIT_GET) {
        std::memset(reply, 0, sizeof *reply);
        std::memcpy(reply, NLMSG_DATA(m), std::min<std::size_t>(sizeof *reply, NLMSG_PAYLOAD(m, 0)));
        return 0;
      }
    }
  }
  return ETIMEDOUT;
}

int exit_rule(int ctl_fd, bool remove, std::uint32_t arch, const std::vector<std::uint64_t>& syscalls,
              const std::vector<RuleField>& extra, const std::string& key) {
  if (extra.size() + 2 > AUDIT_MAX_FIELDS) return EINVAL;
  static std::uint32_t seq = 1000;
  std::vector<char> buf(sizeof(audit_rule_data) + key.size(), 0);
  auto* r = reinterpret_cast<audit_rule_data*>(buf.data());
  r->flags = AUDIT_FILTER_EXIT;
  r->action = AUDIT_ALWAYS;
  for (auto nr : syscalls) {
    if (nr < std::uint64_t{32} * AUDIT_BITMASK_SIZE) r->mask[nr / 32] |= 1u << (nr % 32);
  }
  std::uint32_t i = 0;
  r->fields[i] = AUDIT_ARCH;
  r->values[i] = arch;
  r->fieldflags[i] = AUDIT_EQUAL;
  ++i;
  for (const auto& f : extra) {
    r->fields[i] = f.field;
    r->values[i] = f.value;
    r->fieldflags[i] = f.op;
    ++i;
  }
  r->fields[i] = AUDIT_FILTERKEY;
  r->values[i] = static_cast<std::uint32_t>(key.size());
  r->fieldflags[i] = AUDIT_EQUAL;
  ++i;
  r->field_count = i;
  r->buflen = static_cast<std::uint32_t>(key.size());
  std::memcpy(r->buf, key.data(), key.size());
  const int rc = request(ctl_fd, remove ? AUDIT_DEL_RULE : AUDIT_ADD_RULE, buf.data(), buf.size(), ++seq, nullptr);
  if (rc == EEXIST && !remove) return 0;
  if (rc == ENOENT && remove) return 0;
  return rc;
}

bool open(Sockets& s, std::string& err) {
  close(s);
  s.ctl = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_AUDIT);
  if (s.ctl < 0) {
    err = err_text(errno);
    return false;
  }
  timeval tv{2, 0};
  ::setsockopt(s.ctl, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

  audit_status st{};
  int rc = request(s.ctl, AUDIT_GET, nullptr, 0, 1, &st);
  if (rc != 0) {
    err = err_text(rc);
    close(s);
    return false;
  }
  s.enabled_now = false;
  if (st.enabled == 0) {
    audit_status set{};
    set.mask = AUDIT_STATUS_ENABLED;
    set.enabled = 1;
    rc = request(s.ctl, AUDIT_SET, &set, sizeof set, 2, nullptr);
    if (rc != 0) {
      err = "cannot enable audit: " + err_text(rc);
      close(s);
      return false;
    }
    s.enabled_now = true;
  }
  s.locked = st.enabled == 2;

  s.mcast = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_AUDIT);
  if (s.mcast < 0) {
    err = err_text(errno);
    close(s);
    return false;
  }
  int rcvbuf = 1 << 20;
  ::setsockopt(s.mcast, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
  sockaddr_nl addr{};
  addr.nl_family = AF_NETLINK;
#ifdef AUDIT_NLGRP_MAX
  constexpr unsigned read_log_group = AUDIT_NLGRP_READLOG;
#else
  /* Linux 3.10 headers (the universal glibc build) predate the audit
     multicast group; kernels from 3.16 number it 1, older ones fail the bind. */
  constexpr unsigned read_log_group = 1;
#endif
  addr.nl_groups = 1u << (read_log_group - 1);
  if (::bind(s.mcast, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
    err = "cannot join audit log group: " + err_text(errno);
    close(s);
    return false;
  }
  return true;
}

void close(Sockets& s) {
  if (s.ctl >= 0) ::close(s.ctl);
  if (s.mcast >= 0) ::close(s.mcast);
  s.ctl = s.mcast = -1;
}

bool read(int mcast_fd, const std::function<void(int type, std::string_view text)>& fn, std::string& err) {
  alignas(nlmsghdr) char buf[16384];
  for (int round = 0; round < 64; ++round) {
    auto n = ::recv(mcast_fd, buf, sizeof buf, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      if (errno == ENOBUFS) continue; /* overrun: records lost, keep going */
      err = err_text(errno);
      return false;
    }
    if (n == 0) break;
    int remaining = static_cast<int>(n);
    for (auto* m = reinterpret_cast<nlmsghdr*>(buf); NLMSG_OK(m, remaining); m = NLMSG_NEXT(m, remaining)) {
      if (m->nlmsg_type < 1100 || m->nlmsg_type >= 1400) continue;
      std::string_view text(static_cast<const char*>(NLMSG_DATA(m)), NLMSG_PAYLOAD(m, 0));
      while (!text.empty() && (text.back() == '\0' || text.back() == '\n')) text.remove_suffix(1);
      fn(m->nlmsg_type, text);
    }
  }
  return true;
}

bool is_hex(std::string_view s) {
  if (s.empty() || s.size() % 2 != 0) return false;
  for (char c : s) {
    if (hexval(c) < 0) return false;
  }
  return true;
}

std::string hex_decode(std::string_view s) {
  std::string out;
  for (std::size_t i = 0; i + 1 < s.size(); i += 2) {
    out.push_back(static_cast<char>(hexval(s[i]) * 16 + hexval(s[i + 1])));
  }
  return out;
}

std::string_view raw_field(std::string_view s, std::string_view key) {
  std::size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && s[i] == ' ') ++i;
    const auto eq = s.find('=', i);
    if (eq == std::string_view::npos) break;
    const auto k = s.substr(i, eq - i);
    std::size_t j = eq + 1;
    std::size_t end;
    if (j < s.size() && (s[j] == '"' || s[j] == '\'')) {
      end = s.find(s[j], j + 1);
      end = end == std::string_view::npos ? s.size() : end + 1;
    } else {
      end = s.find(' ', j);
      if (end == std::string_view::npos) end = s.size();
    }
    if (k == key) return s.substr(j, end - j);
    i = end;
  }
  return {};
}

std::string decode_value(std::string_view raw) {
  if (raw.size() >= 2 && (raw.front() == '"' || raw.front() == '\'') && raw.back() == raw.front()) {
    return std::string(raw.substr(1, raw.size() - 2));
  }
  if (!raw.empty() && (raw.front() == '"' || raw.front() == '\'')) return std::string(raw.substr(1));
  if (is_hex(raw)) return hex_decode(raw);
  return std::string(raw);
}

}
