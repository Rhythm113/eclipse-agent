/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The broker channel, see channel.hpp.
 */

#include "privsep/channel.hpp"

#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>

namespace eclipse::privsep {

namespace {

using proto::Type;

bool is(std::uint8_t t, Type want) { return t == static_cast<std::uint8_t>(want); }

std::int64_t mono_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

}

bool forward_to_server_ok(std::uint16_t channel, std::uint8_t type) {
  if (is(type, Type::ChanData)) return channel > proto::kChanTelemetry;
  if (is(type, Type::CommandResult) || is(type, Type::ChanOpen) || is(type, Type::ChanClose)) {
    return channel == proto::kChanControl;
  }
  return false;
}

bool from_collect_ok(std::uint16_t channel, std::uint8_t type) {
  return (is(type, Type::Inventory) || is(type, Type::Bundle)) && channel == proto::kChanTelemetry;
}

bool to_collect_ok(std::uint16_t channel, std::uint8_t type) {
  return is(type, Type::BundleAck) && channel == proto::kChanTelemetry;
}

bool forward_to_broker_ok(std::uint16_t channel, std::uint8_t type) {
  if (is(type, Type::ChanData)) return channel > proto::kChanTelemetry;
  if (is(type, Type::Command) || is(type, Type::ChanOpen) || is(type, Type::ChanClose)) {
    return channel == proto::kChanControl;
  }
  return false;
}

Channel::Channel(int fd) : fd_(fd) {}

Channel::~Channel() {
  if (fd_ >= 0) ::close(fd_);
  for (int f : fds_) ::close(f);
}

int Channel::take_fd() {
  if (fds_.empty()) return -1;
  const int f = fds_.front();
  fds_.pop_front();
  return f;
}

bool Channel::send_with_fd(Msg m, std::string_view payload, int fd, int timeout_ms) {
  if (!flush_blocking(timeout_ms)) return false;
  const std::string frame = proto::encode(0, static_cast<proto::Type>(m), payload);
  const auto deadline = mono_ms() + timeout_ms;
  std::size_t off = 0;
  bool with_fd = true;
  while (off < frame.size()) {
    iovec iov{const_cast<char*>(frame.data() + off), frame.size() - off};
    msghdr mh{};
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    alignas(cmsghdr) char ctl[CMSG_SPACE(sizeof(int))] = {};
    if (with_fd) {
      mh.msg_control = ctl;
      mh.msg_controllen = sizeof ctl;
      cmsghdr* c = CMSG_FIRSTHDR(&mh);
      c->cmsg_level = SOL_SOCKET;
      c->cmsg_type = SCM_RIGHTS;
      c->cmsg_len = CMSG_LEN(sizeof(int));
      std::memcpy(CMSG_DATA(c), &fd, sizeof(int));
    }
    const ssize_t n = ::sendmsg(fd_, &mh, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      with_fd = false; /* the fd went with the first byte */
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      const auto left = deadline - mono_ms();
      if (left <= 0) return false;
      pollfd p{fd_, POLLOUT, 0};
      (void)::poll(&p, 1, static_cast<int>(left));
      continue;
    }
    return false;
  }
  return true;
}

bool Channel::send(std::uint16_t channel, std::uint8_t type, std::string_view payload) {
  if (payload.size() > proto::kMaxPayload || queued() + payload.size() > kMaxQueued) return false;
  if (off_ > 0 && off_ >= out_.size() / 2) {
    out_.erase(0, off_);
    off_ = 0;
  }
  out_ += proto::encode(channel, static_cast<proto::Type>(type), payload);
  return true;
}

Channel::Io Channel::flush() {
  while (off_ < out_.size()) {
    const ssize_t n = ::send(fd_, out_.data() + off_, out_.size() - off_, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (n > 0) {
      off_ += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return Io::Ok;
    return n < 0 && errno == EPIPE ? Io::Closed : Io::Error;
  }
  out_.clear();
  off_ = 0;
  return Io::Ok;
}

Channel::Io Channel::read_some() {
  char buf[65536];
  for (int i = 0; i < 64; ++i) {
    iovec iov{buf, sizeof buf};
    msghdr mh{};
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    alignas(cmsghdr) char ctl[CMSG_SPACE(sizeof(int) * 4)] = {};
    mh.msg_control = ctl;
    mh.msg_controllen = sizeof ctl;
    const ssize_t n = ::recvmsg(fd_, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    for (cmsghdr* c = n >= 0 ? CMSG_FIRSTHDR(&mh) : nullptr; c; c = CMSG_NXTHDR(&mh, c)) {
      if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
      const std::size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
      for (std::size_t k = 0; k < count; ++k) {
        int f = -1;
        std::memcpy(&f, CMSG_DATA(c) + k * sizeof(int), sizeof(int));
        if (f < 0) continue;
        /* Only the broker sends fds, one per PEER; more is a broken peer. */
        if (fds_.size() >= 4) {
          ::close(f);
        } else {
          fds_.push_back(f);
        }
      }
    }
    if (n > 0) {
      reader_.feed(buf, static_cast<std::size_t>(n));
      if (static_cast<std::size_t>(n) < sizeof buf) return Io::Ok;
      continue;
    }
    if (n == 0) return Io::Closed;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return Io::Ok;
    return Io::Error;
  }
  return Io::Ok;
}

bool Channel::recv_blocking(proto::Frame& f, int timeout_ms) {
  const auto deadline = mono_ms() + timeout_ms;
  for (;;) {
    const auto st = reader_.next(f);
    if (st == proto::FrameReader::Status::Ok) return true;
    if (st == proto::FrameReader::Status::Error) return false;
    const auto left = deadline - mono_ms();
    if (left <= 0) return false;
    pollfd p{fd_, POLLIN, 0};
    const int r = ::poll(&p, 1, static_cast<int>(left));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return false;
    if (read_some() != Io::Ok) return false;
  }
}

bool Channel::flush_blocking(int timeout_ms) {
  const auto deadline = mono_ms() + timeout_ms;
  while (want_write()) {
    if (flush() != Io::Ok) return false;
    if (!want_write()) break;
    const auto left = deadline - mono_ms();
    if (left <= 0) return false;
    pollfd p{fd_, POLLOUT, 0};
    if (::poll(&p, 1, static_cast<int>(left)) < 0 && errno != EINTR) return false;
  }
  return true;
}

}
