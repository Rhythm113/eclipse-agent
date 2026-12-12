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
  if (is(type, Type::Inventory) || is(type, Type::Bundle)) return channel == proto::kChanTelemetry;
  if (is(type, Type::CommandResult) || is(type, Type::ChanOpen) || is(type, Type::ChanClose)) {
    return channel == proto::kChanControl;
  }
  return false;
}

bool forward_to_broker_ok(std::uint16_t channel, std::uint8_t type) {
  if (is(type, Type::ChanData)) return channel > proto::kChanTelemetry;
  if (is(type, Type::BundleAck)) return channel == proto::kChanTelemetry;
  if (is(type, Type::Command) || is(type, Type::ChanOpen) || is(type, Type::ChanClose)) {
    return channel == proto::kChanControl;
  }
  return false;
}

Channel::Channel(int fd) : fd_(fd) {}

Channel::~Channel() {
  if (fd_ >= 0) ::close(fd_);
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
    const ssize_t n = ::recv(fd_, buf, sizeof buf, MSG_DONTWAIT);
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
