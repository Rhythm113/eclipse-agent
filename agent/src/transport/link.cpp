/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The blocking helpers of Link, written once on top of the non-blocking
 * calls.
 */

#include "transport/link.hpp"

#include <poll.h>

#include <cerrno>
#include <cstdint>
#include <cstring>

#include "transport/net.hpp"

namespace eclipse {

bool Link::send_blocking(std::string bytes, int timeout_ms) {
  const std::int64_t deadline = net::mono_ms() + timeout_ms;
  queue(std::move(bytes));
  for (;;) {
    Io r = flush();
    if (r == Io::Ok) return true;
    if (r != Io::Again) return false;
    int pr = net::poll_until(fd(), want_pollout() ? POLLOUT : POLLIN, deadline);
    if (pr <= 0) {
      err_ = pr == 0 ? "write timed out" : std::string("poll: ") + std::strerror(errno);
      return false;
    }
  }
}

bool Link::recv_frame_blocking(proto::FrameReader& reader, proto::Frame& out, int timeout_ms) {
  const std::int64_t deadline = net::mono_ms() + timeout_ms;
  for (;;) {
    auto st = reader.next(out);
    if (st == proto::FrameReader::Status::Ok) return true;
    if (st == proto::FrameReader::Status::Error) {
      err_ = "server sent an invalid frame";
      return false;
    }
    /* A WebSocket link may owe the server a pong or a close. */
    if (queued() > 0 && flush() == Io::Error) return false;
    Io r = read_into(reader);
    if (r == Io::Ok) continue;
    if (r == Io::Closed) {
      if (err_.empty()) err_ = "connection closed by server";
      return false;
    }
    if (r == Io::Error) return false;
    if (has_buffered() && net::mono_ms() < deadline) continue;
    short ev = POLLIN;
    if (want_pollout()) ev = static_cast<short>(ev | POLLOUT);
    int pr = net::poll_until(fd(), ev, deadline);
    if (pr <= 0) {
      err_ = pr == 0 ? "timed out waiting for the server" : std::string("poll: ") + std::strerror(errno);
      return false;
    }
  }
}

}
