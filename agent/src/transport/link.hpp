/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Link is one connection to the server that carries the frame stream of
 * docs/PROTOCOL.md section 2. Two kinds exist: TlsConn (mutual TLS 1.3 on
 * port 8443) and WssConn (a WebSocket through a proxy, with the frames
 * inside the secure channel of section 6). The session and enrollment
 * code only see this interface.
 *
 * A link is non-blocking and driven by the caller's poll() loop: wait on
 * fd() for POLLIN (and POLLOUT when want_pollout()), call read_into and
 * flush, and do not block while has_buffered() is true. The two blocking
 * helpers are for enrollment and FORGET.
 */

#pragma once

#include <cstddef>
#include <string>

#include "transport/frame.hpp"

namespace eclipse {

class Link {
 public:
  enum class Io { Ok, Again, Closed, Error };

  Link() = default;
  virtual ~Link() = default;
  Link(const Link&) = delete;
  Link& operator=(const Link&) = delete;

  virtual int fd() const = 0;

  /* Reads whatever is available (bounded per call) into reader. */
  virtual Io read_into(proto::FrameReader& reader) = 0;

  /* True when bytes are already buffered on our side, so the caller must
     call read_into again before blocking in poll. */
  virtual bool has_buffered() const = 0;

  /* Appends frame stream bytes to the send queue. */
  virtual void queue(std::string bytes) = 0;
  virtual Io flush() = 0;
  virtual bool want_pollout() const = 0;

  /* Bytes waiting to be written (the session's backpressure measure). */
  virtual std::size_t queued() const = 0;

  /* True when the server proved its identity with the agent's CA and the
     agent proved its own with a client certificate (port 8443). */
  virtual bool mutual_tls() const = 0;

  /* Where the link goes, for log lines. */
  virtual std::string peer() const = 0;

  /* Best effort orderly close. */
  virtual void shutdown() = 0;

  bool send_blocking(std::string bytes, int timeout_ms);
  bool recv_frame_blocking(proto::FrameReader& reader, proto::Frame& out, int timeout_ms);

  const std::string& error() const { return err_; }

 protected:
  std::string err_;
};

}
