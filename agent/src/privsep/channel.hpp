/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The broker channel between the root broker and the net process (PLAN
 * 14.23 D263, D280): one SOCK_STREAM socketpair carrying the frames of
 * docs/PROTOCOL.md section 2, parsed by the same FrameReader as the link.
 *
 * Types below 0x80 are server frames: net forwards them unchanged, and
 * each side accepts only the few it owns (forward_to_server_ok,
 * forward_to_broker_ok). Types from 0x80 are private and never leave the
 * host.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <string_view>

#include "transport/frame.hpp"

namespace eclipse::privsep {

enum class Msg : std::uint8_t {
  /* broker to net */
  Config = 0x80,    /* JSON: state_dir, server, ws_url, transport, ws_ca_file, log_level */
  HelloInfo = 0x81, /* JSON: hostname, boot_id, emergency_ssh */
  Batch = 0x82,     /* "e|m TOP COUNT\n" + JSON array of events or samples */
  Stop = 0x83,      /* empty: flush, spool what is unacked, exit */
  /* PLAN 14.23.3 (D313, D318) */
  Peer = 0x84,      /* empty, with collect's channel as an fd */
  BrokerInv = 0x85, /* JSON: the broker's inventory keys (mode, emergency_ssh, privsep) */
  /* net to broker */
  Link = 0x90,   /* JSON: phase, gen, queued, outbox, shed */
  Server = 0x91, /* JSON: HelloAck facts (status, intervals, command key) */
  Hint = 0x92,   /* JSON: {"load": N} from HeartbeatAck or Ack */
};

/* Server frame types the broker may have net send. */
bool forward_to_server_ok(std::uint16_t channel, std::uint8_t type);
/* PLAN 14.23.3 (D318): server frame types net takes from collect (the
   inventory and bundles) and hands to it (bundle acks). */
bool from_collect_ok(std::uint16_t channel, std::uint8_t type);
bool to_collect_ok(std::uint16_t channel, std::uint8_t type);
/* Server frame types net hands to the broker. */
bool forward_to_broker_ok(std::uint16_t channel, std::uint8_t type);

/* The fd number of the channel in the net process. */
inline constexpr int kChildFd = 3;

/* Most bytes a side queues before it treats the peer as hung. */
inline constexpr std::size_t kMaxQueued = 16u << 20;

/* A non-blocking stream socket with an output queue and a frame reader. */
class Channel {
 public:
  explicit Channel(int fd);
  ~Channel();
  Channel(const Channel&) = delete;
  Channel& operator=(const Channel&) = delete;

  int fd() const { return fd_; }

  /* Queues one frame. False when the payload is too large or the queue
     is over kMaxQueued. */
  bool send(std::uint16_t channel, std::uint8_t type, std::string_view payload);
  bool send(Msg m, std::string_view payload) { return send(0, static_cast<std::uint8_t>(m), payload); }

  enum class Io { Ok, Closed, Error };
  /* Writes what the socket takes now. */
  Io flush();
  bool want_write() const { return off_ < out_.size(); }
  std::size_t queued() const { return out_.size() - off_; }

  /* Reads what is there into the frame reader. */
  Io read_some();
  proto::FrameReader::Status next(proto::Frame& f) { return reader_.next(f); }

  /* Blocks up to timeout_ms for one frame. */
  bool recv_blocking(proto::Frame& f, int timeout_ms);
  /* Blocks up to timeout_ms until the queue is written. */
  bool flush_blocking(int timeout_ms);
  /* Writes the queue, then one frame with fd attached (SCM_RIGHTS), both
     within timeout_ms. The fd is not closed. */
  bool send_with_fd(Msg m, std::string_view payload, int fd, int timeout_ms);
  /* The oldest fd that arrived with a frame, or -1; the caller owns it. */
  int take_fd();

 private:
  int fd_;
  std::deque<int> fds_;
  std::string out_;
  std::size_t off_ = 0;
  proto::FrameReader reader_;
};

}
