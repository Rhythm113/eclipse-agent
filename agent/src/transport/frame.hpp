/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Wire frame codec, see docs/PROTOCOL.md section 2.
 * Frame: u32 length | u16 channel | u8 type | payload, big endian, where
 * length counts the channel and type bytes plus the payload. The length
 * is validated before any payload is buffered.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace eclipse::proto {

inline constexpr std::uint32_t kMaxPayload = 1u << 20;
inline constexpr std::uint32_t kHeaderRest = 3;
inline constexpr std::uint32_t kMaxLength = kMaxPayload + kHeaderRest;
inline constexpr std::size_t kHeaderSize = 7;

inline constexpr std::uint16_t kChanControl = 0;
inline constexpr std::uint16_t kChanTelemetry = 1;

enum class Type : std::uint8_t {
  EnrollReq = 0x01,
  EnrollResp = 0x02,
  Hello = 0x10,
  HelloAck = 0x11,
  Heartbeat = 0x12,
  HeartbeatAck = 0x13,
  Forget = 0x14,
  ForgetAck = 0x15,
  Inventory = 0x20,
  Metrics = 0x21,
  Events = 0x22,
  Bundle = 0x23,
  BundleAck = 0x24,
  Ack = 0x2F,
  Command = 0x30,
  CommandResult = 0x31,
  ChanOpen = 0x40,
  ChanData = 0x41,
  ChanClose = 0x42,
  Error = 0x7F,
};

inline constexpr std::size_t kMaxSamplesPerFrame = 500;
inline constexpr std::size_t kMaxEventsPerFrame = 200;

struct Frame {
  std::uint16_t channel = 0;
  std::uint8_t type = 0;
  std::string payload;
};

class FrameError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/* Encodes one frame. Throws FrameError if the payload is too large. */
std::string encode(std::uint16_t channel, Type type, std::string_view payload);

/* Incremental decoder for a byte stream. */
class FrameReader {
 public:
  enum class Status { NeedMore, Ok, Error };

  void feed(const char* data, std::size_t len);

  /* Extracts the next complete frame. Error is sticky: the stream is
     unusable once a bad length has been seen. */
  Status next(Frame& out);

  std::size_t buffered() const { return buf_.size() - off_; }
  void reset();

 private:
  std::string buf_;
  std::size_t off_ = 0;
  bool failed_ = false;
};

}
