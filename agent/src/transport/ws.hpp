/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The WebSocket parts the agent needs (RFC 6455, client side only): the
 * wss:// URL, the HTTP upgrade request and the check of its answer, the
 * masked frames the agent sends and an incremental reader for what the
 * server sends. Nothing here touches a socket, so all of it is unit
 * tested and fuzzed (fuzz/fuzz_ws.cpp).
 *
 * Reader rules (docs/PROTOCOL.md section 6.2): binary messages only, a
 * text message is a protocol error (1002); server frames must not be
 * masked; RSV bits must be zero; control frames are at most 125 bytes and
 * never fragmented; fragments are joined; a message over 65600 bytes is
 * refused with 1009 before it is buffered.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "transport/endpoint.hpp"

namespace eclipse::ws {

inline constexpr const char* kSubprotocol = "eclipse-esc.1";
inline constexpr std::size_t kMaxMessage = 65600;
/* Largest HTTP answer to the upgrade request we read. */
inline constexpr std::size_t kMaxResponseHead = 16384;

inline constexpr std::uint8_t kOpCont = 0x0;
inline constexpr std::uint8_t kOpText = 0x1;
inline constexpr std::uint8_t kOpBinary = 0x2;
inline constexpr std::uint8_t kOpClose = 0x8;
inline constexpr std::uint8_t kOpPing = 0x9;
inline constexpr std::uint8_t kOpPong = 0xA;

inline constexpr std::uint16_t kCloseNormal = 1000;
inline constexpr std::uint16_t kCloseProtocol = 1002;
inline constexpr std::uint16_t kCloseNoStatus = 1005;
inline constexpr std::uint16_t kClosePolicy = 1008;
inline constexpr std::uint16_t kCloseTooBig = 1009;

struct Url {
  std::string authority; /* host[:port] as written, for the Host header */
  Endpoint endpoint;     /* port 443 unless given */
  std::string path;      /* starts with '/', "/agent" when the URL has none */
  std::string str() const { return "wss://" + authority + path; }
};

/* wss://host[:port][/path]. Only wss is accepted: the agent never sends
   frames over a plain WebSocket. */
std::optional<Url> parse_url(std::string_view text);

/* The GET request for url with the base64 Sec-WebSocket-Key. */
std::string upgrade_request(const Url& url, std::string_view key_b64);

/* base64(SHA-1(key || GUID)), the expected Sec-WebSocket-Accept. */
std::string accept_value(std::string_view key_b64);

/* Position just after the blank line ending the HTTP head, or npos. */
std::size_t head_end(std::string_view buf);

/* Checks the server's answer head (status line and headers up to the blank
   line): 101, Upgrade websocket, Connection upgrade, the accept value and
   the eclipse-esc.1 subprotocol, no extensions. */
bool check_upgrade_response(std::string_view head, std::string_view key_b64, std::string& err);

/* One final, masked client frame. */
std::string encode_frame(std::uint8_t opcode, std::string_view payload, const unsigned char mask[4]);

/* Close frame payload: the code then an optional reason. */
std::string close_payload(std::uint16_t code, std::string_view reason = {});

/* Status code of a received close payload; 1005 when it has none. */
std::uint16_t close_code(std::string_view payload);

struct Message {
  std::uint8_t opcode = 0; /* kOpBinary, kOpClose, kOpPing or kOpPong */
  std::string payload;
};

class Reader {
 public:
  enum class Status { NeedMore, Message, Error };

  void feed(const char* data, std::size_t len);

  /* Extracts the next complete message (a joined binary message or a
     control frame). Error is sticky; close_code() then says which code to
     close with. */
  Status next(Message& out);

  std::uint16_t error_code() const { return code_; }
  const std::string& error() const { return err_; }
  std::size_t buffered() const { return buf_.size() - off_; }

 private:
  Status fail(std::uint16_t code, std::string why);

  std::string buf_;
  std::size_t off_ = 0;
  std::string frag_;
  bool in_message_ = false;
  bool failed_ = false;
  std::uint16_t code_ = 0;
  std::string err_;
};

}
