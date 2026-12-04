/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * WssConn: the agent link through a WebSocket (wss://HOST/agent), for
 * servers that are only reachable through a proxy such as Cloudflare.
 *
 * Layers, outside in:
 *   - TLS 1.2 or 1.3 to the proxy, verified against the system trust store
 *     (or ws_ca_file instead) and the host name, ALPN http/1.1;
 *   - the RFC 6455 upgrade with subprotocol eclipse-esc.1, then binary
 *     messages only, client frames masked;
 *   - the secure channel (esc.hpp): handshake against the pinned server
 *     link key, then one record per WebSocket message.
 * Inside the records runs the ordinary frame stream, so the session code
 * is the same as on port 8443.
 *
 * connect() blocks (bounded by the timeout) through the whole setup; after
 * that the object is non-blocking like TlsConn. Ping is answered with pong
 * and a close with a close.
 */

#pragma once

#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/types.h>
#else
#include <openssl/ossl_typ.h>
#endif

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "transport/esc.hpp"
#include "transport/link.hpp"
#include "transport/ws.hpp"

namespace eclipse {

struct WssOptions {
  std::string ca_file;   /* empty: the system trust store */
  std::string server_pk; /* the pinned server link key, 32 raw bytes */
  esc::LinkKey key;      /* the agent's link key */
  std::uint8_t mode = esc::kModeSession;
  std::string agent_id; /* 32 hex digits for a session, empty to enroll */
  int timeout_ms = 15000;
};

class WssConn final : public Link {
 public:
  static std::unique_ptr<WssConn> connect(const ws::Url& url, const WssOptions& opts, std::string& err);

  ~WssConn() override;
  WssConn(const WssConn&) = delete;
  WssConn& operator=(const WssConn&) = delete;

  int fd() const override { return fd_; }
  Io read_into(proto::FrameReader& reader) override;
  bool has_buffered() const override;
  void queue(std::string bytes) override;
  Io flush() override;
  bool want_pollout() const override;
  std::size_t queued() const override { return plain_.size() + (wbuf_.size() - woff_); }
  bool mutual_tls() const override { return false; }
  std::string peer() const override { return peer_; }

  /* Sends a close (1000) if none was sent, then close_notify. */
  void shutdown() override;

 private:
  WssConn() = default;

  /* Appends one masked frame to the TLS write buffer. */
  void send_frame(std::uint8_t opcode, std::string_view payload);
  Io tls_write();
  /* Handles the messages the WebSocket reader holds. False on an error. */
  bool drain(proto::FrameReader& reader);
  bool fail_ws(std::uint16_t code, std::string why);

  /* Blocking pieces of connect(). */
  bool write_all(std::int64_t deadline, std::string& err);
  bool read_some(std::string& out, std::int64_t deadline, std::string& err);
  bool read_message(ws::Message& m, std::int64_t deadline, std::string& err);

  SSL_CTX* ctx_ = nullptr;
  SSL* ssl_ = nullptr;
  int fd_ = -1;
  std::string peer_;
  ws::Reader reader_;
  esc::Channel chan_;
  std::string plain_;
  std::string wbuf_;
  std::size_t woff_ = 0;
  int wlen_ = 0;
  bool write_wants_read_ = false;
  bool read_wants_write_ = false;
  bool read_capped_ = false;
  bool peer_closed_ = false;
  bool close_sent_ = false;
};

}
