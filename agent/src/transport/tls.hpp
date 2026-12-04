/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * TLS 1.3 client connection over a non-blocking socket.
 *
 * Two trust modes:
 *   - session: ca_file is the only trust anchor, verified during the
 *     handshake with purpose sslserver and the host name or IP;
 *   - enrollment: no CA file yet. The handshake completes without
 *     verification, then the chain is checked against the pinned CA
 *     fingerprint before a single application byte is sent.
 *
 * The object is used from one thread only; reads and writes are driven by
 * the caller's poll() loop (see link.hpp).
 */

#pragma once

#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/types.h>
#else
#include <openssl/ossl_typ.h>
#endif

#include <cstddef>
#include <memory>
#include <string>

#include "transport/endpoint.hpp"
#include "transport/frame.hpp"
#include "transport/link.hpp"

namespace eclipse {

struct TlsOptions {
  std::string ca_file;
  std::string cert_file;
  std::string key_file;
  std::string pin_sha256;
  int timeout_ms = 15000;
};

class TlsConn final : public Link {
 public:
  static std::unique_ptr<TlsConn> connect(const Endpoint& ep, const TlsOptions& opts, std::string& err);

  ~TlsConn() override;
  TlsConn(const TlsConn&) = delete;
  TlsConn& operator=(const TlsConn&) = delete;

  int fd() const override { return fd_; }

  Io read_into(proto::FrameReader& reader) override;

  /* True when decrypted bytes are buffered inside OpenSSL, the last read
     stopped at its per-call bound, or the peer closed after the last
     delivered bytes, so the caller must not block in poll. */
  bool has_buffered() const override;

  void queue(std::string bytes) override;
  Io flush() override;
  bool want_pollout() const override;
  std::size_t queued() const override { return wbuf_.size() - woff_; }

  /* A session link (CA file and client certificate) is mutual TLS; the
     enrollment link (pinned fingerprint, no certificate) is not. */
  bool mutual_tls() const override { return mutual_; }
  std::string peer() const override { return peer_; }

  /* Best effort close_notify. */
  void shutdown() override;

 private:
  TlsConn() = default;

  SSL_CTX* ctx_ = nullptr;
  SSL* ssl_ = nullptr;
  int fd_ = -1;
  std::string wbuf_;
  std::size_t woff_ = 0;
  int wlen_ = 0;
  bool write_wants_read_ = false;
  bool read_wants_write_ = false;
  bool read_capped_ = false;
  bool peer_closed_ = false;
  bool mutual_ = false;
  std::string peer_;
};

}
