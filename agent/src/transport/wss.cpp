/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * WebSocket link implementation, see wss.hpp.
 */

#include "transport/wss.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <poll.h>
#include <sodium.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include "transport/net.hpp"
#include "transport/pki.hpp"

namespace eclipse {

namespace {

constexpr std::size_t kReadCapPerCall = std::size_t{256} * 1024;
constexpr int kWriteChunk = 64 * 1024;
constexpr std::size_t kCompactAt = std::size_t{256} * 1024;

/*
 * The universal agent links its own OpenSSL, whose default CA paths point
 * at /etc/eclipse-agent/ssl, so the distro trust store is found here: the
 * first CA bundle that exists in the usual places (Debian, RHEL, SUSE,
 * Alpine, newer RHEL, SLES), else the hashed /etc/ssl/certs directory. The
 * distro-built agents keep OpenSSL's own default paths as well.
 */
bool load_system_trust(SSL_CTX* ctx) {
  bool ok = SSL_CTX_set_default_verify_paths(ctx) == 1;
  static const char* const kBundles[] = {
      "/etc/ssl/certs/ca-certificates.crt",
      "/etc/pki/tls/certs/ca-bundle.crt",
      "/etc/ssl/ca-bundle.pem",
      "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
      "/etc/ssl/cert.pem",
      "/var/lib/ca-certificates/ca-bundle.pem",
  };
  for (const char* f : kBundles) {
    if (::access(f, R_OK) == 0 && SSL_CTX_load_verify_locations(ctx, f, nullptr) == 1) {
      return true;
    }
  }
  if (::access("/etc/ssl/certs", R_OK | X_OK) == 0 &&
      SSL_CTX_load_verify_locations(ctx, nullptr, "/etc/ssl/certs") == 1) {
    return true;
  }
  return ok;
}

std::string ws_key() {
  unsigned char raw[16];
  randombytes_buf(raw, sizeof raw);
  unsigned char out[25];
  int n = EVP_EncodeBlock(out, raw, sizeof raw);
  return std::string(reinterpret_cast<const char*>(out), n > 0 ? static_cast<std::size_t>(n) : 0);
}

bool tls_handshake(SSL* ssl, int fd, std::int64_t deadline, const std::string& what, std::string& err) {
  for (;;) {
    int r = SSL_connect(ssl);
    if (r == 1) return true;
    int e = SSL_get_error(ssl, r);
    short ev = 0;
    if (e == SSL_ERROR_WANT_READ) {
      ev = POLLIN;
    } else if (e == SSL_ERROR_WANT_WRITE) {
      ev = POLLOUT;
    } else {
      err = "TLS handshake with " + what + " failed: ";
      long vr = SSL_get_verify_result(ssl);
      if (vr != X509_V_OK) err += std::string("certificate: ") + X509_verify_cert_error_string(vr);
      else err += pki::openssl_errors();
      ERR_clear_error();
      return false;
    }
    int pr = net::poll_until(fd, ev, deadline);
    if (pr == 0) {
      err = "TLS handshake with " + what + " timed out";
      return false;
    }
    if (pr < 0) {
      err = std::string("poll: ") + std::strerror(errno);
      return false;
    }
  }
}

}

WssConn::~WssConn() {
  if (ssl_ != nullptr) SSL_free(ssl_);
  if (ctx_ != nullptr) SSL_CTX_free(ctx_);
  if (fd_ >= 0) ::close(fd_);
}

std::unique_ptr<WssConn> WssConn::connect(const ws::Url& url, const WssOptions& opts, std::string& err) {
  const std::int64_t deadline = net::mono_ms() + opts.timeout_ms;
  std::unique_ptr<WssConn> c(new WssConn());
  c->peer_ = url.str();
  if (opts.server_pk.size() != 32) {
    err = "no pinned server link key";
    return nullptr;
  }
  std::string id16(16, '\0');
  if (opts.mode == esc::kModeSession) {
    auto id = esc::agent_id_bytes(opts.agent_id);
    if (!id) {
      err = "agent id must be 32 lower case hex digits";
      return nullptr;
    }
    id16 = *id;
  }
  ERR_clear_error();

  c->ctx_ = SSL_CTX_new(TLS_client_method());
  if (c->ctx_ == nullptr) {
    err = "SSL_CTX_new: " + pki::openssl_errors();
    return nullptr;
  }
  SSL_CTX_set_min_proto_version(c->ctx_, TLS1_2_VERSION);
  SSL_CTX_set_mode(c->ctx_, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  if (!opts.ca_file.empty()) {
    if (SSL_CTX_load_verify_locations(c->ctx_, opts.ca_file.c_str(), nullptr) != 1) {
      err = "load ws_ca_file " + opts.ca_file + ": " + pki::openssl_errors();
      return nullptr;
    }
  } else if (!load_system_trust(c->ctx_)) {
    err = "load the system trust store: " + pki::openssl_errors();
    return nullptr;
  }
  SSL_CTX_set_verify(c->ctx_, SSL_VERIFY_PEER, nullptr);
  static const unsigned char kAlpn[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
  if (SSL_CTX_set_alpn_protos(c->ctx_, kAlpn, sizeof kAlpn) != 0) {
    err = "ALPN: " + pki::openssl_errors();
    return nullptr;
  }

  const Endpoint& ep = url.endpoint;
  c->fd_ = net::connect_tcp(ep, deadline, err);
  if (c->fd_ < 0) return nullptr;
  c->ssl_ = SSL_new(c->ctx_);
  if (c->ssl_ == nullptr || SSL_set_fd(c->ssl_, c->fd_) != 1) {
    err = "SSL_new: " + pki::openssl_errors();
    return nullptr;
  }
  if (!is_ip_literal(ep.host)) SSL_set_tlsext_host_name(c->ssl_, ep.host.c_str());
  net::set_peer_name(SSL_get0_param(c->ssl_), ep.host);
  if (!tls_handshake(c->ssl_, c->fd_, deadline, ep.str(), err)) return nullptr;
  const unsigned char* alpn = nullptr;
  unsigned alpn_len = 0;
  SSL_get0_alpn_selected(c->ssl_, &alpn, &alpn_len);
  if (alpn_len != 0 && (alpn_len != 8 || std::memcmp(alpn, "http/1.1", 8) != 0)) {
    err = "server " + ep.str() + " selected an ALPN protocol other than http/1.1";
    return nullptr;
  }

  /* WebSocket upgrade. */
  const std::string key = ws_key();
  c->wbuf_ = ws::upgrade_request(url, key);
  if (!c->write_all(deadline, err)) return nullptr;
  std::string head;
  std::size_t end = std::string::npos;
  while ((end = ws::head_end(head)) == std::string::npos) {
    if (head.size() > ws::kMaxResponseHead) {
      err = "server answer to the WebSocket upgrade is too long";
      return nullptr;
    }
    if (!c->read_some(head, deadline, err)) return nullptr;
  }
  if (!ws::check_upgrade_response(std::string_view(head).substr(0, end), key, err)) {
    err = c->peer_ + ": " + err;
    return nullptr;
  }
  if (end < head.size()) c->reader_.feed(head.data() + end, head.size() - end);

  /* Secure channel handshake. */
  std::string random(esc::kRandomLen, '\0');
  randombytes_buf(random.data(), random.size());
  esc::ClientHandshake hs(random);
  sodium_memzero(random.data(), random.size());
  if (!hs.ok()) {
    err = "secure channel: cannot start the handshake";
    return nullptr;
  }
  c->send_frame(ws::kOpBinary, hs.m1());
  if (!c->write_all(deadline, err)) return nullptr;
  ws::Message m2;
  if (!c->read_message(m2, deadline, err)) return nullptr;
  std::string why;
  if (!hs.on_m2(m2.payload, opts.server_pk, why)) {
    c->fail_ws(ws::kClosePolicy, {});
    err = "secure channel with " + c->peer_ + ": " + why;
    return nullptr;
  }
  c->chan_ = hs.channel();
  std::string m3 = hs.m3_plain(opts.mode, id16, opts.key);
  std::string rec;
  if (m3.size() != esc::kM3Len || !c->chan_.seal_next(m3, rec)) {
    err = "secure channel: cannot build the client proof";
    return nullptr;
  }
  c->send_frame(ws::kOpBinary, rec);
  if (!c->write_all(deadline, err)) return nullptr;
  return c;
}

void WssConn::send_frame(std::uint8_t opcode, std::string_view payload) {
  unsigned char mask[4];
  randombytes_buf(mask, sizeof mask);
  if (woff_ >= kCompactAt && wlen_ == 0) {
    wbuf_.erase(0, woff_);
    woff_ = 0;
  }
  wbuf_ += ws::encode_frame(opcode, payload, mask);
  if (opcode == ws::kOpClose) close_sent_ = true;
}

bool WssConn::fail_ws(std::uint16_t code, std::string why) {
  if (!why.empty()) err_ = std::move(why);
  if (!close_sent_ && ssl_ != nullptr) {
    send_frame(ws::kOpClose, ws::close_payload(code));
    (void)tls_write();
  }
  return false;
}

WssConn::Io WssConn::tls_write() {
  write_wants_read_ = false;
  while (woff_ < wbuf_.size()) {
    if (wlen_ == 0) wlen_ = static_cast<int>(std::min<std::size_t>(wbuf_.size() - woff_, kWriteChunk));
    int n = SSL_write(ssl_, wbuf_.data() + woff_, wlen_);
    if (n > 0) {
      woff_ += static_cast<std::size_t>(n);
      wlen_ = 0;
      continue;
    }
    int e = SSL_get_error(ssl_, n);
    if (e == SSL_ERROR_WANT_WRITE) return Io::Again;
    if (e == SSL_ERROR_WANT_READ) {
      write_wants_read_ = true;
      return Io::Again;
    }
    err_ = e == SSL_ERROR_SYSCALL && ERR_peek_error() == 0 ? std::string("write: ") + std::strerror(errno)
                                                            : "TLS write: " + pki::openssl_errors();
    ERR_clear_error();
    return Io::Error;
  }
  wbuf_.clear();
  woff_ = 0;
  return Io::Ok;
}

bool WssConn::write_all(std::int64_t deadline, std::string& err) {
  for (;;) {
    Io r = tls_write();
    if (r == Io::Ok) return true;
    if (r == Io::Error) {
      err = peer_ + ": " + err_;
      return false;
    }
    int pr = net::poll_until(fd_, write_wants_read_ ? POLLIN : POLLOUT, deadline);
    if (pr <= 0) {
      err = pr == 0 ? peer_ + ": timed out" : std::string("poll: ") + std::strerror(errno);
      return false;
    }
  }
}

bool WssConn::read_some(std::string& out, std::int64_t deadline, std::string& err) {
  char buf[16384];
  for (;;) {
    int n = SSL_read(ssl_, buf, sizeof buf);
    if (n > 0) {
      out.append(buf, static_cast<std::size_t>(n));
      return true;
    }
    int e = SSL_get_error(ssl_, n);
    short ev = 0;
    if (e == SSL_ERROR_WANT_READ) {
      ev = POLLIN;
    } else if (e == SSL_ERROR_WANT_WRITE) {
      ev = POLLOUT;
    } else {
      if (e == SSL_ERROR_ZERO_RETURN || (e == SSL_ERROR_SYSCALL && ERR_peek_error() == 0))
        err = peer_ + ": connection closed by server";
      else
        err = peer_ + ": TLS read: " + pki::openssl_errors();
      ERR_clear_error();
      return false;
    }
    int pr = net::poll_until(fd_, ev, deadline);
    if (pr <= 0) {
      err = pr == 0 ? peer_ + ": timed out" : std::string("poll: ") + std::strerror(errno);
      return false;
    }
  }
}

bool WssConn::read_message(ws::Message& m, std::int64_t deadline, std::string& err) {
  for (;;) {
    auto st = reader_.next(m);
    if (st == ws::Reader::Status::Error) {
      fail_ws(reader_.error_code(), {});
      err = peer_ + ": " + reader_.error();
      return false;
    }
    if (st == ws::Reader::Status::Message) {
      if (m.opcode == ws::kOpBinary) return true;
      if (m.opcode == ws::kOpPing) {
        send_frame(ws::kOpPong, m.payload);
        if (!write_all(deadline, err)) return false;
      } else if (m.opcode == ws::kOpClose) {
        fail_ws(ws::close_code(m.payload), {});
        err = peer_ + ": server closed the WebSocket (code " + std::to_string(ws::close_code(m.payload)) + ")";
        return false;
      }
      continue;
    }
    std::string in;
    if (!read_some(in, deadline, err)) return false;
    reader_.feed(in.data(), in.size());
  }
}

bool WssConn::drain(proto::FrameReader& reader) {
  ws::Message m;
  std::string plain;
  for (;;) {
    auto st = reader_.next(m);
    if (st == ws::Reader::Status::NeedMore) return true;
    if (st == ws::Reader::Status::Error) return fail_ws(reader_.error_code(), "WebSocket: " + reader_.error());
    switch (m.opcode) {
      case ws::kOpBinary:
        if (!chan_.open_next(m.payload, plain))
          return fail_ws(ws::kClosePolicy, "secure channel: record failed authentication");
        reader.feed(plain.data(), plain.size());
        break;
      case ws::kOpPing:
        if (!close_sent_) send_frame(ws::kOpPong, m.payload);
        break;
      case ws::kOpClose: {
        const std::uint16_t code = ws::close_code(m.payload);
        if (!close_sent_) {
          send_frame(ws::kOpClose, m.payload.size() >= 2 ? ws::close_payload(code) : std::string());
          (void)tls_write();
        }
        peer_closed_ = true;
        err_ = code == ws::kCloseNormal || code == ws::kCloseNoStatus
                   ? std::string("connection closed by server")
                   : "server closed the WebSocket (code " + std::to_string(code) + ")";
        return true;
      }
      default:
        break;
    }
  }
}

WssConn::Io WssConn::read_into(proto::FrameReader& reader) {
  if (peer_closed_) return Io::Closed;
  read_wants_write_ = false;
  read_capped_ = false;
  char buf[16384];
  std::size_t total = 0;
  for (;;) {
    if (!drain(reader)) return Io::Error;
    if (peer_closed_) return total > 0 ? Io::Ok : Io::Closed;
    if (total >= kReadCapPerCall) {
      read_capped_ = true;
      return Io::Ok;
    }
    int n = SSL_read(ssl_, buf, sizeof buf);
    if (n > 0) {
      reader_.feed(buf, static_cast<std::size_t>(n));
      total += static_cast<std::size_t>(n);
      continue;
    }
    int e = SSL_get_error(ssl_, n);
    if (e == SSL_ERROR_WANT_READ) return total > 0 ? Io::Ok : Io::Again;
    if (e == SSL_ERROR_WANT_WRITE) {
      read_wants_write_ = true;
      return total > 0 ? Io::Ok : Io::Again;
    }
    if (e == SSL_ERROR_ZERO_RETURN || (e == SSL_ERROR_SYSCALL && ERR_peek_error() == 0)) {
      if (e == SSL_ERROR_SYSCALL && errno != 0) err_ = std::string("read: ") + std::strerror(errno);
      else err_ = "connection closed by server";
      ERR_clear_error();
      peer_closed_ = true;
      return total > 0 ? Io::Ok : Io::Closed;
    }
    err_ = "TLS read: " + pki::openssl_errors();
    ERR_clear_error();
    return Io::Error;
  }
}

bool WssConn::has_buffered() const { return read_capped_ || peer_closed_ || SSL_pending(ssl_) > 0; }

void WssConn::queue(std::string bytes) {
  if (plain_.empty()) plain_ = std::move(bytes);
  else plain_ += bytes;
}

WssConn::Io WssConn::flush() {
  if (!plain_.empty() && !close_sent_) {
    std::string rec;
    std::string_view rest(plain_);
    while (!rest.empty()) {
      const std::size_t k = std::min(rest.size(), esc::kMaxPlain);
      if (!chan_.seal_next(rest.substr(0, k), rec)) {
        err_ = "secure channel: record counter exhausted";
        return Io::Error;
      }
      send_frame(ws::kOpBinary, rec);
      rest.remove_prefix(k);
    }
    plain_.clear();
  }
  /* Nothing more may be sent after a close frame. */
  if (close_sent_) plain_.clear();
  return tls_write();
}

bool WssConn::want_pollout() const {
  return ((woff_ < wbuf_.size() || !plain_.empty()) && !write_wants_read_) || read_wants_write_;
}

void WssConn::shutdown() {
  if (ssl_ == nullptr) return;
  if (!close_sent_) {
    send_frame(ws::kOpClose, ws::close_payload(ws::kCloseNormal));
    (void)tls_write();
  }
  SSL_shutdown(ssl_);
  ERR_clear_error();
}

}
