/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * TLS client implementation.
 */

#include "transport/tls.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <poll.h>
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

using net::mono_ms;
using net::poll_until;

/* Enrollment trust: find the CA whose fingerprint is pinned in the peer's
   chain, require it to be a CA, and verify the leaf against it alone. */
bool verify_pinned(SSL* ssl, const std::string& host, const std::string& pin, std::string& err) {
  STACK_OF(X509)* chain = SSL_get_peer_cert_chain(ssl);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  X509* leaf = SSL_get0_peer_certificate(ssl);
#else
  /* OpenSSL 1.1 (Ubuntu 18.04) has only the get1 form. The SSL object keeps
     its own reference, so the extra one is dropped at once. */
  X509* leaf = SSL_get_peer_certificate(ssl);
  if (leaf != nullptr) X509_free(leaf);
#endif
  if (chain == nullptr || leaf == nullptr) {
    err = "server sent no certificate";
    return false;
  }
  X509* anchor = nullptr;
  for (int i = 0; i < sk_X509_num(chain); ++i) {
    X509* c = sk_X509_value(chain, i);
    if (pki::fingerprint(c) == pin) {
      anchor = c;
      break;
    }
  }
  if (anchor == nullptr) {
    err = "server CA fingerprint does not match the pinned value";
    return false;
  }
  if (X509_check_ca(anchor) <= 0) {
    err = "pinned certificate is not a CA certificate";
    return false;
  }

  std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> store(X509_STORE_new(), X509_STORE_free);
  std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> sctx(X509_STORE_CTX_new(), X509_STORE_CTX_free);
  if (!store || !sctx || X509_STORE_add_cert(store.get(), anchor) != 1 ||
      X509_STORE_CTX_init(sctx.get(), store.get(), leaf, chain) != 1) {
    err = "certificate store: " + pki::openssl_errors();
    return false;
  }
  net::set_peer_name(X509_STORE_CTX_get0_param(sctx.get()), host);
  if (X509_verify_cert(sctx.get()) != 1) {
    err = std::string("server certificate rejected: ") +
          X509_verify_cert_error_string(X509_STORE_CTX_get_error(sctx.get()));
    ERR_clear_error();
    return false;
  }
  return true;
}

}

TlsConn::~TlsConn() {
  if (ssl_ != nullptr) SSL_free(ssl_);
  if (ctx_ != nullptr) SSL_CTX_free(ctx_);
  if (fd_ >= 0) ::close(fd_);
}

std::unique_ptr<TlsConn> TlsConn::connect(const Endpoint& ep, const TlsOptions& opts, std::string& err) {
  const std::int64_t deadline = mono_ms() + opts.timeout_ms;
  std::unique_ptr<TlsConn> c(new TlsConn());
  ERR_clear_error();

  c->ctx_ = SSL_CTX_new(TLS_client_method());
  if (c->ctx_ == nullptr) {
    err = "SSL_CTX_new: " + pki::openssl_errors();
    return nullptr;
  }
  SSL_CTX_set_min_proto_version(c->ctx_, TLS1_3_VERSION);
  SSL_CTX_set_mode(c->ctx_, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

  if (!opts.ca_file.empty()) {
    if (SSL_CTX_load_verify_locations(c->ctx_, opts.ca_file.c_str(), nullptr) != 1) {
      err = "load CA " + opts.ca_file + ": " + pki::openssl_errors();
      return nullptr;
    }
    SSL_CTX_set_verify(c->ctx_, SSL_VERIFY_PEER, nullptr);
  } else if (!opts.pin_sha256.empty()) {
    SSL_CTX_set_verify(c->ctx_, SSL_VERIFY_NONE, nullptr);
  } else {
    err = "no trust anchor: neither a CA file nor a pinned fingerprint";
    return nullptr;
  }

  if (!opts.cert_file.empty()) {
    if (SSL_CTX_use_certificate_chain_file(c->ctx_, opts.cert_file.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(c->ctx_, opts.key_file.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(c->ctx_) != 1) {
      err = "load client certificate: " + pki::openssl_errors();
      return nullptr;
    }
  }

  c->fd_ = net::connect_tcp(ep, deadline, err);
  if (c->fd_ < 0) return nullptr;

  c->ssl_ = SSL_new(c->ctx_);
  if (c->ssl_ == nullptr || SSL_set_fd(c->ssl_, c->fd_) != 1) {
    err = "SSL_new: " + pki::openssl_errors();
    return nullptr;
  }
  if (!is_ip_literal(ep.host)) SSL_set_tlsext_host_name(c->ssl_, ep.host.c_str());
  net::set_peer_name(SSL_get0_param(c->ssl_), ep.host);

  for (;;) {
    int r = SSL_connect(c->ssl_);
    if (r == 1) break;
    int e = SSL_get_error(c->ssl_, r);
    short ev = 0;
    if (e == SSL_ERROR_WANT_READ) ev = POLLIN;
    else if (e == SSL_ERROR_WANT_WRITE) ev = POLLOUT;
    else {
      err = "TLS handshake with " + ep.str() + " failed: ";
      long vr = SSL_get_verify_result(c->ssl_);
      if (vr != X509_V_OK) err += std::string("certificate: ") + X509_verify_cert_error_string(vr);
      else err += pki::openssl_errors();
      ERR_clear_error();
      return nullptr;
    }
    int pr = poll_until(c->fd_, ev, deadline);
    if (pr == 0) {
      err = "TLS handshake with " + ep.str() + " timed out";
      return nullptr;
    }
    if (pr < 0) {
      err = std::string("poll: ") + std::strerror(errno);
      return nullptr;
    }
  }

  if (opts.ca_file.empty() && !verify_pinned(c->ssl_, ep.host, opts.pin_sha256, err)) return nullptr;
  c->mutual_ = !opts.ca_file.empty() && !opts.cert_file.empty();
  c->peer_ = ep.str();
  return c;
}

TlsConn::Io TlsConn::read_into(proto::FrameReader& reader) {
  if (peer_closed_) return Io::Closed;
  read_wants_write_ = false;
  read_capped_ = false;
  char buf[16384];
  std::size_t total = 0;
  for (;;) {
    if (total >= kReadCapPerCall) {
      read_capped_ = true;
      return Io::Ok;
    }
    int n = SSL_read(ssl_, buf, sizeof buf);
    if (n > 0) {
      reader.feed(buf, static_cast<std::size_t>(n));
      total += static_cast<std::size_t>(n);
      continue;
    }
    int e = SSL_get_error(ssl_, n);
    if (e == SSL_ERROR_WANT_READ) return total > 0 ? Io::Ok : Io::Again;
    if (e == SSL_ERROR_WANT_WRITE) {
      read_wants_write_ = true;
      return total > 0 ? Io::Ok : Io::Again;
    }
    /* A close can arrive in the same read as the last frames (the server
       sends ERROR or ENROLL_RESP and closes). Deliver those bytes first and
       report Closed on the next call. */
    if (e == SSL_ERROR_ZERO_RETURN) {
      peer_closed_ = true;
      return total > 0 ? Io::Ok : Io::Closed;
    }
    if (e == SSL_ERROR_SYSCALL && ERR_peek_error() == 0) {
      err_ = errno != 0 ? std::string("read: ") + std::strerror(errno) : "connection closed by peer";
      peer_closed_ = true;
      return total > 0 ? Io::Ok : Io::Closed;
    }
    err_ = "TLS read: " + pki::openssl_errors();
    return Io::Error;
  }
}

bool TlsConn::has_buffered() const { return read_capped_ || peer_closed_ || SSL_pending(ssl_) > 0; }

void TlsConn::queue(std::string bytes) {
  if (wbuf_.empty()) {
    wbuf_ = std::move(bytes);
    woff_ = 0;
  } else {
    wbuf_ += bytes;
  }
}

TlsConn::Io TlsConn::flush() {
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
    return Io::Error;
  }
  wbuf_.clear();
  woff_ = 0;
  return Io::Ok;
}

bool TlsConn::want_pollout() const { return (woff_ < wbuf_.size() && !write_wants_read_) || read_wants_write_; }

void TlsConn::shutdown() {
  if (ssl_ != nullptr) {
    SSL_shutdown(ssl_);
    ERR_clear_error();
  }
}

}
