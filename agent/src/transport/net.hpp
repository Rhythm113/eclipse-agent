/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Socket helpers shared by the two links (TlsConn on port 8443, WssConn
 * over a WebSocket): a monotonic clock, poll() with a deadline, a non
 * blocking TCP connect with keepalive, and the host name check of a
 * server certificate.
 */

#pragma once

#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/types.h>
#else
#include <openssl/ossl_typ.h>
#endif

#include <cstdint>
#include <string>

#include "transport/endpoint.hpp"

namespace eclipse::net {

std::int64_t mono_ms();

/* poll() on one descriptor until deadline (mono_ms), retrying on EINTR.
   Returns poll's result. */
int poll_until(int fd, short events, std::int64_t deadline);

/* Non-blocking TCP connect to every address of ep in turn. Returns the
   connected descriptor (O_NONBLOCK, CLOEXEC, keepalive) or -1 with err. */
int connect_tcp(const Endpoint& ep, std::int64_t deadline, std::string& err);

/* Server certificate checks: purpose sslserver, the host name or IP. */
void set_peer_name(X509_VERIFY_PARAM* param, const std::string& host);

}
