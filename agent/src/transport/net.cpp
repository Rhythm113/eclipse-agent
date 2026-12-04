/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Socket helpers, see net.hpp.
 */

#include "transport/net.hpp"

#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <system_error>
#include <thread>

namespace eclipse::net {

namespace {

int remaining(std::int64_t deadline) {
  auto r = deadline - mono_ms();
  return r <= 0 ? 0 : static_cast<int>(std::min<std::int64_t>(r, 1000000));
}

void tune_socket(int fd) {
  int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  int idle = 60, intvl = 15, cnt = 4;
  ::setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
  ::setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof intvl);
  ::setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof cnt);
}

/* getaddrinfo has no timeout of its own: a dead resolver holds it for the
   resolv.conf timeout times attempts times servers, far past any connect
   deadline. Names are resolved on a detached worker the caller waits on
   until the deadline; a worker that outlives it frees its own result. IP
   literals skip the worker. At most kMaxResolvers workers run at once, so
   a resolver that never answers cannot pile up threads. */
constexpr int kMaxResolvers = 4;
std::atomic<int> g_resolvers{0};

struct Lookup {
  std::mutex mu;
  std::condition_variable cv;
  bool done = false;
  bool abandoned = false;
  int rc = 0;
  addrinfo* res = nullptr;
};

using AddrList = std::unique_ptr<addrinfo, decltype(&::freeaddrinfo)>;

AddrList no_addr() { return AddrList(nullptr, ::freeaddrinfo); }

AddrList resolve(const Endpoint& ep, std::int64_t deadline, std::string& err) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  if (is_ip_literal(ep.host)) {
    hints.ai_flags = AI_NUMERICHOST;
    addrinfo* res = nullptr;
    int rc = ::getaddrinfo(ep.host.c_str(), ep.port.c_str(), &hints, &res);
    if (rc != 0) {
      err = "resolve " + ep.host + ": " + gai_strerror(rc);
      return no_addr();
    }
    return AddrList(res, ::freeaddrinfo);
  }
  if (g_resolvers.fetch_add(1) >= kMaxResolvers) {
    g_resolvers.fetch_sub(1);
    err = "resolve " + ep.host + ": earlier lookups still pending";
    return no_addr();
  }
  auto lk = std::make_shared<Lookup>();
  try {
    std::thread([lk, host = ep.host, port = ep.port, hints] {
      addrinfo* r = nullptr;
      int rc = ::getaddrinfo(host.c_str(), port.c_str(), &hints, &r);
      {
        std::lock_guard<std::mutex> g(lk->mu);
        lk->rc = rc;
        lk->done = true;
        if (lk->abandoned) {
          if (rc == 0 && r != nullptr) ::freeaddrinfo(r);
        } else {
          lk->res = r;
        }
      }
      lk->cv.notify_all();
      g_resolvers.fetch_sub(1);
    }).detach();
  } catch (const std::system_error& e) {
    g_resolvers.fetch_sub(1);
    err = "resolve " + ep.host + ": " + e.what();
    return no_addr();
  }
  std::unique_lock<std::mutex> g(lk->mu);
  lk->cv.wait_for(g, std::chrono::milliseconds(remaining(deadline)), [&] { return lk->done; });
  if (!lk->done) {
    lk->abandoned = true;
    err = "resolve " + ep.host + ": timed out";
    return no_addr();
  }
  if (lk->rc != 0) {
    err = "resolve " + ep.host + ": " + gai_strerror(lk->rc);
    return no_addr();
  }
  addrinfo* res = lk->res;
  lk->res = nullptr;
  return AddrList(res, ::freeaddrinfo);
}

}

std::int64_t mono_ms() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

int poll_until(int fd, short events, std::int64_t deadline) {
  for (;;) {
    pollfd p{fd, events, 0};
    int r = ::poll(&p, 1, remaining(deadline));
    if (r < 0 && errno == EINTR) continue;
    return r;
  }
}

int connect_tcp(const Endpoint& ep, std::int64_t deadline, std::string& err) {
  AddrList guard = resolve(ep, deadline, err);
  if (!guard) return -1;
  addrinfo* res = guard.get();

  for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
    int fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
    if (fd < 0) {
      err = std::string("socket: ") + std::strerror(errno);
      continue;
    }
    if (::connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
      tune_socket(fd);
      return fd;
    }
    if (errno == EINPROGRESS) {
      int pr = poll_until(fd, POLLOUT, deadline);
      if (pr == 1) {
        int so = 0;
        socklen_t sl = sizeof so;
        ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so, &sl);
        if (so == 0) {
          tune_socket(fd);
          return fd;
        }
        err = "connect " + ep.str() + ": " + std::strerror(so);
      } else if (pr == 0) {
        err = "connect " + ep.str() + ": timed out";
      } else {
        err = "connect " + ep.str() + ": " + std::strerror(errno);
      }
    } else {
      err = "connect " + ep.str() + ": " + std::strerror(errno);
    }
    ::close(fd);
  }
  if (err.empty()) err = "no address for " + ep.host;
  return -1;
}

void set_peer_name(X509_VERIFY_PARAM* param, const std::string& host) {
  X509_VERIFY_PARAM_set_purpose(param, X509_PURPOSE_SSL_SERVER);
  if (is_ip_literal(host)) {
    X509_VERIFY_PARAM_set1_ip_asc(param, host.c_str());
  } else {
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    X509_VERIFY_PARAM_set1_host(param, host.c_str(), 0);
  }
}

}
