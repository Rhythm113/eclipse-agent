/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Loopback HTTP and FastCGI clients. Every socket is non-blocking and
 * every wait is bounded by one deadline for the whole request.
 */

#include "core/http.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>

#include "core/privops.hpp"

namespace eclipse::http {

namespace {

std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

class Fd {
 public:
  explicit Fd(int fd = -1) : fd_(fd) {}
  ~Fd() {
    if (fd_ >= 0) ::close(fd_);
  }
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
  int get() const { return fd_; }

 private:
  int fd_;
};

std::string lower(std::string_view s) {
  std::string out(s);
  for (auto& c : out) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

bool wait_fd(int fd, short events, std::int64_t deadline) {
  while (true) {
    const auto left = deadline - now_ms();
    if (left <= 0) return false;
    pollfd p{fd, events, 0};
    int r = ::poll(&p, 1, static_cast<int>(left));
    if (r > 0) return true;
    if (r < 0 && errno != EINTR) return false;
    if (r == 0) return false;
  }
}

/* Connects a non-blocking socket. Returns -1 and sets err on failure. */
int dial(const sockaddr* sa, socklen_t len, int family, std::int64_t deadline, std::string& err) {
  int fd = ::socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    err = std::string("socket: ") + std::strerror(errno);
    return -1;
  }
  if (::connect(fd, sa, len) != 0) {
    if (errno != EINPROGRESS && errno != EAGAIN) {
      err = std::string("connect: ") + std::strerror(errno);
      ::close(fd);
      return -1;
    }
    if (!wait_fd(fd, POLLOUT, deadline)) {
      err = "connect: timed out";
      ::close(fd);
      return -1;
    }
    int soerr = 0;
    socklen_t sl = sizeof soerr;
    ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl);
    if (soerr != 0) {
      err = std::string("connect: ") + std::strerror(soerr);
      ::close(fd);
      return -1;
    }
  }
  return fd;
}

int dial_tcp(const std::string& host, int port, std::int64_t deadline, std::string& err) {
  std::string h = host == "localhost" ? "127.0.0.1" : host;
  sockaddr_in v4{};
  sockaddr_in6 v6{};
  if (::inet_pton(AF_INET, h.c_str(), &v4.sin_addr) == 1) {
    v4.sin_family = AF_INET;
    v4.sin_port = htons(static_cast<std::uint16_t>(port));
    return dial(reinterpret_cast<sockaddr*>(&v4), sizeof v4, AF_INET, deadline, err);
  }
  if (::inet_pton(AF_INET6, h.c_str(), &v6.sin6_addr) == 1) {
    v6.sin6_family = AF_INET6;
    v6.sin6_port = htons(static_cast<std::uint16_t>(port));
    return dial(reinterpret_cast<sockaddr*>(&v6), sizeof v6, AF_INET6, deadline, err);
  }
  err = "not an address: " + host;
  return -1;
}

int dial_unix(const std::string& path, std::int64_t deadline, std::string& err) {
  sockaddr_un un{};
  if (path.size() >= sizeof un.sun_path) {
    err = "socket path too long";
    return -1;
  }
  un.sun_family = AF_UNIX;
  std::memcpy(un.sun_path, path.data(), path.size());
  return dial(reinterpret_cast<sockaddr*>(&un), sizeof un, AF_UNIX, deadline, err);
}

bool send_all(int fd, std::string_view data, std::int64_t deadline, std::string& err) {
  while (!data.empty()) {
    ssize_t n = ::send(fd, data.data(), data.size(), MSG_NOSIGNAL);
    if (n > 0) {
      data.remove_prefix(static_cast<std::size_t>(n));
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (!wait_fd(fd, POLLOUT, deadline)) {
        err = "send: timed out";
        return false;
      }
      continue;
    }
    err = std::string("send: ") + std::strerror(errno);
    return false;
  }
  return true;
}

/* Reads until EOF (or until done(buffer) says the reply is complete). */
template <typename Done>
bool recv_all(int fd, std::string& out, std::size_t max, std::int64_t deadline, std::string& err, Done done) {
  char buf[16384];
  while (true) {
    if (done(out)) return true;
    ssize_t n = ::recv(fd, buf, sizeof buf, 0);
    if (n > 0) {
      if (out.size() + static_cast<std::size_t>(n) > max) {
        err = "reply too large";
        return false;
      }
      out.append(buf, static_cast<std::size_t>(n));
      continue;
    }
    if (n == 0) return true;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      if (!wait_fd(fd, POLLIN, deadline)) {
        err = "read: timed out";
        return false;
      }
      continue;
    }
    err = std::string("read: ") + std::strerror(errno);
    return false;
  }
}

bool parse_status_digits(std::string_view s, int& code) {
  if (s.size() < 3) return false;
  code = 0;
  for (int i = 0; i < 3; ++i) {
    if (s[i] < '0' || s[i] > '9') return false;
    code = code * 10 + (s[i] - '0');
  }
  return code >= 100 && code <= 599;
}

/* Splits header block lines; calls fn(name_lower, value). */
template <typename Fn>
void each_header(std::string_view block, Fn fn) {
  while (!block.empty()) {
    auto nl = block.find('\n');
    auto line = block.substr(0, nl);
    block = nl == std::string_view::npos ? std::string_view() : block.substr(nl + 1);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    auto colon = line.find(':');
    if (colon == std::string_view::npos) continue;
    auto value = line.substr(colon + 1);
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
    fn(lower(line.substr(0, colon)), value);
  }
}

/* Finds the blank line after headers; returns header block and body. */
bool split_head(std::string_view raw, std::string_view& head, std::string_view& body) {
  auto p = raw.find("\r\n\r\n");
  std::size_t skip = 4;
  auto q = raw.find("\n\n");
  if (p == std::string_view::npos || (q != std::string_view::npos && q < p)) {
    p = q;
    skip = 2;
  }
  if (p == std::string_view::npos) return false;
  head = raw.substr(0, p);
  body = raw.substr(p + skip);
  return true;
}

void put16(std::string& s, unsigned v) {
  s.push_back(static_cast<char>((v >> 8) & 0xff));
  s.push_back(static_cast<char>(v & 0xff));
}

void fcgi_record(std::string& out, unsigned char type, std::string_view content) {
  /* Splits content into records of at most 65535 bytes. */
  do {
    const auto n = std::min<std::size_t>(content.size(), 65535);
    out.push_back(1);
    out.push_back(static_cast<char>(type));
    put16(out, 1);
    put16(out, static_cast<unsigned>(n));
    out.push_back(0);
    out.push_back(0);
    out.append(content.substr(0, n));
    content.remove_prefix(n);
  } while (!content.empty());
}

}

int open_stream(const std::string& socket_path, const std::string& host, int port, std::int64_t deadline,
                std::string& err) {
  return socket_path.empty() ? dial_tcp(host, port, deadline, err) : dial_unix(socket_path, deadline, err);
}

bool wait_ready(int fd, short events, std::int64_t deadline) { return wait_fd(fd, events, deadline); }

bool is_loopback(std::string_view host) {
  if (host == "localhost" || host == "::1") return true;
  in_addr a{};
  std::string h(host);
  if (::inet_pton(AF_INET, h.c_str(), &a) == 1) return (ntohl(a.s_addr) >> 24) == 127;
  return false;
}

bool parse_url(std::string_view url, Url& out) {
  if (url.substr(0, 7) != "http://") return false;
  url.remove_prefix(7);
  auto slash = url.find('/');
  auto authority = url.substr(0, slash);
  out.target = slash == std::string_view::npos ? std::string("/") : std::string(url.substr(slash));
  if (authority.empty() || authority.find('@') != std::string_view::npos) return false;
  out.port = 80;
  std::string_view port;
  if (authority.front() == '[') {
    auto close = authority.find(']');
    if (close == std::string_view::npos) return false;
    out.host = std::string(authority.substr(1, close - 1));
    auto rest = authority.substr(close + 1);
    if (!rest.empty()) {
      if (rest.front() != ':') return false;
      port = rest.substr(1);
    }
  } else {
    auto colon = authority.rfind(':');
    out.host = std::string(authority.substr(0, colon));
    if (colon != std::string_view::npos) port = authority.substr(colon + 1);
  }
  if (out.host.empty()) return false;
  if (!port.empty() || authority.back() == ':') {
    if (port.empty() || port.size() > 5) return false;
    int p = 0;
    for (char c : port) {
      if (c < '0' || c > '9') return false;
      p = p * 10 + (c - '0');
    }
    if (p < 1 || p > 65535) return false;
    out.port = p;
  }
  for (char c : out.target) {
    if (static_cast<unsigned char>(c) <= 0x20 || c == 0x7f) return false;
  }
  return true;
}

std::string base64(std::string_view in) {
  static const char* k = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  std::size_t i = 0;
  for (; i + 2 < in.size(); i += 3) {
    const unsigned v = (static_cast<unsigned char>(in[i]) << 16) | (static_cast<unsigned char>(in[i + 1]) << 8) |
                       static_cast<unsigned char>(in[i + 2]);
    out += k[(v >> 18) & 63];
    out += k[(v >> 12) & 63];
    out += k[(v >> 6) & 63];
    out += k[v & 63];
  }
  if (i + 1 == in.size()) {
    const unsigned v = static_cast<unsigned char>(in[i]) << 16;
    out += k[(v >> 18) & 63];
    out += k[(v >> 12) & 63];
    out += "==";
  } else if (i + 2 == in.size()) {
    const unsigned v = (static_cast<unsigned char>(in[i]) << 16) | (static_cast<unsigned char>(in[i + 1]) << 8);
    out += k[(v >> 18) & 63];
    out += k[(v >> 12) & 63];
    out += k[(v >> 6) & 63];
    out += '=';
  }
  return out;
}

bool dechunk(std::string_view in, std::string& out) {
  out.clear();
  while (true) {
    auto nl = in.find("\r\n");
    if (nl == std::string_view::npos) return false;
    auto size_text = in.substr(0, nl);
    auto semi = size_text.find(';');
    if (semi != std::string_view::npos) size_text = size_text.substr(0, semi);
    if (size_text.empty() || size_text.size() > 8) return false;
    std::size_t n = 0;
    for (char c : size_text) {
      int d = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
      if (d < 0) return false;
      n = n * 16 + static_cast<std::size_t>(d);
    }
    in.remove_prefix(nl + 2);
    if (n == 0) return true;
    if (in.size() < n + 2) return false;
    out.append(in.substr(0, n));
    in.remove_prefix(n + 2);
  }
}

bool parse_response(std::string_view raw, Response& out) {
  std::string_view head, body;
  if (!split_head(raw, head, body)) {
    out.error = "no header end";
    return false;
  }
  if (head.substr(0, 5) != "HTTP/") {
    out.error = "not an HTTP reply";
    return false;
  }
  auto sp = head.find(' ');
  if (sp == std::string_view::npos || !parse_status_digits(head.substr(sp + 1), out.status)) {
    out.error = "bad status line";
    return false;
  }
  bool chunked = false;
  auto nl = head.find('\n');
  each_header(nl == std::string_view::npos ? std::string_view() : head.substr(nl + 1),
              [&](const std::string& name, std::string_view value) {
                if (name == "transfer-encoding" && lower(value).find("chunked") != std::string::npos) chunked = true;
              });
  if (chunked) {
    if (!dechunk(body, out.body)) {
      out.error = "bad chunked body";
      return false;
    }
  } else {
    out.body = std::string(body);
  }
  out.ok = true;
  return true;
}

std::string request_text(const Url& u, const std::string& user, const std::string& password) {
  std::string host_header = u.host.find(':') != std::string::npos ? "[" + u.host + "]" : u.host;
  if (u.port != 80) host_header += ":" + std::to_string(u.port);
  std::string req = "GET " + u.target + " HTTP/1.0\r\nHost: " + host_header +
                    "\r\nUser-Agent: eclipse-agent\r\nAccept: */*\r\nConnection: close\r\n";
  if (!user.empty()) req += "Authorization: Basic " + base64(user + ":" + password) + "\r\n";
  req += "\r\n";
  return req;
}

Response get(const std::string& url, const std::string& user, const std::string& password, int timeout_ms,
             std::size_t max_bytes) {
  Response r;
  Url u;
  if (!parse_url(url, u)) {
    r.error = "invalid URL";
    return r;
  }
  if (!is_loopback(u.host)) {
    r.error = "only loopback addresses are allowed";
    return r;
  }
  const auto deadline = now_ms() + timeout_ms;
  std::string req = request_text(u, user, password);
  privops::Broker* broker = privops::broker();
  /* The collect process has no network: the broker connects to the
     configured status page, and with a user it also sends the request
     with the password only it holds (D314). */
  Fd fd(broker ? broker->status_connect(nlohmann::json{{"kind", "http"},
                                                       {"host", u.host},
                                                       {"port", u.port},
                                                       {"target", u.target},
                                                       {"auth", !user.empty()}},
                                        r.error)
               : dial_tcp(u.host, u.port, deadline, r.error));
  if (fd.get() < 0) return r;
  if (broker && !user.empty()) req.clear();
  if (!req.empty() && !send_all(fd.get(), req, deadline, r.error)) return r;
  std::string raw;
  if (!recv_all(fd.get(), raw, max_bytes + 16384, deadline, r.error, [](const std::string&) { return false; })) {
    return r;
  }
  parse_response(raw, r);
  return r;
}

std::string fcgi_pair(std::string_view name, std::string_view value) {
  std::string out;
  auto len = [&](std::size_t n) {
    if (n < 128) {
      out.push_back(static_cast<char>(n));
    } else {
      out.push_back(static_cast<char>(((n >> 24) & 0x7f) | 0x80));
      out.push_back(static_cast<char>((n >> 16) & 0xff));
      out.push_back(static_cast<char>((n >> 8) & 0xff));
      out.push_back(static_cast<char>(n & 0xff));
    }
  };
  len(name.size());
  len(value.size());
  out.append(name);
  out.append(value);
  return out;
}

bool parse_cgi_response(std::string_view raw, Response& out) {
  std::string_view head, body;
  if (!split_head(raw, head, body)) {
    /* A reply with no headers at all is all body. */
    head = {};
    body = raw;
  }
  out.status = 200;
  bool bad = false;
  each_header(head, [&](const std::string& name, std::string_view value) {
    if (name == "status" && !parse_status_digits(value, out.status)) bad = true;
  });
  if (bad) {
    out.error = "bad Status header";
    return false;
  }
  out.body = std::string(body);
  out.ok = true;
  return true;
}

Response fcgi_get(const std::string& target, const std::string& script, const std::string& query, int timeout_ms,
                  std::size_t max_bytes) {
  Response r;
  if (target.rfind("fcgi:", 0) != 0) {
    r.error = "target must start with fcgi:";
    return r;
  }
  const std::string where = target.substr(5);
  const auto deadline = now_ms() + timeout_ms;
  int raw_fd = -1;
  privops::Broker* broker = privops::broker();
  if (!where.empty() && where.front() == '/') {
    raw_fd = broker ? broker->status_connect(nlohmann::json{{"kind", "unix"}, {"path", where}}, r.error)
                    : dial_unix(where, deadline, r.error);
  } else {
    auto colon = where.rfind(':');
    if (colon == std::string::npos) {
      r.error = "fcgi target needs host:port";
      return r;
    }
    std::string host = where.substr(0, colon);
    if (!host.empty() && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
    if (!is_loopback(host)) {
      r.error = "only loopback addresses are allowed";
      return r;
    }
    int port = 0;
    for (char c : where.substr(colon + 1)) {
      if (c < '0' || c > '9' || port > 65535) {
        r.error = "bad port";
        return r;
      }
      port = port * 10 + (c - '0');
    }
    if (port < 1 || port > 65535) {
      r.error = "bad port";
      return r;
    }
    raw_fd = broker ? broker->status_connect(nlohmann::json{{"kind", "http"}, {"host", host}, {"port", port}, {"auth", false}},
                                             r.error)
                    : dial_tcp(host, port, deadline, r.error);
  }
  Fd fd(raw_fd);
  if (fd.get() < 0) return r;

  std::string req;
  std::string begin;
  put16(begin, 1); /* FCGI_RESPONDER */
  begin.append(6, '\0');
  fcgi_record(req, 1, begin);
  std::string params;
  params += fcgi_pair("GATEWAY_INTERFACE", "CGI/1.1");
  params += fcgi_pair("SERVER_SOFTWARE", "eclipse-agent");
  params += fcgi_pair("SERVER_PROTOCOL", "HTTP/1.1");
  params += fcgi_pair("SERVER_NAME", "localhost");
  params += fcgi_pair("SERVER_ADDR", "127.0.0.1");
  params += fcgi_pair("SERVER_PORT", "80");
  params += fcgi_pair("REMOTE_ADDR", "127.0.0.1");
  params += fcgi_pair("REQUEST_METHOD", "GET");
  params += fcgi_pair("SCRIPT_NAME", script);
  params += fcgi_pair("SCRIPT_FILENAME", script);
  params += fcgi_pair("DOCUMENT_ROOT", "/");
  params += fcgi_pair("QUERY_STRING", query);
  params += fcgi_pair("REQUEST_URI", query.empty() ? script : script + "?" + query);
  fcgi_record(req, 4, params);
  fcgi_record(req, 4, {});
  fcgi_record(req, 5, {});
  if (!send_all(fd.get(), req, deadline, r.error)) return r;

  /* Reads records until FCGI_END_REQUEST. */
  std::string buf, stdout_data;
  bool ended = false;
  std::size_t pos = 0;
  auto parse_records = [&](const std::string& b) {
    while (b.size() - pos >= 8) {
      const auto* p = reinterpret_cast<const unsigned char*>(b.data() + pos);
      const std::size_t len = (static_cast<std::size_t>(p[4]) << 8) | p[5];
      const std::size_t pad = p[6];
      if (b.size() - pos < 8 + len + pad) break;
      if (p[1] == 6) stdout_data.append(b, pos + 8, len);
      if (p[1] == 3) ended = true;
      pos += 8 + len + pad;
    }
    return ended;
  };
  if (!recv_all(fd.get(), buf, max_bytes + 65536, deadline, r.error, parse_records)) return r;
  parse_records(buf);
  if (!ended) {
    r.error = "connection closed before the end of the reply";
    return r;
  }
  parse_cgi_response(stdout_data, r);
  return r;
}

}
