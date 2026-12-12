/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Minimal clients for local status pages: plain HTTP GET (Apache
 * mod_status, the Tomcat manager) and a FastCGI GET straight to a php-fpm
 * socket. Both talk to loopback addresses only, so credentials for the
 * Tomcat manager can never leave the host, and both are bounded in time
 * and size. No TLS, no redirects, no keep-alive.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace eclipse::http {

struct Response {
  bool ok = false;     /* a response was received and parsed */
  int status = 0;
  std::string body;
  std::string error;   /* why ok is false */
};

struct Url {
  std::string host;    /* as written, without brackets */
  int port = 80;
  std::string target;  /* path and query, starts with '/' */
};

/* http://host[:port][/path[?query]] only. */
bool parse_url(std::string_view url, Url& out);

/* 127.0.0.0/8, ::1 and "localhost". */
bool is_loopback(std::string_view host);

/* A non-blocking stream socket to a unix socket path, or when the path is
   empty to host:port (a numeric address or "localhost"). The deadline is
   a steady clock value in ms. Returns -1 and sets err on failure. */
int open_stream(const std::string& socket_path, const std::string& host, int port, std::int64_t deadline,
                std::string& err);

/* poll() for events until the deadline. */
bool wait_ready(int fd, short events, std::int64_t deadline);

std::string base64(std::string_view in);

/* Decodes a "Transfer-Encoding: chunked" body. False when malformed. */
bool dechunk(std::string_view in, std::string& out);

/* Splits a raw HTTP response. */
bool parse_response(std::string_view raw, Response& out);

/* The HTTP/1.0 GET request get() sends (the broker builds the Tomcat
   one with the same text, D314). */
std::string request_text(const Url& u, const std::string& user, const std::string& password);
/* GET url with optional basic authentication (empty user: none). */
Response get(const std::string& url, const std::string& user, const std::string& password, int timeout_ms,
             std::size_t max_bytes = 1u << 20);

/* FastCGI responder request. target is "fcgi:/path/to.sock" or
   "fcgi:127.0.0.1:9000"; script is the path php-fpm sees, for example
   "/status". */
Response fcgi_get(const std::string& target, const std::string& script, const std::string& query, int timeout_ms,
                  std::size_t max_bytes = 1u << 20);

/* Encodes one FastCGI name-value pair (public for tests). */
std::string fcgi_pair(std::string_view name, std::string_view value);

/* Parses a CGI style response ("Status: 404 ...", headers, blank line,
   body) as php-fpm sends it on stdout. */
bool parse_cgi_response(std::string_view raw, Response& out);

}
