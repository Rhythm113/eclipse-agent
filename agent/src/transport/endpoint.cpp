/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Endpoint parsing.
 */

#include "transport/endpoint.hpp"

#include <arpa/inet.h>

namespace eclipse {

namespace {

bool valid_port(std::string_view p) {
  if (p.empty() || p.size() > 5) return false;
  unsigned v = 0;
  for (char c : p) {
    if (c < '0' || c > '9') return false;
    v = v * 10 + static_cast<unsigned>(c - '0');
  }
  return v >= 1 && v <= 65535;
}

bool valid_host(std::string_view h) {
  if (h.empty() || h.size() > 253) return false;
  for (char c : h) {
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' ||
              c == ':' || c == '_';
    if (!ok) return false;
  }
  return true;
}

}

std::string Endpoint::str() const {
  if (host.find(':') != std::string::npos) return "[" + host + "]:" + port;
  return host + ":" + port;
}

bool is_ip_literal(const std::string& host) {
  unsigned char buf[16];
  return inet_pton(AF_INET, host.c_str(), buf) == 1 || inet_pton(AF_INET6, host.c_str(), buf) == 1;
}

std::optional<Endpoint> parse_endpoint(std::string_view text) {
  Endpoint ep;
  if (!text.empty() && text.front() == '[') {
    auto close = text.find(']');
    if (close == std::string_view::npos) return std::nullopt;
    ep.host = std::string(text.substr(1, close - 1));
    auto rest = text.substr(close + 1);
    if (rest.empty()) ep.port = kDefaultAgentPort;
    else if (rest.front() == ':') ep.port = std::string(rest.substr(1));
    else return std::nullopt;
    if (!is_ip_literal(ep.host)) return std::nullopt;
  } else {
    auto colon = text.rfind(':');
    if (colon == std::string_view::npos) {
      ep.host = std::string(text);
      ep.port = kDefaultAgentPort;
    } else {
      if (text.find(':') != colon) return std::nullopt;
      ep.host = std::string(text.substr(0, colon));
      ep.port = std::string(text.substr(colon + 1));
    }
    if (ep.host.find(':') != std::string::npos) return std::nullopt;
  }
  if (!valid_host(ep.host) || !valid_port(ep.port)) return std::nullopt;
  return ep;
}

}
