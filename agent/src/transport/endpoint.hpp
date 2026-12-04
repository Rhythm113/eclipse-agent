/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Server address parsing: host:port, [v6]:port, or a bare host which
 * gets the default agent port 8443.
 */

#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace eclipse {

inline constexpr const char* kDefaultAgentPort = "8443";

struct Endpoint {
  std::string host;
  std::string port;
  std::string str() const;
};

std::optional<Endpoint> parse_endpoint(std::string_view text);

bool is_ip_literal(const std::string& host);

}
