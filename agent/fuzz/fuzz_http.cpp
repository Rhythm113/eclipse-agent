/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the small HTTP and FastCGI client: status pages of a
 * local web server are parsed as root, and that server may be hostile.
 * The first byte picks the parser so each keeps its own coverage.
 */

#include <cstddef>
#include <cstdint>
#include <string>

#include "core/http.hpp"
#include "fuzz.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse;
  fuzz::Input in(data, size);
  const auto which = in.u8() % 4;
  const std::string text = fuzz::own(in.rest());
  switch (which) {
    case 0: {
      http::Response r;
      if (http::parse_response(text, r) && r.body.size() > text.size() * 2 + 64) __builtin_trap();
      break;
    }
    case 1: {
      std::string out;
      if (http::dechunk(text, out) && out.size() > text.size()) __builtin_trap();
      break;
    }
    case 2: {
      http::Response r;
      (void)http::parse_cgi_response(text, r);
      break;
    }
    default: {
      http::Url u;
      if (http::parse_url(text, u)) (void)http::is_loopback(u.host);
      (void)http::base64(text);
      (void)http::fcgi_pair(text.substr(0, text.size() / 2), text.substr(text.size() / 2));
      break;
    }
  }
  return 0;
}
