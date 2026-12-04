/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the web server status pages: Apache mod_status
 * ?auto text, PHP-FPM JSON, and the Tomcat manager list and XML status.
 * The first byte picks the format.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "collectors/web.hpp"
#include "fuzz.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::collectors;
  eclipse::fuzz::Input in(data, size);
  const auto which = in.u8() % 4;
  const std::string text = eclipse::fuzz::own(in.rest());
  switch (which) {
    case 0: {
      ApacheStatus s;
      (void)parse_apache_status(text, s);
      break;
    }
    case 1: {
      FpmStatus s;
      (void)parse_fpm_status(text, s);
      break;
    }
    case 2: {
      std::vector<TomcatApp> apps;
      (void)parse_tomcat_list(text, apps);
      break;
    }
    default: {
      TomcatStatus s;
      (void)parse_tomcat_status(text, s);
      break;
    }
  }
  return 0;
}
