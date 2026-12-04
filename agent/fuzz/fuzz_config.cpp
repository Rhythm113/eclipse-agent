/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the agent configuration parser. A bad file must end in
 * ConfigError, which main() reports; any other exception escaping
 * parse_config is a bug and aborts the run.
 */

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "core/config.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  try {
    (void)eclipse::parse_config(std::string_view(reinterpret_cast<const char*>(data), size));
  } catch (const eclipse::ConfigError&) {
  }
  return 0;
}
