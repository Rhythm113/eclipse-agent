/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the ELF inspector. Program binaries are attacker
 * supplied (anything a user can run is scanned as root), so the checker
 * must survive any byte string. Seeds: small real binaries, see
 * fuzz/seed.sh.
 */

#include <cstddef>
#include <cstdint>
#include <string>

#include "collectors/elfcheck.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::collectors;
  const std::string image(reinterpret_cast<const char*>(data), size);
  ElfReport r = check_elf_bytes(image);
  if (r.ok) {
    (void)r.weaknesses();
    (void)unsafe_search_path(r.rpath);
    (void)unsafe_search_path(r.runpath);
    if (r.fortified < 0 || r.fortifiable < 0) __builtin_trap();
  }
  return 0;
}
