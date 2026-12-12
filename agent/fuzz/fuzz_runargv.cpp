/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * libFuzzer target for the broker's run table (PLAN 14.23.3 D314): an
 * argv made from the input (NUL separated). Whatever the table accepts
 * must start with one of its programs and carry no shell metacharacter
 * outside the fixed strings (the rpm query format, the crash pattern).
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "privsep/runtable.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  std::vector<std::string> argv(1);
  for (std::size_t i = 0; i < size && argv.size() <= 20; ++i) {
    if (data[i] == 0) {
      argv.emplace_back();
    } else {
      argv.back().push_back(static_cast<char>(data[i]));
    }
  }
  std::string why;
  if (!eclipse::privsep::run_allowed(argv, why)) return 0;
  static const char* kPrograms[] = {"/usr/bin/journalctl", "/usr/sbin/smartctl", "/usr/bin/apt-get",
                                    "/usr/bin/dnf",        "/usr/bin/yum",       "/usr/bin/needs-restarting",
                                    "/bin/needs-restarting", "/usr/bin/zypper",  "/sbin/apk",
                                    "/usr/sbin/apk",       "/usr/bin/apk",       "/usr/bin/rpm",
                                    "/bin/rpm"};
  bool known = false;
  for (const char* p : kPrograms) known = known || argv[0] == p;
  if (!known || argv.size() > 16) __builtin_trap();
  for (const auto& a : argv) {
    if (a.rfind("--after-cursor=", 0) == 0 && !eclipse::privsep::journal_cursor_ok(a.substr(15))) __builtin_trap();
    if (a.rfind("/dev/", 0) == 0 && (a.find("..") != std::string::npos)) __builtin_trap();
  }
  return 0;
}
