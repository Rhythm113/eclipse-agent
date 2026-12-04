/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Test runner: runs every registered case, prints failures, and exits
 * non-zero if any check failed. An optional argument filters by substring.
 */

#include <cstring>
#include <exception>

#include "check.hpp"
#include "core/log.hpp"

namespace eclipse::test {

namespace {
int g_failures = 0;
}

std::vector<Case>& registry() {
  static std::vector<Case> cases;
  return cases;
}

void record_failure(const char* file, int line, const std::string& what) {
  ++g_failures;
  std::cerr << "  FAIL " << file << ":" << line << ": " << what << "\n";
}

}

int main(int argc, char** argv) {
  using namespace eclipse::test;
  eclipse::log::set_level(eclipse::log::Level::Error);
  int ran = 0, failed_cases = 0;
  for (const auto& c : registry()) {
    if (argc > 1 && std::strstr(c.name, argv[1]) == nullptr) continue;
    const int before = g_failures;
    try {
      c.fn();
    } catch (const std::exception& e) {
      record_failure(c.name, 0, std::string("uncaught exception: ") + e.what());
    }
    ++ran;
    if (g_failures != before) {
      ++failed_cases;
      std::cerr << "[FAIL] " << c.name << "\n";
    } else {
      std::cout << "[ ok ] " << c.name << "\n";
    }
  }
  std::cout << ran << " cases, " << failed_cases << " failed\n";
  return failed_cases == 0 && ran > 0 ? 0 : 1;
}
