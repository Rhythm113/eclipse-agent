/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * A tiny self-registering test harness, so the agent builds its tests
 * with no dependency beyond the standard library.
 */

#pragma once

#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace eclipse::test {

struct Case {
  const char* name;
  std::function<void()> fn;
};

std::vector<Case>& registry();
void record_failure(const char* file, int line, const std::string& what);

struct Registrar {
  Registrar(const char* name, std::function<void()> fn) { registry().push_back({name, std::move(fn)}); }
};

}

#define ECLIPSE_CAT2(a, b) a##b
#define ECLIPSE_CAT(a, b) ECLIPSE_CAT2(a, b)

#define TEST_CASE(name)                                                                  \
  static void ECLIPSE_CAT(test_fn_, __LINE__)();                                         \
  static ::eclipse::test::Registrar ECLIPSE_CAT(test_reg_, __LINE__)(name, ECLIPSE_CAT(test_fn_, __LINE__)); \
  static void ECLIPSE_CAT(test_fn_, __LINE__)()

#define CHECK(cond)                                                                \
  do {                                                                             \
    if (!(cond)) ::eclipse::test::record_failure(__FILE__, __LINE__, "CHECK(" #cond ")"); \
  } while (0)

#define CHECK_EQ(a, b)                                                                  \
  do {                                                                                  \
    const auto& eclipse_a_ = (a);                                                       \
    const auto& eclipse_b_ = (b);                                                       \
    if (!(eclipse_a_ == eclipse_b_)) {                                                  \
      std::ostringstream eclipse_os_;                                                   \
      eclipse_os_ << "CHECK_EQ(" #a ", " #b "): " << eclipse_a_ << " != " << eclipse_b_; \
      ::eclipse::test::record_failure(__FILE__, __LINE__, eclipse_os_.str());           \
    }                                                                                   \
  } while (0)

#define CHECK_THROWS(expr)                                                                      \
  do {                                                                                          \
    bool eclipse_threw_ = false;                                                                \
    try {                                                                                       \
      (void)(expr);                                                                             \
    } catch (...) {                                                                             \
      eclipse_threw_ = true;                                                                    \
    }                                                                                           \
    if (!eclipse_threw_) ::eclipse::test::record_failure(__FILE__, __LINE__, "CHECK_THROWS(" #expr ")"); \
  } while (0)
