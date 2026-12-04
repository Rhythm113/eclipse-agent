/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the SQL text helpers used on statements from database
 * logs: literal and secret masking, statement classification, value
 * display, and the table glob matcher. Masking must never grow past its
 * limit.
 */

#include <cstddef>
#include <cstdint>
#include <string>

#include "collectors/db.hpp"
#include "fuzz.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::collectors;
  eclipse::fuzz::Input in(data, size);
  const std::size_t max = 1 + in.u16() % 2048;
  const std::string pattern = eclipse::fuzz::own(in.part(64));
  const std::string sql = eclipse::fuzz::own(in.rest());

  const std::string a = db::mask_literals(sql, max);
  const std::string b = db::mask_secrets(sql, max);
  /* A cut may append a short marker such as "...". */
  if (a.size() > max + 16 || b.size() > max + 16) __builtin_trap();
  int severity = 0;
  (void)db::classify_statement(sql, severity);
  if (severity < 0 || severity > 10) __builtin_trap();
  (void)db::show_value(sql, max, false);
  (void)db::show_value(sql, max, true);
  (void)db::glob(pattern, sql);
  return 0;
}
