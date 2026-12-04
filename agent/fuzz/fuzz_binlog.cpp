/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the MySQL binlog decoders. Row images hold whatever
 * the application stored, so every column decoder must take any bytes.
 * The first byte picks the mode:
 *   0  TABLE_MAP body, then a rows event decoded against the result
 *   1  a column list built from the input, then a rows event against it
 *      (reaches the value decoders without a valid table map first)
 *   2  binary JSON
 *   3  DECIMAL with fuzzed precision and scale
 */

#include <cstddef>
#include <cstdint>
#include <string>

#include "collectors/mysql.hpp"
#include "fuzz.hpp"

namespace {

using namespace eclipse::collectors;

const std::uint8_t kRowsTypes[] = {23, 24, 25, 30, 31, 32};

void rows(eclipse::fuzz::Input& in, const mysql::TableMap& tm, std::size_t post_len) {
  const auto type = kRowsTypes[in.u8() % 6];
  const std::string body = eclipse::fuzz::own(in.rest());
  mysql::RowsEvent ev;
  std::string err;
  if (mysql::parse_rows(body, type, post_len, tm, 4, ev, err)) {
    if (ev.rows.size() > 4 || ev.rows.size() > ev.row_count) __builtin_trap();
    for (const auto& rc : ev.rows) {
      if (rc.has_before && rc.before.size() != tm.cols.size()) __builtin_trap();
      if (rc.has_after && rc.after.size() != tm.cols.size()) __builtin_trap();
    }
  }
}

}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  eclipse::fuzz::Input in(data, size);
  const auto mode = in.u8() % 4;
  const std::size_t post_len = in.flag() ? 8 : 6;

  switch (mode) {
    case 0: {
      mysql::TableMap tm;
      const std::string body = eclipse::fuzz::own(in.part(8192));
      if (mysql::parse_table_map(body, post_len, tm)) rows(in, tm, post_len);
      break;
    }
    case 1: {
      mysql::TableMap tm;
      tm.id = 1;
      const std::size_t n = 1 + in.u8() % 12;
      for (std::size_t i = 0; i < n; ++i) {
        mysql::Column c;
        c.type = in.u8();
        c.m0 = in.u8();
        c.m1 = in.u8();
        const auto bits = in.u8();
        c.is_unsigned = (bits & 1) != 0;
        c.binary = (bits & 2) != 0;
        c.charset_known = (bits & 4) != 0;
        c.key = (bits & 8) != 0;
        c.name = "c" + std::to_string(i);
        for (int k = 0; k < ((bits >> 4) & 3); ++k) c.enum_values.push_back(eclipse::fuzz::own(in.part(16)));
        std::uint8_t real = 0;
        std::uint32_t len = 0;
        mysql::string_type(c, real, len);
        tm.cols.push_back(std::move(c));
      }
      tm.names_known = true;
      rows(in, tm, post_len);
      break;
    }
    case 2: {
      const std::string doc = eclipse::fuzz::own(in.rest());
      std::string out;
      (void)mysql::decode_json(doc, out);
      break;
    }
    default: {
      const int precision = in.u8() % 70;
      const int scale = in.u8() % 40;
      const std::string raw = eclipse::fuzz::own(in.rest());
      eclipse::collectors::db::Reader r(raw);
      std::string out;
      (void)mysql::decode_decimal(r, precision, scale, out);
      break;
    }
  }
  return 0;
}
