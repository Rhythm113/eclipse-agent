/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Helpers shared by the fuzz targets. Input splits one fuzz input into
 * the pieces a target needs (selector bytes, small integers, length
 * prefixed parts) without ever reading past the end; once the input is
 * used up every getter returns zero or an empty view.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace eclipse::fuzz {

class Input {
 public:
  Input(const std::uint8_t* data, std::size_t size) : s_(reinterpret_cast<const char*>(data), size) {}

  bool empty() const { return s_.empty(); }
  std::size_t size() const { return s_.size(); }

  std::uint8_t u8() {
    if (s_.empty()) return 0;
    auto v = static_cast<std::uint8_t>(s_.front());
    s_.remove_prefix(1);
    return v;
  }

  std::uint16_t u16() { return static_cast<std::uint16_t>(u8() | (u8() << 8)); }

  bool flag() { return (u8() & 1) != 0; }

  /* A part of at most max bytes whose length comes from the next two bytes. */
  std::string_view part(std::size_t max = 4096) {
    std::size_t n = u16();
    if (n > max) n = max;
    return take(n);
  }

  std::string_view take(std::size_t n) {
    if (n > s_.size()) n = s_.size();
    auto r = s_.substr(0, n);
    s_.remove_prefix(n);
    return r;
  }

  /* Everything that is left. */
  std::string_view rest() {
    auto r = s_;
    s_ = {};
    return r;
  }

 private:
  std::string_view s_;
};

/* Copies a view into its own heap buffer so ASan sees reads past its end. */
inline std::string own(std::string_view v) { return std::string(v); }

}
