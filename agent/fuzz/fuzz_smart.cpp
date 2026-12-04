/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the smartctl JSON readers. Drive firmware decides much
 * of what smartctl prints, so the readers must accept any JSON shape
 * (wrong types, missing keys, huge numbers) without throwing. The input
 * is "scan JSON" or "device JSON", picked by the first byte; a second
 * document after a NUL byte is used as the previous state for the change
 * events.
 */

#include <cstddef>
#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

#include "collectors/smart.hpp"
#include "fuzz.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::collectors;
  using nlohmann::json;
  eclipse::fuzz::Input in(data, size);
  const bool scan = in.flag();
  const std::string text = eclipse::fuzz::own(in.rest());
  const auto nul = text.find('\0');
  const std::string cur_text = text.substr(0, nul);
  const std::string prev_text = nul == std::string::npos ? std::string{} : text.substr(nul + 1);

  json j = json::parse(cur_text, nullptr, false);
  if (j.is_discarded()) return 0;
  if (scan) {
    (void)parse_smart_scan(j);
    return 0;
  }
  SmartInfo info = parse_smartctl(j);
  json now = smart_to_json(info);
  (void)now.dump(-1, ' ', false, json::error_handler_t::replace);
  json prev = json::parse(prev_text, nullptr, false);
  if (prev.is_discarded()) prev = now;
  (void)smart_events(info, prev, 1700000000000);
  return 0;
}
