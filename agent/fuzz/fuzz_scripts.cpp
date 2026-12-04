/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the custom script parsers (Phase 11). The first byte
 * picks the mode: 0 a sidecar NAME.json, 1 a script's stdout fed in
 * chunks (the second byte sets the chunk size), 2 a directory entry name.
 * A local script is the input here: whatever it prints must never crash
 * the agent or pass the per run limits.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "collectors/scripts.hpp"
#include "fuzz.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse;
  using namespace eclipse::collectors;
  fuzz::Input in(data, size);
  const auto mode = in.u8() % 3;

  switch (mode) {
    case 0: {
      const std::string text = fuzz::own(in.rest());
      scripts::Spec s;
      std::string err;
      if (scripts::parse_sidecar(text, s, err)) {
        if (s.interval_sec < 10 || s.interval_sec > 86400 || s.timeout_sec < 1 || s.timeout_sec > s.interval_sec ||
            s.args.size() > 16 || s.user.empty() || s.description.size() > 200) {
          __builtin_trap();
        }
      } else if (err.empty()) {
        __builtin_trap();
      }
      break;
    }
    case 1: {
      const std::size_t chunk = 1 + in.u8();
      const std::string text = fuzz::own(in.rest());
      Sink sink;
      scripts::RunOutput out("fuzz", "00");
      for (std::size_t pos = 0; pos < text.size(); pos += chunk) {
        if (!out.feed(std::string_view(text).substr(pos, chunk), sink)) break;
      }
      out.finish(sink);
      if (out.events() > scripts::kMaxEventsPerRun || out.metrics() > scripts::kMaxMetricsPerRun ||
          out.errors() > scripts::kMaxErrorsPerRun || out.bytes() > scripts::kMaxOutputBytes) {
        __builtin_trap();
      }
      std::vector<Sample> samples;
      std::vector<Event> events;
      sink.drain(samples, events);
      for (const auto& e : events) {
        if (e.type.rfind("script.", 0) != 0 || e.type.size() > scripts::kMaxNameTotal) __builtin_trap();
        if (!e.fields.is_object() || e.fields.size() > scripts::kMaxFields + 8) __builtin_trap();
      }
      for (const auto& s : samples) {
        if (s.name.rfind("script.fuzz.", 0) != 0 || s.name.size() > scripts::kMaxNameTotal) __builtin_trap();
      }
      break;
    }
    default: {
      const std::string text = fuzz::own(in.rest());
      std::string name;
      if (scripts::script_file_name(text, name)) {
        if (name.empty() || name.size() > 32 || text.size() > 41) __builtin_trap();
      }
      (void)scripts::skipped_file_name(text);
      (void)scripts::reserved_name(text);
      break;
    }
  }
  return 0;
}
