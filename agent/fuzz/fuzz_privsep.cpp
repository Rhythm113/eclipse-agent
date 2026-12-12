/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * libFuzzer target for what the root broker reads from the net process
 * (PLAN 14.23 D280, D282): frames on the broker channel, their JSON, the
 * command envelope and its base64, and net's batch header. The first byte
 * picks the path so one corpus covers all of them.
 */

#include <cstddef>
#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

#include "privsep/channel.hpp"
#include "privsep/envelope.hpp"
#include "privsep/netproc.hpp"
#include "transport/frame.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse;
  if (size == 0) return 0;
  const std::string in(reinterpret_cast<const char*>(data + 1), size - 1);
  static const std::string key(32, '\x42');
  static const std::string agent = "0123456789abcdef0123456789abcdef";
  switch (data[0] % 4) {
    case 0: {
      proto::FrameReader r;
      r.feed(in.data(), in.size());
      proto::Frame f;
      while (r.next(f) == proto::FrameReader::Status::Ok) {
        if (f.type >= 0x80) {
          const auto j = nlohmann::json::parse(f.payload, nullptr, false);
          if (j.is_object() && j.size() > 1000000) __builtin_trap();
          continue;
        }
        if (!privsep::forward_to_broker_ok(f.channel, f.type)) continue;
        auto j = nlohmann::json::parse(f.payload, nullptr, false);
        if (j.is_object()) (void)privsep::check_command(j, key, agent, 1800000000);
      }
      break;
    }
    case 1: {
      auto e = privsep::parse_envelope(in);
      if (e && !e->args.is_object()) __builtin_trap();
      break;
    }
    case 2: {
      (void)privsep::b64_decode(in);
      nlohmann::json j = {{"id", "x"}, {"name", "edr.set"}, {"env", privsep::b64_encode(in)}, {"sig", in}};
      (void)privsep::check_command(j, key, agent, 1800000000);
      break;
    }
    default: {
      bool ev = false;
      int top = 0;
      std::uint64_t count = 0;
      std::string arr;
      if (privsep::parse_batch(in, ev, top, count, arr) && (top < -1 || top > 15)) __builtin_trap();
      break;
    }
  }
  return 0;
}
