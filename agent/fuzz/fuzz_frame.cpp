/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * libFuzzer target for the frame reader. Build with clang and
 * -DECLIPSE_BUILD_FUZZ=ON, then run ./fuzz_frame corpus/.
 * The input is fed in variable sized chunks to exercise buffering.
 */

#include <cstddef>
#include <cstdint>

#include "transport/frame.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::proto;
  FrameReader r;
  Frame f;
  std::size_t i = 0;
  while (i < size) {
    std::size_t chunk = 1 + (data[i] % 64);
    if (chunk > size - i) chunk = size - i;
    r.feed(reinterpret_cast<const char*>(data + i), chunk);
    i += chunk;
    for (;;) {
      auto st = r.next(f);
      if (st != FrameReader::Status::Ok) break;
      if (f.payload.size() > kMaxPayload) __builtin_trap();
    }
  }
  return 0;
}
