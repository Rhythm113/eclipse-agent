/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * libFuzzer target for the ring buffer walk (PLAN 14.23.2 D296): the
 * broker, and in stage 3 collect, read ring buffer memory the kernel and,
 * if it were taken over, the bpf process write. The input picks the size
 * (4 to 64 KB), the consumer and producer positions, and fills the data,
 * which is laid out twice in a row as the kernel maps it. Every record
 * handed on must lie inside that memory, and the consumer must never pass
 * the producer.
 */

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "privsep/ringbuf.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::privsep;
  if (size < 17) return 0;
  const std::uint64_t ring = 4096ULL << (data[0] % 5);
  std::uint64_t cons = 0, prod = 0;
  std::memcpy(&cons, data + 1, 8);
  std::memcpy(&prod, data + 9, 8);
  /* Mostly nearby positions, so the walk gets past the first checks. */
  if (data[0] & 0x80) {
    cons = (cons % (1ULL << 40)) & ~7ULL;
    prod = cons + (prod % (ring + 16));
  }
  std::vector<std::uint64_t> words(static_cast<std::size_t>(2 * ring / 8), 0);
  auto* mem = reinterpret_cast<std::uint8_t*>(words.data());
  const std::size_t body = size - 17;
  for (std::uint64_t i = 0; i < ring && body > 0; ++i) mem[i] = data[17 + (i % body)];
  std::memcpy(mem + ring, mem, static_cast<std::size_t>(ring));
  const std::uint8_t* lo = mem;
  const std::uint8_t* hi = mem + 2 * ring;
  const WalkResult r = walk(mem, ring, cons, prod, 4096, [&](const void* p, std::size_t n) {
    const auto* b = static_cast<const std::uint8_t*>(p);
    if (b < lo || n > static_cast<std::size_t>(hi - b)) __builtin_trap();
    volatile std::uint8_t sink = 0;
    for (std::size_t i = 0; i < n; i += 64) sink = sink ^ b[i];
    (void)sink;
  });
  if (prod >= cons && prod - cons <= ring && (cons & 7) == 0) {
    if (r.cons < cons || r.cons > prod) __builtin_trap();
  }
  return 0;
}
