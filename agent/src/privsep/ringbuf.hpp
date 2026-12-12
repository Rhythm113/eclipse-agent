/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * A reader of a BPF ring buffer map (BPF_MAP_TYPE_RINGBUF) that needs no
 * bpf() call (PLAN 14.23.2, D296): the bpf child hands the map fd and its
 * size over SCM_RIGHTS, and the reader maps it itself, the way the kernel
 * lays it out:
 *
 *   offset 0          the consumer position, one page, read-write
 *   offset page       the producer position, one page, read-only
 *   offset 2 pages    the data, size bytes, mapped twice in a row so a
 *                     record that wraps reads as one piece, read-only
 *
 * Each record starts with an 8-byte header: a 32-bit length with the busy
 * (bit 31) and discard (bit 30) flags, and a page offset the reader does
 * not use. Records are 8-byte aligned. The reader trusts nothing it reads:
 * every length is checked against the data size before a record is
 * handed on, and a bad one stops the walk (the rest is skipped up to the
 * producer, and counted).
 *
 * walk() is the pure part, for the unit tests and fuzz_ringbuf.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

namespace eclipse::privsep {

inline constexpr std::uint32_t kRingBusyBit = 1U << 31;
inline constexpr std::uint32_t kRingDiscardBit = 1U << 30;
inline constexpr std::uint32_t kRingHeader = 8;
/* The largest ring buffer the reader maps (the probes use 1 and 4 MB). */
inline constexpr std::uint32_t kRingMaxSize = 64U << 20;

/* A power of two of at least one page and at most kRingMaxSize. */
bool ring_size_ok(std::uint64_t size, std::uint64_t page);

struct WalkResult {
  std::uint64_t cons = 0; /* where the consumer stands afterwards */
  int records = 0;        /* handed to fn */
  bool bad = false;       /* a length did not fit; cons jumped to prod */
};

/*
 * Walks the records between cons and prod. data holds 2 * size bytes (the
 * double mapping, or a copy of it); size is a power of two. Stops at a
 * busy record (the producer is still writing it) and after max records.
 */
WalkResult walk(const std::uint8_t* data, std::uint64_t size, std::uint64_t cons, std::uint64_t prod, int max,
                const std::function<void(const void*, std::size_t)>& fn);

class RingReader {
 public:
  RingReader() = default;
  ~RingReader();
  RingReader(const RingReader&) = delete;
  RingReader& operator=(const RingReader&) = delete;

  /* Takes ownership of fd (closed on failure too). */
  bool open(int fd, std::uint32_t size, std::string& err);
  void close();
  bool is_open() const { return fd_ >= 0; }

  /* The map fd: readable (poll) when records are waiting. */
  int fd() const { return fd_; }

  /* Hands every waiting record to fn (at most max). */
  int consume(const std::function<void(const void*, std::size_t)>& fn, int max = 100000);

  /* Records skipped because a length did not fit, since open. */
  std::uint64_t bad() const { return bad_; }

 private:
  int fd_ = -1;
  std::uint64_t size_ = 0;
  std::uint64_t page_ = 0;
  void* cons_map_ = nullptr;
  void* prod_map_ = nullptr;
  std::uint64_t bad_ = 0;
};

}
