/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The ring buffer reader, see ringbuf.hpp. The positions are read with
 * acquire and the consumer position written with release, as libbpf does,
 * so the kernel may reuse the space only after the records are handled.
 */

#include "privsep/ringbuf.hpp"

#include <sys/mman.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

namespace eclipse::privsep {

bool ring_size_ok(std::uint64_t size, std::uint64_t page) {
  return page > 0 && size >= page && size <= kRingMaxSize && (size & (size - 1)) == 0;
}

WalkResult walk(const std::uint8_t* data, std::uint64_t size, std::uint64_t cons, std::uint64_t prod, int max,
                const std::function<void(const void*, std::size_t)>& fn) {
  WalkResult r;
  r.cons = cons;
  if (data == nullptr || size < std::uint64_t{2} * kRingHeader || (size & (size - 1)) != 0) return r;
  /* The producer never runs more than the data size ahead, never behind,
     and every record starts on 8 bytes. */
  if (prod < cons || prod - cons > size || (cons & 7) != 0) {
    r.bad = cons != prod;
    r.cons = prod;
    return r;
  }
  const std::uint64_t mask = size - 1;
  while (r.cons < prod && r.records < max) {
    const std::uint8_t* hdr = data + (r.cons & mask);
    const std::uint32_t len = __atomic_load_n(reinterpret_cast<const std::uint32_t*>(hdr), __ATOMIC_ACQUIRE);
    if (len & kRingBusyBit) break;
    const std::uint32_t n = len & ~(kRingBusyBit | kRingDiscardBit);
    const std::uint64_t step = (static_cast<std::uint64_t>(n) + kRingHeader + 7) & ~static_cast<std::uint64_t>(7);
    if (n > size - kRingHeader || step > prod - r.cons) {
      r.bad = true;
      r.cons = prod;
      break;
    }
    if ((len & kRingDiscardBit) == 0) {
      fn(hdr + kRingHeader, n);
      ++r.records;
    }
    r.cons += step;
  }
  return r;
}

RingReader::~RingReader() { close(); }

void RingReader::close() {
  if (cons_map_) ::munmap(cons_map_, page_);
  if (prod_map_) ::munmap(prod_map_, page_ + 2 * size_);
  cons_map_ = nullptr;
  prod_map_ = nullptr;
  if (fd_ >= 0) ::close(fd_);
  fd_ = -1;
  size_ = 0;
}

bool RingReader::open(int fd, std::uint32_t size, std::string& err) {
  close();
  const long page = ::sysconf(_SC_PAGESIZE);
  if (fd < 0) {
    err = "no ring buffer fd";
    return false;
  }
  if (!ring_size_ok(size, page > 0 ? static_cast<std::uint64_t>(page) : 0)) {
    err = "ring buffer size " + std::to_string(size) + " is not a power of two between a page and 64 MB";
    ::close(fd);
    return false;
  }
  page_ = static_cast<std::uint64_t>(page);
  size_ = size;
  fd_ = fd;
  cons_map_ = ::mmap(nullptr, page_, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
  if (cons_map_ == MAP_FAILED) {
    cons_map_ = nullptr;
    err = std::string("mmap of the consumer page: ") + std::strerror(errno);
    close();
    return false;
  }
  prod_map_ = ::mmap(nullptr, page_ + 2 * size_, PROT_READ, MAP_SHARED, fd_, static_cast<off_t>(page_));
  if (prod_map_ == MAP_FAILED) {
    prod_map_ = nullptr;
    err = std::string("mmap of the ring buffer data: ") + std::strerror(errno);
    close();
    return false;
  }
  return true;
}

int RingReader::consume(const std::function<void(const void*, std::size_t)>& fn, int max) {
  if (!cons_map_ || !prod_map_) return 0;
  auto* cons_pos = static_cast<std::uint64_t*>(cons_map_);
  const auto* prod_pos = static_cast<const std::uint64_t*>(prod_map_);
  const auto* data = static_cast<const std::uint8_t*>(prod_map_) + page_;
  std::uint64_t cons = __atomic_load_n(cons_pos, __ATOMIC_ACQUIRE);
  int total = 0;
  while (total < max) {
    const std::uint64_t prod = __atomic_load_n(prod_pos, __ATOMIC_ACQUIRE);
    if (prod == cons) break;
    const WalkResult r = walk(data, size_, cons, prod, max - total, fn);
    if (r.bad) ++bad_;
    total += r.records;
    if (r.cons == cons) break; /* the next record is still being written */
    cons = r.cons;
    __atomic_store_n(cons_pos, cons, __ATOMIC_RELEASE);
  }
  return total;
}

}
