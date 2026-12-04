/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The disk spool of the outbox (D159).
 */

#include "transport/spool.hpp"

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <optional>
#include <string>

#include "core/fsutil.hpp"
#include "core/log.hpp"

namespace eclipse {

namespace {

bool digits(const std::string& s, std::size_t from, std::size_t n, std::uint64_t& out) {
  if (from + n > s.size() || n == 0 || n > 19) return false;
  out = 0;
  for (std::size_t i = from; i < from + n; ++i) {
    if (s[i] < '0' || s[i] > '9') return false;
    out = out * 10 + static_cast<std::uint64_t>(s[i] - '0');
  }
  return true;
}

/* The item that goes first to keep the cap: lowest top, then oldest. */
bool evict_before(const Spool::Item& a, const Spool::Item& b) {
  if (a.top != b.top) return a.top < b.top;
  return a.seq < b.seq;
}

/* The item that is sent first: highest top, then oldest. */
bool send_before(const Spool::Item& a, const Spool::Item& b) {
  if (a.top != b.top) return a.top > b.top;
  return a.seq < b.seq;
}

}

std::string Spool::file_name(std::uint64_t seq, int top, std::uint64_t count) {
  char buf[64];
  (void)std::snprintf(buf, sizeof buf, "%016llu-%02d-%llu.json", static_cast<unsigned long long>(seq),
                std::clamp(top, 0, 99), static_cast<unsigned long long>(count));
  return buf;
}

bool Spool::parse_name(const std::string& name, Item& out) {
  /* SEQ(16) '-' TOP(2) '-' COUNT ".json" */
  if (name.size() < 16 + 1 + 2 + 1 + 1 + 5 || name.size() > 64) return false;
  if (name.compare(name.size() - 5, 5, ".json") != 0 || name[16] != '-' || name[19] != '-') return false;
  Item it;
  std::uint64_t top = 0;
  if (!digits(name, 0, 16, it.seq) || !digits(name, 17, 2, top) ||
      !digits(name, 20, name.size() - 5 - 20, it.count)) {
    return false;
  }
  it.top = static_cast<int>(top);
  it.name = name;
  out = std::move(it);
  return true;
}

Spool::Spool(std::string dir, std::uint64_t max_bytes) : dir_(std::move(dir)), max_bytes_(max_bytes) {
  if (dir_.empty()) return;
  try {
    fs::ensure_dir(dir_, 0700);
  } catch (const std::exception& e) {
    log::warn("spool: ", e.what());
    dir_.clear();
    return;
  }
  DIR* d = ::opendir(dir_.c_str());
  if (!d) return;
  while (dirent* ent = ::readdir(d)) {
    const std::string name = ent->d_name;
    if (name == "." || name == "..") continue;
    const std::string path = fs::join(dir_, name);
    Item it;
    if (!parse_name(name, it)) {
      /* A half written temp file of write_file_atomic or a stranger. */
      if (name.find(".tmp") != std::string::npos) ::unlink(path.c_str());
      continue;
    }
    struct stat st;
    if (::stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;
    it.bytes = static_cast<std::uint64_t>(st.st_size);
    bytes_ += it.bytes;
    next_seq_ = std::max(next_seq_, it.seq + 1);
    items_.push_back(std::move(it));
  }
  ::closedir(d);
  evict_to_cap();
  if (!items_.empty()) log::info("spool holds ", items_.size(), " batches (", bytes_, " bytes) to send");
}

void Spool::remove_item(std::size_t i) {
  ::unlink(fs::join(dir_, items_[i].name).c_str());
  bytes_ -= std::min(bytes_, items_[i].bytes);
  items_.erase(items_.begin() + static_cast<std::ptrdiff_t>(i));
}

void Spool::evict_to_cap() {
  /* Batches in flight are on their way to the server and are not
     evicted; at most one outbox of them can be, so the cap holds again
     once they are acked. */
  while (bytes_ > max_bytes_) {
    auto it = items_.end();
    for (auto c = items_.begin(); c != items_.end(); ++c) {
      if (!c->in_flight && (it == items_.end() || evict_before(*c, *it))) it = c;
    }
    if (it == items_.end()) break;
    dropped_ += it->count;
    remove_item(static_cast<std::size_t>(it - items_.begin()));
  }
}

std::size_t Spool::waiting() const {
  return static_cast<std::size_t>(
      std::count_if(items_.begin(), items_.end(), [](const Item& x) { return !x.in_flight; }));
}

void Spool::done(const std::string& name) {
  for (std::size_t i = 0; i < items_.size(); ++i) {
    if (items_[i].name == name) {
      remove_item(i);
      return;
    }
  }
}

void Spool::release(const std::string& name) {
  for (auto& x : items_) {
    if (x.name == name) x.in_flight = false;
  }
}

Spool::Put Spool::put(int top, std::uint64_t count, const std::string& events_json) {
  if (dir_.empty()) return Put::Failed;
  Item it;
  it.seq = next_seq_++;
  it.top = std::clamp(top, 0, 99);
  it.count = count;
  it.bytes = events_json.size();
  it.name = file_name(it.seq, it.top, it.count);
  if (it.bytes > max_bytes_) return Put::Failed;
  try {
    fs::write_file_atomic(fs::join(dir_, it.name), events_json, 0600);
  } catch (const std::exception& e) {
    log::warn("spool: ", e.what());
    return Put::Failed;
  }
  const auto seq = it.seq;
  bytes_ += it.bytes;
  items_.push_back(std::move(it));
  evict_to_cap();
  const bool kept = std::any_of(items_.begin(), items_.end(), [&](const Item& x) { return x.seq == seq; });
  return kept ? Put::Stored : Put::Evicted;
}

std::vector<Spool::Item> Spool::take(std::size_t max_items) {
  std::vector<Item> out;
  if (dir_.empty()) return out;
  std::sort(items_.begin(), items_.end(), send_before);
  std::size_t i = 0;
  while (i < items_.size() && out.size() < max_items) {
    if (items_[i].in_flight) {
      ++i;
      continue;
    }
    auto data = fs::read_file(fs::join(dir_, items_[i].name), static_cast<std::size_t>(max_bytes_));
    if (!data) {
      remove_item(i);
      continue;
    }
    items_[i].in_flight = true;
    Item it = items_[i];
    it.data = std::move(*data);
    out.push_back(std::move(it));
    ++i;
  }
  return out;
}

std::uint64_t Spool::take_dropped() {
  const auto n = dropped_;
  dropped_ = 0;
  return n;
}

}
