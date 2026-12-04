/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The disk spool of the outbox (PLAN 14.13, D159): batches of events of
 * severity 6 and above that do not fit in the outbox, or that were made
 * while the link was down, wait in state_dir/spool as one file each and go
 * first after the next reconnect. At most 64 MiB; over the cap the batch
 * with the lowest top severity goes first, oldest first.
 *
 * File names are SEQ-TOP-COUNT.json (SEQ 16 digits, TOP 2 digits), so the
 * order and the cap are known without reading the files. A file holds
 * one JSON array of events; the session gives it a fresh batch seq when
 * it loads it.
 */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace eclipse {

class Spool {
 public:
  static constexpr std::uint64_t kMaxBytes = std::uint64_t{64} << 20;

  struct Item {
    std::uint64_t seq = 0;
    int top = 0;
    std::uint64_t count = 0; /* events */
    std::uint64_t bytes = 0;
    std::string name;
    std::string data; /* filled by take() */
    bool in_flight = false; /* taken, file kept until done() */
  };

  /* Scans dir (made 0700 when missing). An empty dir turns the spool off. */
  explicit Spool(std::string dir, std::uint64_t max_bytes = kMaxBytes);

  enum class Put { Stored, Evicted, Failed };
  /* Writes one batch. Evicted: written, but it was itself the lowest and
     went to keep the cap. Failed: not written (no spool, disk error, too
     big). Events dropped to keep the cap are counted in take_dropped();
     a Failed batch is not, the caller still holds it. */
  Put put(int top, std::uint64_t count, const std::string& events_json);

  /* Returns up to max_items batches not yet taken, highest top severity
     first, then oldest first. Their files stay on disk until done(): a
     crash between take() and the server's ack sends them again after the
     restart (at least once). A file that cannot be read is removed. */
  std::vector<Item> take(std::size_t max_items);
  /* The server acked a taken batch: its file goes. */
  void done(const std::string& name);
  /* A taken batch was not sent after all: take() may return it again. */
  void release(const std::string& name);

  /* No batch waiting to be taken. */
  bool empty() const { return waiting() == 0; }
  std::size_t waiting() const;
  std::size_t size() const { return items_.size(); }
  std::uint64_t bytes() const { return bytes_; }
  /* Events dropped to keep the cap since the last call, cleared. */
  std::uint64_t take_dropped();

  static std::string file_name(std::uint64_t seq, int top, std::uint64_t count);
  static bool parse_name(const std::string& name, Item& out);

 private:
  void evict_to_cap();
  void remove_item(std::size_t i);

  std::string dir_;
  std::uint64_t max_bytes_;
  std::vector<Item> items_; /* no order */
  std::uint64_t bytes_ = 0;
  std::uint64_t next_seq_ = 1;
  std::uint64_t dropped_ = 0;
};

}
