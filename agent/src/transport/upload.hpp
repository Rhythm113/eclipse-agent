/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Forensic bundle upload (PLAN 14.7, D213), see docs/PROTOCOL.md section
 * 4.6. Memory forensics keeps bundles (ID.emfb) and executable copies
 * (ID.exe) under state_dir/memforensics/bundles; this sends them to the
 * server over the telemetry channel, one file at a time, stop and wait:
 * an offer (no bytes), then chunks of up to 256 KiB, each answered by a
 * BUNDLE_ACK. A file the server stored, or already has, is renamed to
 * ID.up.EXT so the bundle store still counts and prunes it. A file the
 * server does not expect (its event has not arrived) is offered again
 * later and given up after 30 minutes. The uploader pauses at load level
 * 2 and above and starts the current file over after a reconnect.
 */

#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace eclipse::transport {

namespace upload_limits {
constexpr std::size_t kChunk = 256u << 10;
constexpr std::int64_t kAckTimeoutMs = 60000;
constexpr std::int64_t kScanMs = 10000;
constexpr std::int64_t kRetryMs = std::int64_t{5} * 60000;
constexpr std::int64_t kGiveUpMs = std::int64_t{30} * 60000;
constexpr std::uint64_t kMaxEmfb = 4ull << 20;
constexpr std::uint64_t kMaxExe = 32ull << 20;
}

/* BUNDLE payload: u16 BE header length, the JSON header, then the bytes. */
std::string encode_bundle(const nlohmann::json& header, std::string_view data);
/* Splits a BUNDLE payload; false when malformed. */
bool decode_bundle(std::string_view payload, nlohmann::json& header, std::string_view& data);

/* True for NAME = 13 digits '-' digits '-' digits '.' (emfb|exe): a file
   not yet uploaded. Sets id and ext. */
bool upload_name(const std::string& name, std::string& id, std::string& ext);

class BundleUploader {
 public:
  explicit BundleUploader(std::string dir) : dir_(std::move(dir)) {}

  /* The next BUNDLE payload to send, if any. now is monotonic ms. */
  std::optional<std::string> next(std::int64_t now, int load_level);
  /* A BUNDLE_ACK from the server. */
  void on_ack(const nlohmann::json& ack, std::int64_t now);
  /* The link went down: the current file starts over. */
  void reset();

  struct Stats {
    std::uint64_t uploaded = 0; /* stored by the server */
    std::uint64_t had = 0;      /* the server already had it */
    std::uint64_t given_up = 0;
    std::uint64_t bytes = 0;
  };
  const Stats& stats() const { return stats_; }
  bool busy() const { return !cur_.name.empty(); }

 private:
  struct Cur {
    std::string name, id, ext;
    std::uint64_t size = 0;
    std::uint64_t offset = 0; /* bytes the server has */
    bool offered = false; /* the offer was answered */
    bool waiting = false;
    std::int64_t sent_at = 0;
  };
  struct Later {
    std::int64_t retry_at = 0;
    std::int64_t first = 0;
  };
  bool pick(std::int64_t now);
  void finish(const std::string& tag);

  std::string dir_;
  Cur cur_;
  std::map<std::string, Later> later_;
  std::int64_t next_scan_ = 0;
  Stats stats_;
};

}
