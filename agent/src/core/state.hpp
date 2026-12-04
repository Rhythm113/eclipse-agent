/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Small persistent key/value store for collector cursors (log offsets,
 * journal cursor, last SMART values), kept in state_dir as one JSON file.
 * Thread safe. Writes are coalesced: set() only marks the store dirty and
 * flush_if_due() writes at most every few seconds.
 */

#pragma once

#include <cstdint>
#include <mutex>
#include <string>

#include <nlohmann/json.hpp>

namespace eclipse {

class StateStore {
 public:
  /* Loads path if it exists. A corrupt file is logged and ignored. An
     empty path keeps everything in memory only (tests). */
  explicit StateStore(std::string path);

  nlohmann::json get(const std::string& key) const;
  void set(const std::string& key, nlohmann::json value);

  void flush_if_due(std::int64_t mono_ms);
  void flush();

 private:
  std::string path_;
  mutable std::mutex mu_;
  nlohmann::json data_ = nlohmann::json::object();
  bool dirty_ = false;
  std::int64_t last_write_ = 0;
};

}
