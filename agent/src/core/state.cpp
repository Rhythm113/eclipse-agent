/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Collector state store implementation.
 */

#include "core/state.hpp"

#include <exception>

#include "core/fsutil.hpp"
#include "core/log.hpp"

namespace eclipse {

namespace {
constexpr std::int64_t kWriteEveryMs = 5000;
}

StateStore::StateStore(std::string path) : path_(std::move(path)) {
  if (path_.empty()) return;
  auto text = fs::read_file(path_, 4u << 20);
  if (!text) return;
  auto j = nlohmann::json::parse(*text, nullptr, false);
  if (j.is_object()) {
    data_ = std::move(j);
  } else {
    log::warn("collector state ", path_, " is corrupt, starting fresh");
  }
}

nlohmann::json StateStore::get(const std::string& key) const {
  std::lock_guard<std::mutex> lock(mu_);
  auto it = data_.find(key);
  return it == data_.end() ? nlohmann::json() : *it;
}

void StateStore::set(const std::string& key, nlohmann::json value) {
  std::lock_guard<std::mutex> lock(mu_);
  auto it = data_.find(key);
  if (it != data_.end() && *it == value) return;
  data_[key] = std::move(value);
  dirty_ = true;
}

void StateStore::flush_if_due(std::int64_t mono_ms) {
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!dirty_ || mono_ms - last_write_ < kWriteEveryMs) return;
    last_write_ = mono_ms;
  }
  flush();
}

void StateStore::flush() {
  std::string text;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!dirty_ || path_.empty()) return;
    text = data_.dump();
    dirty_ = false;
  }
  try {
    fs::write_file_atomic(path_, text, 0600);
  } catch (const std::exception& e) {
    log::warn("cannot write ", path_, ": ", e.what());
    std::lock_guard<std::mutex> lock(mu_);
    dirty_ = true;
  }
}

}
