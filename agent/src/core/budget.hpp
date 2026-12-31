/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * A limit per minute for each of several keys (Phase 27h). One pot for all
 * lets whoever fills it hide what the others report. So the key names the
 * kind of event and who caused it, and an event may only use up the budget
 * of a key when it raises the alert it could hide.
 *
 * The caller keeps the number of keys small: they are held for a minute.
 */

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace eclipse {

class Budget {
 public:
  /* Whether one more event of key fits into the minute of ts_ms. */
  bool take(const std::string& key, int limit, std::int64_t ts_ms) {
    const std::int64_t minute = ts_ms / 60000;
    if (minute != minute_) {
      minute_ = minute;
      used_.clear();
    }
    int& n = used_[key];
    if (n >= limit) {
      ++over_[key];
      ++over_count_;
      return false;
    }
    ++n;
    return true;
  }

  /* Events that did not fit since the last take_over(). */
  std::uint64_t over() const { return over_count_; }

  /* "KEY: N" for the keys with the most of them, then how many more keys
     there are, and a fresh count. */
  nlohmann::json take_over(std::size_t most = 10) {
    std::vector<std::pair<std::uint64_t, std::string>> v;
    for (const auto& [key, n] : over_) v.emplace_back(n, key);
    std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
      return a.first != b.first ? a.first > b.first : a.second < b.second;
    });
    const std::size_t more = v.size() > most ? v.size() - most : 0;
    v.resize(v.size() - more);
    nlohmann::json out = nlohmann::json::array();
    for (const auto& [n, key] : v) out.push_back(key + ": " + std::to_string(n));
    if (more > 0) out.push_back("and " + std::to_string(more) + " more");
    over_.clear();
    over_count_ = 0;
    return out;
  }

 private:
  std::int64_t minute_ = -1;
  std::map<std::string, int> used_;
  std::map<std::string, std::uint64_t> over_;
  std::uint64_t over_count_ = 0;
};

/* A user for a budget key. name is what the user id resolved to; ids
   without an account share one key, because one user can own thousands of
   them (/etc/subuid). */
inline std::string budget_user(std::uint32_t uid, const std::string& name) {
  return name == std::to_string(uid) ? std::string("unknown users") : name;
}

}
