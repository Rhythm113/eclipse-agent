/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The memf.set command (PLAN 14.7, D214): the server's choice of the
 * memory forensics mode and of the egress allowlist, over agent.conf.
 * Kept in state_dir/memf-control.json so it survives restarts; the
 * collector reads it on its own thread through generation().
 *
 * Arguments, each optional:
 *   mode    "off", "shadow", "enforce", or "config" (agent.conf again)
 *   egress  a list of "SERVICE DEST[/LEN] [PORT,PORT]" lines (at most 256),
 *           or "config" (agent.conf again)
 */

#pragma once

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace eclipse::memf {

namespace control_limits {
constexpr std::size_t kMaxLines = 256;
constexpr std::size_t kMaxLine = 300;
}

/* Checks one egress_allow line the way the collector reads it; sets error. */
bool valid_egress_line(const std::string& line, std::string& error);

class Control {
 public:
  struct Settings {
    std::optional<std::string> mode;
    std::optional<std::vector<std::string>> egress;
    std::int64_t changed = 0; /* wall ms */
  };

  explicit Control(std::string path) : path_(std::move(path)) {}

  /* Reads the file; a missing or broken one means agent.conf rules. */
  void load();
  /* Applies the arguments and stores them. Returns the status, or sets error. */
  nlohmann::json apply(const nlohmann::json& args, std::string& error);

  Settings get() const;
  std::uint64_t generation() const;
  nlohmann::json status() const;

 private:
  void store_locked() const;

  std::string path_;
  mutable std::mutex mu_;
  Settings s_;
  std::uint64_t gen_ = 0;
};

}
