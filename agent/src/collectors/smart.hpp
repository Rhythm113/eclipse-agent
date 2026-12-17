/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * SMART collector: asks smartctl (smartmontools, JSON output) for the
 * health of every disk it can scan. Sleeping disks are not woken up
 * (-n standby). The last values per disk are kept in the state store so
 * a failure or a growing defect count is reported once, across restarts.
 */

#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "core/config.hpp"
#include "core/state.hpp"

namespace eclipse::collectors {

struct SmartDevice {
  std::string name;
  std::string type;
};

struct SmartInfo {
  std::string name;
  std::string type;
  std::string protocol;
  std::string model;
  std::string serial;
  std::string firmware;
  double capacity_bytes = 0;
  std::string health = "unknown"; /* passed, failed or unknown */
  bool standby = false;
  std::optional<double> temperature_c;
  std::optional<double> power_on_hours;
  std::optional<double> reallocated;
  std::optional<double> pending;
  std::optional<double> offline_uncorrectable;
  std::optional<double> wear_pct;
  std::optional<double> media_errors;
  std::optional<double> critical_warning;
};

/* Devices from "smartctl --scan -j", names and types validated. */
std::vector<SmartDevice> parse_smart_scan(const nlohmann::json& j);

/* One device report from "smartctl -j -a". Never throws on odd input. */
SmartInfo parse_smartctl(const nlohmann::json& j);

nlohmann::json smart_to_json(const SmartInfo& s);

/* Compares a fresh report with the previous one (as stored by
   smart_to_json) and returns the events worth raising. */
std::vector<Event> smart_events(const SmartInfo& cur, const nlohmann::json& prev, std::int64_t ts);

class SmartCollector : public Collector {
 public:
  SmartCollector(SmartOptions opt, StateStore* state, std::string smartctl = "/usr/sbin/smartctl");
  const char* name() const override { return "smart"; }
  std::int64_t interval_ms() const override { return opt_.interval_sec * 1000LL; }
  bool stretchable() const override { return true; }
  std::int64_t first_delay_ms() const override { return 15000; }
  void tick(std::int64_t wall_ms, Sink& sink) override;

 private:
  SmartOptions opt_;
  StateStore* state_;
  std::string smartctl_;
  std::string last_signature_;
};

}
