/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * System collector: CPU, memory, swap, load and uptime metrics plus the
 * host inventory object. Parsers take file contents as strings so they
 * can be unit tested without a Linux /proc.
 */

#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace eclipse::collectors {

struct Sample {
  std::int64_t ts = 0;
  std::string name;
  double value = 0;
};

struct CpuTimes {
  std::uint64_t user = 0, nice = 0, system = 0, idle = 0, iowait = 0, irq = 0, softirq = 0, steal = 0;
  std::uint64_t total() const { return user + nice + system + idle + iowait + irq + softirq + steal; }
  std::uint64_t idle_all() const { return idle + iowait; }
};

struct MemInfo {
  std::uint64_t total = 0;
  std::uint64_t available = 0;
  std::uint64_t swap_total = 0;
  std::uint64_t swap_free = 0;
};

std::optional<CpuTimes> parse_proc_stat(std::string_view text);
std::optional<std::uint64_t> parse_boot_time(std::string_view proc_stat);
std::optional<MemInfo> parse_meminfo(std::string_view text);
std::optional<std::array<double, 3>> parse_loadavg(std::string_view text);
std::optional<double> parse_uptime(std::string_view text);
std::map<std::string, std::string> parse_os_release(std::string_view text);
std::string parse_cpu_model(std::string_view cpuinfo);

/* Usage and iowait percent between two snapshots; nullopt if no time passed. */
std::optional<std::pair<double, double>> cpu_percent(const CpuTimes& prev, const CpuTimes& cur);

/* Hostname limited to printable ASCII without spaces, as the server requires. */
std::string local_hostname();
std::string boot_id();

class SystemCollector {
 public:
  explicit SystemCollector(std::string proc_root = "/proc");

  /* One round of metrics at wall-clock time ts (milliseconds). CPU metrics
     appear from the second call on, since they need a delta. */
  std::vector<Sample> sample(std::int64_t ts);

  /* Inventory host object, docs/PROTOCOL.md section 4.3. */
  nlohmann::json inventory();

 private:
  std::string proc_;
  std::optional<CpuTimes> prev_cpu_;
};

}
