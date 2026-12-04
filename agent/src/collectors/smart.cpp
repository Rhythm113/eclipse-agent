/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * SMART collector implementation.
 */

#include "collectors/smart.hpp"

#include <unistd.h>

#include <regex>

#include "core/process.hpp"

namespace eclipse::collectors {

namespace {

using nlohmann::json;

constexpr std::size_t kMaxDevices = 32;
constexpr int kScanTimeoutMs = 30000;
constexpr int kDeviceTimeoutMs = 60000;

const json* path(const json& j, std::initializer_list<const char*> keys) {
  const json* cur = &j;
  for (const char* k : keys) {
    if (!cur->is_object()) return nullptr;
    auto it = cur->find(k);
    if (it == cur->end()) return nullptr;
    cur = &*it;
  }
  return cur;
}

std::string str_at(const json& j, std::initializer_list<const char*> keys, std::size_t max = 128) {
  const json* v = path(j, keys);
  return v && v->is_string() ? printable(v->get<std::string>(), max) : std::string();
}

std::optional<double> num_at(const json& j, std::initializer_list<const char*> keys) {
  const json* v = path(j, keys);
  if (v && v->is_number()) return v->get<double>();
  return std::nullopt;
}

void put(json& out, const char* key, const std::optional<double>& v) {
  if (v) out[key] = *v;
}

std::optional<double> prev_num(const json& prev, const char* key) {
  if (prev.is_object()) {
    auto it = prev.find(key);
    if (it != prev.end() && it->is_number()) return it->get<double>();
  }
  return std::nullopt;
}

std::string state_key(const SmartInfo& s) { return s.serial.empty() ? "dev:" + s.name : "sn:" + s.serial; }

}

std::vector<SmartDevice> parse_smart_scan(const json& j) {
  static const std::regex kName("^/dev/[A-Za-z0-9/_-]{1,64}$");
  static const std::regex kType("^[a-z0-9_,+-]{1,32}$");
  std::vector<SmartDevice> out;
  const json* devs = path(j, {"devices"});
  if (!devs || !devs->is_array()) return out;
  for (const auto& d : *devs) {
    if (out.size() >= kMaxDevices) break;
    std::string name = str_at(d, {"name"}, 80);
    std::string type = str_at(d, {"type"}, 40);
    if (type.empty()) type = "auto";
    if (!std::regex_match(name, kName) || !std::regex_match(type, kType)) continue;
    if (name.find("..") != std::string::npos) continue;
    out.push_back({name, type});
  }
  return out;
}

SmartInfo parse_smartctl(const json& j) {
  SmartInfo s;
  if (!j.is_object()) return s;
  s.name = str_at(j, {"device", "name"}, 80);
  s.type = str_at(j, {"device", "type"}, 40);
  s.protocol = str_at(j, {"device", "protocol"}, 40);
  s.model = str_at(j, {"model_name"});
  if (s.model.empty()) s.model = str_at(j, {"scsi_model_name"});
  s.serial = str_at(j, {"serial_number"}, 64);
  s.firmware = str_at(j, {"firmware_version"}, 64);
  if (auto c = num_at(j, {"user_capacity", "bytes"})) s.capacity_bytes = *c;
  if (const json* p = path(j, {"smart_status", "passed"}); p && p->is_boolean()) {
    s.health = p->get<bool>() ? "passed" : "failed";
  }
  if (const json* p = path(j, {"power_mode"}); p && p->is_string()) {
    const auto m = p->get<std::string>();
    s.standby = m == "STANDBY" || m == "SLEEP";
  }
  s.temperature_c = num_at(j, {"temperature", "current"});
  s.power_on_hours = num_at(j, {"power_on_time", "hours"});

  if (const json* table = path(j, {"ata_smart_attributes", "table"}); table && table->is_array()) {
    for (const auto& a : *table) {
      auto id = num_at(a, {"id"});
      /* Attribute ids are 1..255; a bigger double would not fit the int cast. */
      if (!id || !(*id >= 1 && *id <= 255)) continue;
      auto raw = num_at(a, {"raw", "value"});
      auto norm = num_at(a, {"value"});
      switch (static_cast<int>(*id)) {
        case 5: s.reallocated = raw; break;
        case 197: s.pending = raw; break;
        case 198: s.offline_uncorrectable = raw; break;
        case 177:
        case 231:
        case 233:
          if (norm && !s.wear_pct && *norm >= 0 && *norm <= 100) s.wear_pct = 100.0 - *norm;
          break;
        default: break;
      }
    }
  }
  if (const json* n = path(j, {"nvme_smart_health_information_log"}); n && n->is_object()) {
    s.critical_warning = num_at(*n, {"critical_warning"});
    s.wear_pct = num_at(*n, {"percentage_used"});
    s.media_errors = num_at(*n, {"media_errors"});
    if (!s.temperature_c) s.temperature_c = num_at(*n, {"temperature"});
    if (!s.power_on_hours) s.power_on_hours = num_at(*n, {"power_on_hours"});
    auto spare = num_at(*n, {"available_spare"});
    auto thresh = num_at(*n, {"available_spare_threshold"});
    if (spare && thresh && *spare < *thresh && s.health == "passed") s.health = "failed";
  }
  if (auto g = num_at(j, {"scsi_grown_defect_list"})) s.reallocated = g;
  return s;
}

json smart_to_json(const SmartInfo& s) {
  json o = {{"name", s.name},
            {"type", s.type},
            {"slug", slug(s.name.rfind("/dev/", 0) == 0 ? s.name.substr(5) : s.name)},
            {"protocol", s.protocol},
            {"model", s.model},
            {"serial", s.serial},
            {"firmware", s.firmware},
            {"capacity_bytes", s.capacity_bytes},
            {"health", s.health},
            {"standby", s.standby}};
  put(o, "temperature_c", s.temperature_c);
  put(o, "power_on_hours", s.power_on_hours);
  put(o, "reallocated", s.reallocated);
  put(o, "pending", s.pending);
  put(o, "offline_uncorrectable", s.offline_uncorrectable);
  put(o, "wear_pct", s.wear_pct);
  put(o, "media_errors", s.media_errors);
  put(o, "critical_warning", s.critical_warning);
  return o;
}

std::vector<Event> smart_events(const SmartInfo& cur, const json& prev, std::int64_t ts) {
  std::vector<Event> out;
  auto base = [&](const char* type, int sev) {
    Event e;
    e.ts = ts;
    e.category = "disk";
    e.type = type;
    e.severity = sev;
    e.fields = {{"device", cur.name}, {"model", cur.model}, {"serial", cur.serial}};
    return e;
  };

  std::string prev_health;
  if (prev.is_object() && prev.contains("health") && prev["health"].is_string()) prev_health = prev["health"];
  if (cur.health == "failed" && prev_health != "failed") {
    auto e = base("disk.smart.failed", 12);
    e.fields["reason"] = cur.critical_warning && *cur.critical_warning != 0 ? "nvme critical warning or spare below threshold"
                                                                             : "overall health self-assessment failed";
    out.push_back(std::move(e));
  }

  const std::pair<const char*, std::optional<double>> counters[] = {
      {"reallocated", cur.reallocated},
      {"pending", cur.pending},
      {"offline_uncorrectable", cur.offline_uncorrectable},
      {"media_errors", cur.media_errors},
      {"critical_warning", cur.critical_warning}};
  for (const auto& [key, val] : counters) {
    if (!val) continue;
    auto before = prev_num(prev, key);
    const bool grew = before ? *val > *before : *val > 0;
    if (!grew) continue;
    auto e = base("disk.smart.degraded", 8);
    e.fields["attribute"] = key;
    e.fields["previous"] = before ? json(*before) : json(nullptr);
    e.fields["value"] = *val;
    out.push_back(std::move(e));
  }

  if (cur.wear_pct) {
    auto before = prev_num(prev, "wear_pct").value_or(0);
    for (double step : {80.0, 90.0, 100.0}) {
      if (*cur.wear_pct >= step && before < step) {
        auto e = base("disk.smart.wear", 7);
        e.fields["wear_pct"] = *cur.wear_pct;
        out.push_back(std::move(e));
        break;
      }
    }
  }
  return out;
}

SmartCollector::SmartCollector(SmartOptions opt, StateStore* state, std::string smartctl)
    : opt_(opt), state_(state), smartctl_(std::move(smartctl)) {}

void SmartCollector::tick(std::int64_t wall_ms, Sink& sink) {
  json section = {{"available", true}, {"checked_at", wall_ms}, {"devices", json::array()}};

  if (::access(smartctl_.c_str(), X_OK) != 0) {
    section["available"] = false;
    section["error"] = "smartctl not installed (package smartmontools)";
    const bool notify = last_signature_ != "missing";
    last_signature_ = "missing";
    sink.set_section("smart", section, notify);
    return;
  }

  auto scan = proc::run({smartctl_, "--scan", "-j"}, kScanTimeoutMs, 1u << 20);
  std::vector<SmartDevice> devices;
  if (scan.started && !scan.timed_out) {
    auto j = json::parse(scan.out, nullptr, false);
    if (!j.is_discarded()) devices = parse_smart_scan(j);
  }
  if (devices.empty()) section["error"] = scan.started ? "no SMART capable devices found" : scan.error;

  json stored = state_ ? state_->get("smart") : json();
  if (!stored.is_object()) stored = json::object();

  std::string signature;
  for (const auto& d : devices) {
    auto r = proc::run({smartctl_, "-j", "-a", "-n", "standby", "-d", d.type, d.name}, kDeviceTimeoutMs, 4u << 20);
    if (!r.started || r.timed_out) continue;
    auto j = json::parse(r.out, nullptr, false);
    if (j.is_discarded()) continue;
    SmartInfo info = parse_smartctl(j);
    if (info.name.empty()) info.name = d.name;
    if (info.type.empty()) info.type = d.type;
    /* Bit 1 of the exit status: the device could not be opened, or it is
       asleep and -n standby skipped it. */
    if (r.exit_code >= 0 && (r.exit_code & 0x02) && info.model.empty()) info.standby = true;

    const std::string key = state_key(info);
    const json prev = stored.contains(key) ? stored[key] : json();
    json cur = smart_to_json(info);

    if (info.standby && info.health == "unknown" && prev.is_object()) {
      /* Keep the last known values of a sleeping disk. */
      json kept = prev;
      kept["standby"] = true;
      section["devices"].push_back(kept);
      signature += info.name + ":standby;";
      continue;
    }

    for (auto& e : smart_events(info, prev, wall_ms)) sink.event(std::move(e));
    stored[key] = cur;

    const std::string s = cur["slug"];
    if (info.health != "unknown") sink.sample(wall_ms, "smart." + s + ".healthy", info.health == "passed" ? 1 : 0);
    auto put = [&](const char* name, const std::optional<double>& v) {
      if (v.has_value()) sink.sample(wall_ms, "smart." + s + name, v.value_or(0.0));
    };
    put(".temp_c", info.temperature_c);
    put(".reallocated", info.reallocated);
    put(".pending", info.pending);
    put(".wear_pct", info.wear_pct);

    signature += info.name + ":" + info.health + ":" + std::to_string(info.reallocated.value_or(0)) + ";";
    section["devices"].push_back(std::move(cur));
  }
  if (state_) state_->set("smart", stored);

  const bool notify = signature != last_signature_;
  last_signature_ = signature;
  sink.set_section("smart", std::move(section), notify);
}

}
