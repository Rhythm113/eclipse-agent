/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * System collector implementation.
 */

#include "collectors/system.hpp"
#include "collectors/distro.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <charconv>
#include <cstdlib>

#include "core/fsutil.hpp"
#include "version.hpp"

namespace eclipse::collectors {

namespace {

std::string_view next_line(std::string_view& text) {
  auto nl = text.find('\n');
  std::string_view line = text.substr(0, nl);
  text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
  return line;
}

std::vector<std::string_view> fields(std::string_view line) {
  std::vector<std::string_view> out;
  std::size_t i = 0;
  while (i < line.size()) {
    while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
    std::size_t j = i;
    while (j < line.size() && line[j] != ' ' && line[j] != '\t') ++j;
    if (j > i) out.push_back(line.substr(i, j - i));
    i = j;
  }
  return out;
}

bool to_u64(std::string_view s, std::uint64_t& out) {
  auto r = std::from_chars(s.data(), s.data() + s.size(), out);
  return r.ec == std::errc() && r.ptr == s.data() + s.size();
}

bool to_double(std::string_view s, double& out) {
  std::string tmp(s);
  char* end = nullptr;
  out = std::strtod(tmp.c_str(), &end);
  return end != tmp.c_str() && *end == '\0';
}

std::string unquote(std::string_view v) {
  if (v.size() >= 2 && (v.front() == '"' || v.front() == '\'') && v.back() == v.front()) {
    v = v.substr(1, v.size() - 2);
  }
  std::string out;
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (v[i] == '\\' && i + 1 < v.size()) ++i;
    out += v[i];
  }
  return out;
}

std::string clean_ascii(std::string_view s, std::size_t max) {
  std::string out;
  for (char c : s) {
    if (out.size() >= max) break;
    unsigned char u = static_cast<unsigned char>(c);
    if (u > 0x20 && u < 0x7f) out += c;
  }
  return out;
}

std::vector<std::string> interface_ips() {
  std::vector<std::string> ips;
  ifaddrs* list = nullptr;
  if (::getifaddrs(&list) != 0) return ips;
  for (ifaddrs* a = list; a != nullptr; a = a->ifa_next) {
    if (a->ifa_addr == nullptr || (a->ifa_flags & IFF_LOOPBACK) || !(a->ifa_flags & IFF_UP)) continue;
    char buf[INET6_ADDRSTRLEN] = {};
    if (a->ifa_addr->sa_family == AF_INET) {
      auto* sin = reinterpret_cast<sockaddr_in*>(a->ifa_addr);
      if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof buf)) ips.emplace_back(buf);
    } else if (a->ifa_addr->sa_family == AF_INET6) {
      auto* sin6 = reinterpret_cast<sockaddr_in6*>(a->ifa_addr);
      if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr)) continue;
      if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof buf)) ips.emplace_back(buf);
    }
    if (ips.size() >= 32) break;
  }
  ::freeifaddrs(list);
  return ips;
}

double round2(double v) {
  /* Outside +-1e15 (or NaN) the cast below would be undefined, and two
     decimals mean nothing there anyway. */
  if (!(v > -1e15 && v < 1e15)) return v;
  return static_cast<double>(static_cast<std::int64_t>(v * 100.0 + (v >= 0 ? 0.5 : -0.5))) / 100.0;
}

}

std::optional<CpuTimes> parse_proc_stat(std::string_view text) {
  while (!text.empty()) {
    auto line = next_line(text);
    auto f = fields(line);
    if (f.empty() || f[0] != "cpu") continue;
    if (f.size() < 5) return std::nullopt;
    std::uint64_t v[8] = {};
    for (std::size_t i = 1; i < f.size() && i <= 8; ++i) {
      if (!to_u64(f[i], v[i - 1])) return std::nullopt;
    }
    return CpuTimes{v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]};
  }
  return std::nullopt;
}

std::optional<std::uint64_t> parse_boot_time(std::string_view proc_stat) {
  while (!proc_stat.empty()) {
    auto f = fields(next_line(proc_stat));
    std::uint64_t v = 0;
    if (f.size() == 2 && f[0] == "btime" && to_u64(f[1], v)) return v;
  }
  return std::nullopt;
}

std::optional<MemInfo> parse_meminfo(std::string_view text) {
  MemInfo m;
  bool have_total = false, have_avail = false;
  while (!text.empty()) {
    auto f = fields(next_line(text));
    if (f.size() < 2) continue;
    std::uint64_t kb = 0;
    if (!to_u64(f[1], kb)) continue;
    std::uint64_t bytes = kb * 1024;
    if (f[0] == "MemTotal:") {
      m.total = bytes;
      have_total = true;
    } else if (f[0] == "MemAvailable:") {
      m.available = bytes;
      have_avail = true;
    } else if (f[0] == "SwapTotal:") {
      m.swap_total = bytes;
    } else if (f[0] == "SwapFree:") {
      m.swap_free = bytes;
    }
  }
  if (!have_total || !have_avail || m.total == 0) return std::nullopt;
  if (m.available > m.total) m.available = m.total;
  if (m.swap_free > m.swap_total) m.swap_free = m.swap_total;
  return m;
}

std::optional<std::array<double, 3>> parse_loadavg(std::string_view text) {
  auto f = fields(next_line(text));
  if (f.size() < 3) return std::nullopt;
  std::array<double, 3> out{};
  for (int i = 0; i < 3; ++i) {
    if (!to_double(f[static_cast<std::size_t>(i)], out[static_cast<std::size_t>(i)])) return std::nullopt;
  }
  return out;
}

std::optional<double> parse_uptime(std::string_view text) {
  auto f = fields(next_line(text));
  double v = 0;
  if (f.empty() || !to_double(f[0], v) || v < 0) return std::nullopt;
  return v;
}

std::map<std::string, std::string> parse_os_release(std::string_view text) {
  std::map<std::string, std::string> out;
  while (!text.empty()) {
    auto line = next_line(text);
    if (line.empty() || line.front() == '#') continue;
    auto eq = line.find('=');
    if (eq == std::string_view::npos || eq == 0) continue;
    out[std::string(line.substr(0, eq))] = unquote(line.substr(eq + 1));
  }
  return out;
}

std::string parse_cpu_model(std::string_view cpuinfo) {
  while (!cpuinfo.empty()) {
    auto line = next_line(cpuinfo);
    auto colon = line.find(':');
    if (colon == std::string_view::npos) continue;
    auto key = fs::trim(line.substr(0, colon));
    if (key == "model name" || key == "Model" || key == "cpu model") return fs::trim(line.substr(colon + 1));
  }
  return {};
}

std::optional<std::pair<double, double>> cpu_percent(const CpuTimes& prev, const CpuTimes& cur) {
  if (cur.total() <= prev.total()) return std::nullopt;
  const double dt = static_cast<double>(cur.total() - prev.total());
  const double didle = cur.idle_all() >= prev.idle_all() ? static_cast<double>(cur.idle_all() - prev.idle_all()) : 0;
  const double dio = cur.iowait >= prev.iowait ? static_cast<double>(cur.iowait - prev.iowait) : 0;
  double usage = (dt - didle) / dt * 100.0;
  double io = dio / dt * 100.0;
  if (usage < 0) usage = 0;
  if (usage > 100) usage = 100;
  if (io > 100) io = 100;
  return std::make_pair(usage, io);
}

std::string local_hostname() {
  char buf[256] = {};
  if (::gethostname(buf, sizeof buf - 1) != 0) return "unknown";
  std::string h = clean_ascii(buf, 253);
  return h.empty() ? "unknown" : h;
}

std::string boot_id() {
  auto t = fs::read_file("/proc/sys/kernel/random/boot_id", 128);
  return t ? clean_ascii(fs::trim(*t), 64) : std::string{};
}

SystemCollector::SystemCollector(std::string proc_root) : proc_(std::move(proc_root)) {}

std::vector<Sample> SystemCollector::sample(std::int64_t ts) {
  std::vector<Sample> out;
  auto add = [&](const char* name, double v) { out.push_back(Sample{ts, name, round2(v)}); };

  if (auto stat = fs::read_file(proc_ + "/stat")) {
    if (auto cur = parse_proc_stat(*stat)) {
      if (prev_cpu_) {
        if (auto pct = cpu_percent(*prev_cpu_, *cur)) {
          add("cpu.usage_pct", pct->first);
          add("cpu.iowait_pct", pct->second);
        }
      }
      prev_cpu_ = cur;
    }
  }
  if (auto text = fs::read_file(proc_ + "/meminfo")) {
    if (auto m = parse_meminfo(*text)) {
      const double used = static_cast<double>(m->total - m->available);
      add("mem.used_pct", used / static_cast<double>(m->total) * 100.0);
      add("mem.used_bytes", used);
      add("mem.available_bytes", static_cast<double>(m->available));
      add("swap.used_pct", m->swap_total == 0 ? 0.0
                                              : static_cast<double>(m->swap_total - m->swap_free) /
                                                    static_cast<double>(m->swap_total) * 100.0);
    }
  }
  if (auto text = fs::read_file(proc_ + "/loadavg")) {
    if (auto l = parse_loadavg(*text)) {
      add("load.1", (*l)[0]);
      add("load.5", (*l)[1]);
      add("load.15", (*l)[2]);
    }
  }
  if (auto text = fs::read_file(proc_ + "/uptime")) {
    if (auto u = parse_uptime(*text)) add("uptime.sec", *u);
  }
  return out;
}

nlohmann::json SystemCollector::inventory() {
  nlohmann::json host = nlohmann::json::object();
  host["hostname"] = local_hostname();
  host["agent_version"] = kAgentVersion;

  std::string os_text = fs::read_file("/etc/os-release", 65536).value_or(fs::read_file("/usr/lib/os-release", 65536).value_or(""));
  auto os = parse_os_release(os_text);
  host["os_name"] = os.count("NAME") ? os["NAME"] : "Linux";
  host["os_version"] = os.count("VERSION") ? os["VERSION"] : os["VERSION_ID"];
  /* The server picks the Ubuntu CVE feed by codename (Phase 7). */
  if (os.count("ID")) host["os_id"] = os["ID"];
  if (os.count("VERSION_CODENAME")) host["os_codename"] = os["VERSION_CODENAME"];
  else if (os.count("UBUNTU_CODENAME")) host["os_codename"] = os["UBUNTU_CODENAME"];
  /* Phase 22d: what the collectors and actions pick their tools by. */
  const auto& d = distro::host();
  if (!d.version_id.empty()) host["os_version_id"] = d.version_id;
  if (!d.like.empty()) host["os_like"] = d.like;
  host["os_family"] = d.family;
  if (!d.libc.empty()) host["libc"] = d.libc;
  host["init"] = d.init;
  host["pkg_db"] = d.pkg_db;

  utsname u{};
  if (::uname(&u) == 0) {
    host["kernel"] = u.release;
    host["arch"] = u.machine;
  }
  if (auto cpuinfo = fs::read_file(proc_ + "/cpuinfo", 8u << 20)) {
    auto model = parse_cpu_model(*cpuinfo);
    if (!model.empty()) host["cpu_model"] = model;
  }
  long cores = ::sysconf(_SC_NPROCESSORS_ONLN);
  if (cores > 0) host["cpu_cores"] = cores;
  if (auto text = fs::read_file(proc_ + "/meminfo")) {
    if (auto m = parse_meminfo(*text)) {
      host["mem_total_bytes"] = m->total;
      host["swap_total_bytes"] = m->swap_total;
    }
  }
  if (auto stat = fs::read_file(proc_ + "/stat")) {
    if (auto bt = parse_boot_time(*stat)) host["boot_time"] = *bt * 1000;
  }
  host["ips"] = interface_ips();
  return host;
}

}
