/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Host profiles (Phase 26d, D349); see profile.hpp.
 */

#include "core/profile.hpp"

#if defined(__GLIBC__)
#include <malloc.h>
#endif
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <mutex>
#include <string_view>

#include "core/fsutil.hpp"

namespace eclipse::profile {

namespace {

constexpr std::uint64_t kGiB = 1ull << 30;

std::mutex g_mu;
Settings g_current;

std::string choice_path(const std::string& state_dir) { return state_dir + "/profile.json"; }

}

bool valid_name(const std::string& name) {
  return name == "auto" || name == "minimal" || name == "standard" || name == "full";
}

Settings resolve(const std::string& chosen, std::uint64_t mem) {
  Settings s;
  s.chosen = valid_name(chosen) ? chosen : "auto";
  s.mem_total = mem;
  std::string name = s.chosen;
  /* D349: minimal under 1 GiB; an unknown size counts as standard. */
  if (name == "auto") name = mem > 0 && mem < kGiB ? "minimal" : "standard";
  s.name = name;
  if (name == "minimal") {
    s.stretch_pct = 300;
    s.sink_events = 2000;
    s.sink_samples = 10000;
    s.edr_ring_bytes = 1u << 20;
    s.mf_ring_bytes = 512u << 10;
    s.edr_procs = 2048;
    s.edr_hashes = 1024;
    s.trim_every_ms = 60000;
  } else if (name == "full") {
    /* The sizes before Phase 26. */
    s.stretch_pct = 100;
    s.sink_events = 10000;
    s.sink_samples = 50000;
    s.edr_ring_bytes = 4u << 20;
    s.mf_ring_bytes = 1u << 20;
    s.edr_procs = 8192;
    s.edr_hashes = 4096;
    s.trim_every_ms = 600000;
  }
  return s;
}

std::uint64_t mem_total() {
  auto t = fs::read_file("/proc/meminfo", 64u << 10);
  if (!t) return 0;
  const std::string_view v(*t);
  const auto p = v.find("MemTotal:");
  if (p == std::string_view::npos) return 0;
  const char* s = t->c_str() + p + 9;
  while (*s == ' ' || *s == '\t') ++s;
  char* end = nullptr;
  errno = 0;
  const unsigned long long kb = std::strtoull(s, &end, 10);
  if (errno != 0 || end == s) return 0;
  return static_cast<std::uint64_t>(kb) * 1024ull;
}

nlohmann::json to_json(const Settings& s) {
  return {{"name", s.name},
          {"chosen", s.chosen},
          {"mem_total_mb", s.mem_total >> 20},
          {"stretch_pct", s.stretch_pct},
          {"sink_events", s.sink_events},
          {"edr_ring_kb", s.edr_ring_bytes >> 10},
          {"memf_ring_kb", s.mf_ring_bytes >> 10}};
}

std::string load_choice(const std::string& state_dir) {
  auto t = fs::read_file(choice_path(state_dir), 4096);
  if (!t) return {};
  const auto j = nlohmann::json::parse(*t, nullptr, false);
  if (!j.is_object() || !j.contains("profile") || !j.at("profile").is_string()) return {};
  const auto name = j.at("profile").get<std::string>();
  return valid_name(name) ? name : std::string();
}

bool save_choice(const std::string& state_dir, const std::string& name, std::string& err) {
  try {
    if (name.empty()) {
      (void)::unlink(choice_path(state_dir).c_str());
      return true;
    }
    if (!valid_name(name)) {
      err = "profile must be auto, minimal, standard or full";
      return false;
    }
    fs::write_file_atomic(choice_path(state_dir), nlohmann::json{{"profile", name}}.dump() + "\n", 0600);
    return true;
  } catch (const std::exception& e) {
    err = e.what();
    return false;
  }
}

Settings current() {
  std::lock_guard<std::mutex> lk(g_mu);
  return g_current;
}

void set_current(const Settings& s) {
  std::lock_guard<std::mutex> lk(g_mu);
  g_current = s;
}

void trim_heap() {
#if defined(__GLIBC__)
  (void)::malloc_trim(0);
#endif
}

void limit_arenas() {
#if defined(__GLIBC__)
  /* Each thread that allocates gets an arena of its own up to 8 per CPU;
     freed memory stays in them. Two are enough for the agent's threads. */
  (void)::mallopt(M_ARENA_MAX, 2);
#endif
}

}
