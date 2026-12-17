/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Host profiles (Phase 26d, D349): minimal, standard and full. A profile
 * changes how often periodic collectors run, how large caches and the
 * Sink may grow, the eBPF ring buffers and how often freed memory is
 * given back. It never turns a detection off.
 *
 *   minimal   hosts under 1 GiB of RAM (D333: 512 MB must work)
 *   standard  the default above 1 GiB
 *   full      the sizes before Phase 26 (large, busy hosts)
 *
 * Config key "profile": auto (default: minimal under 1 GiB of RAM,
 * standard otherwise), minimal, standard or full. The server can change
 * it with profile.set; the choice is kept in state_dir/profile.json and
 * takes effect when the collect process starts again.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

namespace eclipse::profile {

struct Settings {
  std::string name = "standard";  /* minimal | standard | full */
  std::string chosen = "auto";    /* what config or profile.set asked for */
  std::uint64_t mem_total = 0;    /* bytes, from /proc/meminfo */
  int stretch_pct = 100;          /* periodic collector intervals */
  std::size_t sink_events = 5000;
  std::size_t sink_samples = 25000;
  std::uint32_t edr_ring_bytes = 2u << 20;
  std::uint32_t mf_ring_bytes = 1u << 20;
  std::size_t edr_procs = 4096;   /* EDR pid table */
  std::size_t edr_hashes = 2048;  /* EDR sha256 cache */
  std::int64_t trim_every_ms = 120000; /* malloc_trim in the collect process */
};

/* "auto", "minimal", "standard" or "full". */
bool valid_name(const std::string& name);

/* The settings for a chosen name and the host's RAM in bytes. */
Settings resolve(const std::string& chosen, std::uint64_t mem_total);

/* MemTotal of /proc/meminfo in bytes, 0 when it cannot be read. */
std::uint64_t mem_total();

nlohmann::json to_json(const Settings& s);

/* The profile.set choice kept in dir/profile.json, or "" when none. */
std::string load_choice(const std::string& state_dir);
/* Writes it (mode 0600); "" removes the file (the config decides). */
bool save_choice(const std::string& state_dir, const std::string& name, std::string& err);

/* The settings of this process, set once at start. */
Settings current();
void set_current(const Settings& s);

/* Gives freed heap back to the system (glibc malloc_trim), and caps the
   number of malloc arenas at two for processes with many threads. */
void trim_heap();
void limit_arenas();

}
