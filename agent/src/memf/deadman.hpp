/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The dead-man switch (Phase 23, PLAN 14.19 D248, docs/MEMFORENSICS.md 4.2).
 * It runs as `eclipse-agent deadman`, from a root timer every 10 s, outside
 * the agent. It resumes a frozen process only when two things hold: the
 * entry's wall-clock `until` has passed, and the agent's heartbeat file is
 * stale (older than 30 s, or missing). A live agent is never overridden.
 *
 * The pass is a plain function of its inputs, so tests can drive it with a
 * fake proc folder, a fake clock and temporary files.
 */

#pragma once

#include <cstdint>
#include <string>

#include <nlohmann/json.hpp>

namespace eclipse::memf {

/* A heartbeat older than this, or missing, lets the switch act. */
constexpr std::int64_t kDeadmanStaleMs = 30000;
/* The agent writes its heartbeat this often while armed. Three writes fit in
   the staleness window, so a live agent is never seen as stale. */
constexpr std::int64_t kHeartbeatEveryMs = 10000;
/* With no `until` in the ledger (a file from before D248), the switch reads
   the entry as freeze time plus this plus the grace. */
constexpr std::int64_t kDeadmanLegacyMs = 60000;

/* Files under the state directory. */
std::string ledger_file(const std::string& state_dir);     /* memforensics.json */
std::string heartbeat_file(const std::string& state_dir);  /* memf.heartbeat */
std::string deadman_log_file(const std::string& state_dir); /* deadman.log */

/* Writes the wall-clock milliseconds of the agent's last memf tick (mode 0600). */
bool write_heartbeat(const std::string& path, std::int64_t wall_ms);
/* The heartbeat's wall-clock milliseconds, or -1 when the file is missing or unreadable. */
std::int64_t read_heartbeat(const std::string& path);

struct DeadmanInput {
  std::string state_dir;   /* ledger, heartbeat and log live here */
  std::string proc_root;   /* "/proc" in production */
  std::int64_t now_ms = 0; /* wall clock */
  std::int64_t grace_ms = 30000;
};

struct DeadmanResult {
  int released = 0;     /* frozen processes resumed by this pass */
  int parents = 0;      /* parents of a frozen child released with it */
  int gone = 0;         /* entries whose process had already exited */
  int waiting = 0;      /* entries not yet past `until` */
  bool heartbeat_fresh = false; /* the agent is alive: nothing is done */
};

/* One pass. Resumes each expired entry (pid and start checked), removes the
   released entries from the ledger, and appends one JSON line per release to
   deadman.log. The ledger is left clean when nothing remains in it. */
DeadmanResult run_deadman(const DeadmanInput& in);

/* The lines the switch wrote since the agent last started, as a JSON array of
   objects. The file is then emptied, so each release is reported once. */
nlohmann::json take_deadman_log(const std::string& state_dir);

}  // namespace eclipse::memf
