/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The dead-man switch pass. See deadman.hpp and docs/MEMFORENSICS.md 4.2.
 */

#include "memf/deadman.hpp"

#include <csignal>
#include <set>
#include <utility>

#include <nlohmann/json.hpp>

#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "memf/collect.hpp"

namespace eclipse::memf {

namespace {

/* deadman.log keeps its last 256 KB; the agent reads and clears it at start. */
constexpr std::size_t kLogKeep = 256u << 10;

using Key = std::pair<int, std::uint64_t>;

void append_log(const std::string& path, const nlohmann::json& line) {
  std::string text;
  if (auto t = fs::read_file(path, 1u << 20)) text = std::move(*t);
  text += line.dump();
  text += '\n';
  if (text.size() > kLogKeep) {
    text.erase(0, text.size() - kLogKeep);
    const auto nl = text.find('\n');
    if (nl != std::string::npos) text.erase(0, nl + 1);
  }
  try {
    fs::write_file_atomic(path, text, 0600);
  } catch (const std::exception& e) {
    /* A full disk must not stop the resume itself; the release still happened. */
    log::debug("deadman: ", path, ": ", e.what());
  }
}

}  // namespace

std::string ledger_file(const std::string& state_dir) { return fs::join(state_dir, "memforensics.json"); }

std::string heartbeat_file(const std::string& state_dir) { return fs::join(state_dir, "memf.heartbeat"); }

std::string deadman_log_file(const std::string& state_dir) { return fs::join(state_dir, "deadman.log"); }

bool write_heartbeat(const std::string& path, std::int64_t wall_ms) {
  try {
    fs::write_file_atomic(path, std::to_string(wall_ms) + "\n", 0600);
    return true;
  } catch (...) {
    return false;
  }
}

std::int64_t read_heartbeat(const std::string& path) {
  auto t = fs::read_file(path, 64);
  if (!t) return -1;
  try {
    return std::stoll(*t);
  } catch (...) {
    return -1;
  }
}

DeadmanResult run_deadman(const DeadmanInput& in) {
  DeadmanResult r;
  /* A heartbeat from the future (a clock step back) counts as stale. */
  const std::int64_t hb = read_heartbeat(heartbeat_file(in.state_dir));
  const std::int64_t age = hb >= 0 ? in.now_ms - hb : -1;
  if (age >= 0 && age < kDeadmanStaleMs) {
    r.heartbeat_fresh = true;
    return r;
  }

  Ledger ledger(ledger_file(in.state_dir));
  bool clean = true;
  std::vector<Ledger::Entry> entries;
  ledger.load(clean, entries);
  if (entries.empty()) return r;

  auto until_of = [&](const Ledger::Entry& e) {
    return e.until > 0 ? e.until : e.ts + kDeadmanLegacyMs + in.grace_ms;
  };

  /* A frozen child is released when its own until has passed. Its parents
     (owner entries) go with it, never on their own, because a parent stays
     stopped only while its child is stopped. */
  std::set<Key> live_children, released_children;
  for (const auto& e : entries)
    if (e.owner_pid == 0) live_children.insert({e.pid, e.start});

  std::vector<Ledger::Entry> keep, children, parents;
  for (const auto& e : entries) {
    if (e.owner_pid == 0) {
      if (in.now_ms >= until_of(e)) {
        children.push_back(e);
        released_children.insert({e.pid, e.start});
      } else {
        keep.push_back(e);
        ++r.waiting;
      }
      continue;
    }
    const Key owner{e.owner_pid, e.owner_start};
    if (released_children.count(owner)) {
      parents.push_back(e);
    } else if (live_children.count(owner)) {
      keep.push_back(e);
    } else if (in.now_ms >= until_of(e)) {
      /* An orphan parent: its child entry is gone, so nothing else holds it. */
      parents.push_back(e);
    } else {
      keep.push_back(e);
    }
  }
  if (children.empty() && parents.empty()) return r;

  const std::string log = deadman_log_file(in.state_dir);
  auto release = [&](const Ledger::Entry& e, bool parent) {
    const bool was_stopped = is_stopped(in.proc_root, e.pid, e.start);
    const bool ok = signal_checked(in.proc_root, e.pid, e.start, SIGCONT);
    if (ok) {
      ++(parent ? r.parents : r.released);
    } else {
      ++r.gone;
    }
    append_log(log, {{"ts", in.now_ms},
                     {"pid", e.pid},
                     {"start", e.start},
                     {"owner_pid", e.owner_pid},
                     {"owner_start", e.owner_start},
                     {"parent", parent},
                     {"was_stopped", was_stopped},
                     {"resumed", ok},
                     {"reason", "deadline passed, agent heartbeat stale"}});
  };
  for (const auto& e : children) release(e, false);
  for (const auto& e : parents) release(e, true);

  ledger.set_entries(keep);
  return r;
}

nlohmann::json take_deadman_log(const std::string& state_dir) {
  auto out = nlohmann::json::array();
  const std::string path = deadman_log_file(state_dir);
  auto text = fs::read_file(path, 1u << 20);
  if (!text) return out;
  std::size_t pos = 0;
  while (pos < text->size() && out.size() < 4096) {
    std::size_t nl = text->find('\n', pos);
    if (nl == std::string::npos) nl = text->size();
    if (nl > pos) {
      auto j = nlohmann::json::parse(text->substr(pos, nl - pos), nullptr, false);
      if (j.is_object()) out.push_back(std::move(j));
    }
    pos = nl + 1;
  }
  try {
    fs::write_file_atomic(path, "", 0600);
  } catch (const std::exception& e) {
    /* Reported again at the next start if it cannot be emptied. */
    log::debug("deadman: ", path, ": ", e.what());
  }
  return out;
}

}  // namespace eclipse::memf
