/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fills the maintenance lineage maps of bpf/maint.bpf.h (Phase 27a). Both
 * eBPF objects have their own copy; both probes use this.
 */

#pragma once

#include <bpf/bpf.h>

#include <cerrno>
#include <cstdint>
#include <vector>

#include "core/maint.hpp"
#include "maint_events.h"

namespace eclipse::edr {

/* Makes mt_tools hold exactly tools, never empty in between, and adds the
   package managers already running to mt_roots; what the kernel itself saw
   start stays as it is. */
inline bool write_maint(int tools_fd, int roots_fd, const std::vector<maint::Tool>& tools,
                        const std::vector<maint::Seed>& seeds) {
  if (tools_fd < 0 || roots_fd < 0) return false;
  bool ok = true;
  std::vector<mt_inode> want;
  for (const auto& t : tools) {
    if (want.size() >= MT_TOOLS_MAX) break;
    mt_inode k{};
    k.ino = t.ino;
    k.dev = t.dev;
    want.push_back(k);
  }
  const auto same = [](const mt_inode& a, const mt_inode& b) { return a.ino == b.ino && a.dev == b.dev; };
  std::vector<mt_inode> gone;
  mt_inode key{}, next{};
  const mt_inode* prev = nullptr;
  for (std::size_t n = 0; n < MT_TOOLS_MAX && bpf_map_get_next_key(tools_fd, prev, &next) == 0; ++n) {
    bool keep = false;
    for (const auto& w : want) keep = keep || same(w, next);
    if (!keep) gone.push_back(next);
    key = next;
    prev = &key;
  }
  for (const auto& g : gone) ok = bpf_map_delete_elem(tools_fd, &g) == 0 && ok;
  for (std::size_t i = 0; i < want.size(); ++i) {
    const std::uint32_t id = tools[i].id;
    ok = bpf_map_update_elem(tools_fd, &want[i], &id, BPF_ANY) == 0 && ok;
  }
  for (const auto& s : seeds) {
    mt_root r{};
    r.start = s.start;
    r.tool = s.id;
    r.flags = MT_F_TICKS;
    if (bpf_map_update_elem(roots_fd, &s.pid, &r, BPF_NOEXIST) != 0 && errno != EEXIST) ok = false;
  }
  return ok;
}

}
