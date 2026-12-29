/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The probe types on the bpf channel (bpfproc.hpp): to and from the JSON
 * the broker and the bpf child exchange. The *_from_json functions expect
 * input parse_bpf_request() has checked (on the child's side) or the
 * child's own answers (on the broker's side) and skip what does not fit.
 */

#pragma once

#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "core/maint.hpp"
#include "edr/probe.hpp"
#include "memf/probe.hpp"

namespace eclipse::privsep {

nlohmann::json states_to_json(const std::vector<edr::ProbeState>& v);
std::vector<edr::ProbeState> states_from_json(const nlohmann::json& j);

nlohmann::json info_to_json(const memf::ProbeInfo& i);
memf::ProbeInfo info_from_json(const nlohmann::json& j);

nlohmann::json inodes_to_json(const std::vector<memf::JitInode>& v);
std::vector<memf::JitInode> inodes_from_json(const nlohmann::json& j);

nlohmann::json exempt_to_json(const std::vector<memf::SocketExempt>& v);
std::vector<memf::SocketExempt> exempt_from_json(const nlohmann::json& j);

/* Phase 27a: {tools: [[ino, dev, tool]], seeds: [[pid, start, tool]]}. */
nlohmann::json maint_to_json(const std::vector<maint::Tool>& tools, const std::vector<maint::Seed>& seeds);
std::pair<std::vector<maint::Tool>, std::vector<maint::Seed>> maint_from_json(const nlohmann::json& j);

nlohmann::json egress_to_json(const memf::EgressConfig& c);
memf::EgressConfig egress_from_json(const nlohmann::json& j);

nlohmann::json egress_status_to_json(const memf::EgressStatus& s);
memf::EgressStatus egress_status_from_json(const nlohmann::json& j);

}
