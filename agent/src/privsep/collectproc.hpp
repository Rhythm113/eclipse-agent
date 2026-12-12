/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The collect process (PLAN 14.23.3, D311 to D322).
 *
 * "eclipse-agent child collect DIR" runs every collector as the user
 * eclipse-collect with no capabilities, no network and no exec (D312).
 * It locks itself down, takes the text of agent.conf from the broker
 * (D317), installs a privops::Broker that asks the broker for what an
 * ordinary user cannot do (D314), and then runs the Sink, the Hub, the
 * controls, the system metrics, the inventory, the load guard and the
 * bundle uploader (D318). Events, metrics, the inventory and bundles go
 * straight to net on a channel the broker made; the eBPF ring buffers
 * come from bpf on another (bpfclient.hpp).
 */

#pragma once

#include <sys/stat.h>

#include <atomic>
#include <string>

#include <nlohmann/json.hpp>

namespace eclipse::privsep {

/* The child's main. dir is its folder ("." after the broker's chdir).
   Returns a process exit code. */
int collect_main(const std::string& dir, const std::atomic<bool>& stop);

/* The broker's view of a stat array in its answers (tests). */
bool stat_from_json(const nlohmann::json& a, struct stat& st);

}
