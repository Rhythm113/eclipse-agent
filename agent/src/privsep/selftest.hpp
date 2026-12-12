/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * eclipse-agent privsep-test (PLAN 14.23 D285): starts a child in the
 * same sandbox as net, which tries what an attacker inside net would try,
 * and prints what happened. Exit 0 only when every attempt failed.
 * Also eclipse-agent status (D286).
 */

#pragma once

#include <atomic>
#include <string>

#include "core/config.hpp"

namespace eclipse::privsep {

/* The broker side, run as root. */
int privsep_test(const Config& cfg);

/* The child side ("eclipse-agent child attack"). */
int attack_main();

/* Prints the broker's status file and what /proc says about both
   processes. */
int print_status(const Config& cfg);

}
