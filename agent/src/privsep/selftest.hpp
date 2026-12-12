/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * eclipse-agent privsep-test (PLAN 14.23 D285): starts a child in the
 * same sandbox as net, which tries what an attacker inside net would try,
 * and prints what happened. Exit 0 only when every attempt failed. Stage
 * 2 (D305) adds the same from inside the bpf sandbox, and a real bpf
 * process that must load the EDR probe but refuse requests not on its
 * list.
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
/* The same from inside the bpf sandbox ("eclipse-agent child attack-bpf
   CAPS", PLAN 14.23.2 D305). */
int attack_bpf_main(const std::string& caps_hex);
/* "eclipse-agent child attack-collect" (PLAN 14.23.3 D320): the attacks of
   a taken-over collect process, directly and through the broker's
   requests on fd 3; reports on fd 5. */
int attack_collect_main();

/* Prints the broker's status file and what /proc says about both
   processes. */
int print_status(const Config& cfg);

}
