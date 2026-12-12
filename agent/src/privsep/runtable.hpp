/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The programs the broker runs for the collect process (PLAN 14.23.3,
 * D314). Collect cannot exec; it asks the broker with an argv, and the
 * broker runs it only when the argv equals one shape of this fixed table:
 * the journal followers of the ssh, crash and syslog collectors, the
 * package tools of the updates and packages collectors, and smartctl. A
 * program name is matched, never handed to a shell. Kept apart from the
 * broker so a unit test and a fuzz target can check it.
 */

#pragma once

#include <string>
#include <vector>

namespace eclipse::privsep {

/* True when argv is one of the table's shapes; why says what failed. */
bool run_allowed(const std::vector<std::string>& argv, std::string& why);

/* A journal cursor as the collectors keep it. */
bool journal_cursor_ok(const std::string& cursor);

}
