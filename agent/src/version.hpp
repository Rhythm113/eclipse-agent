/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Agent and wire protocol versions. The agent version comes from the
 * CMake project version.
 */

#pragma once

#ifndef ECLIPSE_AGENT_VERSION
#define ECLIPSE_AGENT_VERSION "0.0.0-dev"
#endif

namespace eclipse {

inline constexpr const char* kAgentVersion = ECLIPSE_AGENT_VERSION;
inline constexpr int kProtocolVersion = 1;

}
