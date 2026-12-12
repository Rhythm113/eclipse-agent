/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The collect process's channel to the broker (PLAN 14.23.3, D313, D314).
 *
 * One SOCK_SEQPACKET pair, fd 3 in collect. Collect sends requests
 * {"id": N, "op": NAME, "args": {...}}; the broker answers {"id": N,
 * "ok": true|false, ...} with any fds over SCM_RIGHTS (bpfproc.hpp's
 * send_packet and recv_packet). The broker sends its own messages with
 * "ev" instead of "id": config, command, pids, inv_dirty and stop.
 *
 * parse_collect_request checks a request against the fixed list and its
 * bounds before the broker acts on it: collect may be taken over, so
 * every field is untrusted. The checker has a fuzz target.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace eclipse::privsep {

inline constexpr const char* kCollectUser = "eclipse-collect";

enum class CollectOp {
  FileOpen,
  FileList,
  FileStat,
  ProcLink,
  ProcFds,
  ProcOpen,
  Signal,
  RunStart,
  RunWait,
  RunKill,
  ScriptList,
  ScriptRun,
  AuditRules,
  AuditRead,
  DbConnect,
  StatusConnect,
  Resolve,
  BpfPeer,
  NetPeer,
  MfHeartbeat,
  MfFreezeMax,
  MfFrozen,
  MfUnfreeze,
  MfResumed,
  MfShutdown,
  CommandResult
};

struct CollectRequest {
  std::uint64_t id = 0;
  CollectOp op = CollectOp::FileStat;
  nlohmann::json args = nlohmann::json::object();
};

/* Parses and checks one request; err says what is wrong. */
bool parse_collect_request(std::string_view msg, CollectRequest& out, std::string& err);
const char* collect_op_name(CollectOp op);

/* An absolute path without ".", ".." or empty steps, at most 4096 bytes. */
bool plain_path(std::string_view p);
/* A DNS name: letters, digits, '-' and '.', at most 253 bytes. */
bool host_name(std::string_view h);

}
