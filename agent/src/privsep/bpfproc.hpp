/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The bpf process (PLAN 14.23.2, D295 to D303): "eclipse-agent child bpf"
 * runs as eclipse-bpf with only the capabilities of D301, no network, and
 * loads both eBPF objects. It reads no events and no files but the
 * kernel's; it takes a fixed list of requests (D297) on one
 * SOCK_SEQPACKET socketpair (fd 3), one JSON request per message, and
 * answers each with one JSON message, plus fds over SCM_RIGHTS where the
 * answer hands out a map:
 *
 *   hello          {self_tgid, tracepoints: {"cat/name": id}, log_level}
 *   edr_open       -> {ok, reason, probes, dns_probes, ring_size} + [ring]
 *   edr_kinds      {kinds} -> {ok, dns_probes}
 *   edr_maint, mf_maint {tools: [[ino, dev, tool]], seeds: [[pid, start, tool]]}
 *   edr_status     -> {drops, probes, dns_probes}
 *   mf_open        -> {ok, reason, info, ring_size} + [ring, frozen, lease]
 *   mf_config      {mode, combo, web_uids}
 *   mf_protected   {pids}
 *   mf_jit, mf_kill_threaded {inodes: [[ino, dev]]}
 *   mf_socket_exempt {entries: [[ino, dev, port]]}
 *   mf_mark        {pid, bits}
 *   mf_egress      {services, allow, nets} -> {ok, error}
 *   mf_status      -> {drops, egress}
 *   mf_check_links -> {links}
 *   mf_shutdown    (mode off, egress closed, pins removed; no resume)
 *   stop
 *
 * No request names a map, a path or a program; the only paths are the
 * egress cgroups, which must lie under /sys/fs/cgroup. Anything else is
 * answered {ok: false, error}. The broker resumes and runs the watchdog
 * itself (D302), so nothing here stops or continues a process.
 */

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace eclipse::privsep {

/* Largest request or answer. */
inline constexpr std::size_t kBpfMaxMsg = std::size_t{256} * 1024;
/* Most fds one message carries. */
inline constexpr int kBpfMaxFds = 4;

enum class BpfOp {
  Hello,
  EdrOpen,
  EdrKinds,
  EdrMaint,
  EdrStatus,
  MfOpen,
  MfConfig,
  MfProtected,
  MfJit,
  MfKillThreaded,
  MfSocketExempt,
  MfMaint,
  MfMark,
  MfEgress,
  MfStatus,
  MfCheckLinks,
  MfShutdown,
  Stop,
  /* PLAN 14.23.3 (D313): the broker hands bpf its end of the collect
     channel, and takes the watchdog's maps (mf_frozen, mf_lease). */
  Peer,
  MfFds
};

/* D313: the requests of the broker's channel; every other request comes
   only on collect's channel. */
bool bpf_control_op(BpfOp op);

struct BpfRequest {
  BpfOp op = BpfOp::Stop;
  nlohmann::json args = nlohmann::json::object();
};

/* Parses and checks one request against the list and its bounds. */
bool parse_bpf_request(std::string_view msg, BpfRequest& out, std::string& err);

/* One message with up to kBpfMaxFds fds. The fds are not closed. */
bool send_packet(int fd, std::string_view msg, const std::vector<int>& fds);
/* 1: a message (fds received are the caller's to close), 0: the peer
   closed, -1: error or timeout (err says which). */
int recv_packet(int fd, std::string& msg, std::vector<int>& fds, int timeout_ms, std::string& err);

/* The child's main ("eclipse-agent child bpf DIR CAPS [pins]"): locks
   itself down, answers requests until stop, a closed channel or stop. */
int bpf_main(const std::string& dir, const std::string& caps_hex, bool pins, const std::atomic<bool>& stop);

}
