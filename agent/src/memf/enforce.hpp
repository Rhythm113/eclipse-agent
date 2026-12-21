/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Memforensics enforce (Phase 23b, PLAN 14.4 and 14.14).
 *
 * STATUS (PLAN 14.18, D234): automatic enforcement is WITHDRAWN. kAutoEnforce
 * is false, so no process is killed, no socket is ended and no address is
 * blocked automatically, whatever the configured mode says. A configured
 * enforce runs as shadow. The description below is the design the kill path
 * returns to: only through the admin approval flow (PLAN 14.19, stage 5) and
 * the measured targets (D247). Kills then need an admin's approval, never
 * an automatic decision.
 *
 * The design, when the kill path is in use, is: after the evidence is collected:
 *
 *   1. ends the attacker's TCP connections with SOCK_DESTROY, inside the
 *      process's own network namespace (a container's sockets are not in
 *      the host's);
 *   2. kills the process with SIGKILL, through a pidfd (D170), and every
 *      descendant started after the trigger. A soft target (protected, or
 *      threaded and not in kill_threaded, D169) is never killed: only its
 *      later descendants are, and only the attacker's sockets end;
 *   3. blocks the remote addresses of its outbound connections for
 *      block_ttl_sec in its own nftables table, inet eclipse_memf, on the
 *      input, output and forward hooks. The agent's own peers, allow_cidrs,
 *      loopback and the clients of inbound connections are never blocked.
 *
 * Blocks are kept in state_dir/memforensics/blocks.json (at most 500) and
 * put back after a restart with the time they have left; the nftables
 * set entries expire by themselves.
 *
 * redact_stack zeroes secrets in a stack slice before a bundle is stored
 * (D174).
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "actions/actions.hpp"
#include "core/config.hpp"
#include "memf/engine.hpp"

namespace eclipse::memf {

namespace enforce_limits {
constexpr std::size_t kMaxBlocks = 500;
constexpr int kMaxKills = 256; /* descendants killed per hit */
}

/* The trigger time in clock ticks since boot (the unit of /proc/PID/stat
   field 22), from a CLOCK_MONOTONIC ns stamp, the monotonic and boot
   clocks now, and the tick rate. slack_ns is taken off (tier C hits are
   seen late). */
std::uint64_t trigger_ticks_at(std::uint64_t hit_ts_ns, std::uint64_t mono_now_ns, std::uint64_t boot_now_ns,
                               long hz, std::uint64_t slack_ns = 0);

/* The descendants of pid (not pid itself) that started at or after
   since_ticks, deepest last. */
std::vector<int> later_descendants(const actions::ProcTable& t, int pid, std::uint64_t since_ticks);

/* The local ports in LISTEN state in /proc/PID/net/tcp or tcp6 text. */
std::set<int> listen_ports(std::string_view text);

/* An address range; IPv4 is kept as IPv4-mapped IPv6 (prefix + 96). */
struct Cidr {
  std::uint8_t addr[16] = {};
  int prefix = 128;
};
/* "10.0.0.0/8", "2001:db8::/32" or a bare address. */
bool parse_cidr(std::string_view text, Cidr& out);
/* A textual address to 16 bytes (IPv4 mapped). */
bool parse_addr16(std::string_view text, std::uint8_t out[16]);
bool cidr_contains(const Cidr& c, const std::uint8_t addr[16]);
/* Loopback, unspecified, link-local or multicast. */
bool never_block(const std::uint8_t addr[16]);
/* The cloud metadata address (169.254.169.254 or fd00:ec2::254), D381. */
bool metadata_addr(const std::uint8_t addr[16]);
/* The network holds a metadata address. */
bool cidr_covers_metadata(const Cidr& c);

struct MemfBlock {
  std::string address; /* canonical text; IPv4 without the mapping */
  int family = 0;
  std::int64_t created_ms = 0;
  std::int64_t until_ms = 0;
  std::string reason;
};

/* The nft -f input for table inet eclipse_memf (always deletes it first;
   with no live blocks it only deletes). */
std::string memf_nft_script(const std::vector<MemfBlock>& blocks, std::int64_t now_ms);

struct Redaction {
  int words = 0; /* 8-byte words zeroed */
  std::vector<std::string> kinds; /* "bearer", "jwt", "secret" */
};
/* Zeroes, in place, the aligned 8-byte words that hold a bearer token, a
   JWT, or the value of a key=value or "key":"value" pair whose key names
   a password, token, secret or session, or matches one of names (fnmatch
   globs, case folded). base is the address of bytes[0]. */
Redaction redact_stack(std::string& bytes, const std::vector<std::string>& names, std::uint64_t base = 0);

/* The remote addresses of the agent's own TCP connections (its server),
   which are never blocked and always pass the egress checks. */
std::vector<std::string> agent_peers(const std::string& proc_root);

/* When agent_peers may reuse its last walk of the agent's fds (Phase 26,
   criterion 3): the same proc root and agent pids, no candidate socket
   (a TCP socket owned by an agent process's uid) the walk did not see, and
   younger than kMaxAgeMs. */
class PeerCache {
 public:
  bool fresh(const std::string& root, const std::vector<int>& pids, const std::set<std::uint64_t>& cand,
             std::int64_t now_ms) const;
  void store(std::string root, std::vector<int> pids, std::set<std::uint64_t> cand, std::set<std::uint64_t> own,
             std::int64_t now_ms);
  const std::set<std::uint64_t>& own() const { return own_; }

  /* The remote addresses of the agent's own connections (agent_peers).
     uids are those of the agent processes; walk returns the socket inodes
     the agent processes hold. A connection passes only when its inode was
     held at the last walk and its uid is an agent uid: socket inodes come
     from a 32-bit counter that wraps and is not checked for reuse, so an
     inode alone does not name a socket (docs/research/phase26-proofs.md,
     P1). Inode 0 (no file: an orphan) is never a candidate. With no uid at
     all (no status readable) it walks every time and checks the inode
     only, as before Phase 26. */
  std::vector<std::string> peers(const std::string& root, const std::vector<int>& pids,
                                 const std::vector<actions::TcpConn>& conns, const std::set<std::uint32_t>& uids,
                                 std::int64_t now_ms, const std::function<std::set<std::uint64_t>()>& walk);

  static constexpr std::int64_t kMaxAgeMs = 300000;

 private:
  std::string root_;
  std::vector<int> pids_;
  std::set<std::uint64_t> seen_;
  std::set<std::uint64_t> own_;
  std::int64_t at_ = 0;
  bool valid_ = false;
};

/* Every uid on the Uid: line of /proc/PID/status (real, effective, saved,
   filesystem). */
std::set<std::uint32_t> status_uids(const std::string& status_text);

/* The soft rule (D169): never kill the process itself. */
bool soft_target(const Hit& h, bool is_protected, bool threaded_not_allowed);

struct EnforceRequest {
  Hit hit;
  std::uint64_t start_ticks = 0;   /* the process's identity */
  std::uint64_t trigger_ticks = 0; /* descendants from here on are killed */
  bool soft = false;
};

/* D234 / PLAN 14.18: automatic enforcement is withdrawn. While this is false
   a configured enforce runs as shadow in userspace and in the kernel, and no
   process is killed and no address is blocked. The kill path comes back only
   with the admin approval flow (PLAN 14.19, stage 5) and the measured targets
   (D247). Set it to true only in code that has that flow. */
inline constexpr bool kAutoEnforce = false;

class Enforcer {
 public:
  Enforcer(std::string proc_root, const std::string& state_dir, std::string nft = "/usr/sbin/nft");

  void configure(const MemforensicsOptions& opt);
  /* Restores the saved blocks. */
  void load(std::int64_t now_ms);
  /* Acts on one hit; returns what was done:
     {"killed": [pid...], "destroyed": n, "blocked": [addr...], "errors": [...]} */
  nlohmann::json act(const EnforceRequest& req, std::int64_t now_ms);
  /* Drops expired blocks from the file. */
  void expire(std::int64_t now_ms);
  /* D234: clears every saved block and the nft table. Used while enforce is
     withdrawn, so an earlier enforce run leaves nothing behind. */
  void withdraw();
  nlohmann::json status(std::int64_t now_ms) const;
  std::size_t blocks() const { return blocks_.size(); }

  /* Overridable for tests. */
  void set_own_peers_for_tests(std::vector<std::string> v) {
    own_for_tests_ = std::move(v);
    own_set_ = true;
  }

 private:
  bool apply(std::int64_t now_ms, std::string& err);
  void save();
  std::vector<std::string> own_peers();
  bool allowed(const std::uint8_t a[16]) const;

  std::string proc_root_;
  std::string path_;
  std::string nft_;
  int ttl_sec_ = 900;
  std::vector<Cidr> allow_;
  std::vector<MemfBlock> blocks_;
  std::vector<std::string> own_for_tests_;
  bool own_set_ = false;
};

}
