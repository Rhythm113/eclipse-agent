/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Kernel audit netlink helpers shared by the kernel module collector and
 * the command monitor (Phase 20). Structures come from <linux/audit.h>;
 * nothing links against libaudit. The agent reads records from the audit
 * multicast group (read-only, next to auditd and journald) and adds its
 * own syscall rules on the control socket.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

struct audit_status;

namespace eclipse::collectors::audit {

constexpr std::uint32_t kArchX86_64 = 0xC000003E;
constexpr std::uint32_t kArchI386 = 0x40000003;
constexpr std::uint32_t kArchAarch64 = 0xC00000B7;

/* The audit arches this build adds rules for: x86_64 and i386 on x86_64,
   aarch64 on arm64; empty on anything else. */
std::vector<std::uint32_t> native_arches();

/* One request on the control socket. For AUDIT_GET the status is copied
   into reply; otherwise the kernel ack decides. 0 or an errno value. */
int request(int fd, std::uint16_t type, const void* data, std::size_t len, std::uint32_t seq, audit_status* reply);

/* A field of a rule: AUDIT_* field, AUDIT_EQUAL or AUDIT_NOT_EQUAL, value. */
struct RuleField {
  std::uint32_t field;
  std::uint32_t op;
  std::uint32_t value;
};

/* Adds (or with remove, deletes) an exit filter rule "always" for the
   syscalls of one arch with the extra fields and the key. EEXIST on add
   and ENOENT on delete count as success. 0 or an errno value. */
int exit_rule(int ctl_fd, bool remove, std::uint32_t arch, const std::vector<std::uint64_t>& syscalls,
              const std::vector<RuleField>& extra, const std::string& key);

/* D314: whether an exit rule is one of the collectors' own (the module,
   command and memforensics keys, with their fixed syscalls and fields).
   The broker sets no other rule for the collect process. */
bool rule_allowed(std::uint32_t arch, const std::vector<std::uint64_t>& syscalls, const std::vector<RuleField>& extra,
                  const std::string& key);

/* Control and multicast sockets. In the collect process the multicast
   socket comes bound from the broker, ctl is a placeholder, and
   exit_rule goes to the broker (D314). */
struct Sockets {
  int ctl = -1;   /* requests, SO_RCVTIMEO 2 s */
  int mcast = -1; /* records, non-blocking */
  bool locked = false; /* audit is locked (enabled 2): rules cannot change */
  bool enabled_now = false; /* open() turned audit on */
};

/* Opens both sockets, turning audit on when it is off (records are only
   produced while it is on). On failure both are closed and err says why. */
bool open(Sockets& s, std::string& err);
void close(Sockets& s);

/* Reads the waiting records; fn gets the netlink type and the text without
   its trailing NUL or newline. false on a fatal socket error (err). */
bool read(int mcast_fd, const std::function<void(int type, std::string_view text)>& fn, std::string& err);

/* Audit writes strings with unsafe characters as hex. */
bool is_hex(std::string_view s);
std::string hex_decode(std::string_view s);

/* The value of field key in an audit record, raw (quotes kept), or empty.
   Used where quoting matters: a quoted value is literal, an unquoted one
   may be hex. */
std::string_view raw_field(std::string_view rest, std::string_view key);

/* A field value decoded the audit way: "x" is x, unquoted hex is decoded,
   anything else is taken as is. */
std::string decode_value(std::string_view raw);

}
