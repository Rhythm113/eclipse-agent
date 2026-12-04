/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * DNS query logging (Phase 16) without eBPF, so it builds and is tested
 * everywhere:
 *
 *   parse_dns_query  the question name and type of a DNS query message;
 *                    the answer is never read
 *   qtype_name       A, AAAA, MX, ... or the number
 *   DnsLog           one dns.query event per unique (program, name, type)
 *                    per 10 minutes, later queries folded into a count,
 *                    and at most kDnsPerMinute events a minute; the rest is
 *                    reported once a minute as dns.suppressed
 *   DnsControl       the on/off switch, set by the server with the dns.set
 *                    command and kept in state_dir/dns.json
 *
 * The probes are the EDR ones (bpf/edr.bpf.c, EDR_KIND_DNS); the EDR
 * collector feeds the queries in here. Off by default.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"

namespace eclipse::edr {

/* Limits, shared with the docs and the tests. */
constexpr std::int64_t kDnsWindowMs = 600000;  /* one event per unique query per 10 minutes */
constexpr std::size_t kDnsPerMinute = 600;     /* dns.query events per minute */
constexpr std::size_t kDnsMaxKeys = 4096;      /* unique queries tracked */
constexpr std::size_t kDnsMaxName = 255;       /* wire bytes of a name (RFC 1035) */

/*
 * Reads the first question of a DNS query (QR bit 0, at least one
 * question). qname is lower case without the trailing dot ("." for the
 * root); bytes outside printable ASCII and dots inside a label are
 * written as \DDD. false for a response, a truncated message, a label
 * over 63 bytes, a name over 255 bytes or a compression pointer, which a
 * query's first name never needs.
 */
bool parse_dns_query(const std::uint8_t* data, std::size_t size, std::string& qname, std::uint16_t& qtype);

/* "A", "AAAA", "MX", ... or the decimal number for other types. */
std::string qtype_name(std::uint16_t qtype);

/* One observed query with the process that sent it. */
struct DnsQuery {
  std::string qname;
  std::string qtype;
  std::string path;   /* the program, or [comm] */
  std::string comm;
  std::uint32_t pid = 0;
  std::uint32_t uid = 0;
  std::string user;
  std::string server; /* resolver address */
  std::uint16_t port = 0;
  std::string proto;  /* udp or tcp */
};

/*
 * Deduplication and the per-minute cap. Time is passed in, so the tests
 * drive it. The first query of a key is sent at once with count 1 and
 * opens a 10 minute window; later queries in the window only count. When
 * the window ends with queries counted, one more event carries that count
 * (and the latest process details) and a new window opens. A key quiet
 * for a whole window is forgotten.
 *
 * A new key over the per-minute cap is dropped (not tracked); a window
 * count waits for the next minute instead. Dropped queries are reported
 * as one dns.suppressed event when the minute ends.
 */
class DnsLog {
 public:
  explicit DnsLog(std::size_t per_minute = kDnsPerMinute, std::int64_t window_ms = kDnsWindowMs,
                  std::size_t max_keys = kDnsMaxKeys);

  void add(const DnsQuery& q, std::int64_t now_ms, std::vector<collectors::Event>& out);
  void tick(std::int64_t now_ms, std::vector<collectors::Event>& out);
  void clear();

  std::size_t tracked() const { return keys_.size(); }
  std::uint64_t sent() const { return sent_; }
  std::uint64_t dropped_total() const { return dropped_total_; }

 private:
  struct Entry {
    DnsQuery last;
    std::int64_t window_start = 0;
    std::uint64_t pending = 0; /* queries since the last event */
  };

  bool budget(std::int64_t now_ms, std::vector<collectors::Event>& out);
  void roll(std::int64_t now_ms, std::vector<collectors::Event>& out);
  void emit(const DnsQuery& q, std::uint64_t count, std::int64_t now_ms, std::vector<collectors::Event>& out);

  std::size_t per_minute_;
  std::int64_t window_ms_;
  std::size_t max_keys_;
  std::map<std::string, Entry> keys_;
  std::int64_t minute_ = -1;
  std::size_t minute_count_ = 0;
  std::uint64_t dropped_ = 0; /* this minute */
  std::uint64_t dropped_total_ = 0;
  std::uint64_t sent_ = 0;
};

/*
 * The dns.set switch, thread safe: the session applies commands, the
 * collector reads the state on its own lane. Until the server sets it,
 * agent.conf collectors.dns.enabled decides.
 */
class DnsControl {
 public:
  explicit DnsControl(std::string path);

  /* Reads state_dir/dns.json; without it the default is used. */
  void load(bool default_enabled);

  /* dns.set {"enabled": bool}. Returns {"enabled": bool} or sets error.
     Turning it on fails when DNS logging cannot run here. */
  nlohmann::json apply(const nlohmann::json& args, std::string& error);

  bool enabled() const;
  std::uint64_t generation() const;

  /* Whether the probes can run, set by the collector once it knows. */
  void set_available(bool ok, const std::string& reason);
  bool available() const;
  std::string reason() const;

 private:
  std::string path_;
  mutable std::mutex mu_;
  bool enabled_ = false;
  std::uint64_t gen_ = 1;
  bool available_;
  std::string reason_;
};

}
