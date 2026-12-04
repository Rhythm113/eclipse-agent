/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * DNS query logging (Phase 16): the question parser, qtype names, the
 * per-key deduplication and per-minute cap, the dns.set switch, the EDR
 * record decoder for DNS records and the "dns" status section of the EDR
 * collector with a fake probe.
 */

#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "check.hpp"
#include "collectors/edr.hpp"
#include "core/fsutil.hpp"
#include "edr/dns.hpp"
#include "edr/edr.hpp"
#include "edr_events.h"

using namespace eclipse;
using namespace eclipse::collectors;
using nlohmann::json;

namespace {

/* A query message: header (id 0x1234, RD, one question), the labels, the
   type and class IN. */
std::vector<std::uint8_t> query(const std::vector<std::string>& labels, std::uint16_t type,
                                std::uint8_t flags = 0x01) {
  std::vector<std::uint8_t> m = {0x12, 0x34, flags, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
  for (const auto& l : labels) {
    m.push_back(static_cast<std::uint8_t>(l.size()));
    m.insert(m.end(), l.begin(), l.end());
  }
  m.push_back(0);
  m.push_back(static_cast<std::uint8_t>(type >> 8));
  m.push_back(static_cast<std::uint8_t>(type & 0xff));
  m.push_back(0);
  m.push_back(1);
  return m;
}

bool parse(const std::vector<std::uint8_t>& m, std::string& name, std::uint16_t& type) {
  return edr::parse_dns_query(m.data(), m.size(), name, type);
}

edr::DnsQuery q(const std::string& path, const std::string& name, const std::string& type = "A") {
  edr::DnsQuery d;
  d.qname = name;
  d.qtype = type;
  d.path = path;
  d.comm = "t";
  d.pid = 10;
  d.uid = 1000;
  d.user = "alice";
  d.server = "127.0.0.53";
  d.port = 53;
  d.proto = "udp";
  return d;
}

std::vector<Event> of_type(const std::vector<Event>& ev, const std::string& type) {
  std::vector<Event> out;
  for (const auto& e : ev) {
    if (e.type == type) out.push_back(e);
  }
  return out;
}

std::string temp_dir() {
  char tmpl[] = "/tmp/eclipse-dns-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? d : "/tmp";
}

class DnsProbe : public edr::Probe {
 public:
  explicit DnsProbe(std::uint32_t* kinds) : kinds_(kinds) {}
  int fd() const override { return -1; }
  int consume(const std::function<void(const void*, std::size_t)>& fn) override {
    (void)fn;
    return 0;
  }
  bool set_kinds(std::uint32_t k) override {
    *kinds_ = k;
    return true;
  }
  std::uint64_t drops() const override { return 0; }
  std::vector<edr::ProbeState> probes() const override { return {}; }
  std::vector<edr::ProbeState> dns_probes() const override {
    const bool on = (*kinds_ & EDR_KIND_DNS) != 0;
    return {{"udp_sendmsg", on, on ? "" : edr::kDnsProbeOff}, {"tcp_sendmsg", false, "attach failed: test"}};
  }

 private:
  std::uint32_t* kinds_;
};

}

TEST_CASE("dns parse simple queries") {
  std::string name;
  std::uint16_t type = 0;
  CHECK(parse(query({"Example", "COM"}, 1), name, type));
  CHECK_EQ(name, std::string("example.com"));
  CHECK_EQ(type, 1u);
  CHECK(parse(query({"_ldap", "_tcp", "dc", "corp"}, 33), name, type));
  CHECK_EQ(name, std::string("_ldap._tcp.dc.corp"));
  CHECK_EQ(type, 33u);
  /* The root. */
  CHECK(parse(query({}, 2), name, type));
  CHECK_EQ(name, std::string("."));
  /* Trailing bytes (an EDNS OPT record) are ignored. */
  auto m = query({"a", "b"}, 28);
  m.insert(m.end(), {0x00, 0x00, 0x29, 0x10, 0x00, 0, 0, 0, 0, 0, 0});
  m[11] = 1;
  CHECK(parse(m, name, type));
  CHECK_EQ(name, std::string("a.b"));
  CHECK_EQ(type, 28u);
}

TEST_CASE("dns parse escapes odd bytes") {
  std::string name;
  std::uint16_t type = 0;
  CHECK(parse(query({std::string("a.b"), std::string("x y\\"), std::string("\x01\xff", 2)}, 16), name, type));
  CHECK_EQ(name, std::string("a\\046b.x\\032y\\092.\\001\\255"));
}

TEST_CASE("dns parse refuses responses, pointers and broken messages") {
  std::string name = "old";
  std::uint16_t type = 9;
  /* A response. */
  CHECK(!parse(query({"a"}, 1, 0x81), name, type));
  CHECK(name.empty());
  CHECK_EQ(type, 0u);
  /* No question. */
  auto m = query({"a"}, 1);
  m[5] = 0;
  CHECK(!parse(m, name, type));
  /* A compression pointer in place of a label, and an extended label type. */
  m = query({"a"}, 1);
  m.insert(m.begin() + 14, {0xC0, 0x0C});
  CHECK(!parse(m, name, type));
  m = query({"a"}, 1);
  m[12] = 0x41;
  CHECK(!parse(m, name, type));
  /* Every truncation of a valid query fails. */
  const auto full = query({"www", "example", "org"}, 1);
  for (std::size_t n = 0; n < full.size() - 2; ++n) {
    std::vector<std::uint8_t> cut(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(n));
    CHECK(!parse(cut, name, type));
  }
  CHECK(parse(full, name, type));
  CHECK(!edr::parse_dns_query(nullptr, 40, name, type));
}

TEST_CASE("dns parse label and name length limits") {
  std::string name;
  std::uint16_t type = 0;
  /* 63 byte labels are fine; 64 has the 0x40 bit set and is refused. */
  CHECK(parse(query({std::string(63, 'a')}, 1), name, type));
  CHECK_EQ(name.size(), 63u);
  CHECK(!parse(query({std::string(64, 'a')}, 1), name, type));
  /* 255 wire bytes is the most: 3 x (1 + 63) + (1 + 61) + 1. */
  const std::string l(63, 'b');
  CHECK(parse(query({l, l, l, std::string(61, 'c')}, 1), name, type));
  CHECK_EQ(name.size(), 253u);
  CHECK(!parse(query({l, l, l, std::string(62, 'c')}, 1), name, type));
  CHECK(!parse(query({l, l, l, l, l}, 1), name, type));
  /* The longest query fits the probe's copy. */
  CHECK(query({l, l, l, std::string(61, 'c')}, 1).size() + 2 <= static_cast<std::size_t>(EDR_DNS_MAX));
}

TEST_CASE("dns qtype names") {
  CHECK_EQ(edr::qtype_name(1), std::string("A"));
  CHECK_EQ(edr::qtype_name(28), std::string("AAAA"));
  CHECK_EQ(edr::qtype_name(15), std::string("MX"));
  CHECK_EQ(edr::qtype_name(16), std::string("TXT"));
  CHECK_EQ(edr::qtype_name(12), std::string("PTR"));
  CHECK_EQ(edr::qtype_name(65), std::string("HTTPS"));
  CHECK_EQ(edr::qtype_name(255), std::string("ANY"));
  CHECK_EQ(edr::qtype_name(0), std::string("0"));
  CHECK_EQ(edr::qtype_name(65280), std::string("65280"));
}

TEST_CASE("dns log dedupes per program, name and type") {
  edr::DnsLog log(100, 600000, 100);
  std::vector<Event> out;
  const std::int64_t t0 = 1700000000000 - (1700000000000 % 60000);
  log.add(q("/usr/bin/curl", "example.com"), t0, out);
  CHECK_EQ(out.size(), 1u);
  if (!out.empty()) {
    const auto& e = out[0];
    CHECK_EQ(e.category, std::string("dns"));
    CHECK_EQ(e.type, std::string("dns.query"));
    CHECK_EQ(e.severity, 1);
    for (const char* f : {"qname", "qtype", "path", "comm", "pid", "uid", "user", "server", "port", "proto", "count"}) {
      CHECK(e.fields.contains(f));
    }
    CHECK_EQ(e.fields["qname"].get<std::string>(), std::string("example.com"));
    CHECK_EQ(e.fields["count"].get<int>(), 1);
    CHECK_EQ(e.raw, std::string("DNS query A example.com by /usr/bin/curl to 127.0.0.53:53/udp"));
  }
  out.clear();
  /* Same key: folded. Another type, name or program: new events. */
  for (int i = 0; i < 5; ++i) log.add(q("/usr/bin/curl", "example.com"), t0 + 1000 + i, out);
  CHECK(out.empty());
  log.add(q("/usr/bin/curl", "example.com", "AAAA"), t0 + 2000, out);
  log.add(q("/usr/bin/curl", "example.org"), t0 + 2000, out);
  log.add(q("/usr/bin/wget", "example.com"), t0 + 2000, out);
  CHECK_EQ(out.size(), 3u);
  CHECK_EQ(log.tracked(), 4u);
  out.clear();

  /* Window end: the folded count goes out once. */
  log.tick(t0 + 599999, out);
  CHECK(out.empty());
  log.tick(t0 + 600000, out);
  auto ev = of_type(out, "dns.query");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["count"].get<int>(), 5);
    CHECK(ev[0].raw.find("(5 times)") != std::string::npos);
  }
  /* The other keys are still in their window. */
  CHECK_EQ(log.tracked(), 4u);
  out.clear();
  /* Quiet for a whole window: forgotten. */
  log.tick(t0 + 1200000, out);
  CHECK(out.empty());
  CHECK_EQ(log.tracked(), 0u);
  CHECK_EQ(log.sent(), 5u);
}

TEST_CASE("dns log query after the window is sent with the folded count") {
  edr::DnsLog log(100, 600000, 100);
  std::vector<Event> out;
  const std::int64_t t0 = 1700000000000;
  log.add(q("/bin/x", "a.example"), t0, out);
  log.add(q("/bin/x", "a.example"), t0 + 10, out);
  log.add(q("/bin/x", "a.example"), t0 + 600000, out);
  CHECK_EQ(out.size(), 2u);
  if (out.size() == 2) CHECK_EQ(out[1].fields["count"].get<int>(), 2);
}

TEST_CASE("dns log caps events per minute") {
  edr::DnsLog log(3, 600000, 100);
  std::vector<Event> out;
  const std::int64_t t0 = 1700000000000 - (1700000000000 % 60000);
  for (int i = 0; i < 10; ++i) log.add(q("/bin/x", "h" + std::to_string(i) + ".example"), t0 + i, out);
  CHECK_EQ(of_type(out, "dns.query").size(), 3u);
  CHECK(of_type(out, "dns.suppressed").empty());
  CHECK_EQ(log.dropped_total(), 7u);
  CHECK_EQ(log.tracked(), 3u);
  out.clear();
  /* The next minute reports the drop once. */
  log.tick(t0 + 60000, out);
  auto sup = of_type(out, "dns.suppressed");
  CHECK_EQ(sup.size(), 1u);
  if (!sup.empty()) {
    CHECK_EQ(sup[0].category, std::string("dns"));
    CHECK_EQ(sup[0].severity, 2);
    CHECK_EQ(sup[0].fields["dropped"].get<int>(), 7);
    CHECK_EQ(sup[0].fields["limit_per_minute"].get<int>(), 3);
  }
  out.clear();
  log.tick(t0 + 120000, out);
  CHECK(out.empty());
  /* Dropped keys were not tracked, so they are sent later. */
  log.add(q("/bin/x", "h9.example"), t0 + 120001, out);
  CHECK_EQ(of_type(out, "dns.query").size(), 1u);
}

TEST_CASE("dns log window counts wait for budget") {
  edr::DnsLog log(2, 1000, 100);
  std::vector<Event> out;
  const std::int64_t t0 = 1700000000000 - (1700000000000 % 60000);
  log.add(q("/bin/x", "a"), t0, out);
  log.add(q("/bin/x", "b"), t0, out);
  log.add(q("/bin/x", "a"), t0 + 10, out);
  log.add(q("/bin/x", "b"), t0 + 10, out);
  CHECK_EQ(out.size(), 2u);
  out.clear();
  log.tick(t0 + 2000, out); /* windows over, minute budget spent */
  CHECK(out.empty());
  CHECK_EQ(log.tracked(), 2u);
  log.tick(t0 + 60000, out);
  CHECK_EQ(of_type(out, "dns.query").size(), 2u);
  CHECK(of_type(out, "dns.suppressed").empty());
}

TEST_CASE("dns log key table is bounded") {
  edr::DnsLog log(1000, 1000, 4);
  std::vector<Event> out;
  const std::int64_t t0 = 1700000000000 - (1700000000000 % 60000);
  for (int i = 0; i < 6; ++i) log.add(q("/bin/x", "n" + std::to_string(i)), t0, out);
  CHECK_EQ(log.tracked(), 4u);
  CHECK_EQ(log.dropped_total(), 2u);
  /* Idle expired keys make room. */
  out.clear();
  log.add(q("/bin/x", "late"), t0 + 5000, out);
  CHECK_EQ(of_type(out, "dns.query").size(), 1u);
  CHECK_EQ(log.tracked(), 1u);
  log.clear();
  CHECK_EQ(log.tracked(), 0u);
}

TEST_CASE("dns control apply, store and load") {
  const std::string dir = temp_dir();
  const std::string path = dir + "/dns.json";
  edr::DnsControl c(path);
  c.load(false);
  CHECK(!c.enabled());
  std::string err;
  CHECK(c.apply({{"enabled", "yes"}}, err).is_null());
  CHECK_EQ(err, std::string("enabled must be true or false"));
  err.clear();
  CHECK(c.apply(json::array(), err).is_null());
  CHECK(!err.empty());
  err.clear();
  const auto gen = c.generation();
#if defined(ECLIPSE_HAVE_EDR)
  auto r = c.apply({{"enabled", true}}, err);
  CHECK(err.empty());
  CHECK_EQ(r["enabled"].get<bool>(), true);
  CHECK(c.enabled());
  CHECK(c.generation() != gen);
  CHECK(std::filesystem::exists(path));
  CHECK((std::filesystem::status(path).permissions() & std::filesystem::perms::all) ==
        (std::filesystem::perms::owner_read | std::filesystem::perms::owner_write));
  /* The stored state wins over the agent.conf default. */
  edr::DnsControl again(path);
  again.load(false);
  CHECK(again.enabled());
  /* Unavailable: turning on fails with the reason, turning off works. */
  c.set_available(false, "no BTF");
  CHECK(!c.available());
  CHECK(c.apply({{"enabled", true}}, err).is_null());
  CHECK_EQ(err, std::string("DNS logging is unavailable: no BTF"));
  err.clear();
  r = c.apply({{"enabled", false}}, err);
  CHECK(err.empty());
  CHECK(!c.enabled());
  c.set_available(true, {});
  CHECK(c.available());
  CHECK(c.reason().empty());
#else
  CHECK(!c.available());
  CHECK(c.apply({{"enabled", true}}, err).is_null());
  CHECK_EQ(err, std::string("DNS logging is unavailable: built without eBPF support"));
  c.set_available(true, {});
  CHECK(!c.available());
  err.clear();
  CHECK_EQ(c.apply({{"enabled", false}}, err)["enabled"].get<bool>(), false);
  CHECK(err.empty());
  (void)gen;
#endif
  /* A broken file falls back to the default. */
  fs::write_file_atomic(path, "{not json", 0600);
  edr::DnsControl broken(path);
  broken.load(true);
  CHECK(broken.enabled());
  std::filesystem::remove_all(dir);
}

TEST_CASE("dns decode records") {
  edr_dns d{};
  d.h.type = EDR_EV_DNS;
  d.h.pid = 77;
  d.h.uid = 1000;
  std::memcpy(d.h.comm, "dig", 3);
  d.family = AF_INET;
  d.rport = 53;
  d.proto = IPPROTO_UDP;
  const std::uint8_t ip[4] = {127, 0, 0, 53};
  std::memcpy(d.raddr, ip, 4);
  const auto m = query({"example", "com"}, 15);
  std::memcpy(d.data, m.data(), m.size());
  d.len = static_cast<std::uint32_t>(m.size());
  edr::Record r;
  CHECK(edr::decode(&d, sizeof(d), r));
  CHECK(r.kind == edr::Kind::Dns);
  CHECK_EQ(r.pid, 77u);
  CHECK_EQ(r.raddr, std::string("127.0.0.53"));
  CHECK_EQ(r.rport, 53u);
  CHECK_EQ(r.proto, std::string("udp"));
  CHECK_EQ(r.payload.size(), m.size());
  std::string name;
  std::uint16_t type = 0;
  CHECK(edr::parse_dns_query(r.payload.data(), r.payload.size(), name, type));
  CHECK_EQ(name, std::string("example.com"));
  CHECK_EQ(edr::qtype_name(type), std::string("MX"));

  /* TCP: the 2 byte length prefix is removed. */
  edr_dns t = d;
  t.proto = IPPROTO_TCP;
  t.prefixed = 1;
  t.data[0] = 0;
  t.data[1] = static_cast<std::uint8_t>(m.size());
  std::memcpy(t.data + 2, m.data(), m.size());
  t.len = static_cast<std::uint32_t>(m.size() + 2);
  edr::Record rt;
  CHECK(edr::decode(&t, sizeof(t), rt));
  CHECK_EQ(rt.proto, std::string("tcp"));
  CHECK(edr::parse_dns_query(rt.payload.data(), rt.payload.size(), name, type));
  CHECK_EQ(name, std::string("example.com"));

  /* Short records, an odd family and an empty payload are refused. */
  edr::Record bad;
  CHECK(!edr::decode(&d, sizeof(d) - 1, bad));
  edr_dns f = d;
  f.family = 99;
  CHECK(!edr::decode(&f, sizeof(f), bad));
  edr_dns e = t;
  e.len = 2;
  CHECK(!edr::decode(&e, sizeof(e), bad));
  /* A length over the buffer is clamped. */
  edr_dns big = d;
  big.len = 100000;
  CHECK(edr::decode(&big, sizeof(big), bad));
  CHECK_EQ(bad.payload.size(), static_cast<std::size_t>(EDR_DNS_MAX));
}

TEST_CASE("dns collector section and events") {
  const std::string dir = temp_dir();
  auto control = std::make_shared<edr::Control>(dir + "/edr.json");
  control->load();
  auto dns = std::make_shared<edr::DnsControl>(dir + "/dns.json");
  dns->load(false);
  std::uint32_t kinds = 999;
  EdrOptions opt;
  EdrCollector col(opt, control, dns);
  col.set_probe(std::make_unique<DnsProbe>(&kinds));
  Sink sink;
  const std::int64_t t0 = 1700000000000 - (1700000000000 % 60000);

  col.tick(t0, sink);
  CHECK_EQ(kinds, 0u);
  auto sec = sink.sections()["dns"];
  CHECK_EQ(sec["enabled"].get<bool>(), false);
#if defined(ECLIPSE_HAVE_EDR)
  CHECK_EQ(sec["available"].get<bool>(), true);
  CHECK(!sec.contains("error"));
#else
  /* Built without eBPF (Ubuntu 18.04): DNS logging says why it is off. */
  CHECK_EQ(sec["available"].get<bool>(), false);
  CHECK(sec.contains("error"));
  std::string off_err;
  dns->apply({{"enabled", true}}, off_err);
  CHECK(!off_err.empty());
  CHECK_EQ(dns->enabled(), false);
#endif
  CHECK_EQ(sec["active"].get<bool>(), false);
  CHECK_EQ(sec["probes"].size(), 2u);
  for (const char* f : {"sent", "suppressed", "tracked", "unparsed"}) CHECK(sec.contains(f));
  CHECK(sink.take_changed());

  edr::Record r;
  r.kind = edr::Kind::Dns;
  r.pid = static_cast<std::uint32_t>(::getpid());
  r.uid = static_cast<std::uint32_t>(::getuid());
  r.comm = "dig";
  r.raddr = "10.0.0.2";
  r.rport = 53;
  r.proto = "udp";
  const auto m = query({"Example", "net"}, 28);
  r.payload.assign(m.begin(), m.end());
  /* Off: queries are ignored. */
  col.handle(r, t0 + 100, sink);
  std::vector<Sample> samples;
  std::vector<Event> ev;
  sink.drain(samples, ev);
  CHECK(of_type(ev, "dns.query").empty());

#if defined(ECLIPSE_HAVE_EDR)
  std::string err;
  dns->apply({{"enabled", true}}, err);
  CHECK(err.empty());
  col.tick(t0 + 5000, sink);
  CHECK_EQ(kinds, static_cast<std::uint32_t>(EDR_KIND_DNS));
  sec = sink.sections()["dns"];
  CHECK_EQ(sec["enabled"].get<bool>(), true);
  CHECK_EQ(sec["active"].get<bool>(), true);
  CHECK(sink.take_changed());

  col.handle(r, t0 + 5100, sink);
  col.handle(r, t0 + 5200, sink);
  edr::Record junk = r;
  junk.payload = {1, 2, 3};
  col.handle(junk, t0 + 5300, sink);
  ev.clear();
  sink.drain(samples, ev);
  auto qs = of_type(ev, "dns.query");
  CHECK_EQ(qs.size(), 1u);
  if (!qs.empty()) {
    CHECK_EQ(qs[0].fields["qname"].get<std::string>(), std::string("example.net"));
    CHECK_EQ(qs[0].fields["qtype"].get<std::string>(), std::string("AAAA"));
    CHECK_EQ(qs[0].fields["server"].get<std::string>(), std::string("10.0.0.2"));
    CHECK_EQ(qs[0].fields["proto"].get<std::string>(), std::string("udp"));
    CHECK_EQ(qs[0].fields["comm"].get<std::string>(), std::string("dig"));
    CHECK(!qs[0].fields["path"].get<std::string>().empty());
  }
  col.tick(t0 + 10000, sink);
  sec = sink.sections()["dns"];
  CHECK_EQ(sec["sent"].get<int>(), 1);
  CHECK_EQ(sec["tracked"].get<int>(), 1);
  CHECK_EQ(sec["unparsed"].get<int>(), 1);

  /* Off again: probes masked, the table dropped. */
  dns->apply({{"enabled", false}}, err);
  col.tick(t0 + 15000, sink);
  CHECK_EQ(kinds, 0u);
  sec = sink.sections()["dns"];
  CHECK_EQ(sec["active"].get<bool>(), false);
  CHECK_EQ(sec["tracked"].get<int>(), 0);
#endif
  std::filesystem::remove_all(dir);
}

TEST_CASE("dns collector reports a probe that cannot attach") {
  auto control = std::make_shared<edr::Control>("/nonexistent/edr.json");
  auto dns = std::make_shared<edr::DnsControl>("/nonexistent/dns.json");
  EdrOptions opt;
  opt.enabled = false;
  EdrCollector col(opt, control, dns);
  Sink sink;
  /* EDR off and DNS off: no probes, and still a section. */
  col.tick(1700000000000, sink);
  auto sec = sink.sections()["dns"];
  CHECK(!sink.sections().contains("edr"));
  CHECK_EQ(sec["enabled"].get<bool>(), false);
  CHECK_EQ(sec["active"].get<bool>(), false);
  CHECK(sec.contains("available"));
  if (!sec["available"].get<bool>()) CHECK(!sec["error"].get<std::string>().empty());
}
