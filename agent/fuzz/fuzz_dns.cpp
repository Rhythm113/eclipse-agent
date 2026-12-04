/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for DNS query logging (Phase 16): the question parser on
 * the bytes a process sent to port 53, and the EDR record decoder with a
 * DNS record. The first byte picks the mode:
 *
 *   0  parse_dns_query on the rest
 *   1  edr::decode on the rest, then the parser on its payload
 *   2  DnsLog fed with names from the rest (dedupe and cap)
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "edr/dns.hpp"
#include "edr/edr.hpp"
#include "fuzz.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse;
  fuzz::Input in(data, size);
  const auto mode = in.u8() % 3;
  const std::string text = fuzz::own(in.rest());
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(text.data());
  std::string qname;
  std::uint16_t qtype = 0;

  switch (mode) {
    case 0:
      if (edr::parse_dns_query(bytes, text.size(), qname, qtype)) (void)edr::qtype_name(qtype);
      break;
    case 1: {
      edr::Record r;
      if (edr::decode(text.data(), text.size(), r) && r.kind == edr::Kind::Dns) {
        (void)edr::parse_dns_query(r.payload.data(), r.payload.size(), qname, qtype);
      }
      break;
    }
    default: {
      edr::DnsLog log(4, 1000, 8);
      std::vector<collectors::Event> out;
      std::int64_t now = 0;
      for (std::size_t i = 0; i < text.size(); ++i) {
        edr::DnsQuery q;
        q.qname = std::string(1, text[i]);
        q.qtype = "A";
        q.path = "/p";
        now += static_cast<unsigned char>(text[i]) * 17;
        log.add(q, now, out);
        if (i % 7 == 0) log.tick(now, out);
      }
      break;
    }
  }
  return 0;
}
