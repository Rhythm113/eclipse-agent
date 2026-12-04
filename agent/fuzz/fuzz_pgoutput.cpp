/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the PostgreSQL side: pgoutput tuples (row values are
 * application data), LSN text, and the SCRAM messages a server sends
 * during login. The first byte picks the mode. The SCRAM iteration count
 * is kept small here; the parser itself caps it at ten million.
 */

#include <cstddef>
#include <cstdint>
#include <string>

#include "collectors/postgres.hpp"
#include "fuzz.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::collectors;
  eclipse::fuzz::Input in(data, size);
  const auto mode = in.u8() % 3;

  switch (mode) {
    case 0: {
      const std::string raw = eclipse::fuzz::own(in.rest());
      db::Reader r(raw);
      postgres::Tuple t;
      while (!r.bad && !r.s.empty()) {
        if (!postgres::parse_tuple(r, t)) break;
        if (t.values.size() != t.unknown.size()) __builtin_trap();
      }
      break;
    }
    case 1: {
      const std::string text = eclipse::fuzz::own(in.rest());
      std::uint64_t lsn = 0;
      if (postgres::parse_lsn(text, lsn)) {
        std::uint64_t back = 0;
        if (!postgres::parse_lsn(postgres::lsn_text(lsn), back) || back != lsn) __builtin_trap();
      }
      (void)postgres::pg_time_ms(static_cast<std::int64_t>(lsn));
      break;
    }
    default: {
      postgres::Scram s("", "secret", "clientnonce");
      const std::string nonce = eclipse::fuzz::own(in.part(64));
      const std::string salt = eclipse::fuzz::own(in.part(64));
      const unsigned iter = 1 + in.u8() % 16;
      const std::string server_final = eclipse::fuzz::own(in.rest());
      const std::string first = "r=clientnonce" + nonce + ",s=" + salt + ",i=" + std::to_string(iter);
      std::string out, err;
      if (s.client_final(first, out, err)) (void)s.verify(server_final);
      break;
    }
  }
  return 0;
}
