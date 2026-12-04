/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the crash parser. Kernel lines (segfault, general
 * protection, traps, BUG, KASAN, stack smashing) and kmsg records carry
 * process names chosen by the crashing program, so the parser sees
 * attacker text. The first byte sets the trust flags of the sender.
 */

#include <cstddef>
#include <cstdint>
#include <string>

#include "collectors/crash.hpp"
#include "fuzz.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::collectors;
  eclipse::fuzz::Input in(data, size);
  const auto bits = in.u8();
  CrashContext ctx;
  ctx.ts = 1700000000000;
  ctx.kernel = (bits & 1) != 0;
  ctx.root = (bits & 2) != 0;
  ctx.pid = (bits & 4) != 0 ? 4242 : 0;
  ctx.identifier = eclipse::fuzz::own(in.part(64));
  ctx.comm = eclipse::fuzz::own(in.part(64));
  ctx.exe = eclipse::fuzz::own(in.part(256));
  ctx.unit = eclipse::fuzz::own(in.part(128));
  if ((bits & 8) != 0) ctx.coredump = {{"COREDUMP_SIGNAL", "11"}, {"COREDUMP_EXE", ctx.exe}};
  const std::string text = eclipse::fuzz::own(in.rest());

  if (auto e = parse_crash_message(text, ctx)) {
    if (e->severity < 0 || e->severity > 10) __builtin_trap();
    (void)e->fields.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
  }
  KmsgRecord rec;
  if (parse_kmsg_record(text, rec)) {
    ctx.kernel = true;
    (void)parse_crash_message(rec.text, ctx);
  }
  return 0;
}
