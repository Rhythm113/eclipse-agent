/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the Phase 23 memory forensics parsers. /proc of a
 * hostile process, the audit stream and the ring buffer all reach these
 * parsers, and a crash here takes the agent down while a process may be
 * frozen. The first byte picks the parser:
 *
 *   0 maps (and classify_addr, check_origins)   6 ring buffer hit
 *   1 stat                                       7 ring buffer tamper
 *   2 status                                     8 audit SYSCALL record
 *   3 an fd link                                 9 audit SOCKADDR record
 *   4 environ                                   10 paths and programs
 *   5 evidence bundle (decode, then re-encode)
 */

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "fuzz.hpp"
#include "memf/bundle.hpp"
#include "memf/engine.hpp"
#include "memf/procfs.hpp"
#include "memf_events.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::memf;
  eclipse::fuzz::Input in(data, size);
  const auto which = in.u8() % 11;

  switch (which) {
    case 0: {
      std::uint64_t addr = 0;
      for (int i = 0; i < 8; ++i) addr = (addr << 8) | in.u8();
      const std::string text = eclipse::fuzz::own(in.rest());
      bool trunc = false;
      auto maps = parse_maps(text, &trunc);
      (void)find_map(maps, addr);
      std::uint64_t start = 0, end = 0;
      (void)classify_addr(maps, addr, &start, &end);
      Hit h;
      h.flags = (addr & 1) ? MF_F_UNCHECKED : (MF_F_BUSY | MF_F_JIT);
      h.origins = {{addr, 0, 0, MF_O_IP, 0}, {addr + 8, 0, 0, MF_O_RET, 0}, {addr ^ 0xfff, 0, 0, MF_O_FRAME, 0}};
      (void)check_origins(h, maps);
      (void)judge(h.signals, 0, h.flags, false);
      for (const auto& m : maps) {
        (void)m.anonymous();
        (void)m.memfd();
        (void)m.stack();
        (void)m.heap();
        (void)m.deleted();
        (void)m.special();
      }
      break;
    }
    case 1: {
      Stat st;
      (void)parse_stat(eclipse::fuzz::own(in.rest()), st);
      break;
    }
    case 2: {
      Status st;
      (void)parse_status(eclipse::fuzz::own(in.rest()), st);
      break;
    }
    case 3:
      (void)parse_fd_link(eclipse::fuzz::own(in.rest()));
      break;
    case 4: {
      bool trunc = false;
      (void)parse_environ(eclipse::fuzz::own(in.rest()), &trunc);
      break;
    }
    case 5: {
      Bundle b;
      std::string err;
      if (decode(eclipse::fuzz::own(in.rest()), b, err)) {
        Bundle again;
        (void)decode(encode(b), again, err);
      }
      break;
    }
    case 6:
    case 7: {
      /* Records arrive at their struct size; pad short inputs so most
         runs reach the decoder, and keep the raw size on odd selectors. */
      const auto raw = in.rest();
      const std::size_t want = which == 6 ? sizeof(mf_hit) : sizeof(mf_tamper);
      std::vector<char> buf(raw.size() < want ? want : raw.size());
      std::memcpy(buf.data(), raw.data(), raw.size());
      const std::size_t n = (raw.size() & 1) ? raw.size() : buf.size();
      (void)record_type(buf.data(), n);
      Hit h;
      if (decode_hit(buf.data(), n, h)) {
        (void)hit_fields(h, "shadow", 'A');
        (void)would(h, 'A', true, true);
        (void)outbound(h);
        (void)connect_addr(h);
        (void)signal_names(h.signals | h.prior);
      }
      Tamper t;
      if (decode_tamper(buf.data(), n, t)) (void)tamper_kind_name(t.kind);
      break;
    }
    case 8: {
      const std::string text = eclipse::fuzz::own(in.rest());
      (void)audit_serial(text);
      AuditSyscall s;
      (void)parse_audit_syscall(text, s);
      break;
    }
    case 9: {
      const std::string text = eclipse::fuzz::own(in.rest());
      AuditSockaddr a;
      (void)parse_audit_sockaddr(text, a);
      break;
    }
    case 10: {
      const std::string cwd = eclipse::fuzz::own(in.part(1024));
      const std::string path = eclipse::fuzz::own(in.rest());
      const std::string joined = join_path(cwd, path);
      (void)temp_path(joined);
      (void)s8_program(joined, {"sh", cwd});
      (void)kthread_name(path);
      (void)printable(path, 64);
      (void)secret_env_name(path);
      break;
    }
  }
  return 0;
}
