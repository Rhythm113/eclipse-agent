/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Fuzz target for the line oriented log parsers: syslog and sshd lines,
 * web access and error logs (the request line is remote input), audit
 * records, apt history, the web shell content scan, and (Phase 26a) one
 * journal entry through the shared reader's pre-filters to the ssh, crash
 * and syslog handlers. The first byte picks the parser.
 */

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string>

#include "collectors/crash.hpp"
#include "collectors/journal.hpp"
#include "collectors/modules.hpp"
#include "collectors/ssh.hpp"
#include "collectors/syslog.hpp"
#include "collectors/updates.hpp"
#include "collectors/web.hpp"
#include "fuzz.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace eclipse::collectors;
  eclipse::fuzz::Input in(data, size);
  const auto which = in.u8() % 9;
  const std::string text = eclipse::fuzz::own(in.rest());
  const std::int64_t now = 1762800000000;

  switch (which) {
    case 0: {
      SyslogLine l;
      if (parse_syslog_line(text, now, l)) (void)parse_sshd_message(l.message, l.ts);
      (void)parse_sshd_message(text, now);
      break;
    }
    case 1: {
      AccessLine a;
      if (parse_access_line(text, a)) {
        (void)strip_query(a.target);
        (void)attack_kind(a.target, a.user_agent);
      }
      std::int64_t ms = 0;
      (void)parse_clf_time(text, ms);
      break;
    }
    case 2: {
      ErrorLine e;
      (void)parse_error_line(text, e);
      (void)url_decode_lower(text);
      (void)attack_kind(text, text);
      break;
    }
    case 3: {
      std::int64_t ts = 0;
      std::uint64_t serial = 0;
      std::string_view rest;
      if (parse_audit_header(text, ts, serial, rest)) {
        auto f = parse_audit_fields(rest);
        if (f.count("arch") && f.count("syscall")) (void)module_syscall(0xc000003e, std::strtoull(f["syscall"].c_str(), nullptr, 10));
      }
      (void)taint_letters(text.empty() ? 0 : static_cast<std::uint64_t>(text.size()) * 0x9e3779b97f4a7c15ULL);
      break;
    }
    case 4: {
      AptHistory h = parse_apt_history(text);
      if (h.consumed > text.size()) __builtin_trap();
      for (const auto& t : h.transactions) (void)apt_events(t);
      break;
    }
    case 5: {
      auto colon = text.find(':');
      if (colon == std::string::npos) colon = 0;
      (void)parse_apt_packages(std::string_view(text).substr(0, colon), std::string_view(text).substr(colon));
      (void)parse_apt_simulation(text);
      break;
    }
    case 6: {
      (void)shell_indicators(text);
      std::string ext;
      (void)watched_extension(text, ext);
      (void)parse_gc_maxlifetime(text);
      break;
    }
    case 8: {
      /* Phase 26a: one journal entry through the shared reader's
         pre-filters to the ssh, crash and syslog handlers, and the
         journal folder's file names. */
      (void)journal::active_name(text);
      Sink sink;
      eclipse::StateStore state("");
      journal::Feed feed(&state, false);
      eclipse::SshOptions so;
      SshCollector ssh(so, nullptr);
      eclipse::CrashOptions co;
      CrashCollector crash(co, nullptr);
      auto control = std::make_shared<SyslogControl>("");
      eclipse::SyslogOptions yo;
      control->load(yo);
      SyslogCollector sys(control, yo, true, nullptr);
      feed.subscribe(journal::Feed::Who::Ssh, SshCollector::journal_wants,
                     [&](const nlohmann::json& e, Sink& s) { ssh.handle_journal_entry(e, s); });
      feed.subscribe(
          journal::Feed::Who::Crash,
          [](const nlohmann::json& e) { return crash_candidate(journal::field_of(e, "MESSAGE")); },
          [&](const nlohmann::json& e, Sink& s) { crash.handle_journal_entry(e, s); });
      feed.subscribe(
          journal::Feed::Who::Syslog, [&](const nlohmann::json& e) { return sys.journal_wants(e); },
          [&](const nlohmann::json& e, Sink& s) { sys.handle_journal_entry(e, s); });
      auto j = nlohmann::json::parse(text, nullptr, false);
      if (j.is_object()) feed.dispatch(j, sink);
      break;
    }
    default:
      (void)parse_utmp(text);
      break;
  }
  return 0;
}
