/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Kernel module collector. Real-time load and unload events come from
 * the kernel audit subsystem: the agent installs its own syscall rule
 * (init_module, finit_module, delete_module, key eclipse_mod) and reads
 * records from the audit multicast group, so it works next to auditd and
 * journald without taking the audit socket from them. A /proc/modules
 * diff every interval_sec catches anything audit missed and works where
 * audit is unavailable (containers, locked rules). The kernel taint
 * value is watched as well.
 */

#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/collector.hpp"
#include "core/config.hpp"
#include "core/state.hpp"

namespace eclipse::collectors {

struct ModuleInfo {
  std::string name;
  std::uint64_t size = 0;
  std::uint64_t instances = 0;
  std::vector<std::string> used_by;
  std::string state;
  std::string flags;
};

std::vector<ModuleInfo> parse_proc_modules(std::string_view text);

/* Taint letters for a /proc/sys/kernel/tainted value, e.g. "OE". */
std::string taint_letters(std::uint64_t value);

/* "audit(1700000000.123:456): rest" */
bool parse_audit_header(std::string_view msg, std::int64_t& ts_ms, std::uint64_t& serial, std::string_view& rest);

/* key=value pairs; quoted values are unquoted and the hex encoding audit
   uses for unsafe strings is decoded. Values are cut at 512 characters,
   msg (the text of a user record) at 16384. */
std::map<std::string, std::string> parse_audit_fields(std::string_view rest);

/* Name of a module syscall (init_module, finit_module, delete_module) for
   an audit arch value, or "" for any other syscall. */
std::string module_syscall(std::uint32_t arch, std::uint64_t syscall);

class ModulesCollector : public Collector {
 public:
  ModulesCollector(ModulesOptions opt, StateStore* state, std::string proc_root = "/proc");
  ~ModulesCollector() override;
  const char* name() const override { return "kernel_modules"; }
  std::int64_t interval_ms() const override { return opt_.interval_sec * 1000LL; }
  bool stretchable() const override { return true; }
  void tick(std::int64_t wall_ms, Sink& sink) override;
  int fd() const override { return mcast_fd_; }
  void on_readable(std::int64_t wall_ms, Sink& sink) override;

  /* Feeds one audit record (netlink type and text). Public for tests. */
  void handle_audit(int type, std::string_view text, Sink& sink);
  void flush_audit(bool all, Sink& sink);

 private:
  struct Pending {
    std::int64_t ts = 0;
    std::int64_t created = 0;
    std::string action;
    std::map<std::string, std::string> syscall;
    std::string module;
  };

  void setup_audit();
  void close_audit();
  bool add_rules(std::string& err);
  void emit(const Pending& p, Sink& sink);

  ModulesOptions opt_;
  StateStore* state_;
  std::string proc_;

  int ctl_fd_ = -1;
  int mcast_fd_ = -1;
  std::string audit_status_ = "off";
  std::int64_t last_rule_ = 0;
  std::int64_t last_setup_ = 0;
  std::map<std::uint64_t, Pending> pending_;
  std::map<std::string, std::int64_t> audit_seen_;

  bool first_ = true;
  std::map<std::string, ModuleInfo> modules_;
  std::string last_signature_;
};

}
