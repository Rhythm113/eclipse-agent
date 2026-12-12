/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The collect request checker (PLAN 14.23.3, D314).
 */

#include "privsep/collectwire.hpp"

#include <signal.h>

#include "privsep/bpfproc.hpp"

namespace eclipse::privsep {

using json = nlohmann::json;

namespace {

struct OpName {
  const char* name;
  CollectOp op;
};

constexpr OpName kOps[] = {
    {"file_open", CollectOp::FileOpen},     {"file_list", CollectOp::FileList},
    {"file_stat", CollectOp::FileStat},     {"proc_link", CollectOp::ProcLink},
    {"proc_fds", CollectOp::ProcFds},       {"proc_open", CollectOp::ProcOpen},
    {"signal", CollectOp::Signal},          {"run_start", CollectOp::RunStart},
    {"run_wait", CollectOp::RunWait},       {"run_kill", CollectOp::RunKill},
    {"script_list", CollectOp::ScriptList}, {"script_run", CollectOp::ScriptRun},
    {"audit_rules", CollectOp::AuditRules}, {"audit_read", CollectOp::AuditRead},
    {"db_connect", CollectOp::DbConnect},   {"status_connect", CollectOp::StatusConnect},
    {"resolve", CollectOp::Resolve},        {"bpf_peer", CollectOp::BpfPeer},
    {"net_peer", CollectOp::NetPeer},       {"mf_heartbeat", CollectOp::MfHeartbeat},
    {"mf_freeze_max", CollectOp::MfFreezeMax}, {"mf_frozen", CollectOp::MfFrozen},
    {"mf_unfreeze", CollectOp::MfUnfreeze}, {"mf_resumed", CollectOp::MfResumed},
    {"mf_shutdown", CollectOp::MfShutdown}, {"command_result", CollectOp::CommandResult},
};

constexpr std::uint64_t kMaxPid = 4194304; /* PID_MAX_LIMIT */

bool str(const json& a, const char* k, std::size_t max) {
  return a.contains(k) && a.at(k).is_string() && a.at(k).get_ref<const std::string&>().size() <= max &&
         a.at(k).get_ref<const std::string&>().find('\0') == std::string::npos;
}

bool u64(const json& a, const char* k, std::uint64_t lo, std::uint64_t hi) {
  if (!a.contains(k) || !a.at(k).is_number_unsigned()) return false;
  const auto v = a.at(k).get<std::uint64_t>();
  return v >= lo && v <= hi;
}

bool flag(const json& a, const char* k) { return a.contains(k) && a.at(k).is_boolean(); }

bool one_of(const std::string& s, std::initializer_list<const char*> list) {
  for (const char* c : list) {
    if (s == c) return true;
  }
  return false;
}

/* pid 1 too: its exe, cwd, fd links and maps (the broker keeps its
   memory and environment to itself); signals need 2 and above. */
bool pid_start(const json& a) { return u64(a, "pid", 1, kMaxPid) && u64(a, "start", 1, ~0ULL); }

bool script_name(const std::string& n) {
  if (n.empty() || n.size() > 32) return false;
  for (char c : n) {
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return false;
  }
  return true;
}

bool check(CollectOp op, const json& a, std::string& err) {
  switch (op) {
    case CollectOp::FileOpen:
    case CollectOp::FileList:
      if (!str(a, "path", 4096) || !plain_path(a.at("path").get_ref<const std::string&>())) {
        err = "a plain absolute path is needed";
        return false;
      }
      return true;
    case CollectOp::FileStat:
      if (!str(a, "path", 4096) || !plain_path(a.at("path").get_ref<const std::string&>()) || !flag(a, "follow")) {
        err = "a plain absolute path and follow are needed";
        return false;
      }
      return true;
    case CollectOp::ProcLink:
      if (!pid_start(a) || !str(a, "what", 8) || !one_of(a.at("what").get<std::string>(), {"exe", "cwd"})) {
        err = "proc_link needs pid, start and exe or cwd";
        return false;
      }
      return true;
    case CollectOp::ProcFds:
      if (!pid_start(a)) {
        err = "proc_fds needs pid and start";
        return false;
      }
      return true;
    case CollectOp::ProcOpen:
      if (!pid_start(a) || !str(a, "what", 8) ||
          !one_of(a.at("what").get<std::string>(), {"exe", "maps", "mem", "environ"})) {
        err = "proc_open needs pid, start and exe, maps, mem or environ";
        return false;
      }
      return true;
    case CollectOp::Signal:
      if (!pid_start(a) || a.at("pid").get<std::uint64_t>() < 2 || !u64(a, "sig", 1, 64) ||
          (a.at("sig").get<std::uint64_t>() != SIGSTOP && a.at("sig").get<std::uint64_t>() != SIGCONT)) {
        err = "signal needs pid, start and SIGSTOP or SIGCONT";
        return false;
      }
      return true;
    case CollectOp::RunStart: {
      if (!a.contains("argv") || !a.at("argv").is_array() || a.at("argv").empty() || a.at("argv").size() > 16) {
        err = "run_start needs argv";
        return false;
      }
      for (const auto& v : a.at("argv")) {
        if (!v.is_string() || v.get_ref<const std::string&>().size() > 1024 ||
            v.get_ref<const std::string&>().find('\0') != std::string::npos) {
          err = "bad argv";
          return false;
        }
      }
      return true;
    }
    case CollectOp::RunWait:
    case CollectOp::RunKill:
      if (!u64(a, "handle", 1, ~0ULL)) {
        err = "a handle is needed";
        return false;
      }
      return true;
    case CollectOp::ScriptRun:
      if (!str(a, "name", 32) || !script_name(a.at("name").get<std::string>())) {
        err = "script_run needs a script name";
        return false;
      }
      return true;
    case CollectOp::AuditRules: {
      if (!str(a, "set", 16) || a.at("set").get<std::string>() != "exit_rule" || !a.contains("params") ||
          !a.at("params").is_object()) {
        err = "audit_rules needs set exit_rule and params";
        return false;
      }
      const json& p = a.at("params");
      if (!flag(p, "remove") || !u64(p, "arch", 0, 0xffffffffULL) || !str(p, "key", 32) || !p.contains("syscalls") ||
          !p.at("syscalls").is_array() || p.at("syscalls").size() > 8 || !p.contains("fields") ||
          !p.at("fields").is_array() || p.at("fields").size() > 4) {
        err = "bad audit rule";
        return false;
      }
      for (const auto& n : p.at("syscalls")) {
        if (!n.is_number_unsigned() || n.get<std::uint64_t>() > 4096) {
          err = "bad audit syscall";
          return false;
        }
      }
      for (const auto& f : p.at("fields")) {
        if (!f.is_array() || f.size() != 3) {
          err = "bad audit field";
          return false;
        }
        for (const auto& x : f) {
          if (!x.is_number_unsigned() || x.get<std::uint64_t>() > 0xffffffffULL) {
            err = "bad audit field";
            return false;
          }
        }
      }
      return true;
    }
    case CollectOp::DbConnect:
      if (!str(a, "engine", 16) || !one_of(a.at("engine").get<std::string>(), {"mysql", "postgresql"}) ||
          !str(a, "database", 63) || !flag(a, "replication")) {
        err = "db_connect needs engine, database and replication";
        return false;
      }
      for (char c : a.at("database").get_ref<const std::string&>()) {
        if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) > 0x7e) {
          err = "bad database name";
          return false;
        }
      }
      return true;
    case CollectOp::StatusConnect: {
      if (!str(a, "kind", 8)) {
        err = "status_connect needs a kind";
        return false;
      }
      const std::string kind = a.at("kind").get<std::string>();
      if (kind == "unix") {
        if (!str(a, "path", 108) || !plain_path(a.at("path").get_ref<const std::string&>())) {
          err = "status_connect needs a socket path";
          return false;
        }
        return true;
      }
      if (kind == "http") {
        if (!str(a, "host", 64) || !u64(a, "port", 1, 65535) || !flag(a, "auth") ||
            (a.at("auth").get<bool>() && !str(a, "target", 2048))) {
          err = "status_connect needs host, port and auth";
          return false;
        }
        return true;
      }
      err = "status_connect kind must be http or unix";
      return false;
    }
    case CollectOp::Resolve:
      if (!str(a, "host", 253) || !host_name(a.at("host").get_ref<const std::string&>())) {
        err = "resolve needs a host name";
        return false;
      }
      return true;
    case CollectOp::MfFreezeMax:
      if (!u64(a, "ms", 1, 60000)) {
        err = "mf_freeze_max needs ms";
        return false;
      }
      return true;
    case CollectOp::MfUnfreeze:
      if (!u64(a, "pid", 2, kMaxPid)) {
        err = "mf_unfreeze needs a pid";
        return false;
      }
      return true;
    case CollectOp::CommandResult:
      if (!str(a, "cid", 64) || a.at("cid").get_ref<const std::string&>().empty() || !a.contains("result") ||
          !a.at("result").is_object()) {
        err = "command_result needs cid and result";
        return false;
      }
      return true;
    case CollectOp::ScriptList:
    case CollectOp::AuditRead:
    case CollectOp::BpfPeer:
    case CollectOp::NetPeer:
    case CollectOp::MfHeartbeat:
    case CollectOp::MfFrozen:
    case CollectOp::MfResumed:
    case CollectOp::MfShutdown:
      return true;
  }
  err = "unknown request";
  return false;
}

}

bool plain_path(std::string_view p) {
  if (p.empty() || p.size() > 4096 || p.front() != '/' || p.find('\0') != std::string_view::npos) return false;
  if (p == "/") return true;
  if (p.back() == '/') return false;
  std::size_t at = 1;
  while (at <= p.size()) {
    const auto slash = p.find('/', at);
    const std::string_view step = p.substr(at, slash == std::string_view::npos ? std::string_view::npos : slash - at);
    if (step.empty() || step == "." || step == "..") return false;
    if (slash == std::string_view::npos) break;
    at = slash + 1;
  }
  return true;
}

bool host_name(std::string_view h) {
  if (h.empty() || h.size() > 253 || h.front() == '.' || h.front() == '-') return false;
  for (char c : h) {
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.'))
      return false;
  }
  return h.find("..") == std::string_view::npos;
}

const char* collect_op_name(CollectOp op) {
  for (const auto& o : kOps) {
    if (o.op == op) return o.name;
  }
  return "?";
}

bool parse_collect_request(std::string_view msg, CollectRequest& out, std::string& err) {
  if (msg.size() > kBpfMaxMsg) {
    err = "request too large";
    return false;
  }
  const json j = json::parse(msg, nullptr, false);
  if (!j.is_object() || !j.contains("op") || !j.at("op").is_string() || !j.contains("id") ||
      !j.at("id").is_number_unsigned() || j.at("id").get<std::uint64_t>() == 0) {
    err = "not a request";
    return false;
  }
  out.id = j.at("id").get<std::uint64_t>();
  const auto& name = j.at("op").get_ref<const std::string&>();
  bool known = false;
  for (const auto& o : kOps) {
    if (name == o.name) {
      out.op = o.op;
      known = true;
      break;
    }
  }
  if (!known) {
    err = "unknown request";
    return false;
  }
  out.args = j.contains("args") ? j.at("args") : json::object();
  if (!out.args.is_object()) {
    err = "args must be an object";
    return false;
  }
  return check(out.op, out.args, err);
}

}
