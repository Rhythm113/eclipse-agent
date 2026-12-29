/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Memory forensics decision logic. See engine.hpp.
 */

#include "memf/engine.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iterator>
#include <set>
#include <sstream>

#include "collectors/audit.hpp"
#include "memf_events.h"

namespace eclipse::memf {

namespace {

constexpr std::uint32_t kWeak = MF_S1 | MF_S2 | MF_S5 | MF_S6 | MF_S8 | MF_S10;
constexpr std::size_t kMaxPathJoin = 4096; /* PATH_MAX */

std::string cstr(const char* s, std::size_t max) {
  std::size_t n = 0;
  while (n < max && s[n]) ++n;
  return printable(std::string_view(s, n), max);
}

bool bad_what(std::uint32_t w) { return w == MF_W_ANON || w == MF_W_WX || w == MF_W_MEMFD; }

bool starts_with(std::string_view s, std::string_view p) { return s.substr(0, p.size()) == p; }

std::string_view base_name(std::string_view p) {
  auto i = p.rfind('/');
  return i == std::string_view::npos ? p : p.substr(i + 1);
}

bool parse_dec(std::string_view s, std::uint64_t& out) {
  if (s.empty() || s.size() > 20) return false;
  std::uint64_t v = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    std::uint64_t n = v * 10 + static_cast<std::uint64_t>(c - '0');
    if (n / 10 != v) return false;
    v = n;
  }
  out = v;
  return true;
}

bool parse_hex(std::string_view s, std::uint64_t& out) {
  if (s.empty() || s.size() > 16) return false;
  std::uint64_t v = 0;
  for (char c : s) {
    int d;
    if (c >= '0' && c <= '9')
      d = c - '0';
    else if (c >= 'a' && c <= 'f')
      d = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F')
      d = c - 'A' + 10;
    else
      return false;
    v = (v << 4) | static_cast<std::uint64_t>(d);
  }
  out = v;
  return true;
}

/* The text after "audit(...): ". */
std::string_view audit_body(std::string_view text) {
  if (!starts_with(text, "audit(")) return text;
  auto close = text.find("): ");
  if (close == std::string_view::npos) return {};
  return text.substr(close + 3);
}

}

std::uint32_t record_type(const void* data, std::size_t size) {
  if (!data || size < sizeof(std::uint32_t)) return 0;
  std::uint32_t t = 0;
  std::memcpy(&t, data, sizeof t);
  return t;
}

bool decode_hit(const void* data, std::size_t size, Hit& out) {
  if (record_type(data, size) != MF_EV_HIT || size < sizeof(mf_hit)) return false;
  mf_hit r;
  std::memcpy(&r, data, sizeof r);
  out = Hit{};
  out.hook = r.hook;
  out.pid = r.pid;
  out.tid = r.tid;
  out.ppid = r.ppid;
  out.uid = r.uid;
  out.euid = r.euid;
  out.signals = r.signals;
  out.prior = r.prior;
  out.flags = r.flags;
  out.nr = r.nr;
  out.ts = r.ts;
  out.start_time = r.start_time;
  out.ip = r.ip;
  out.sp = r.sp;
  out.ret = r.ret;
  out.a0 = r.a0;
  out.a1 = r.a1;
  out.a2 = r.a2;
  out.exe_ino = r.exe_ino;
  out.exe_dev = r.exe_dev;
  out.fd = r.fd;
  out.family = r.family;
  out.rport = r.rport;
  std::memcpy(out.raddr, r.raddr, sizeof out.raddr);
  out.maint_tool = r.maint_tool;
  out.maint_pid = r.maint_pid;
  std::uint32_t n = std::min<std::uint32_t>(r.norigins, MF_ORIGINS);
  for (std::uint32_t i = 0; i < n; ++i) {
    Origin o;
    o.addr = r.origins[i].addr;
    o.start = r.origins[i].start;
    o.end = r.origins[i].end;
    o.kind = r.origins[i].kind;
    o.what = r.origins[i].what;
    out.origins.push_back(o);
  }
  if (r.flags & MF_F_REGS) {
    std::uint32_t w = std::min<std::uint32_t>(r.regs_words, MF_REGS);
    out.regs.assign(r.regs, r.regs + w);
  }
  out.comm = cstr(r.comm, MF_COMM_MAX);
  out.pcomm = cstr(r.pcomm, MF_COMM_MAX);
  if (r.hook == MF_HOOK_PAYLOAD) {
    /* The first bytes of the flow, raw: fd holds how many were read. */
    out.path.assign(reinterpret_cast<const char*>(r.path), std::min<std::size_t>(r.fd, MF_PAYLOAD));
  } else {
    out.path = cstr(r.path, MF_PATH_MAX);
  }
  return true;
}

bool decode_tamper(const void* data, std::size_t size, Tamper& out) {
  if (record_type(data, size) != MF_EV_TAMPER || size < sizeof(mf_tamper)) return false;
  mf_tamper r;
  std::memcpy(&r, data, sizeof r);
  out = Tamper{};
  out.kind = r.kind;
  out.pid = r.pid;
  out.uid = r.uid;
  out.sig = r.sig;
  out.target = r.target;
  out.ts = r.ts;
  out.maint_tool = r.maint_tool;
  out.maint_pid = r.maint_pid;
  out.comm = cstr(r.comm, MF_COMM_MAX);
  return true;
}

const char* hook_name(std::uint32_t hook) {
  switch (hook) {
    case MF_HOOK_MPROTECT: return "mprotect";
    case MF_HOOK_MMAP: return "mmap";
    case MF_HOOK_CONNECT: return "connect";
    case MF_HOOK_EXEC: return "exec";
    case MF_HOOK_CREDS: return "creds";
    case MF_HOOK_DUP: return "dup";
    case MF_HOOK_MEMFD: return "memfd";
    case MF_HOOK_PTRACE: return "ptrace";
    case MF_HOOK_VMWRITE: return "vmwrite";
    case MF_HOOK_URING: return "uring";
    case MF_HOOK_EGRESS: return "egress";
    case MF_HOOK_PAYLOAD: return "payload";
    case 0: return "scan"; /* tier C: the /proc scanner */
    default: return "unknown";
  }
}

const char* what_name(std::uint32_t what) {
  switch (what) {
    case MF_W_FILE: return "file";
    case MF_W_ANON: return "anon";
    case MF_W_WX: return "wx";
    case MF_W_NONE: return "none";
    case MF_W_SPECIAL: return "special";
    case MF_W_NOEXEC: return "noexec";
    case MF_W_MEMFD: return "memfd";
    default: return "unknown";
  }
}

const char* origin_kind_name(std::uint32_t kind) {
  switch (kind) {
    case MF_O_IP: return "ip";
    case MF_O_RET: return "ret";
    case MF_O_FRAME: return "frame";
    case 0: return "mapping"; /* tier C: a mapping the scanner found */
    default: return "unknown";
  }
}

const char* tamper_kind_name(std::uint32_t kind) {
  switch (kind) {
    case MF_T_SIGNAL: return "signal";
    case MF_T_PTRACE: return "ptrace";
    case MF_T_VMWRITE: return "vmwrite";
    case MF_T_BPF: return "bpf";
    default: return "unknown";
  }
}

std::vector<std::string> signal_names(std::uint32_t bits) {
  std::vector<std::string> out;
  for (int i = 0; i < 11; ++i)
    if (bits & (1u << i)) out.push_back("S" + std::to_string(i + 1));
  return out;
}

bool check_origins(Hit& h, const std::vector<MapEntry>& maps) {
  if (!(h.flags & (MF_F_UNCHECKED | MF_F_BUSY))) return false;
  const bool jit = (h.flags & MF_F_JIT) != 0;
  bool main = false, frame = false;
  for (std::size_t i = 0; i < h.origins.size(); ++i) {
    auto& o = h.origins[i];
    if (o.addr == 0 || (jit && i > 0)) continue;
    if (o.what == MF_W_UNKNOWN) o.what = classify_addr(maps, o.addr, &o.start, &o.end);
    if (bad_what(o.what)) (o.kind == MF_O_FRAME ? frame : main) = true;
  }
  const bool had = (h.signals & MF_S2) != 0;
  if (main) {
    h.signals |= MF_S2;
    h.flags &= ~static_cast<std::uint32_t>(MF_F_S2_FRAME);
  } else if (frame && !had) {
    h.signals |= MF_S2;
    h.flags |= MF_F_S2_FRAME;
  }
  return !had && (h.signals & MF_S2);
}

bool outbound(const Hit& h) {
  if (h.hook != MF_HOOK_CONNECT) return false;
  const auto* a = h.raddr;
  if (h.family == AF_INET) return !(a[0] == 127 || (a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0));
  if (h.family != AF_INET6) return false;
  static const std::uint8_t zero[10] = {};
  if (std::memcmp(a, zero, 8) != 0) return true;
  std::uint32_t w2, w3;
  std::memcpy(&w2, a + 8, 4);
  std::memcpy(&w3, a + 12, 4);
  if (w2 == 0) return !(w3 == 0 || w3 == htonl(1));
  return !(w2 == htonl(0xffff) && a[12] == 127);
}

std::string connect_addr(const Hit& h) {
  char buf[INET6_ADDRSTRLEN] = {};
  if (h.family == AF_INET) {
    if (!inet_ntop(AF_INET, h.raddr, buf, sizeof buf)) return {};
  } else if (h.family == AF_INET6) {
    if (!inet_ntop(AF_INET6, h.raddr, buf, sizeof buf)) return {};
  } else {
    return {};
  }
  return buf;
}

Verdict judge(std::uint32_t signals, std::uint32_t prior, std::uint32_t flags, bool is_outbound) {
  Verdict v;
  v.high = signals & MF_HIGH;
  if (flags & MF_F_S2_FRAME) v.high &= ~static_cast<std::uint32_t>(MF_S2);
  if ((signals & MF_S1) && (flags & MF_F_STACK)) v.high |= MF_S1;
  /* S6 (double fork, then connect) counts toward a combination only for
     a web worker, as in the kernel (memforensics.bpf.c, finish). The
     agent has no web tree here, so a non-web S6 never combines. */
  if (!(flags & MF_F_WEB)) prior &= ~static_cast<std::uint32_t>(MF_S6);
  if (!v.high) {
    if ((prior & kWeak) && is_outbound) v.combo = true;
    if ((prior & MF_S8) && (signals & MF_S5)) v.combo = true;
  }
  v.act = v.high || v.combo;
  return v;
}

std::string cmdline_text(std::string_view raw, std::size_t max) {
  while (!raw.empty() && raw.back() == '\0') raw.remove_suffix(1);
  std::string out;
  out.reserve(std::min(raw.size(), max));
  for (char c : raw) {
    if (out.size() >= max) {
      out += "...";
      break;
    }
    const auto u = static_cast<unsigned char>(c);
    out.push_back(c == '\0' ? ' ' : (u < 0x20 || u == 0x7f) ? '?' : c);
  }
  return out;
}

std::string command_shape(std::string_view cmdline) {
  std::string out;
  for (char c : cmdline) {
    if (out.size() >= 160) break;
    if (c >= '0' && c <= '9') {
      if (out.empty() || out.back() != '#') out.push_back('#');
      continue;
    }
    out.push_back(c);
  }
  return out;
}

int scan_interval_sec(int configured_sec, int load_level) {
  const int base = std::max(1, configured_sec);
  if (load_level >= 3) return std::max(30, base * 6);
  if (load_level == 2) return std::max(15, base * 3);
  return base;
}

bool kthread_name(std::string_view s) {
  return starts_with(s, "kworker/") || starts_with(s, "migration/") || starts_with(s, "ksoftirqd/") ||
         starts_with(s, "kthreadd") || starts_with(s, "rcu_") || starts_with(s, "watchdog/") ||
         starts_with(s, "kswapd") || starts_with(s, "jbd2/") || (!s.empty() && s.front() == '[');
}

bool temp_path(std::string_view p) {
  return starts_with(p, "/tmp/") || starts_with(p, "/var/tmp/") || starts_with(p, "/dev/shm/") ||
         starts_with(p, "/memfd:") || starts_with(p, "memfd:");
}

std::string join_path(std::string_view cwd, std::string_view path) {
  if (!path.empty() && path.front() == '/') return std::string(path.substr(0, kMaxPathJoin));
  std::vector<std::string_view> parts;
  auto push = [&](std::string_view s) {
    while (!s.empty()) {
      auto i = s.find('/');
      auto part = s.substr(0, i);
      s.remove_prefix(i == std::string_view::npos ? s.size() : i + 1);
      if (part.empty() || part == ".") continue;
      if (part == "..") {
        if (!parts.empty()) parts.pop_back();
        continue;
      }
      if (parts.size() >= 256) return;
      parts.push_back(part);
    }
  };
  push(cwd);
  push(path);
  std::string out;
  for (auto p : parts) {
    if (out.size() + p.size() + 1 > kMaxPathJoin) break;
    out.push_back('/');
    out.append(p.data(), p.size());
  }
  return out.empty() ? "/" : out;
}

bool s8_program(std::string_view path, const std::vector<std::string>& allowed) {
  auto b = base_name(path);
  for (const auto& a : allowed) {
    if (a == path || a == b) return false;
  }
  static const char* exact[] = {"sh",   "bash", "dash",   "zsh",    "ksh",   "csh",  "tcsh", "fish", "ash",
                                "busybox", "node", "nodejs", "nc", "ncat", "netcat", "socat", "curl", "wget"};
  for (const char* e : exact)
    if (b == e) return true;
  static const char* prefix[] = {"python", "perl", "ruby", "php", "lua"};
  for (const char* p : prefix)
    if (starts_with(b, p)) return true;
  return false;
}

std::uint64_t audit_serial(std::string_view text) {
  if (!starts_with(text, "audit(")) return 0;
  auto close = text.find(')');
  if (close == std::string_view::npos) return 0;
  auto inner = text.substr(6, close - 6);
  auto colon = inner.rfind(':');
  if (colon == std::string_view::npos) return 0;
  std::uint64_t v = 0;
  return parse_dec(inner.substr(colon + 1), v) ? v : 0;
}

bool parse_audit_syscall(std::string_view text, AuditSyscall& out) {
  out = AuditSyscall{};
  out.serial = audit_serial(text);
  auto body = audit_body(text);
  if (body.empty()) return false;
  namespace au = collectors::audit;
  std::uint64_t v = 0;
  if (!parse_dec(au::raw_field(body, "syscall"), v) || v > 100000) return false;
  out.syscall = static_cast<int>(v);
  if (parse_hex(au::raw_field(body, "arch"), v) && v <= 0xffffffffULL) out.arch = static_cast<std::uint32_t>(v);
  out.success = au::raw_field(body, "success") == "yes";
  auto ex = au::raw_field(body, "exit");
  bool neg = !ex.empty() && ex.front() == '-';
  if (parse_dec(neg ? ex.substr(1) : ex, v) && v <= 0x7fffffffffffffffULL) {
    out.exit = neg ? -static_cast<std::int64_t>(v) : static_cast<std::int64_t>(v);
  }
  (void)parse_hex(au::raw_field(body, "a0"), out.a0);
  (void)parse_hex(au::raw_field(body, "a1"), out.a1);
  (void)parse_hex(au::raw_field(body, "a2"), out.a2);
  if (parse_dec(au::raw_field(body, "pid"), v) && v <= 0x7fffffff) out.pid = static_cast<int>(v);
  if (parse_dec(au::raw_field(body, "ppid"), v) && v <= 0x7fffffff) out.ppid = static_cast<int>(v);
  if (parse_dec(au::raw_field(body, "uid"), v) && v <= 0xffffffffULL) out.uid = static_cast<std::uint32_t>(v);
  if (parse_dec(au::raw_field(body, "euid"), v) && v <= 0xffffffffULL) out.euid = static_cast<std::uint32_t>(v);
  out.comm = printable(au::decode_value(au::raw_field(body, "comm")), 64);
  out.exe = printable(au::decode_value(au::raw_field(body, "exe")), procfs_limits::kMaxPath);
  out.key = printable(au::decode_value(au::raw_field(body, "key")), 64);
  return out.pid > 0;
}

bool parse_audit_sockaddr(std::string_view text, AuditSockaddr& out) {
  out = AuditSockaddr{};
  namespace au = collectors::audit;
  auto raw = au::raw_field(audit_body(text), "saddr");
  if (raw.empty() || raw.size() > 256 || !au::is_hex(raw)) return false;
  auto b = au::hex_decode(raw);
  if (b.size() < 2) return false;
  auto u8 = [&](std::size_t i) { return static_cast<std::uint8_t>(b[i]); };
  /* sa_family is in host order: little endian on x86_64 and arm64. */
  out.family = static_cast<std::uint16_t>(u8(0) | (u8(1) << 8));
  if (out.family == AF_INET) {
    if (b.size() < 8) return false;
    out.port = static_cast<std::uint16_t>((u8(2) << 8) | u8(3));
    std::memcpy(out.addr, b.data() + 4, 4);
    return true;
  }
  if (out.family == AF_INET6) {
    if (b.size() < 24) return false;
    out.port = static_cast<std::uint16_t>((u8(2) << 8) | u8(3));
    std::memcpy(out.addr, b.data() + 8, 16);
    return true;
  }
  return false;
}

std::string hex64(std::uint64_t v) {
  static const char* d = "0123456789abcdef";
  std::string s = "0x";
  bool started = false;
  for (int i = 15; i >= 0; --i) {
    int n = static_cast<int>((v >> (4 * i)) & 0xf);
    if (n || started || i == 0) {
      s.push_back(d[n]);
      started = true;
    }
  }
  return s;
}

nlohmann::json hit_fields(const Hit& h, const std::string& mode, char tier) {
  nlohmann::json f = nlohmann::json::object();
  f["mode"] = mode;
  f["tier"] = std::string(1, tier);
  f["hook"] = hook_name(h.hook);
  f["signals"] = signal_names(h.signals);
  f["prior"] = signal_names(h.prior);
  f["pid"] = h.pid;
  f["tid"] = h.tid;
  f["ppid"] = h.ppid;
  f["uid"] = h.uid;
  f["euid"] = h.euid;
  f["comm"] = h.comm;
  f["pcomm"] = h.pcomm;
  f["start_time"] = h.start_time;
  f["nr"] = h.nr;
  if (h.ip) f["ip"] = hex64(h.ip);
  if (h.sp) f["sp"] = hex64(h.sp);
  if (h.ret) f["ret"] = hex64(h.ret);
  nlohmann::json flags = nlohmann::json::array();
  static const std::pair<std::uint32_t, const char*> names[] = {
      {MF_F_COMBO, "combo"},  {MF_F_S2_FRAME, "s2_frame"}, {MF_F_STACK, "stack"},     {MF_F_HEAP, "heap"},
      {MF_F_WEB, "web"},      {MF_F_JIT, "jit"},           {MF_F_UNCHECKED, "unchecked"}, {MF_F_BUSY, "busy"},
      {MF_F_PROTECTED, "protected"}, {MF_F_NOT_FROZEN_AGENT, "not_frozen_agent"}, {MF_F_THREADED, "threaded"},
      {MF_F_PIVOT, "pivot"},  {MF_F_DENIED, "denied"},     {MF_F_XRANGE, "xrange"},   {MF_F_CACHED, "cached"}};
  for (const auto& [bit, name] : names)
    if (h.flags & bit) flags.push_back(name);
  f["flags"] = flags;
  nlohmann::json origins = nlohmann::json::array();
  for (const auto& o : h.origins) {
    if (!o.addr) continue;
    nlohmann::json j = {{"kind", origin_kind_name(o.kind)}, {"addr", hex64(o.addr)}, {"what", what_name(o.what)}};
    if (o.end) {
      j["start"] = hex64(o.start);
      j["end"] = hex64(o.end);
    }
    origins.push_back(std::move(j));
  }
  f["origins"] = origins;
  switch (h.hook) {
    case MF_HOOK_MPROTECT:
      f["region"] = {{"start", hex64(h.a0)}, {"end", hex64(h.a1)}, {"prot", h.a2}};
      break;
    case MF_HOOK_MMAP:
      f["mmap"] = {{"prot", h.a0}, {"flags", hex64(h.a1)}};
      break;
    case MF_HOOK_CONNECT:
      f["connect"] = {{"family", h.family == AF_INET6 ? "inet6" : "inet"}, {"addr", connect_addr(h)}, {"port", h.rport}};
      break;
    case MF_HOOK_CREDS:
      f["creds"] = {{"old_euid", h.a0}, {"new_euid", h.a1}, {"caps", hex64(h.a2)}};
      break;
    case MF_HOOK_DUP:
      f["fd"] = h.fd;
      break;
    case MF_HOOK_PTRACE:
    case MF_HOOK_VMWRITE:
    case MF_HOOK_URING:
      f["request"] = h.a0;
      if (h.a1) f["target"] = h.a1;
      break;
    case MF_HOOK_EGRESS:
      f["egress"] = {{"family", h.family == AF_INET6 ? "inet6" : "inet"}, {"addr", connect_addr(h)},
                     {"port", h.rport}, {"cgroup", h.a0}, {"cookie", h.a1}, {"service", h.a2},
                     {"denied", (h.flags & MF_F_DENIED) != 0}};
      break;
    case MF_HOOK_PAYLOAD:
      /* No destination in the record: the flow is found by its cookie. */
      f["payload"] = {{"cgroup", h.a0}, {"cookie", h.a1}, {"bytes", h.fd}, {"denied", (h.flags & MF_F_DENIED) != 0}};
      if (!h.path.empty()) f["payload"]["head"] = printable(h.path, MF_PAYLOAD);
      return f;
    default:
      break;
  }
  if (!h.path.empty()) f["path"] = h.path;
  return f;
}

nlohmann::json would(const Hit& h, char tier, bool acts, bool has_tcp, bool soft) {
  nlohmann::json w = nlohmann::json::array();
  if (h.hook == MF_HOOK_EGRESS) {
    w.push_back("deny");
    return w;
  }
  if (h.hook == MF_HOOK_PAYLOAD) {
    w.push_back("drop");
    return w;
  }
  if (!acts) return w;
  if (tier == 'A' && (h.hook == MF_HOOK_MPROTECT || h.hook == MF_HOOK_MMAP || h.hook == MF_HOOK_CONNECT ||
                      h.hook == MF_HOOK_EXEC))
    w.push_back("deny");
  w.push_back(soft ? "kill_children" : "kill");
  if (has_tcp) w.push_back("destroy");
  if (outbound(h)) w.push_back("block");
  return w;
}

EventKind event_kind(bool acts, bool storm) {
  if (storm) return {"rce.storm", 8};
  if (acts) return {"rce.intercepted", 9};
  return {"rce.suspect", 6};
}

bool auth_chain_name(std::string_view comm) {
  static const std::set<std::string_view> names = {"sshd", "sshd-session", "sudo", "su",
                                                   "runuser", "login", "pkexec", "eclipse-agent"};
  return names.count(comm) > 0;
}

namespace {

/* The text of one small /proc file, or "" when it cannot be read. Plain
   read(2): an ifstream throws from basic_filebuf::underflow when the read
   fails, and a /proc read fails with ESRCH when the process exits in
   between, which stopped the whole scan (PLAN 16.2.3 F9). */
std::string read_small(const std::string& path) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return {};
  std::string text;
  char buf[4096];
  for (;;) {
    const ssize_t n = ::read(fd, buf, sizeof buf);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) {
      text.clear();
      break;
    }
    if (n == 0 || text.size() + static_cast<std::size_t>(n) > (1u << 20)) break;
    text.append(buf, static_cast<std::size_t>(n));
  }
  ::close(fd);
  return text;
}

/* The parent pid in /proc/PID/stat, or 0. The comm field may hold spaces and
   parentheses, so the fields are read after the last ')'. */
int parent_of(const std::string& stat) {
  const auto close = stat.rfind(')');
  if (close == std::string::npos) return 0;
  std::istringstream in(stat.substr(close + 1));
  char state = 0;
  int ppid = 0;
  if (!(in >> state >> ppid)) return 0;
  return ppid;
}

}

bool in_auth_chain(const std::string& proc_root, int pid) {
  constexpr int kMaxLevels = 64;
  int cur = pid;
  for (int level = 0; level < kMaxLevels && cur > 1; ++level) {
    const std::string base = proc_root + "/" + std::to_string(cur);
    std::string comm = read_small(base + "/comm");
    while (!comm.empty() && (comm.back() == '\n' || comm.back() == ' ')) comm.pop_back();
    if (auth_chain_name(comm)) return true;
    const int ppid = parent_of(read_small(base + "/stat"));
    if (ppid <= 0 || ppid == cur) return false;
    cur = ppid;
  }
  return false;
}

}
