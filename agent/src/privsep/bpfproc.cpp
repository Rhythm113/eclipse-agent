/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The bpf process, see bpfproc.hpp. The probes are the same code as
 * before (edr/probe_bpf.cpp, memf/probe_bpf.cpp), opened with open_local()
 * in child mode (edr/bpf_env.hpp).
 */

#include "privsep/bpfproc.hpp"

#include <fcntl.h>
#if defined(__GLIBC__)
#include <malloc.h>
#endif
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <memory>

#include "core/log.hpp"
#include "core/maint.hpp"
#include "edr/bpf_env.hpp"
#include "edr/probe.hpp"
#include "maint_events.h"
#include "memf/probe.hpp"
#include "memf_events.h"
#include "privsep/bpfwire.hpp"
#include "privsep/channel.hpp"
#include "privsep/sandbox.hpp"

namespace eclipse::privsep {

using json = nlohmann::json;

namespace {

/* Most entries in one list request. */
constexpr std::size_t kMaxList = 1024;
constexpr std::size_t kMaxServices = 256;
constexpr std::size_t kMaxTracepoints = 128;

bool is_u64(const json& v) { return v.is_number_unsigned(); }
bool is_u32(const json& v) { return v.is_number_unsigned() && v.get<std::uint64_t>() <= 0xffffffffULL; }
bool is_u16(const json& v) { return v.is_number_unsigned() && v.get<std::uint64_t>() <= 0xffffULL; }

bool field(const json& o, const char* k, bool (*check)(const json&)) { return o.contains(k) && check(o.at(k)); }

bool u32_list(const json& a, std::size_t max) {
  if (!a.is_array() || a.size() > max) return false;
  for (const auto& v : a) {
    if (!is_u32(v)) return false;
  }
  return true;
}

/* [[ino, dev]] or [[ino, dev, port]]. */
bool tuple_list(const json& a, bool with_port) {
  if (!a.is_array() || a.size() > kMaxList) return false;
  for (const auto& t : a) {
    if (!t.is_array() || t.size() != (with_port ? 3u : 2u)) return false;
    if (!is_u64(t[0]) || !is_u32(t[1])) return false;
    if (with_port && !is_u16(t[2])) return false;
  }
  return true;
}

/* Phase 27a: [[ino, dev, tool]] and [[pid, start, tool]]. */
bool maint_ok(const json& a) {
  if (!a.contains("tools") || !a.contains("seeds")) return false;
  const json& tools = a.at("tools");
  const json& seeds = a.at("seeds");
  if (!tools.is_array() || tools.size() > MT_TOOLS_MAX || !seeds.is_array() || seeds.size() > maint::kMaxSeeds) return false;
  const auto tool = [](const json& v) { return is_u32(v) && maint::known(v.get<std::uint32_t>()) != nullptr; };
  for (const auto& t : tools) {
    if (!t.is_array() || t.size() != 3 || !is_u64(t[0]) || !is_u32(t[1]) || !tool(t[2])) return false;
  }
  for (const auto& s : seeds) {
    if (!s.is_array() || s.size() != 3 || !is_u32(s[0]) || s[0].get<std::uint64_t>() <= 1 || !is_u64(s[1]) || !tool(s[2]))
      return false;
  }
  return true;
}

bool hex16(const json& v) {
  if (!v.is_string()) return false;
  const auto& s = v.get_ref<const std::string&>();
  if (s.size() != 32) return false;
  for (char c : s) {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  }
  return true;
}

/* A cgroup folder: under /sys/fs/cgroup, no "..", no "." step, no NUL. */
bool cgroup_path(const json& v) {
  if (!v.is_string()) return false;
  const auto& s = v.get_ref<const std::string&>();
  if (s.size() > 4096 || s.find('\0') != std::string::npos) return false;
  if (s != "/sys/fs/cgroup" && s.rfind("/sys/fs/cgroup/", 0) != 0) return false;
  std::size_t at = 0;
  while (at <= s.size()) {
    const auto slash = s.find('/', at);
    const std::string step = s.substr(at, slash == std::string::npos ? std::string::npos : slash - at);
    if (step == "." || step == "..") return false;
    if (slash == std::string::npos) break;
    at = slash + 1;
  }
  return true;
}

bool egress_ok(const json& a, std::string& err) {
  const json& sv = a.contains("services") ? a.at("services") : json::array();
  const json& al = a.contains("allow") ? a.at("allow") : json::array();
  const json& ns = a.contains("nets") ? a.at("nets") : json::array();
  if (!sv.is_array() || sv.size() > kMaxServices || !al.is_array() || al.size() > kMaxList || !ns.is_array() ||
      ns.size() > kMaxList) {
    err = "egress lists missing or too long";
    return false;
  }
  for (const auto& s : sv) {
    if (!s.is_object() || !field(s, "cgid", is_u64) || !field(s, "id", is_u32) || !s.contains("accepted") ||
        !s.at("accepted").is_boolean() || !s.contains("path") ||
        !(s.at("path").is_string() && (s.at("path").get_ref<const std::string&>().empty() || cgroup_path(s.at("path"))))) {
      err = "bad egress service (a cgroup path must lie under /sys/fs/cgroup)";
      return false;
    }
  }
  for (const auto& x : al) {
    if (!x.is_object() || !field(x, "cgid", is_u64) || !x.contains("addr") || !hex16(x.at("addr")) ||
        !field(x, "prefix", is_u32) || x.at("prefix").get<std::uint64_t>() > 128 || !x.contains("ports") ||
        !x.at("ports").is_array() || x.at("ports").size() > EG_PORTS) {
      err = "bad egress allow entry";
      return false;
    }
    for (const auto& p : x.at("ports")) {
      if (!is_u16(p)) {
        err = "bad egress port";
        return false;
      }
    }
  }
  for (const auto& n : ns) {
    if (!n.is_object() || !n.contains("addr") || !hex16(n.at("addr")) || !field(n, "prefix", is_u32) ||
        n.at("prefix").get<std::uint64_t>() > 128 || !field(n, "flags", is_u32) ||
        (n.at("flags").get<std::uint64_t>() & ~static_cast<std::uint64_t>(EG_NET_PASS | EG_NET_NOPAYLOAD)) != 0) {
      err = "bad egress net entry";
      return false;
    }
  }
  return true;
}

struct OpName {
  const char* name;
  BpfOp op;
};
constexpr OpName kOps[] = {{"hello", BpfOp::Hello},
                           {"edr_open", BpfOp::EdrOpen},
                           {"edr_kinds", BpfOp::EdrKinds},
                           {"edr_maint", BpfOp::EdrMaint},
                           {"edr_status", BpfOp::EdrStatus},
                           {"mf_open", BpfOp::MfOpen},
                           {"mf_config", BpfOp::MfConfig},
                           {"mf_protected", BpfOp::MfProtected},
                           {"mf_jit", BpfOp::MfJit},
                           {"mf_kill_threaded", BpfOp::MfKillThreaded},
                           {"mf_socket_exempt", BpfOp::MfSocketExempt},
                           {"mf_maint", BpfOp::MfMaint},
                           {"mf_mark", BpfOp::MfMark},
                           {"mf_egress", BpfOp::MfEgress},
                           {"mf_status", BpfOp::MfStatus},
                           {"mf_check_links", BpfOp::MfCheckLinks},
                           {"mf_shutdown", BpfOp::MfShutdown},
                           {"stop", BpfOp::Stop},
                           {"peer", BpfOp::Peer},
                           {"mf_fds", BpfOp::MfFds}};

/* Loading parses the kernel BTF (several MB) and frees it again; glibc
   keeps the freed heap unless asked to give it back (PLAN 14.23.2,
   criterion 6). */
void give_back_heap() {
#if defined(__GLIBC__)
  (void)::malloc_trim(0);
#endif
}

/* ---- the child ---- */

class BpfServer {
 public:
  json handle(const BpfRequest& r, std::vector<int>& fds) {
    switch (r.op) {
      case BpfOp::Hello:
        return {{"ok", false}, {"error", "hello was already received"}};
      case BpfOp::EdrOpen: {
        if (r.args.contains("ring_bytes")) bpfenv::env().edr_ring_bytes = r.args.at("ring_bytes").get<std::uint32_t>();
        json out = edr_open(fds);
        give_back_heap();
        return out;
      }
      case BpfOp::EdrKinds: {
        if (!edr_) return not_open("edr");
        const bool ok = edr_->set_kinds(r.args.at("kinds").get<std::uint32_t>());
        return {{"ok", ok}, {"dns_probes", states_to_json(edr_->dns_probes())}};
      }
      case BpfOp::EdrMaint: {
        if (!edr_) return not_open("edr");
        const auto [tools, seeds] = maint_from_json(r.args);
        return {{"ok", edr_->set_maint(tools, seeds)}};
      }
      case BpfOp::EdrStatus:
        if (!edr_) return not_open("edr");
        return {{"ok", true},
                {"drops", edr_->drops()},
                {"probes", states_to_json(edr_->probes())},
                {"dns_probes", states_to_json(edr_->dns_probes())}};
      case BpfOp::MfOpen: {
        if (r.args.contains("ring_bytes")) bpfenv::env().mf_ring_bytes = r.args.at("ring_bytes").get<std::uint32_t>();
        json out = mf_open(fds);
        give_back_heap();
        return out;
      }
      case BpfOp::MfConfig: {
        if (!mf_) return not_open("memf");
        std::vector<std::uint32_t> uids;
        for (const auto& u : r.args.at("web_uids")) uids.push_back(u.get<std::uint32_t>());
        return {{"ok", mf_->configure(r.args.at("mode").get<std::uint32_t>(), r.args.at("combo").get<std::uint32_t>(),
                                       uids)}};
      }
      case BpfOp::MfProtected: {
        if (!mf_) return not_open("memf");
        std::vector<std::uint32_t> pids;
        for (const auto& p : r.args.at("pids")) pids.push_back(p.get<std::uint32_t>());
        return {{"ok", mf_->set_protected(pids)}};
      }
      case BpfOp::MfJit:
        if (!mf_) return not_open("memf");
        return {{"ok", mf_->set_jit(inodes_from_json(r.args.at("inodes")))}};
      case BpfOp::MfKillThreaded:
        if (!mf_) return not_open("memf");
        return {{"ok", mf_->set_kill_threaded(inodes_from_json(r.args.at("inodes")))}};
      case BpfOp::MfSocketExempt:
        if (!mf_) return not_open("memf");
        return {{"ok", mf_->set_socket_exempt(exempt_from_json(r.args.at("entries")))}};
      case BpfOp::MfMaint: {
        if (!mf_) return not_open("memf");
        const auto [tools, seeds] = maint_from_json(r.args);
        return {{"ok", mf_->set_maint(tools, seeds)}};
      }
      case BpfOp::MfMark:
        if (!mf_) return not_open("memf");
        return {{"ok", mf_->mark(r.args.at("pid").get<std::uint32_t>(), r.args.at("bits").get<std::uint32_t>())}};
      case BpfOp::MfEgress: {
        if (!mf_) return not_open("memf");
        std::string e;
        const bool ok = mf_->set_egress(egress_from_json(r.args), e);
        give_back_heap();
        return {{"ok", ok}, {"error", e}};
      }
      case BpfOp::MfStatus:
        if (!mf_) return not_open("memf");
        return {{"ok", true}, {"drops", mf_->drops()}, {"egress", egress_status_to_json(mf_->egress_status())}};
      case BpfOp::MfCheckLinks: {
        if (!mf_) return not_open("memf");
        return {{"ok", true}, {"links", mf_->check_links()}};
      }
      case BpfOp::MfShutdown:
        if (mf_) mf_->shutdown();
        mf_.reset();
        return {{"ok", true}};
      case BpfOp::Stop:
      case BpfOp::Peer:
        return {{"ok", true}};
      case BpfOp::MfFds:
        if (!mf_) return not_open("memf");
        if (mf_->frozen_fd() < 0 || mf_->lease_fd() < 0) {
          return {{"ok", false}, {"reason", "the memory forensics probe is missing a map"}};
        }
        fds = {mf_->frozen_fd(), mf_->lease_fd()};
        return {{"ok", true}};
    }
    return {{"ok", false}, {"error", "unknown request"}};
  }

 private:
  static json not_open(const char* which) {
    return {{"ok", false}, {"error", std::string("the ") + which + " probe is not open"}};
  }

  json edr_open(std::vector<int>& fds) {
    std::string reason;
    if (!edr_) edr_ = edr::Probe::open_local(reason);
    if (!edr_) return {{"ok", false}, {"reason", reason}};
    if (edr_->ring_fd() < 0) return {{"ok", false}, {"reason", "the EDR probe has no ring buffer"}};
    fds.push_back(edr_->ring_fd());
    return {{"ok", true},
            {"ring_size", edr_->ring_size()},
            {"probes", states_to_json(edr_->probes())},
            {"dns_probes", states_to_json(edr_->dns_probes())}};
  }

  json mf_open(std::vector<int>& fds) {
    std::string reason;
    if (!mf_) mf_ = memf::Probe::open_local(reason);
    if (!mf_) return {{"ok", false}, {"reason", reason}};
    if (mf_->ring_fd() < 0 || mf_->frozen_fd() < 0 || mf_->lease_fd() < 0) {
      return {{"ok", false}, {"reason", "the memory forensics probe is missing a map"}};
    }
    /* Only the ring buffer: mf_frozen and the lease go to the broker's
       watchdog (mf_fds), so collect cannot clear them (D267, D313). */
    fds = {mf_->ring_fd()};
    return {{"ok", true}, {"ring_size", mf_->ring_size()}, {"info", info_to_json(mf_->info())}};
  }

  std::unique_ptr<edr::Probe> edr_;
  std::unique_ptr<memf::Probe> mf_;
};

}

bool parse_bpf_request(std::string_view msg, BpfRequest& out, std::string& err) {
  if (msg.size() > kBpfMaxMsg) {
    err = "request too large";
    return false;
  }
  const json j = json::parse(msg, nullptr, false);
  if (!j.is_object() || !j.contains("op") || !j.at("op").is_string()) {
    err = "not a request";
    return false;
  }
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
  const json& a = out.args;
  if (!a.is_object()) {
    err = "args must be an object";
    return false;
  }
  switch (out.op) {
    case BpfOp::Hello: {
      if (!field(a, "self_tgid", is_u32) || a.at("self_tgid").get<std::uint64_t>() == 0) {
        err = "hello needs the broker's pid";
        return false;
      }
      if (a.contains("tracepoints")) {
        const json& t = a.at("tracepoints");
        if (!t.is_object() || t.size() > kMaxTracepoints) {
          err = "bad tracepoint list";
          return false;
        }
        for (auto it = t.begin(); it != t.end(); ++it) {
          const std::string& k = it.key();
          bool ok = !k.empty() && k.size() <= 128 && k.find("..") == std::string::npos && it.value().is_number_unsigned() &&
                    it.value().get<std::uint64_t>() > 0 && it.value().get<std::uint64_t>() <= 0x7fffffff;
          for (char c : k) ok = ok && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '/');
          if (!ok) {
            err = "bad tracepoint entry";
            return false;
          }
        }
      }
      if (a.contains("log_level") && !a.at("log_level").is_string()) {
        err = "bad log level";
        return false;
      }
      return true;
    }
    case BpfOp::EdrKinds:
      if (!field(a, "kinds", is_u32)) {
        err = "edr_kinds needs kinds";
        return false;
      }
      return true;
    case BpfOp::MfConfig:
      if (!field(a, "mode", is_u32) || a.at("mode").get<std::uint64_t>() > MF_MODE_ENFORCE || !field(a, "combo", is_u32) ||
          !a.contains("web_uids") || !u32_list(a.at("web_uids"), 64)) {
        err = "bad mf_config";
        return false;
      }
      return true;
    case BpfOp::MfProtected:
      if (!a.contains("pids") || !u32_list(a.at("pids"), kMaxList)) {
        err = "bad mf_protected";
        return false;
      }
      return true;
    case BpfOp::MfJit:
    case BpfOp::MfKillThreaded:
      if (!a.contains("inodes") || !tuple_list(a.at("inodes"), false)) {
        err = "bad inode list";
        return false;
      }
      return true;
    case BpfOp::MfSocketExempt:
      if (!a.contains("entries") || !tuple_list(a.at("entries"), true)) {
        err = "bad socket exemption list";
        return false;
      }
      return true;
    case BpfOp::EdrMaint:
    case BpfOp::MfMaint:
      if (!maint_ok(a)) {
        err = "bad package manager list";
        return false;
      }
      return true;
    case BpfOp::MfMark:
      if (!field(a, "pid", is_u32) || a.at("pid").get<std::uint64_t>() <= 1 || !field(a, "bits", is_u32)) {
        err = "bad mf_mark";
        return false;
      }
      return true;
    case BpfOp::MfEgress:
      return egress_ok(a, err);
    case BpfOp::EdrOpen:
    case BpfOp::MfOpen:
      /* Phase 26c: the ring buffer size of the host profile, optional. */
      if (a.contains("ring_bytes") &&
          (!a.at("ring_bytes").is_number_unsigned() || !bpfenv::ring_bytes_ok(a.at("ring_bytes").get<std::uint64_t>()))) {
        err = "ring_bytes must be a power of two from 64 KiB to 16 MiB";
        return false;
      }
      return true;
    case BpfOp::EdrStatus:
    case BpfOp::MfStatus:
    case BpfOp::MfCheckLinks:
    case BpfOp::MfShutdown:
    case BpfOp::Stop:
    case BpfOp::Peer:
    case BpfOp::MfFds:
      return true;
  }
  err = "unknown request";
  return false;
}

bool bpf_control_op(BpfOp op) {
  return op == BpfOp::Hello || op == BpfOp::Peer || op == BpfOp::MfFds || op == BpfOp::MfShutdown || op == BpfOp::Stop;
}

bool send_packet(int fd, std::string_view msg, const std::vector<int>& fds) {
  if (msg.size() > kBpfMaxMsg || fds.size() > static_cast<std::size_t>(kBpfMaxFds)) return false;
  iovec iov{const_cast<char*>(msg.data()), msg.size()};
  msghdr mh{};
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  alignas(cmsghdr) char ctl[CMSG_SPACE(sizeof(int) * kBpfMaxFds)] = {};
  if (!fds.empty()) {
    mh.msg_control = ctl;
    mh.msg_controllen = CMSG_SPACE(sizeof(int) * fds.size());
    cmsghdr* c = CMSG_FIRSTHDR(&mh);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int) * fds.size());
    std::memcpy(CMSG_DATA(c), fds.data(), sizeof(int) * fds.size());
  }
  for (;;) {
    const ssize_t n = ::sendmsg(fd, &mh, MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      pollfd p{fd, POLLOUT, 0};
      if (::poll(&p, 1, 5000) <= 0) return false;
      continue;
    }
    return n == static_cast<ssize_t>(msg.size());
  }
}

int recv_packet(int fd, std::string& msg, std::vector<int>& fds, int timeout_ms, std::string& err) {
  fds.clear();
  pollfd p{fd, POLLIN, 0};
  for (;;) {
    const int r = ::poll(&p, 1, timeout_ms);
    if (r < 0 && errno == EINTR) continue;
    if (r == 0) {
      err = "timeout";
      return -1;
    }
    if (r < 0) {
      err = std::string("poll: ") + std::strerror(errno);
      return -1;
    }
    break;
  }
  msg.resize(kBpfMaxMsg + 1);
  iovec iov{msg.data(), msg.size()};
  msghdr mh{};
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  alignas(cmsghdr) char ctl[CMSG_SPACE(sizeof(int) * kBpfMaxFds)] = {};
  mh.msg_control = ctl;
  mh.msg_controllen = sizeof ctl;
  ssize_t n;
  do {
    n = ::recvmsg(fd, &mh, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
  } while (n < 0 && errno == EINTR);
  for (cmsghdr* c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
    const std::size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    for (std::size_t i = 0; i < count; ++i) {
      int f = -1;
      std::memcpy(&f, CMSG_DATA(c) + i * sizeof(int), sizeof(int));
      if (f >= 0) fds.push_back(f);
    }
  }
  if (n < 0) {
    for (int f : fds) ::close(f);
    fds.clear();
    err = std::string("recvmsg: ") + std::strerror(errno);
    return -1;
  }
  if (n == 0) {
    for (int f : fds) ::close(f);
    fds.clear();
    return 0;
  }
  if ((mh.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 || static_cast<std::size_t>(n) > kBpfMaxMsg) {
    for (int f : fds) ::close(f);
    fds.clear();
    err = "message too large";
    return -1;
  }
  msg.resize(static_cast<std::size_t>(n));
  return 1;
}

int bpf_main(const std::string& dir, const std::string& caps_hex, bool pins, const std::atomic<bool>& stop) {
  struct stat st{};
  if (::fstat(kChildFd, &st) != 0 || !S_ISSOCK(st.st_mode)) {
    log::error("bpf: fd 3 is not the broker channel; this command is started by the agent itself");
    return 2;
  }
  (void)::fcntl(kChildFd, F_SETFD, FD_CLOEXEC);
  std::uint64_t caps = 0;
  try {
    caps = std::stoull(caps_hex, nullptr, 16);
  } catch (const std::exception&) {
    log::error("bpf: bad capability set");
    return 2;
  }
  std::vector<std::string> rw{dir};
  if (pins) rw.push_back("/proc/self/fd/" + std::to_string(kChildPinFd));
  LockFacts facts;
  std::string err;
  if (!lock_down(Profile::Bpf, rw, caps, facts, err)) {
    log::error("bpf: sandbox: ", err);
    (void)send_packet(kChildFd, json{{"ok", false}, {"error", "sandbox: " + err}}.dump(), {});
    return 3;
  }
  std::string msg;
  std::vector<int> in_fds;
  if (recv_packet(kChildFd, msg, in_fds, 10000, err) != 1) {
    log::error("bpf: no hello from the broker");
    return 3;
  }
  for (int f : in_fds) ::close(f);
  BpfRequest req;
  if (!parse_bpf_request(msg, req, err) || req.op != BpfOp::Hello) {
    log::error("bpf: bad hello from the broker: ", err);
    return 3;
  }
  if (req.args.contains("log_level")) log::set_level(req.args.at("log_level").get<std::string>());
  auto& env = bpfenv::env();
  env.child = true;
  env.self_tgid = req.args.at("self_tgid").get<std::uint32_t>();
  env.scratch_dir = dir;
  env.pin_dir_fd = pins ? kChildPinFd : -1;
  if (req.args.contains("tracepoints")) {
    for (auto it = req.args.at("tracepoints").begin(); it != req.args.at("tracepoints").end(); ++it) {
      env.tracepoint_ids[it.key()] = static_cast<int>(it.value().get<std::uint64_t>());
    }
  }
  log::info("bpf: sandbox ready (uid ", ::getuid(), ", ", cap_names(caps), ", seccomp on, Landlock ",
            facts.landlock ? "ABI " + std::to_string(facts.landlock_abi) : std::string("off"), ", ",
            env.tracepoint_ids.size(), " tracepoint ids)");
  if (!send_packet(kChildFd,
                   json{{"ok", true}, {"landlock_abi", facts.landlock_abi}, {"seccomp", facts.seccomp}}.dump(), {})) {
    return 3;
  }
  BpfServer server;
  /* D313: fd 3 is the broker's channel (hello, peer, mf_fds, mf_shutdown,
     stop); the collect process's channel arrives with "peer", and every
     map request comes only on it. */
  int peer = -1;
  bool done = false;
  while (!stop.load() && !done) {
    pollfd pfds[2] = {{kChildFd, POLLIN, 0}, {peer, POLLIN, 0}};
    /* A signal ends the wait (EINTR); nothing else is timed here. */
    const int pr = ::poll(pfds, peer >= 0 ? 2 : 1, 10000);
    if (pr < 0 && errno != EINTR) {
      log::warn("bpf: poll: ", std::strerror(errno));
      break;
    }
    if (pr <= 0) continue;
    for (int which = 0; which < 2 && !done; ++which) {
      const int fd = which == 0 ? kChildFd : peer;
      if (fd < 0 || (pfds[which].revents & (POLLIN | POLLHUP | POLLERR)) == 0) continue;
      const int r = recv_packet(fd, msg, in_fds, 0, err);
      if (r <= 0) {
        if (r < 0 && err == "timeout") continue;
        if (which == 0) {
          if (r < 0) log::warn("bpf: ", err);
          done = true;
        } else {
          /* collect went away; the broker sends the next one's end. */
          ::close(peer);
          peer = -1;
        }
        continue;
      }
      std::vector<int> out_fds;
      json resp;
      if (!parse_bpf_request(msg, req, err)) {
        resp = {{"ok", false}, {"error", err}};
      } else if (bpf_control_op(req.op) != (which == 0)) {
        resp = {{"ok", false}, {"error", which == 0 ? "a request for collect's channel" : "a request for the broker's channel"}};
      } else if (req.op == BpfOp::Peer) {
        if (in_fds.size() == 1) {
          if (peer >= 0) ::close(peer);
          peer = in_fds[0];
          in_fds.clear();
          resp = {{"ok", true}};
        } else {
          resp = {{"ok", false}, {"error", "peer needs one fd"}};
        }
      } else {
        resp = server.handle(req, out_fds);
        done = req.op == BpfOp::Stop;
      }
      for (int f : in_fds) ::close(f);
      const std::string text = resp.dump(-1, ' ', false, json::error_handler_t::replace);
      if (!send_packet(fd, text, out_fds)) {
        if (which == 0) {
          log::warn("bpf: cannot answer the broker");
          done = true;
        } else {
          ::close(peer);
          peer = -1;
        }
      }
    }
  }
  if (peer >= 0) ::close(peer);
  return 0;
}

}
