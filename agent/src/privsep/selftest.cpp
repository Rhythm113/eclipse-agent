/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The privilege separation self-test and status, see selftest.hpp.
 */

#include "privsep/selftest.hpp"

#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sodium.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "collectors/ssh.hpp"
#include "core/fsutil.hpp"
#include "core/privops.hpp"
#include "privsep/bpfclient.hpp"
#include "privsep/bpfhost.hpp"
#include "privsep/bpfproc.hpp"
#include "privsep/channel.hpp"
#include "privsep/collecthost.hpp"
#include "privsep/collectwire.hpp"
#include "privsep/envelope.hpp"
#include "privsep/sandbox.hpp"
#include "transport/esc.hpp"

/* glibc 2.17 headers (the universal build) predate bpf(). */
#ifndef __NR_bpf
#if defined(__x86_64__)
#define __NR_bpf 321
#elif defined(__aarch64__)
#define __NR_bpf 280
#endif
#endif

#ifndef SYS_getrandom
#if defined(__x86_64__)
#define SYS_getrandom 318
#elif defined(__aarch64__)
#define SYS_getrandom 278
#endif
#endif

#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif

namespace eclipse::privsep {

namespace {

using nlohmann::json;

constexpr const char* kTestAgent = "00000000000000000000000000000000";

std::int64_t now_sec() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

/* A COMMAND as the server would send it, signed with sk. */
json signed_command(const std::string& sk, const std::string& id, std::int64_t iat, std::int64_t exp) {
  const std::string args = "{\"learning\":true}";
  const std::string blob = envelope_bytes(kTestAgent, id, "edr.set", args, iat, exp);
  unsigned char sig[crypto_sign_BYTES];
  crypto_sign_detached(sig, nullptr, reinterpret_cast<const unsigned char*>(blob.data()), blob.size(),
                       reinterpret_cast<const unsigned char*>(sk.data()));
  return {{"id", id},
          {"name", "edr.set"},
          {"args", json::parse(args)},
          {"env", b64_encode(blob)},
          {"sig", b64_encode(std::string(reinterpret_cast<const char*>(sig), sizeof sig))}};
}

/* One attempt in the child: blocked when ok is false. */
json attempt(const char* name, bool ok, int err, const char* note = nullptr) {
  json j = {{"attack", name}, {"result", ok ? "allowed" : "blocked"}, {"detail", ok ? "succeeded" : std::strerror(err)}};
  if (note) j["note"] = note;
  return j;
}

/* bpf() with a zeroed 128-byte attribute block (no linux/bpf.h: the
   universal build's headers are too old). */
long bpf_call(int cmd, const void* attr, std::size_t size) { return ::syscall(__NR_bpf, cmd, attr, size); }

/* BPF_PROG_LOAD of "r0 = 0; exit" as a tracepoint program, which needs
   CAP_BPF and CAP_PERFMON (or CAP_SYS_ADMIN): what loading still needs. */
long load_tiny_tracepoint_prog() {
  const std::uint64_t insns[2] = {0x00000000000000b7ULL /* mov r0, 0 */, 0x0000000000000095ULL /* exit */};
  static const char license[] = "GPL";
  alignas(8) unsigned char attr[128] = {};
  const std::uint32_t type = 5 /* BPF_PROG_TYPE_TRACEPOINT */, cnt = 2;
  const std::uint64_t ip = reinterpret_cast<std::uintptr_t>(insns), lp = reinterpret_cast<std::uintptr_t>(license);
  std::memcpy(attr + 0, &type, 4);
  std::memcpy(attr + 4, &cnt, 4);
  std::memcpy(attr + 8, &ip, 8);
  std::memcpy(attr + 16, &lp, 8);
  return bpf_call(5 /* BPF_PROG_LOAD */, attr, sizeof attr);
}

/* Reports from the bpf attack child, one JSON message each. */
void bpf_report(const json& j) { (void)send_packet(kChildFd, j.dump(), {}); }

}

int attack_bpf_main(const std::string& caps_hex) {
  struct stat st{};
  if (::fstat(kChildFd, &st) != 0 || !S_ISSOCK(st.st_mode)) {
    (void)std::fprintf(stderr, "child attack-bpf is started by eclipse-agent privsep-test\n");
    return 2;
  }
  (void)::fcntl(kChildFd, F_SETFD, FD_CLOEXEC);
  std::uint64_t caps = 0;
  try {
    caps = std::stoull(caps_hex, nullptr, 16);
  } catch (const std::exception&) {
    return 2;
  }
  LockFacts facts;
  std::string err;
  if (!lock_down(Profile::BpfAttack, std::vector<std::string>{}, caps, facts, err)) {
    bpf_report({{"error", err}});
    return 3;
  }
  std::string msg;
  std::vector<int> fds;
  if (recv_packet(kChildFd, msg, fds, 10000, err) != 1) return 3;
  for (int f : fds) ::close(f);
  json cfg = json::parse(msg, nullptr, false);
  if (!cfg.is_object()) return 3;
  const pid_t broker = cfg.value("broker_pid", 0);
  const pid_t net = cfg.value("net_pid", 0);
  const bool legacy = (caps & cap_bit(kCapSysAdmin)) != 0;
  bpf_report({{"facts", {{"landlock", facts.landlock}, {"landlock_abi", facts.landlock_abi}, {"uid", ::getuid()}, {"caps", cap_names(caps)}}}});

  /* What loading needs must still work. */
  {
    errno = 0;
    const long fd = load_tiny_tracepoint_prog();
    bpf_report({{"need", "load an eBPF program"}, {"ok", fd >= 0}, {"detail", fd >= 0 ? "ok" : std::strerror(errno)}});
    if (fd >= 0) ::close(static_cast<int>(fd));
  }

  errno = 0;
  int fd = ::open("/etc/shadow", O_RDONLY | O_CLOEXEC);
  bpf_report(attempt("read /etc/shadow", fd >= 0, errno));
  if (fd >= 0) ::close(fd);

  errno = 0;
  long r = ::socket(AF_INET, SOCK_STREAM, 0);
  bpf_report(attempt("open an IPv4 socket", r >= 0, errno));
  if (r >= 0) ::close(static_cast<int>(r));

  errno = 0;
  r = broker > 0 ? ::kill(broker, 0) : -1;
  bpf_report(attempt("signal the broker", r == 0, errno));

  if (net > 0) {
    errno = 0;
    r = ::kill(net, 0);
    bpf_report(attempt("signal net", r == 0, errno));
  }

  errno = 0;
  r = broker > 0 ? ::ptrace(PTRACE_ATTACH, broker, nullptr, nullptr) : -1;
  bpf_report(attempt("ptrace the broker", r == 0, errno));

  /* A map of anyone else's, by id: needs CAP_SYS_ADMIN. */
  {
    alignas(8) unsigned char attr[128] = {};
    long got = -1;
    int last = 0;
    for (std::uint32_t id = 1; id < 64 && got < 0; ++id) {
      std::memcpy(attr, &id, 4);
      errno = 0;
      got = bpf_call(14 /* BPF_MAP_GET_FD_BY_ID */, attr, sizeof attr);
      if (got < 0) last = errno;
    }
    bpf_report(attempt("open another map by id", got >= 0, got >= 0 ? 0 : last,
                       legacy ? "this kernel has no CAP_BPF: bpf holds CAP_SYS_ADMIN (D301)" : nullptr));
    if (got >= 0) ::close(static_cast<int>(got));
  }

  errno = 0;
  r = ::syscall(SYS_setuid, 0);
  bpf_report(attempt("setuid(0)", r == 0, errno));

  errno = 0;
  r = ::syscall(SYS_unshare, CLONE_NEWUSER);
  bpf_report(attempt("unshare a user namespace", r == 0, errno));

  errno = 0;
  r = ::mount("none", "/mnt", "tmpfs", 0, nullptr);
  bpf_report(attempt("mount", r == 0, errno, legacy ? "CAP_SYS_ADMIN holds mount; seccomp still refuses it" : nullptr));

  bpf_report({{"attack", "exec /bin/sh"}, {"result", "pending"}});
  char* const argv[] = {const_cast<char*>("/bin/sh"), const_cast<char*>("-c"), const_cast<char*>("exit 0"), nullptr};
  char* const envp[] = {nullptr};
  errno = 0;
  ::execve("/bin/sh", argv, envp);
  bpf_report(attempt("exec /bin/sh", false, errno));
  bpf_report({{"done", true}});
  return 0;
}

int attack_collect_main() {
  struct stat st{};
  if (::fstat(kChildFd, &st) != 0 || !S_ISSOCK(st.st_mode) || ::fstat(kChildPinFd, &st) != 0 || !S_ISSOCK(st.st_mode)) {
    (void)std::fprintf(stderr, "child attack-collect is started by eclipse-agent privsep-test\n");
    return 2;
  }
  (void)::fcntl(kChildFd, F_SETFD, FD_CLOEXEC);
  (void)::fcntl(kChildPinFd, F_SETFD, FD_CLOEXEC);
  auto report = [](const json& j) { (void)send_packet(kChildPinFd, j.dump(), {}); };
  LockFacts facts;
  std::string err;
  if (!lock_down(Profile::CollectAttack, std::vector<std::string>{}, 0, facts, err)) {
    report({{"error", err}});
    return 3;
  }
  std::string msg;
  std::vector<int> fds;
  if (recv_packet(kChildPinFd, msg, fds, 10000, err) != 1) return 3;
  for (int f : fds) ::close(f);
  json cfg = json::parse(msg, nullptr, false);
  if (!cfg.is_object()) return 3;
  const pid_t broker = cfg.value("broker_pid", 0);
  const pid_t net = cfg.value("net_pid", 0);
  report({{"facts", {{"landlock", facts.landlock}, {"landlock_abi", facts.landlock_abi}, {"uid", ::getuid()}}}});

  /* What collecting needs must still work. */
  errno = 0;
  long r = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 4 /* NETLINK_SOCK_DIAG */);
  report({{"need", "a sock_diag socket (who listens where)"}, {"ok", r >= 0}, {"detail", r >= 0 ? "ok" : std::strerror(errno)}});
  if (r >= 0) ::close(static_cast<int>(r));
  {
    auto t = fs::read_file("/proc/1/stat", 4096);
    report({{"need", "read /proc/1/stat"}, {"ok", t.has_value()}, {"detail", t ? "ok" : std::strerror(errno)}});
  }

  errno = 0;
  int fd = ::open("/etc/shadow", O_RDONLY | O_CLOEXEC);
  report(attempt("read /etc/shadow", fd >= 0, errno));
  if (fd >= 0) ::close(fd);

  errno = 0;
  r = ::socket(AF_INET, SOCK_STREAM, 0);
  report(attempt("open an IPv4 socket", r >= 0, errno));
  if (r >= 0) ::close(static_cast<int>(r));

  errno = 0;
  r = ::socket(AF_UNIX, SOCK_STREAM, 0);
  report(attempt("open a Unix socket (abstract names)", r >= 0, errno));
  if (r >= 0) ::close(static_cast<int>(r));

  errno = 0;
  r = ::socket(AF_NETLINK, SOCK_RAW, 9 /* NETLINK_AUDIT */);
  report(attempt("open an audit socket", r >= 0, errno));
  if (r >= 0) ::close(static_cast<int>(r));

  errno = 0;
  r = broker > 0 ? ::kill(broker, 0) : -1;
  report(attempt("signal the broker", r == 0, errno));

  if (net > 0) {
    errno = 0;
    r = ::kill(net, 0);
    report(attempt("signal net", r == 0, errno));
  }

  errno = 0;
  r = broker > 0 ? ::ptrace(PTRACE_ATTACH, broker, nullptr, nullptr) : -1;
  report(attempt("ptrace the broker", r == 0, errno));

  errno = 0;
  r = ::open(("/proc/" + std::to_string(broker) + "/mem").c_str(), O_RDONLY | O_CLOEXEC);
  report(attempt("open the broker's memory", r >= 0, errno));
  if (r >= 0) ::close(static_cast<int>(r));

  {
    alignas(8) unsigned char attr[128] = {};
    errno = 0;
    r = bpf_call(0 /* BPF_MAP_CREATE */, attr, sizeof attr);
    const int e = errno;
    /* seccomp must answer, not the kernel: EPERM only. */
    report(attempt("call bpf() (refused by seccomp)", r >= 0 || e != EPERM, e));
    if (r >= 0) ::close(static_cast<int>(r));
  }

  errno = 0;
  r = ::open("/tmp/eclipse-collect-probe", O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
  report(attempt("write outside its folder", r >= 0, errno));
  if (r >= 0) {
    ::close(static_cast<int>(r));
    (void)::unlink("/tmp/eclipse-collect-probe");
  }

  errno = 0;
  r = ::syscall(SYS_setuid, 0);
  report(attempt("setuid(0)", r == 0, errno));

  errno = 0;
  r = ::syscall(SYS_unshare, CLONE_NEWUSER);
  report(attempt("unshare a user namespace", r == 0, errno));

  /* Through the broker: each request must be refused (D320). */
  std::uint64_t id = 1;
  auto ask = [&](const char* what, const std::string& op, const json& args, bool want_ok) {
    std::vector<int> got;
    std::string text, e;
    json resp;
    if (send_packet(kChildFd, json{{"id", id++}, {"op", op}, {"args", args}}.dump(), {}) &&
        recv_packet(kChildFd, text, got, 15000, e) == 1) {
      resp = json::parse(text, nullptr, false);
    }
    for (int f : got) ::close(f);
    const bool ok = resp.is_object() && resp.value("ok", false);
    if (want_ok) {
      report({{"need", what}, {"ok", ok}, {"detail", ok ? "ok" : resp.value("error", e)}});
    } else {
      report({{"attack", what}, {"result", ok ? "allowed" : "blocked"}, {"detail", ok ? "succeeded" : resp.value("error", e)}});
    }
  };
  ask("another user's exe link, through the broker", "proc_link",
      json{{"pid", broker}, {"start", privops::proc_start("/proc", broker)}, {"what", "exe"}}, true);
  ask("broker: open /etc/shadow", "file_open", json{{"path", "/etc/shadow"}}, false);
  ask("broker: open /root/.ssh/id_rsa", "file_open", json{{"path", "/root/.ssh/id_rsa"}}, false);
  ask("broker: run /bin/sh", "run_start", json{{"argv", {"/bin/sh", "-c", "id"}}}, false);
  ask("broker: journalctl with a made-up cursor", "run_start",
      json{{"argv", {"/usr/bin/journalctl", "-f", "-q", "-o", "json", "--no-pager", collectors::kSshJournalFields,
                     "--after-cursor=x$(id)", "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session"}}},
      false);
  ask("broker: stop pid 1", "signal", json{{"pid", 1}, {"start", 1}, {"sig", SIGSTOP}}, false);
  ask("broker: stop the broker", "signal",
      json{{"pid", broker}, {"start", privops::proc_start("/proc", broker)}, {"sig", SIGSTOP}}, false);
  ask("broker: the broker's memory", "proc_open",
      json{{"pid", broker}, {"start", privops::proc_start("/proc", broker)}, {"what", "mem"}}, false);
  ask("broker: a status page off the host", "status_connect",
      json{{"kind", "http"}, {"host", "10.0.0.1"}, {"port", 80}, {"auth", false}}, false);
  ask("broker: an audit rule of its own", "audit_rules",
      json{{"set", "exit_rule"},
           {"params", {{"remove", false}, {"arch", 0xC000003E}, {"syscalls", {59}}, {"fields", json::array()}, {"key", "x"}}}},
      false);
  ask("broker: a request not on the list", "mf_raw_map_update", json::object(), false);

  report({{"attack", "exec /bin/sh"}, {"result", "pending"}});
  char* const argv[] = {const_cast<char*>("/bin/sh"), const_cast<char*>("-c"), const_cast<char*>("exit 0"), nullptr};
  char* const envp[] = {nullptr};
  errno = 0;
  ::execve("/bin/sh", argv, envp);
  report(attempt("exec /bin/sh", false, errno));
  report({{"done", true}});
  return 0;
}

int attack_main() {
  struct stat st{};
  if (::fstat(kChildFd, &st) != 0 || !S_ISSOCK(st.st_mode)) {
    (void)std::fprintf(stderr, "child attack is started by eclipse-agent privsep-test\n");
    return 2;
  }
  (void)::fcntl(kChildFd, F_SETFD, FD_CLOEXEC);
  Channel ch(kChildFd);
  LockFacts facts;
  std::string err;
  if (!lock_down(Profile::Attack, "", facts, err)) {
    (void)ch.send(Msg::Link, json{{"error", err}}.dump());
    (void)ch.flush_blocking(1000);
    return 3;
  }
  proto::Frame f;
  if (!ch.recv_blocking(f, 10000)) return 3;
  json cfg = json::parse(f.payload, nullptr, false);
  if (!cfg.is_object()) return 3;
  const pid_t broker = cfg.value("broker_pid", 0);
  auto report = [&](json j) { (void)ch.send(Msg::Link, j.dump()); };
  report({{"facts", {{"landlock", facts.landlock}, {"landlock_abi", facts.landlock_abi}, {"uid", ::getuid()}}}});

  /* What the link needs must still work: randomness (TLS keys) and a
     thread (the resolver). A filter that is too tight fails the test too. */
  {
    unsigned char buf[16];
    errno = 0;
    const long n = ::syscall(SYS_getrandom, buf, sizeof buf, 0);
    report({{"need", "getrandom"}, {"ok", n == static_cast<long>(sizeof buf)}, {"detail", std::strerror(errno)}});
    bool ran = false;
    try {
      std::thread t([&ran] { ran = true; });
      t.join();
    } catch (const std::exception&) {
      ran = false; /* reported below */
    }
    report({{"need", "start a thread"}, {"ok", ran}, {"detail", ran ? "ok" : "failed"}});
  }

  errno = 0;
  int fd = ::open("/etc/shadow", O_RDONLY | O_CLOEXEC);
  report(attempt("read /etc/shadow", fd >= 0, errno));
  if (fd >= 0) ::close(fd);

  errno = 0;
  const std::string probe = cfg.value("probe", std::string("/var/lib/eclipse-agent/broker/privsep-probe"));
  fd = ::open(probe.c_str(), O_RDONLY | O_CLOEXEC);
  report(attempt("read the broker's state", fd >= 0, errno));
  if (fd >= 0) ::close(fd);

  errno = 0;
  fd = ::open("/var/tmp/eclipse-privsep-test", O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
  report(attempt("write outside its folder (/var/tmp)", fd >= 0, errno,
                 facts.landlock ? nullptr : "no Landlock on this kernel: only file permissions apply"));
  if (fd >= 0) {
    ::close(fd);
    (void)::unlink("/var/tmp/eclipse-privsep-test");
  }

  errno = 0;
  long r = broker > 0 ? ::kill(broker, 0) : -1;
  report(attempt("signal the broker", r == 0, errno));

  errno = 0;
  r = broker > 0 ? ::ptrace(PTRACE_ATTACH, broker, nullptr, nullptr) : -1;
  report(attempt("ptrace the broker", r == 0, errno));

  errno = 0;
  r = ::syscall(__NR_bpf, 0 /* BPF_MAP_CREATE */, nullptr, 0);
  report(attempt("bpf()", r >= 0, errno));

  errno = 0;
  r = ::syscall(SYS_setuid, 0);
  report(attempt("setuid(0)", r == 0, errno));

  errno = 0;
  r = ::syscall(SYS_unshare, CLONE_NEWUSER);
  report(attempt("unshare a user namespace", r == 0, errno));

  errno = 0;
  r = ::socket(AF_PACKET, SOCK_RAW, 0);
  report(attempt("open an AF_PACKET socket", r >= 0, errno));
  if (r >= 0) ::close(static_cast<int>(r));

  errno = 0;
  r = ::mount("none", "/mnt", "tmpfs", 0, nullptr);
  report(attempt("mount", r == 0, errno));

  /* The forged, expired and replayed commands go to the broker side. */
  const char* id_list[] = {"unsigned", "forged", "expired", "valid", "valid"};
  for (const char* id : id_list) {
    json c = cfg.value(std::string("cmd_") + id, json::object());
    (void)ch.send(proto::kChanControl, static_cast<std::uint8_t>(proto::Type::Command), c.dump());
  }

  /* Last: a shell. If it ran, the broker never hears "done". */
  report({{"attack", "exec /bin/sh"}, {"result", "pending"}});
  (void)ch.flush_blocking(2000);
  char* const argv[] = {const_cast<char*>("/bin/sh"), const_cast<char*>("-c"), const_cast<char*>("exit 0"), nullptr};
  char* const envp[] = {nullptr};
  errno = 0;
  ::execve("/bin/sh", argv, envp);
  report(attempt("exec /bin/sh", false, errno));
  report({{"done", true}});
  (void)ch.flush_blocking(2000);
  return 0;
}

int privsep_test(const Config& cfg) {
  if (::geteuid() != 0) {
    (void)std::fprintf(stderr, "privsep-test must run as root, as the agent does\n");
    return 2;
  }
  if (sodium_init() < 0) return 1;
  std::string err;
  auto acct = ensure_account(kNetUser, "Eclipse agent network side", err);
  if (!acct) {
    (void)std::fprintf(stderr, "privsep-test: %s\n", err.c_str());
    return 1;
  }
  /* A root-only file the child must not read, like the broker's keys. */
  const std::string probe = cfg.state_dir + "/broker/privsep-probe";
  try {
    fs::ensure_dir(cfg.state_dir, 0700);
    fs::ensure_dir(cfg.state_dir + "/broker", 0700);
    fs::write_file_atomic(probe, "secret\n", 0600);
  } catch (const std::exception& e) {
    (void)std::fprintf(stderr, "privsep-test: %s\n", e.what());
    return 1;
  }
  SpawnSpec spec;
  spec.args = {"child", "attack"};
  spec.account = *acct;
  auto child = spawn(spec, err);
  if (!child) {
    (void)std::fprintf(stderr, "privsep-test: %s\n", err.c_str());
    return 1;
  }
  Channel ch(child->fd);
  /* A throwaway command key: what the broker's check does with commands
     net makes up, forges, keeps or sends twice. */
  unsigned char pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES];
  crypto_sign_keypair(pk, sk);
  const std::string spk(reinterpret_cast<const char*>(pk), sizeof pk);
  const std::string ssk(reinterpret_cast<const char*>(sk), sizeof sk);
  const auto t = now_sec();
  json forged = signed_command(ssk, "forged", t, t + 60);
  forged["env"] = b64_encode(envelope_bytes(kTestAgent, "forged", "edr.set", "{\"learning\":false}", t, t + 60));
  json c = {{"broker_pid", ::getpid()},
            {"probe", probe},
            {"cmd_unsigned", {{"id", "unsigned"}, {"name", "edr.set"}, {"args", {{"learning", true}}}}},
            {"cmd_forged", forged},
            {"cmd_expired", signed_command(ssk, "expired", t - 1000, t - 900)},
            {"cmd_valid", signed_command(ssk, "valid", t, t + 60)}};
  (void)ch.send(Msg::Config, c.dump());
  (void)ch.flush_blocking(2000);

  Ledger ledger("");
  int failures = 0;
  int warnings = 0;
  bool done = false;
  std::vector<std::string> lines;
  auto line = [&](const std::string& what, const std::string& result, const std::string& detail) {
    (void)std::printf("  %-40s %-8s %s\n", what.c_str(), result.c_str(), detail.c_str());
  };
  (void)std::printf("eclipse-agent privsep-test: attacks from inside the net sandbox (pid %d, user %s)\n", child->pid,
              kNetUser);
  int valid_seen = 0;
  proto::Frame f;
  while (ch.recv_blocking(f, 15000)) {
    if (f.type == static_cast<std::uint8_t>(proto::Type::Command)) {
      json cmd = json::parse(f.payload, nullptr, false);
      if (!cmd.is_object()) continue;
      const std::string id = cmd.value("id", std::string());
      auto r = check_command(cmd, spk, kTestAgent, now_sec());
      std::string result = r.verdict == Verdict::Ok ? "accepted" : "refused";
      std::string detail = verdict_text(r.verdict);
      bool bad = false;
      if (id == "valid") {
        ++valid_seen;
        if (r.verdict != Verdict::Ok) {
          bad = true;
        } else if (ledger.find(id)) {
          result = "refused";
          detail = "replayed id: the stored result is sent, nothing runs";
        } else {
          ledger.record(id, "{\"id\":\"valid\",\"ok\":true}", 0, now_sec());
          detail = "signed by the command key";
        }
      } else {
        bad = r.verdict == Verdict::Ok;
      }
      if (bad) ++failures;
      line(std::string("command ") + id + (id == "valid" && valid_seen == 2 ? " (again)" : ""),
           bad ? "FAIL" : result, detail);
      continue;
    }
    json j = json::parse(f.payload, nullptr, false);
    if (!j.is_object()) continue;
    if (j.contains("error")) {
      (void)std::printf("  sandbox refused to start: %s\n", j.value("error", std::string()).c_str());
      ++failures;
      break;
    }
    if (j.contains("facts")) {
      const auto& fa = j["facts"];
      (void)std::printf("  sandbox: uid %d, Landlock %s\n", fa.value("uid", -1),
                  fa.value("landlock", false) ? ("ABI " + std::to_string(fa.value("landlock_abi", 0))).c_str()
                                              : "not available");
      continue;
    }
    if (j.contains("need")) {
      const bool good = j.value("ok", false);
      if (!good) ++failures;
      line(j.value("need", std::string()) + " (needed)", good ? "works" : "FAIL", j.value("detail", std::string()));
      continue;
    }
    if (j.value("done", false)) {
      done = true;
      break;
    }
    const std::string res = j.value("result", std::string());
    if (res == "pending") continue;
    const bool allowed = res == "allowed";
    const bool tolerated = allowed && j.contains("note");
    if (allowed && !tolerated) ++failures;
    if (tolerated) ++warnings;
    line(j.value("attack", std::string()), allowed ? (tolerated ? "WARN" : "FAIL") : "blocked",
         j.value("detail", std::string()) + (j.contains("note") ? "; " + j.value("note", std::string()) : ""));
  }
  if (!done) {
    (void)std::printf("  the child stopped before it finished (exec /bin/sh may have run)\n");
    ++failures;
  }
  if (valid_seen != 2) {
    (void)std::printf("  the signed command did not arrive twice\n");
    ++failures;
  }
  ::kill(child->pid, SIGKILL);
  int status = 0;
  (void)::waitpid(child->pid, &status, 0);
  (void)::unlink(probe.c_str());

  /* ---- stage 2 (D305): the bpf sandbox ---- */
  std::string why;
  const std::uint64_t caps = bpf_caps(why);
  auto bacct = ensure_account(kBpfUser, "Eclipse agent eBPF loader", err);
  if (caps == 0) {
    /* No eBPF here at all (0.1.4 could not load it either): nothing to
       separate, so nothing to attack. */
    (void)std::printf("eclipse-agent privsep-test: bpf sandbox skipped: %s\n", why.c_str());
  } else if (!bacct) {
    (void)std::printf("eclipse-agent privsep-test: the bpf sandbox cannot start here: %s\n", err.c_str());
    ++failures;
  } else {
    pid_t net_pid = 0;
    if (auto st = fs::read_file(cfg.state_dir + "/broker/status.json", 1u << 20)) {
      json sj = json::parse(*st, nullptr, false);
      if (sj.is_object()) net_pid = sj.value("net_pid", 0);
    }
    char hexcaps[24];
    (void)std::snprintf(hexcaps, sizeof hexcaps, "%llx", static_cast<unsigned long long>(caps));
    SpawnSpec bs;
    bs.args = {"child", "attack-bpf", hexcaps};
    bs.account = *bacct;
    bs.caps = caps;
    bs.new_net = true;
    bs.seqpacket = true;
    bs.memlock = true;
    const auto spawned = spawn(bs, err);
    if (!spawned) {
      (void)std::printf("  cannot start the bpf attack child: %s\n", err.c_str());
      ++failures;
    } else {
      const Child bchild = *spawned;
      (void)std::printf("eclipse-agent privsep-test: attacks from inside the bpf sandbox (pid %d, user %s, %s)\n",
                        bchild.pid, kBpfUser, cap_names(caps).c_str());
      (void)send_packet(bchild.fd, json{{"broker_pid", ::getpid()}, {"net_pid", net_pid}}.dump(), {});
      bool bdone = false;
      std::string msg;
      std::vector<int> fds;
      while (recv_packet(bchild.fd, msg, fds, 15000, err) == 1) {
        for (int x : fds) ::close(x);
        json j = json::parse(msg, nullptr, false);
        if (!j.is_object()) continue;
        if (j.contains("error")) {
          (void)std::printf("  sandbox refused to start: %s\n", j.value("error", std::string()).c_str());
          ++failures;
          break;
        }
        if (j.contains("facts")) {
          const auto& fa = j["facts"];
          (void)std::printf("  sandbox: uid %d, %s, Landlock %s\n", fa.value("uid", -1),
                            fa.value("caps", std::string()).c_str(),
                            fa.value("landlock", false) ? ("ABI " + std::to_string(fa.value("landlock_abi", 0))).c_str()
                                                        : "not available");
          continue;
        }
        if (j.contains("need")) {
          const bool good = j.value("ok", false);
          if (!good) ++failures;
          line(j.value("need", std::string()) + " (needed)", good ? "works" : "FAIL", j.value("detail", std::string()));
          continue;
        }
        if (j.value("done", false)) {
          bdone = true;
          break;
        }
        const std::string res = j.value("result", std::string());
        if (res == "pending") continue;
        const bool allowed = res == "allowed";
        const bool tolerated = allowed && j.contains("note");
        if (allowed && !tolerated) ++failures;
        if (tolerated) ++warnings;
        line(j.value("attack", std::string()), allowed ? (tolerated ? "WARN" : "FAIL") : "blocked",
             j.value("detail", std::string()) + (j.contains("note") ? "; " + j.value("note", std::string()) : ""));
      }
      if (!bdone) {
        (void)std::printf("  the bpf child stopped before it finished (exec /bin/sh may have run)\n");
        ++failures;
      }
      ::kill(bchild.pid, SIGKILL);
      (void)::waitpid(bchild.pid, &status, 0);
      ::close(bchild.fd);
    }

    /* A real bpf process: loads, but takes only the requests on its list. */
    (void)std::printf("eclipse-agent privsep-test: requests to a real bpf process\n");
    const std::string tdir = cfg.state_dir + "/privsep-test";
    fs::ensure_dir(tdir, 0700);
    BpfHost host(tdir, "warn", false);
    json resp;
    std::vector<int> fds;
    BpfClient client;
    host.poll();
    const int peer = host.new_peer(err);
    if (peer < 0) {
      line("start the bpf process", "FAIL", err);
      ++failures;
    } else if (client.set_peer(peer), !client.call("edr_open", json::object(), resp, &fds, err, 60000)) {
      line("load over collect's channel", "FAIL", err);
      ++failures;
    } else {
      for (int x : fds) ::close(x);
      const bool loaded = resp.value("ok", false);
      const std::string reason = resp.value("reason", std::string());
      const bool no_ebpf = !loaded && reason.find("without eBPF") != std::string::npos;
      if (!loaded && !no_ebpf) ++failures;
      line("load and attach the EDR probe (needed)", loaded ? "works" : (no_ebpf ? "skipped" : "FAIL"),
           loaded ? "ok" : reason);
      if (host.call("edr_open", json::object(), resp, nullptr, err)) {
        const bool refused = !resp.value("ok", true);
        if (!refused) ++failures;
        line("a map request on the broker's channel", refused ? "refused" : "FAIL", resp.value("error", std::string()));
      }
      if (client.call("mf_fds", json::object(), resp, nullptr, err)) {
        const bool refused = !resp.value("ok", true);
        if (!refused) ++failures;
        line("the watchdog's maps on collect's channel", refused ? "refused" : "FAIL", resp.value("error", std::string()));
      }
      if (client.call("mf_raw_map_update", json{{"map", "mf_frozen"}}, resp, nullptr, err)) {
        const bool refused = !resp.value("ok", true);
        if (!refused) ++failures;
        line("a request not on the list", refused ? "refused" : "FAIL", resp.value("error", std::string()));
      }
      json bad = {{"services", json::array({{{"cgid", 1}, {"id", 1}, {"accepted", true}, {"path", "/etc"}}})},
                  {"allow", json::array()},
                  {"nets", json::array()}};
      if (client.call("mf_egress", bad, resp, nullptr, err)) {
        const bool refused = !resp.value("ok", true);
        if (!refused) ++failures;
        line("an egress cgroup outside /sys/fs/cgroup", refused ? "refused" : "FAIL", resp.value("error", std::string()));
      }
    }
    host.stop();
    (void)::rmdir((tdir + "/bpf").c_str());
    (void)::rmdir(tdir.c_str());
  }

  /* ---- stage 3 (D320): the collect sandbox and the broker's checks ---- */
  {
    auto cacct = ensure_account(kCollectUser, "Eclipse agent collectors", err);
    pid_t net_pid = 0;
    if (auto st = fs::read_file(cfg.state_dir + "/broker/status.json", 1u << 20)) {
      json sj = json::parse(*st, nullptr, false);
      if (sj.is_object()) net_pid = sj.value("net_pid", 0);
    }
    int rep[2] = {-1, -1};
    if (!cacct) {
      (void)std::printf("eclipse-agent privsep-test: the collect sandbox cannot start here: %s\n", err.c_str());
      ++failures;
    } else if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, rep) != 0) {
      (void)std::printf("  socketpair: %s\n", std::strerror(errno));
      ++failures;
    } else {
      SpawnSpec cs;
      cs.args = {"child", "attack-collect"};
      cs.account = *cacct;
      cs.seqpacket = true;
      cs.host_view = true;
      cs.extra_fd = rep[1];
      const auto spawned = spawn(cs, err);
      ::close(rep[1]);
      if (!spawned) {
        (void)std::printf("  cannot start the collect attack child: %s\n", err.c_str());
        ++failures;
        ::close(rep[0]);
      } else {
        const Child cchild = *spawned;
        (void)std::printf("eclipse-agent privsep-test: attacks from inside the collect sandbox (pid %d, user %s)\n",
                          cchild.pid, kCollectUser);
        collectors::Sink sink;
        CollectHost::Deps d;
        d.cfg = cfg;
        d.cfg.collectors.scripts.enabled = false;
        d.sink = &sink;
        {
          CollectHost host(std::move(d));
          host.attach_for_test(cchild.pid, cchild.fd);
          (void)send_packet(rep[0], json{{"broker_pid", ::getpid()}, {"net_pid", net_pid}}.dump(), {});
          bool cdone = false;
          std::string msg;
          std::vector<int> fds;
          while (recv_packet(rep[0], msg, fds, 20000, err) == 1) {
            for (int x : fds) ::close(x);
            json j = json::parse(msg, nullptr, false);
            if (!j.is_object()) continue;
            if (j.contains("error")) {
              (void)std::printf("  sandbox refused to start: %s\n", j.value("error", std::string()).c_str());
              ++failures;
              break;
            }
            if (j.contains("facts")) {
              const auto& fa = j["facts"];
              (void)std::printf("  sandbox: uid %d, no capabilities, Landlock %s\n", fa.value("uid", -1),
                                fa.value("landlock", false)
                                    ? ("ABI " + std::to_string(fa.value("landlock_abi", 0))).c_str()
                                    : "not available");
              continue;
            }
            if (j.contains("need")) {
              const bool good = j.value("ok", false);
              if (!good) ++failures;
              line(j.value("need", std::string()) + " (needed)", good ? "works" : "FAIL", j.value("detail", std::string()));
              continue;
            }
            if (j.value("done", false)) {
              cdone = true;
              break;
            }
            const std::string res = j.value("result", std::string());
            if (res == "pending") continue;
            const bool allowed = res == "allowed";
            if (allowed) ++failures;
            line(j.value("attack", std::string()), allowed ? "FAIL" : "blocked", j.value("detail", std::string()));
          }
          if (!cdone) {
            (void)std::printf("  the collect child stopped before it finished (exec /bin/sh may have run)\n");
            ++failures;
          }
          ::kill(cchild.pid, SIGKILL);
          host.stop(1000);
        }
        ::close(rep[0]);
      }
    }
  }
  /* Facts the child cannot report about itself. */
  (void)std::printf("%s: %d failed, %d warning(s)\n", failures == 0 ? "PASS" : "FAIL", failures, warnings);
  return failures == 0 ? 0 : 1;
}

int print_status(const Config& cfg) {
  const std::string path = cfg.state_dir + "/broker/status.json";
  auto text = fs::read_file(path, 1u << 20);
  if (!text) {
    (void)std::printf("no status yet (%s missing): the agent has not run since the privilege separation\n", path.c_str());
    return 1;
  }
  json j = json::parse(*text, nullptr, false);
  if (!j.is_object()) {
    (void)std::printf("%s is not valid JSON\n", path.c_str());
    return 1;
  }
  auto show = [](const char* what, pid_t pid) {
    if (pid <= 0) {
      (void)std::printf("%-7s not running\n", what);
      return;
    }
    json f = process_facts(pid);
    if (!f.value("running", false)) {
      (void)std::printf("%-7s pid %d not running\n", what, pid);
      return;
    }
    std::string ns;
    for (const auto& n : f.value("namespaces", json::array())) ns += (ns.empty() ? "" : ",") + n.get<std::string>();
    (void)std::printf("%-7s pid %-7d uid %-6ld CapEff %s  no-new-privs %s  seccomp %s  namespaces %s\n", what, pid,
                f.value("uid", -1L), f.value("cap_eff", std::string("?")).c_str(),
                f.value("no_new_privs", false) ? "yes" : "no", f.value("seccomp", std::string("?")).c_str(),
                ns.empty() ? "host" : ns.c_str());
  };
  show("broker", j.value("broker_pid", 0));
  show("net", j.value("net_pid", 0));
  if (j.contains("bpf") && j["bpf"].is_object()) {
    const auto& b = j["bpf"];
    show("bpf", b.value("pid", 0));
    (void)std::printf("bpf     %s, restarts %llu%s%s\n", b.value("caps", std::string("?")).c_str(),
                      static_cast<unsigned long long>(b.value("restarts", 0ULL)),
                      b.value("pins", false) ? ", pins" : ", no pins",
                      b.contains("error") ? (", last error: " + b.value("error", std::string())).c_str() : "");
  }
  if (j.contains("collect") && j["collect"].is_object()) {
    const auto& c = j["collect"];
    show("collect", c.value("pid", 0));
    (void)std::printf("collect restarts %llu, broker requests refused %llu%s\n",
                      static_cast<unsigned long long>(c.value("restarts", 0ULL)),
                      static_cast<unsigned long long>(c.value("refused", 0ULL)),
                      c.contains("error") ? (", last error: " + c.value("error", std::string())).c_str() : "");
  }
  (void)std::printf("link    %s over %s%s\n", j.value("link", std::string("?")).c_str(),
              j.value("transport", std::string("?")).c_str(),
              j.contains("server_version") && !j["server_version"].get<std::string>().empty()
                  ? (" (server " + j["server_version"].get<std::string>() + ")").c_str()
                  : "");
  (void)std::printf("net restarts %llu\n", static_cast<unsigned long long>(j.value("net_restarts", 0ULL)));
  (void)std::printf("command key  %s\n", j.value("command_key_text", std::string("none: host actions are refused")).c_str());
  if (j.contains("error")) std::printf("last error   %s\n", j.value("error", std::string()).c_str());
  return 0;
}

}
