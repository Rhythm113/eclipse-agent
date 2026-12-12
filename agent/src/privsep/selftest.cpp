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

#include "core/fsutil.hpp"
#include "privsep/channel.hpp"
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
