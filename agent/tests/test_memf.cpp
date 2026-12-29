/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Tests for Phases 23a and 23b: memory forensics. The pure parts (the /proc
 * parsers, the bundle format, record decoding, the verdict, the origin
 * check, the audit parsers and the scanner's rules) run everywhere. The
 * collector is driven with a fake probe and a forked child that it
 * freezes, collects and resumes, so no eBPF is needed; the child belongs
 * to the test, so no root is needed either.
 */

#include <arpa/inet.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <random>
#include <set>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "check.hpp"
#include "collectors/memf.hpp"
#include "core/fsutil.hpp"
#include "core/load.hpp"
#include "memf/bundle.hpp"
#include "memf/collect.hpp"
#include "memf/deadman.hpp"
#include "memf/engine.hpp"
#include "memf/enforce.hpp"
#include "memf/probe.hpp"
#include "memf/plan.hpp"
#include "memf/procfs.hpp"
#include "memf/scanner.hpp"
#include "memf_events.h"

#if defined(ECLIPSE_HAVE_EDR)
#include <bpf/libbpf.h>
#if __has_include(<bpf/libbpf_version.h>)
#include <bpf/libbpf_version.h>
#endif
#include "memf_bpf_object.hpp"
#endif

using namespace eclipse;
using namespace eclipse::collectors;
using nlohmann::json;

namespace {

std::vector<Event> drain_events(Sink& sink) {
  std::vector<Sample> s;
  std::vector<Event> e;
  sink.drain(s, e);
  return e;
}

std::vector<Event> of_type(const std::vector<Event>& ev, const std::string& type) {
  std::vector<Event> out;
  for (const auto& e : ev)
    if (e.type == type) out.push_back(e);
  return out;
}

std::string temp_dir() {
  char tmpl[] = "/tmp/eclipse-memf-XXXXXX";
  const char* d = ::mkdtemp(tmpl);
  return d ? d : "/tmp";
}

std::uint64_t mono_ns() {
  struct timespec ts {};
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<std::uint64_t>(ts.tv_nsec);
}

/* A child that waits for signals until killed. */
struct Child {
  pid_t pid = -1;
  Child() {
    pid = ::fork();
    if (pid == 0) {
      for (;;) ::pause();
    }
    ::usleep(20000);
  }
  ~Child() {
    if (pid > 0) {
      ::kill(pid, SIGCONT);
      ::kill(pid, SIGKILL);
      int st = 0;
      ::waitpid(pid, &st, 0);
    }
  }
  /* The state letter from /proc/PID/stat, after the kernel settles. */
  char state(char not_this = 0) const {
    memf::Stat st;
    for (int i = 0; i < 50; ++i) {
      auto t = fs::read_file("/proc/" + std::to_string(pid) + "/stat", 4096);
      if (!t || !memf::parse_stat(*t, st)) return '?';
      if (st.state != not_this) return st.state;
      ::usleep(2000);
    }
    return st.state;
  }
  /* Polls until the state letter is want (or 100 ms pass). */
  char wait_for(char want) const {
    char now = '?';
    for (int i = 0; i < 50; ++i) {
      now = state();
      if (now == want) break;
      ::usleep(2000);
    }
    return now;
  }
};

class FakeProbe : public memf::Probe {
 public:
  struct Seen {
    std::uint32_t mode = 0, combo = 0;
    std::vector<std::uint32_t> web, protected_pids, marks;
    std::size_t jit = 0;
    std::vector<memf::SocketExempt> sx; /* the last set_socket_exempt (PLAN 23d) */
    std::size_t sx_calls = 0;
  };
  explicit FakeProbe(Seen* seen) : seen_(seen) {}
  int fd() const override { return -1; }
  int consume(const std::function<void(const void*, std::size_t)>& fn) override {
    (void)fn;
    return 0;
  }
  bool configure(std::uint32_t mode, std::uint32_t combo, const std::vector<std::uint32_t>& web) override {
    seen_->mode = mode;
    seen_->combo = combo;
    seen_->web = web;
    return true;
  }
  bool set_protected(const std::vector<std::uint32_t>& pids) override {
    seen_->protected_pids = pids;
    return true;
  }
  bool set_jit(const std::vector<memf::JitInode>& inodes) override {
    seen_->jit = inodes.size();
    return true;
  }
  bool set_socket_exempt(const std::vector<memf::SocketExempt>& entries) override {
    seen_->sx = entries;
    ++seen_->sx_calls;
    return true;
  }
  bool mark(std::uint32_t pid, std::uint32_t bits) override {
    seen_->marks.push_back(pid);
    (void)bits;
    return true;
  }
  std::uint64_t drops() const override { return 3; }
  memf::ProbeInfo info() const override {
    memf::ProbeInfo i;
    i.tier = 'B';
    i.flavour = "fake";
    i.hooks = {{"mprotect", true, "", ""}, {"uring", false, "test", ""}};
    return i;
  }

 private:
  Seen* seen_;
};

MemforensicsOptions test_options() {
  MemforensicsOptions o;
  o.web_users = {"nobody"};
  o.freeze_max_ms = 2000; /* sanitizer builds are slow */
  /* No learning period (27c.2): what is not in the learned lists is new, as
     the tests of combinations expect. The learning tests set their own. */
  o.learn_days = 0;
  return o;
}

/* A collector with the fake probe, started (first tick done). */
std::unique_ptr<MemfCollector> started(const MemforensicsOptions& o, const std::string& dir, Sink& sink,
                                       FakeProbe::Seen* seen) {
  auto c = std::make_unique<MemfCollector>(o, dir);
  c->set_probe(std::make_unique<FakeProbe>(seen));
  c->tick(1700000000000, sink);
  return c;
}

memf::Hit hit_for(pid_t pid, std::uint32_t hook, std::uint32_t signals) {
  memf::Hit h;
  h.hook = hook;
  h.pid = h.tid = static_cast<std::uint32_t>(pid);
  h.ppid = static_cast<std::uint32_t>(::getpid());
  h.uid = h.euid = static_cast<std::uint32_t>(::getuid());
  h.signals = signals;
  h.comm = "child";
  h.ts = mono_ns();
  return h;
}

void set_v4(memf::Hit& h, const char* addr, std::uint16_t port) {
  h.family = AF_INET;
  h.rport = port;
  ::inet_pton(AF_INET, addr, h.raddr);
}

}

/* ---- procfs ---- */

TEST_CASE("memf parse maps") {
  const std::string text =
      "55d0c0000000-55d0c0020000 r-xp 00001000 08:01 1234 /usr/sbin/nginx\n"
      "7f1000000000-7f1000001000 rwxp 00000000 00:00 0 \n"
      "7f1000002000-7f1000003000 r-xp 00000000 00:01 77 /memfd:x (deleted)\n"
      "7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0                          [stack]\n"
      "garbage line\n"
      "ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]\n";
  bool trunc = true;
  auto m = memf::parse_maps(text, &trunc);
  CHECK(!trunc);
  CHECK_EQ(m.size(), 5u);
  CHECK(m[0].x && !m[0].w && m[0].path == "/usr/sbin/nginx");
  CHECK_EQ(m[0].inode, 1234u);
  CHECK(m[1].anonymous() && m[1].w && m[1].x);
  CHECK(m[2].memfd() && m[2].deleted());
  CHECK(m[3].stack());
  CHECK(m[4].special());
  CHECK(memf::find_map(m, 0x7f1000000800) == &m[1]);
  CHECK(memf::find_map(m, 0x7f1000001800) == nullptr);
  CHECK_EQ(memf::classify_addr(m, 0x55d0c0000100), static_cast<std::uint32_t>(MF_W_FILE));
  CHECK_EQ(memf::classify_addr(m, 0x7f1000000010), static_cast<std::uint32_t>(MF_W_WX));
  CHECK_EQ(memf::classify_addr(m, 0x7f1000002010), static_cast<std::uint32_t>(MF_W_MEMFD));
  CHECK_EQ(memf::classify_addr(m, 0x7ffd00000010), static_cast<std::uint32_t>(MF_W_NOEXEC));
  CHECK_EQ(memf::classify_addr(m, 0x10), static_cast<std::uint32_t>(MF_W_NONE));
}

TEST_CASE("memf parse stat status fd environ") {
  memf::Stat st;
  CHECK(memf::parse_stat("4242 (a) b) c) S 1 4242 4242 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 98765 0 0", st));
  CHECK_EQ(st.pid, 4242);
  CHECK_EQ(st.comm, std::string("a) b) c"));
  CHECK_EQ(st.state, 'S');
  CHECK_EQ(st.ppid, 1);
  CHECK_EQ(st.start_time, 98765u);
  CHECK(!memf::parse_stat("4242 (unterminated S 1", st));
  CHECK(!memf::parse_stat("", st));

  memf::Status s;
  CHECK(memf::parse_status("Name:\tphp-fpm\nState:\tT (stopped)\nPid:\t9\nPPid:\t1\nTracerPid:\t0\n"
                           "Uid:\t33\t0\t33\t33\nGid:\t33\t33\t33\t33\nCapEff:\t0000000000000400\nNoNewPrivs:\t1\n",
                           s));
  CHECK(s.has_uid);
  CHECK_EQ(s.uid[0], 33u);
  CHECK_EQ(s.uid[1], 0u);
  CHECK_EQ(s.cap_eff, 0x400u);
  CHECK_EQ(s.no_new_privs, 1);

  auto t = memf::parse_fd_link("socket:[98765]");
  CHECK_EQ(t.kind, std::string("socket"));
  CHECK_EQ(t.inode, 98765u);
  CHECK_EQ(memf::parse_fd_link("pipe:[12]").kind, std::string("pipe"));
  CHECK_EQ(memf::parse_fd_link("/tmp/x (deleted)").kind, std::string("file"));
  CHECK(memf::parse_fd_link("/tmp/x (deleted)").deleted);
  CHECK_EQ(memf::parse_fd_link("socket:[nope]").inode, 0u);

  const std::string env("PATH=/usr/bin\0DB_PASSWORD=hunter2\0AWS_SECRET_ACCESS_KEY=abcd\0", 59);
  auto e = memf::parse_environ(env);
  CHECK_EQ(e.size(), 3u);
  CHECK_EQ(e[0], std::string("PATH=/usr/bin"));
  CHECK(e[1].find("hunter2") == std::string::npos);
  CHECK(e[2].find("abcd") == std::string::npos);
  CHECK(memf::secret_env_name("MYSQL_PWD"));
  CHECK(!memf::secret_env_name("HOME"));
  CHECK_EQ(memf::printable(std::string("a\x01" "b\xff", 4), 3), std::string("a?b"));
}

/* ---- bundles ---- */

TEST_CASE("memf bundle round trip and rejection") {
  memf::Bundle b;
  b.meta_json = R"({"hit":{"pid":1}})";
  b.maps = "00400000-00401000 r-xp 0 0:0 0\n";
  b.region_base = 0x7f0000000000;
  b.region = std::string("\x90\x90\xcc\x00", 4);
  b.stack_base = 0x7ffd00000000;
  b.stack = std::string(64, 'S');
  b.regs = {1, 2, 3};
  const std::string data = memf::encode(b);
  memf::Bundle d;
  std::string err;
  CHECK(memf::decode(data, d, err));
  CHECK_EQ(d.meta_json, b.meta_json);
  CHECK_EQ(d.maps, b.maps);
  CHECK_EQ(d.region_base, b.region_base);
  CHECK_EQ(d.region, b.region);
  CHECK_EQ(d.stack_base, b.stack_base);
  CHECK_EQ(d.stack, b.stack);
  CHECK(d.regs == b.regs);
  CHECK(!d.truncated);

  /* Every prefix is either rejected or a valid shorter bundle; none reads past it. */
  for (std::size_t n = 0; n < data.size(); ++n) {
    memf::Bundle x;
    std::string e;
    (void)memf::decode(std::string_view(data.data(), n), x, e);
  }
  CHECK(!memf::decode("", d, err));
  CHECK(!memf::decode("not a bundle at all", d, err));

  /* A region over the cap is clipped and flagged. */
  memf::Bundle big;
  big.region = std::string(memf::bundle_limits::kMaxSection + 10, 'A');
  memf::Bundle bd;
  CHECK(memf::decode(memf::encode(big), bd, err));
  CHECK(bd.truncated);
  CHECK(bd.region.size() <= memf::bundle_limits::kMaxSection);
}

/* ---- records ---- */

TEST_CASE("memf decode records") {
  mf_hit r{};
  r.type = MF_EV_HIT;
  r.hook = MF_HOOK_MPROTECT;
  r.pid = 77;
  r.tid = 78;
  r.signals = MF_S2;
  r.flags = MF_F_UNCHECKED;
  r.norigins = 99; /* clipped to MF_ORIGINS */
  r.origins[0].addr = 0x7f0000000010;
  r.origins[0].kind = MF_O_IP;
  r.regs_words = 1000;
  std::memcpy(r.comm, "php-fpm", 7);
  std::memset(r.path, 'p', sizeof r.path); /* no NUL: still bounded */
  memf::Hit h;
  CHECK_EQ(memf::record_type(&r, sizeof r), static_cast<std::uint32_t>(MF_EV_HIT));
  CHECK(memf::decode_hit(&r, sizeof r, h));
  CHECK_EQ(h.pid, 77u);
  CHECK_EQ(h.origins.size(), static_cast<std::size_t>(MF_ORIGINS));
  CHECK(h.regs.empty()); /* MF_F_REGS not set */
  CHECK_EQ(h.comm, std::string("php-fpm"));
  CHECK_EQ(h.path.size(), static_cast<std::size_t>(MF_PATH_MAX));
  CHECK(!memf::decode_hit(&r, sizeof r - 1, h));
  CHECK(!memf::decode_hit(&r, 2, h));
  r.flags |= MF_F_REGS;
  CHECK(memf::decode_hit(&r, sizeof r, h));
  CHECK_EQ(h.regs.size(), static_cast<std::size_t>(MF_REGS));

  mf_tamper t{};
  t.type = MF_EV_TAMPER;
  t.kind = MF_T_SIGNAL;
  t.pid = 5;
  t.sig = 9;
  std::memcpy(t.comm, "kill", 4);
  memf::Tamper tt;
  CHECK(memf::decode_tamper(&t, sizeof t, tt));
  CHECK_EQ(tt.sig, 9u);
  CHECK(!memf::decode_hit(&t, sizeof t, h));
  CHECK(!memf::decode_tamper(&r, sizeof r, tt));
  CHECK_EQ(std::string(memf::hook_name(0)), std::string("scan"));
  CHECK_EQ(std::string(memf::tamper_kind_name(MF_T_VMWRITE)), std::string("vmwrite"));
  CHECK(memf::signal_names(MF_S1 | MF_S11) == std::vector<std::string>({"S1", "S11"}));
}

/* ---- verdict ---- */

TEST_CASE("memf judge") {
  auto v = memf::judge(MF_S2, 0, 0, false);
  CHECK(v.act && !v.combo && v.high == MF_S2);
  v = memf::judge(MF_S2, 0, MF_F_S2_FRAME, false); /* a frame pointer alone is weak */
  CHECK(!v.act);
  CHECK(memf::judge(MF_S1, 0, MF_F_STACK, false).act);
  CHECK(!memf::judge(MF_S1, 0, MF_F_HEAP, false).act);
  CHECK(!memf::judge(MF_S5, 0, 0, false).act);
  v = memf::judge(0, MF_S1, 0, true); /* weak signal, then an outbound connect */
  CHECK(v.act && v.combo && !v.high);
  CHECK(!memf::judge(0, MF_S1, 0, false).act);
  CHECK(memf::judge(MF_S5, MF_S8, 0, false).combo);
  CHECK(memf::judge(MF_S9, 0, 0, false).high == MF_S9);
  CHECK(memf::judge(MF_S3, 0, 0, false).act);
  CHECK(memf::judge(MF_S4, 0, 0, false).act);
}

TEST_CASE("memf command line text and rate-limit shape") {
  using namespace std::string_literals;
  CHECK_EQ(memf::cmdline_text("sh\0-c\0ping -c 1 127.0.0.1;id\0"s, 512), std::string("sh -c ping -c 1 127.0.0.1;id"));
  CHECK_EQ(memf::cmdline_text("a\tb\x7f"s, 512), std::string("a?b?"));
  CHECK_EQ(memf::cmdline_text("abcdef", 3), std::string("abc..."));
  CHECK_EQ(memf::cmdline_text("", 10), std::string());
  /* Other numbers, same shape; another command, another shape. */
  CHECK_EQ(memf::command_shape("convert /tmp/php123.png -resize 64x64 /tmp/out7.png"),
           memf::command_shape("convert /tmp/php98765.png -resize 128x128 /tmp/out1.png"));
  CHECK(memf::command_shape("sh -c ping -c 1 127.0.0.1;id") != memf::command_shape("sh -c cat /etc/passwd"));
  CHECK_EQ(memf::command_shape(std::string(500, 'a')).size(), 160u);
}

TEST_CASE("memf tier C scan slows under load but never stops") {
  /* PLAN 16.2.4 AC27c.3 (F8). */
  CHECK_EQ(memf::scan_interval_sec(5, 0), 5);
  CHECK_EQ(memf::scan_interval_sec(5, 1), 5);
  CHECK_EQ(memf::scan_interval_sec(5, 2), 15);
  CHECK_EQ(memf::scan_interval_sec(5, 3), 30);
  CHECK_EQ(memf::scan_interval_sec(10, 2), 30);
  CHECK_EQ(memf::scan_interval_sec(10, 3), 60);
  CHECK_EQ(memf::scan_interval_sec(0, 0), 1);
  CHECK_EQ(memf::scan_interval_sec(-4, 3), 30);
}

TEST_CASE("memf outbound and connect address") {
  memf::Hit h;
  h.hook = MF_HOOK_CONNECT;
  set_v4(h, "127.0.0.1", 80);
  CHECK(!memf::outbound(h));
  set_v4(h, "0.0.0.0", 80);
  CHECK(!memf::outbound(h));
  set_v4(h, "203.0.113.9", 4444);
  CHECK(memf::outbound(h));
  CHECK_EQ(memf::connect_addr(h), std::string("203.0.113.9"));
  h.family = AF_INET6;
  ::inet_pton(AF_INET6, "::1", h.raddr);
  CHECK(!memf::outbound(h));
  ::inet_pton(AF_INET6, "::ffff:127.0.0.1", h.raddr);
  CHECK(!memf::outbound(h));
  ::inet_pton(AF_INET6, "::ffff:203.0.113.9", h.raddr);
  CHECK(memf::outbound(h));
  ::inet_pton(AF_INET6, "2001:db8::1", h.raddr);
  CHECK(memf::outbound(h));
  h.hook = MF_HOOK_EXEC;
  CHECK(!memf::outbound(h));
}

TEST_CASE("memf check origins") {
  auto maps = memf::parse_maps(
      "55d0c0000000-55d0c0020000 r-xp 00001000 08:01 1234 /usr/sbin/nginx\n"
      "7f1000000000-7f1000001000 r-xp 00000000 00:00 0 \n");
  memf::Hit h;
  h.flags = MF_F_UNCHECKED;
  h.origins = {{0x55d0c0000100, 0, 0, MF_O_IP, 0}, {0x55d0c0000200, 0, 0, MF_O_RET, 0}};
  CHECK(!memf::check_origins(h, maps));
  CHECK(!(h.signals & MF_S2));
  CHECK_EQ(h.origins[0].what, static_cast<std::uint32_t>(MF_W_FILE));

  h.origins.push_back({0x7f1000000040, 0, 0, MF_O_FRAME, 0});
  CHECK(memf::check_origins(h, maps));
  CHECK((h.signals & MF_S2) && (h.flags & MF_F_S2_FRAME)); /* only a frame: weak */
  CHECK(!memf::judge(h.signals, 0, h.flags, false).act);

  memf::Hit k;
  k.flags = MF_F_BUSY;
  k.origins = {{0x7f1000000040, 0, 0, MF_O_IP, 0}};
  CHECK(memf::check_origins(k, maps));
  CHECK(!(k.flags & MF_F_S2_FRAME));
  CHECK_EQ(k.origins[0].start, 0x7f1000000000u);
  CHECK(memf::judge(k.signals, 0, k.flags, false).act);

  /* A JIT runtime: only the instruction pointer counts. */
  memf::Hit j;
  j.flags = MF_F_UNCHECKED | MF_F_JIT;
  j.origins = {{0x55d0c0000100, 0, 0, MF_O_IP, 0}, {0x7f1000000040, 0, 0, MF_O_RET, 0}};
  CHECK(!memf::check_origins(j, maps));

  memf::Hit n; /* checked in the kernel: left alone */
  n.origins = {{0x7f1000000040, 0, 0, MF_O_IP, 0}};
  CHECK(!memf::check_origins(n, maps));
}

TEST_CASE("memf paths and programs") {
  CHECK(memf::temp_path("/tmp/x"));
  CHECK(memf::temp_path("/dev/shm/a"));
  CHECK(memf::temp_path("/memfd:payload (deleted)"));
  CHECK(!memf::temp_path("/tmpfoo/x"));
  CHECK(!memf::temp_path("/usr/bin/sh"));
  CHECK_EQ(memf::join_path("/var/www/html", "../../tmp/./x"), std::string("/var/tmp/x"));
  CHECK_EQ(memf::join_path("/var/www", "/abs"), std::string("/abs"));
  CHECK_EQ(memf::join_path("/", "../../.."), std::string("/"));
  CHECK_EQ(memf::join_path("", "a/b"), std::string("/a/b"));
  CHECK(memf::join_path("/", std::string(10000, 'a')).size() <= 4096);
  CHECK(memf::s8_program("/bin/sh", {}));
  CHECK(memf::s8_program("/usr/bin/python3.12", {}));
  CHECK(memf::s8_program("/usr/bin/curl", {}));
  CHECK(!memf::s8_program("/usr/bin/convert", {}));
  CHECK(!memf::s8_program("/bin/sh", {"sh"}));
  CHECK(!memf::s8_program("/usr/bin/php8.2", {"/usr/bin/php8.2"}));
  CHECK(memf::kthread_name("kworker/0:1"));
  CHECK(memf::kthread_name("[kthreadd]"));
  CHECK(!memf::kthread_name("nginx"));
}

/* ---- audit ---- */

TEST_CASE("memf audit parsing") {
  const std::string sys =
      "audit(1700000000.123:4567): arch=c000003e syscall=59 success=yes exit=0 a0=55d0 a1=7ffd a2=0 a3=0 "
      "items=2 ppid=100 pid=200 auid=4294967295 uid=33 gid=33 euid=33 suid=33 fsuid=33 egid=33 sgid=33 "
      "fsgid=33 tty=(none) ses=4294967295 comm=\"sh\" exe=\"/tmp/x\" key=\"eclipse_memf\"";
  CHECK_EQ(memf::audit_serial(sys), 4567u);
  CHECK_EQ(memf::audit_serial("nonsense"), 0u);
  memf::AuditSyscall s;
  CHECK(memf::parse_audit_syscall(sys, s));
  CHECK_EQ(s.serial, 4567u);
  CHECK_EQ(s.syscall, 59);
  CHECK_EQ(s.arch, 0xC000003Eu);
  CHECK(s.success);
  CHECK_EQ(s.pid, 200);
  CHECK_EQ(s.ppid, 100);
  CHECK_EQ(s.uid, 33u);
  CHECK_EQ(s.a0, 0x55d0u);
  CHECK_EQ(s.comm, std::string("sh"));
  CHECK_EQ(s.exe, std::string("/tmp/x"));
  CHECK_EQ(s.key, std::string("eclipse_memf"));

  memf::AuditSyscall f;
  CHECK(memf::parse_audit_syscall(
      "audit(1.0:9): arch=c000003e syscall=42 success=no exit=-115 a0=3 a1=7ffd a2=10 pid=300 uid=33 euid=33 "
      "comm=\"php\" exe=\"/usr/bin/php\" key=(null)",
      f));
  CHECK(!f.success);
  CHECK_EQ(f.exit, -115);
  CHECK(f.key != "eclipse_memf");
  CHECK(!memf::parse_audit_syscall("audit(1.0:9): syscall=59", f)); /* no pid */

  memf::AuditSockaddr a;
  CHECK(memf::parse_audit_sockaddr("audit(1.0:9): saddr=02001F90C0A800010000000000000000", a));
  CHECK_EQ(a.family, static_cast<std::uint16_t>(AF_INET));
  CHECK_EQ(a.port, 8080u);
  CHECK_EQ(a.addr[0], 192u);
  CHECK_EQ(a.addr[3], 1u);
  CHECK(memf::parse_audit_sockaddr(
      "audit(1.0:9): saddr=0A00115C00000000200104F800000000000000000000000100000000", a));
  CHECK_EQ(a.family, static_cast<std::uint16_t>(AF_INET6));
  CHECK_EQ(a.port, 4444u);
  CHECK_EQ(a.addr[0], 0x20u);
  CHECK(!memf::parse_audit_sockaddr("audit(1.0:9): saddr=0100", a)); /* AF_UNIX */
  CHECK(!memf::parse_audit_sockaddr("audit(1.0:9): saddr=0200", a)); /* short */
  CHECK(!memf::parse_audit_sockaddr("audit(1.0:9): saddr=zz", a));
}

/* ---- events ---- */

TEST_CASE("memf hit fields and would") {
  memf::Hit h = hit_for(4242, MF_HOOK_CONNECT, 0);
  h.prior = MF_S1;
  set_v4(h, "203.0.113.9", 4444);
  auto f = memf::hit_fields(h, "shadow", 'A');
  CHECK_EQ(f["hook"].get<std::string>(), std::string("connect"));
  CHECK_EQ(f["connect"]["addr"].get<std::string>(), std::string("203.0.113.9"));
  CHECK_EQ(f["connect"]["port"].get<int>(), 4444);
  CHECK(f["prior"] == json::array({"S1"}));
  auto w = memf::would(h, 'A', true, true);
  CHECK(w == json::array({"deny", "kill", "destroy", "block"}));
  CHECK(memf::would(h, 'B', true, false) == json::array({"kill", "block"}));
  CHECK(memf::would(h, 'A', false, true).empty());
  /* D169: a soft target keeps its life; only its later children end. */
  CHECK(memf::would(h, 'A', true, true, true) == json::array({"deny", "kill_children", "destroy", "block"}));
  CHECK_EQ(memf::hex64(0), std::string("0x0"));
  CHECK_EQ(memf::hex64(0x7f00), std::string("0x7f00"));
  CHECK_EQ(std::string(memf::event_kind(true, false).type), std::string("rce.intercepted"));
  CHECK_EQ(memf::event_kind(true, false).severity, 9);
  CHECK_EQ(std::string(memf::event_kind(false, false).type), std::string("rce.suspect"));
  CHECK_EQ(std::string(memf::event_kind(true, true).type), std::string("rce.storm"));
}

/* ---- scanner ---- */

TEST_CASE("memf scan signals") {
  std::map<int, memf::ScanProc> procs;
  auto add = [&](int pid, int ppid, std::uint32_t uid, std::uint32_t euid, std::string comm, std::string exe) {
    memf::ScanProc p;
    p.pid = pid;
    p.ppid = ppid;
    p.uid = uid;
    p.euid = euid;
    p.start = 1000 + pid;
    p.comm = std::move(comm);
    p.exe = std::move(exe);
    p.argv0 = p.comm;
    procs[pid] = p;
  };
  add(10, 1, 65534, 65534, "php-fpm", "/usr/sbin/php-fpm");
  add(11, 10, 65534, 0, "sh", "/usr/bin/dash");         /* S9: root under a web worker */
  add(12, 1, 0, 0, "kworker/0:9", "/usr/bin/miner");      /* S4: not a kernel thread */
  add(13, 1, 0, 0, "x", "/tmp/x");                        /* S5 */
  add(14, 2, 0, 0, "kworker/1:0", "");                    /* a real kernel thread */
  procs[14].kernel = true;
  add(15, 1, 65534, 65534, "node", "/usr/bin/node");      /* JIT: not S1 */
  add(16, 1, 0, 0, "sshd", "/usr/sbin/sshd");
  procs[16].argv0 = "[kworker/0:0]";                      /* S4 by argv[0] */
  memf::ScanContext ctx;
  ctx.web_uids = {65534};
  ctx.jit = {"/usr/bin/node"};
  const std::string anon_x = "7f1000000000-7f1000001000 r-xp 00000000 00:00 0 \n";
  auto out = memf::scan_signals(procs, ctx, [&](int) -> std::optional<std::string> { return anon_x; });
  auto has = [&](int pid, std::uint32_t sig) {
    for (const auto& f : out)
      if (f.pid == pid && f.signal == sig) return true;
    return false;
  };
  CHECK(has(10, MF_S1));
  CHECK(has(11, MF_S9));
  CHECK(has(11, MF_S1)); /* web lineage by its own uid */
  CHECK(has(12, MF_S4));
  CHECK(has(13, MF_S5));
  CHECK(has(16, MF_S4));
  CHECK(!has(14, MF_S4));
  CHECK(!has(15, MF_S1));
  CHECK(!has(16, MF_S1));
  for (const auto& f : out)
    if (f.pid == 10) CHECK_EQ(f.addr, 0x7f1000000000u);

  ctx.skip = {12};
  out = memf::scan_signals(procs, ctx, [&](int) -> std::optional<std::string> { return std::nullopt; });
  CHECK(!has(12, MF_S4));
  CHECK(!has(10, MF_S1)); /* no maps */

  /* A loop in the parent links ends. */
  procs[10].ppid = 11;
  CHECK(memf::web_lineage(procs, 11, {12345}, false) == false);
}

/* ---- ledger and store ---- */

TEST_CASE("memf ledger") {
  const std::string dir = temp_dir();
  const std::string path = dir + "/memforensics.json";
  bool clean = false;
  std::vector<memf::Ledger::Entry> stopped;
  memf::Ledger first(path);
  first.load(clean, stopped);
  CHECK(clean && stopped.empty()); /* no file */
  CHECK(first.begin());
  CHECK(first.add({1234, 5678, 1}));
  CHECK(first.add({1235, 5679, 2}));
  CHECK(first.remove(1235, 5679));
  CHECK(first.remove(1, 1)); /* nothing to remove is not a failure */

  memf::Ledger second(path); /* as after a crash */
  second.load(clean, stopped);
  CHECK(!clean);
  CHECK_EQ(stopped.size(), 1u);
  CHECK_EQ(stopped[0].pid, 1234);
  CHECK_EQ(stopped[0].start, 5678u);

  CHECK(first.remove(1234, 5678));
  CHECK(first.close_clean());
  second.load(clean, stopped);
  CHECK(clean && stopped.empty());

  fs::write_file_atomic(path, "{not json", 0600);
  second.load(clean, stopped);
  CHECK(!clean);
  CHECK(stopped.empty());
  std::filesystem::remove_all(dir);
}

/* PLAN 23e: the parent of a frozen child is recorded with the child as its
   owner. remove() drops only the child; remove_owned() drops its parents. */
TEST_CASE("memf ledger tracks the parents of frozen children") {
  const std::string dir = temp_dir();
  const std::string path = dir + "/memforensics.json";
  bool clean = false;
  std::vector<memf::Ledger::Entry> stopped;
  memf::Ledger l(path);
  CHECK(l.begin());
  CHECK(l.add({100, 500, 1}));
  CHECK(l.add({50, 300, 1, 100, 500}));
  CHECK(l.add({50, 300, 1, 100, 500})); /* the same entry again */
  CHECK_EQ(l.entries().size(), 2u);
  CHECK(l.holds(50, 300));
  CHECK(!l.holds(7, 7));

  memf::Ledger back(path);
  back.load(clean, stopped);
  CHECK(!clean);
  CHECK_EQ(stopped.size(), 2u);
  if (stopped.size() == 2) {
    CHECK_EQ(stopped[1].pid, 50);
    CHECK_EQ(stopped[1].owner_pid, 100);
    CHECK_EQ(stopped[1].owner_start, 500u);
  }

  CHECK(l.remove(50, 300)); /* a parent entry is not removed as a child */
  CHECK_EQ(l.entries().size(), 2u);
  CHECK(l.remove(100, 500));
  CHECK_EQ(l.entries().size(), 1u);
  CHECK(l.remove_owned(100, 500));
  CHECK(l.entries().empty());
  CHECK(l.close_clean());
  back.load(clean, stopped);
  CHECK(clean && stopped.empty());
  std::filesystem::remove_all(dir);
}

/* PLAN 14.19 D248: the dead-man switch. Each test drives run_deadman with a
   fake clock and a state directory; the frozen processes are real children,
   stopped with SIGSTOP, so the pid and start-time checks run for real. */
namespace {

constexpr std::int64_t kDeadBase = 1700000000000;

memf::Ledger::Entry dm_child(pid_t pid, std::int64_t until, std::int64_t ts = kDeadBase) {
  return {pid, memf::proc_start("/proc", pid), ts, 0, 0, until};
}

memf::Ledger::Entry dm_parent(pid_t pid, pid_t child, std::int64_t until, std::int64_t ts = kDeadBase) {
  return {pid, memf::proc_start("/proc", pid), ts, child, memf::proc_start("/proc", child), until};
}

bool dm_write_ledger(const std::string& dir, const std::vector<memf::Ledger::Entry>& list) {
  memf::Ledger l(memf::ledger_file(dir));
  return l.set_entries(list);
}

memf::DeadmanInput dm_input(const std::string& dir, std::int64_t now) {
  memf::DeadmanInput in;
  in.state_dir = dir;
  in.proc_root = "/proc";
  in.now_ms = now;
  in.grace_ms = 30000;
  return in;
}

}  // namespace

TEST_CASE("memf dead-man switch: a fresh heartbeat leaves the freezes alone") {
  const std::string dir = temp_dir();
  Child c;
  ::kill(c.pid, SIGSTOP);
  CHECK_EQ(c.wait_for('T'), 'T');
  CHECK(memf::write_heartbeat(memf::heartbeat_file(dir), kDeadBase));
  CHECK(dm_write_ledger(dir, {dm_child(c.pid, kDeadBase - 1)})); /* past its until */
  auto r = memf::run_deadman(dm_input(dir, kDeadBase + 5000));  /* heartbeat 5 s old */
  CHECK(r.heartbeat_fresh);
  CHECK_EQ(r.released, 0);
  CHECK(c.state() == 'T'); /* the live agent owns it: still stopped */
  memf::Ledger l(memf::ledger_file(dir));
  bool clean = true;
  std::vector<memf::Ledger::Entry> left;
  l.load(clean, left);
  CHECK_EQ(left.size(), 1u);
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf dead-man switch: a stale heartbeat and an expired until resume the child") {
  const std::string dir = temp_dir();
  Child c;
  ::kill(c.pid, SIGSTOP);
  CHECK_EQ(c.wait_for('T'), 'T');
  CHECK(memf::write_heartbeat(memf::heartbeat_file(dir), kDeadBase - 60000)); /* 60 s old */
  CHECK(dm_write_ledger(dir, {dm_child(c.pid, kDeadBase - 1)}));
  auto r = memf::run_deadman(dm_input(dir, kDeadBase));
  CHECK(!r.heartbeat_fresh);
  CHECK_EQ(r.released, 1);
  CHECK_EQ(r.gone, 0);
  CHECK(c.wait_for('T') != 'T');

  auto released_lines = memf::take_deadman_log(dir);
  CHECK_EQ(released_lines.size(), 1u);
  if (released_lines.size() == 1) {
    CHECK_EQ(released_lines[0]["pid"].get<int>(), c.pid);
    CHECK(released_lines[0]["resumed"].get<bool>());
    CHECK(released_lines[0]["was_stopped"].get<bool>());
    CHECK(released_lines[0]["parent"].get<bool>() == false);
  }
  CHECK(memf::take_deadman_log(dir).empty()); /* each release is reported once */

  memf::Ledger l(memf::ledger_file(dir));
  bool clean = false;
  std::vector<memf::Ledger::Entry> left;
  l.load(clean, left);
  CHECK(clean && left.empty());
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf dead-man switch: an entry whose until has not passed waits") {
  const std::string dir = temp_dir();
  Child c;
  ::kill(c.pid, SIGSTOP);
  CHECK_EQ(c.wait_for('T'), 'T');
  CHECK(memf::write_heartbeat(memf::heartbeat_file(dir), kDeadBase - 60000));
  CHECK(dm_write_ledger(dir, {dm_child(c.pid, kDeadBase + 100000)}));
  auto r = memf::run_deadman(dm_input(dir, kDeadBase));
  CHECK_EQ(r.released, 0);
  CHECK_EQ(r.waiting, 1);
  CHECK(c.state() == 'T');
  memf::Ledger l(memf::ledger_file(dir));
  bool clean = true;
  std::vector<memf::Ledger::Entry> left;
  l.load(clean, left);
  CHECK_EQ(left.size(), 1u);
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf dead-man switch: a missing heartbeat counts as stale") {
  const std::string dir = temp_dir();
  Child c;
  ::kill(c.pid, SIGSTOP);
  CHECK_EQ(c.wait_for('T'), 'T');
  CHECK(dm_write_ledger(dir, {dm_child(c.pid, kDeadBase - 1)})); /* no heartbeat file at all */
  auto r = memf::run_deadman(dm_input(dir, kDeadBase));
  CHECK(!r.heartbeat_fresh);
  CHECK_EQ(r.released, 1);
  CHECK(c.wait_for('T') != 'T');
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf dead-man switch: a parent is released with its child, never alone") {
  const std::string dir = temp_dir();
  Child child;
  Child parent;
  ::kill(child.pid, SIGSTOP);
  ::kill(parent.pid, SIGSTOP);
  CHECK_EQ(child.wait_for('T'), 'T');
  CHECK_EQ(parent.wait_for('T'), 'T');
  CHECK(memf::write_heartbeat(memf::heartbeat_file(dir), kDeadBase - 60000));
  /* The child's until has passed; the parent's entry is still in its window. */
  CHECK(dm_write_ledger(dir, {dm_child(child.pid, kDeadBase - 1),
                              dm_parent(parent.pid, child.pid, kDeadBase + 100000)}));
  auto r = memf::run_deadman(dm_input(dir, kDeadBase));
  CHECK_EQ(r.released, 1);
  CHECK_EQ(r.parents, 1);
  CHECK(child.wait_for('T') != 'T');
  CHECK(parent.wait_for('T') != 'T');
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf dead-man switch: a parent whose child is still live is kept") {
  const std::string dir = temp_dir();
  Child child;
  Child parent;
  ::kill(child.pid, SIGSTOP);
  ::kill(parent.pid, SIGSTOP);
  CHECK_EQ(child.wait_for('T'), 'T');
  CHECK_EQ(parent.wait_for('T'), 'T');
  CHECK(memf::write_heartbeat(memf::heartbeat_file(dir), kDeadBase - 60000));
  /* The parent's own until has passed, but its child is not due yet. */
  CHECK(dm_write_ledger(dir, {dm_child(child.pid, kDeadBase + 100000),
                              dm_parent(parent.pid, child.pid, kDeadBase - 1)}));
  auto r = memf::run_deadman(dm_input(dir, kDeadBase));
  CHECK_EQ(r.released, 0);
  CHECK_EQ(r.parents, 0);
  CHECK(parent.state() == 'T');
  CHECK(child.state() == 'T');
  memf::Ledger l(memf::ledger_file(dir));
  bool clean = true;
  std::vector<memf::Ledger::Entry> left;
  l.load(clean, left);
  CHECK_EQ(left.size(), 2u);
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf dead-man switch: an orphan parent past its until is released") {
  const std::string dir = temp_dir();
  Child parent;
  ::kill(parent.pid, SIGSTOP);
  CHECK_EQ(parent.wait_for('T'), 'T');
  CHECK(memf::write_heartbeat(memf::heartbeat_file(dir), kDeadBase - 60000));
  /* No child entry. The owner start is set (load() drops an owner with start 0) but matches no process. */
  CHECK(dm_write_ledger(dir, {{parent.pid, memf::proc_start("/proc", parent.pid), kDeadBase, 2147000000, 12345,
                               kDeadBase - 1}}));
  auto r = memf::run_deadman(dm_input(dir, kDeadBase));
  CHECK_EQ(r.parents, 1);
  CHECK(parent.wait_for('T') != 'T');
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf dead-man switch: an entry without until reads as freeze time plus 60 s plus grace") {
  const std::string dir = temp_dir();
  Child old_one;
  Child young_one;
  ::kill(old_one.pid, SIGSTOP);
  ::kill(young_one.pid, SIGSTOP);
  CHECK_EQ(old_one.wait_for('T'), 'T');
  CHECK_EQ(young_one.wait_for('T'), 'T');
  CHECK(memf::write_heartbeat(memf::heartbeat_file(dir), kDeadBase - 60000));
  /* until 0: a file from before D248. 200 s ago is past 60 s + 30 s; 1 s ago is not. */
  CHECK(dm_write_ledger(dir, {dm_child(old_one.pid, 0, kDeadBase - 200000),
                              dm_child(young_one.pid, 0, kDeadBase - 1000)}));
  auto r = memf::run_deadman(dm_input(dir, kDeadBase));
  CHECK_EQ(r.released, 1);
  CHECK_EQ(r.waiting, 1);
  CHECK(old_one.wait_for('T') != 'T');
  CHECK(young_one.state() == 'T');
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf dead-man switch: a process that already exited is counted as gone") {
  const std::string dir = temp_dir();
  CHECK(memf::write_heartbeat(memf::heartbeat_file(dir), kDeadBase - 60000));
  /* A pid no process has, with a start time that matches nothing. */
  CHECK(dm_write_ledger(dir, {{2147000000, 12345, kDeadBase, 0, 0, kDeadBase - 1}}));
  auto r = memf::run_deadman(dm_input(dir, kDeadBase));
  CHECK_EQ(r.released, 0);
  CHECK_EQ(r.gone, 1);
  memf::Ledger l(memf::ledger_file(dir));
  bool clean = false;
  std::vector<memf::Ledger::Entry> left;
  l.load(clean, left);
  CHECK(clean && left.empty()); /* gone entries are removed too */
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf dead-man switch: heartbeat file and the until field round trip") {
  const std::string dir = temp_dir();
  const std::string hb = memf::heartbeat_file(dir);
  CHECK_EQ(memf::read_heartbeat(hb), -1);
  CHECK(memf::write_heartbeat(hb, 42));
  CHECK_EQ(memf::read_heartbeat(hb), 42);

  memf::Ledger l(memf::ledger_file(dir));
  CHECK(l.set_entries({{100, 500, 1, 7, 300, 999}}));
  memf::Ledger back(memf::ledger_file(dir));
  bool clean = true;
  std::vector<memf::Ledger::Entry> got;
  back.load(clean, got);
  CHECK(!clean);
  CHECK_EQ(got.size(), 1u);
  if (got.size() == 1) {
    CHECK_EQ(got[0].until, 999);
    CHECK_EQ(got[0].owner_pid, 7);
    CHECK_EQ(got[0].owner_start, 300u);
  }
  CHECK(l.set_entries({}));
  back.load(clean, got);
  CHECK(clean && got.empty());
  CHECK(memf::kHeartbeatEveryMs * 3 <= memf::kDeadmanStaleMs); /* three writes fit the window */
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf bundle store") {
  const std::string dir = temp_dir() + "/bundles";
  memf::BundleStore store(dir, 2, 1u << 20);
  std::string err;
  const auto a = store.put("aaaa", "emfb", 1700000000000, 10, err);
  const auto b = store.put("bbbb", "emfb", 1700000000001, 11, err);
  const auto c = store.put("cccc", "exe", 1700000000002, 12, err);
  CHECK(!a.empty() && !b.empty() && !c.empty());
  CHECK(a != b && b != c);
  std::size_t files = 0;
  for (const auto& e : std::filesystem::directory_iterator(dir)) {
    (void)e;
    ++files;
  }
  CHECK_EQ(files, 2u);
  CHECK(!std::filesystem::exists(dir + "/" + a + ".emfb"));
  CHECK(std::filesystem::exists(dir + "/" + c + ".exe"));
  CHECK((std::filesystem::status(dir).permissions() & std::filesystem::perms::others_all) ==
        std::filesystem::perms::none);
  std::filesystem::remove_all(std::filesystem::path(dir).parent_path());
}

/* ---- identity, signals and collection ---- */

TEST_CASE("memf start times and checked signals") {
  CHECK(memf::clock_ticks() > 0);
  CHECK_EQ(memf::ns_to_ticks(1500000000ull, 100), 150u);
  CHECK(memf::ticks_match(150, 151));
  CHECK(!memf::ticks_match(150, 160));
  Child c;
  const auto st = memf::proc_start("/proc", c.pid);
  CHECK(st > 0);
  CHECK(memf::same_process("/proc", c.pid, st));
  CHECK(!memf::same_process("/proc", c.pid, st + 1000));
  CHECK(!memf::signal_checked("/proc", c.pid, st + 1000, SIGSTOP)); /* a reused pid */
  CHECK(c.state() != 'T');
  CHECK(memf::signal_checked("/proc", c.pid, st, SIGSTOP));
  CHECK_EQ(c.wait_for('T'), 'T');
  CHECK(memf::signal_checked("/proc", c.pid, st, SIGCONT));
  CHECK(c.state('T') != 'T');
  CHECK(!memf::signal_checked("/proc", 1, memf::proc_start("/proc", 1), SIGCONT)); /* never pid 1 */
  CHECK_EQ(memf::proc_start("/proc", 0x3fffffff), 0u);
  auto tree = memf::process_tree("/proc", c.pid);
  CHECK(tree.is_array() && tree.size() >= 2);
  CHECK_EQ(tree[1]["pid"].get<int>(), static_cast<int>(::getpid()));
}

TEST_CASE("memf collect a live child") {
  Child c;
  memf::CollectRequest req;
  req.hit = hit_for(c.pid, MF_HOOK_CREDS, MF_S9);
  req.start_ticks = memf::proc_start("/proc", c.pid);
  req.deadline_ms = mono_now_ms() + 5000;
  req.max_dump_bytes = 4096;
  ::kill(c.pid, SIGSTOP);
  auto col = memf::collect(req);
  ::kill(c.pid, SIGCONT);
  CHECK(!col.deadline_hit);
  CHECK(!col.bundle.maps.empty());
  CHECK(col.meta.contains("stat"));
  CHECK(col.meta.contains("tree"));
  std::string sha, copy;
  memf::finish_exe(col, sha, copy);
  CHECK_EQ(sha.size(), 64u);
  /* The child runs this test binary: it is copied only when the build
     directory is under a temporary path (a build in /tmp), as S5 says. */
  const auto self = std::filesystem::read_symlink("/proc/self/exe").string();
  CHECK_EQ(copy.empty(), !memf::temp_path(self));

  /* A passed deadline collects less, never more. */
  req.deadline_ms = mono_now_ms() - 1;
  auto late = memf::collect(req);
  CHECK(late.deadline_hit);
  std::string s2, c2;
  memf::finish_exe(late, s2, c2);
}

/* ---- the collector ---- */

TEST_CASE("memf collector off") {
  const std::string dir = temp_dir();
  Sink sink;
  auto o = test_options();
  o.mode = "off";
  FakeProbe::Seen seen;
  auto c = started(o, dir, sink, &seen);
  auto sec = sink.sections()["memforensics"];
  CHECK_EQ(sec["mode"].get<std::string>(), std::string("off"));
  CHECK(sec["tier"].is_null());
  CHECK(drain_events(sink).empty());
  CHECK(seen.web.empty()); /* never configured */
  c.reset();
  std::filesystem::remove_all(dir);
}

/* PLAN 23d: the S3 exemptions are pushed when they change, keyed by the
   program's inode (an upgraded binary keeps its exemption) and dropped for a
   missing program (the safe direction). */
TEST_CASE("memf socket exemptions follow the configured programs") {
  const std::string dir = temp_dir();
  const std::string prog = dir + "/exempt-prog";
  fs::write_file_atomic(prog, "one", 0755);
  struct stat st {};
  CHECK(::stat(prog.c_str(), &st) == 0);
  Sink sink;
  FakeProbe::Seen seen;
  auto o = test_options();
  o.socket_exempt = {{prog, {2222, 22, 22}}, {dir + "/missing", {22}}};
  auto c = started(o, dir, sink, &seen);
  /* Two ports of the present program; the missing one adds nothing; 22 is not doubled. */
  CHECK_EQ(seen.sx_calls, std::size_t{1});
  CHECK_EQ(seen.sx.size(), std::size_t{2});
  if (seen.sx.size() == 2) {
    CHECK(seen.sx[0].ino == static_cast<std::uint64_t>(st.st_ino));
    CHECK(seen.sx[0].port == 22);
    CHECK(seen.sx[1].port == 2222);
  }
  /* Unchanged a minute later: refreshed, but nothing is pushed. */
  c->tick(1700000000000 + 120000, sink);
  CHECK_EQ(seen.sx_calls, std::size_t{1});
  /* A new inode for the same path (an upgrade): pushed again. */
  fs::write_file_atomic(prog, "two", 0755);
  struct stat st2 {};
  CHECK(::stat(prog.c_str(), &st2) == 0);
  c->tick(1700000000000 + 240000, sink);
  CHECK_EQ(seen.sx_calls, std::size_t{2});
  if (seen.sx.size() == 2) CHECK(seen.sx[0].ino == static_cast<std::uint64_t>(st2.st_ino));
  /* An empty dict turns the exemption off: nothing is written. */
  const std::string dir2 = temp_dir();
  Sink sink2;
  FakeProbe::Seen seen2;
  auto o2 = test_options();
  o2.socket_exempt.clear();
  auto c2 = started(o2, dir2, sink2, &seen2);
  CHECK_EQ(seen2.sx_calls, std::size_t{0});
}

TEST_CASE("memf collector freezes collects and resumes") {
  const std::string dir = temp_dir();
  Sink sink;
  FakeProbe::Seen seen;
  auto o = test_options();
  o.mode = "shadow";
  auto c = started(o, dir, sink, &seen);
  CHECK_EQ(seen.mode, static_cast<std::uint32_t>(MF_MODE_SHADOW));
  CHECK_EQ(c->tier(), 'B');
  CHECK(std::find(seen.protected_pids.begin(), seen.protected_pids.end(), static_cast<std::uint32_t>(::getpid())) !=
        seen.protected_pids.end());
  auto sec = sink.sections()["memforensics"];
  CHECK_EQ(sec["tier"].get<std::string>(), std::string("B"));
  CHECK_EQ(sec["flavour"].get<std::string>(), std::string("fake"));
  CHECK_EQ(sec["hooks"].size(), 2u);
  CHECK(!sec.contains("note"));
  drain_events(sink);

  /* A high signal the kernel did not freeze: the agent freezes it. */
  Child child;
  c->handle_hit(hit_for(child.pid, MF_HOOK_CREDS, MF_S9), 'B', 1700000001000, sink);
  CHECK(child.state() != 'T');
  auto ev = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    const auto& f = ev[0].fields;
    CHECK_EQ(ev[0].severity, 9);
    CHECK_EQ(f["frozen"].get<std::string>(), std::string("agent"));
    CHECK(f["alive"].get<bool>());
    CHECK(f.contains("bundle"));
    CHECK(f["would"] == json::array({"kill"}));
    CHECK_EQ(f["mode"].get<std::string>(), std::string("shadow"));
    CHECK(!f.contains("enforce"));
    CHECK(ev[0].raw.find("S9") != std::string::npos);
    const std::string id = f["bundle"]["id"].get<std::string>();
    auto data = fs::read_file(dir + "/memforensics/bundles/" + id + ".emfb", 8u << 20);
    CHECK(data.has_value());
    if (data) {
      memf::Bundle b;
      std::string err;
      CHECK(memf::decode(*data, b, err));
      auto meta = json::parse(b.meta_json);
      CHECK_EQ(meta["hit"]["pid"].get<int>(), static_cast<int>(child.pid));
      CHECK(!b.maps.empty());
    }
  }
  CHECK_EQ(c->counts().agent_frozen, 1u);

  /* A kernel freeze arrives as a record: collected and resumed. */
  ::kill(child.pid, SIGSTOP);
  CHECK_EQ(child.wait_for('T'), 'T');
  mf_hit r{};
  r.type = MF_EV_HIT;
  r.hook = MF_HOOK_MPROTECT;
  r.pid = r.tid = static_cast<std::uint32_t>(child.pid);
  r.signals = MF_S2;
  r.flags = MF_F_ACT | MF_F_FROZEN;
  r.ts = mono_ns();
  r.a0 = 0x1000;
  r.a1 = 0x2000;
  r.a2 = 7;
  std::memcpy(r.comm, "child", 5);
  c->handle_record(&r, sizeof r, 1700000002000, sink);
  CHECK(child.state('T') != 'T');
  ev = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["frozen"].get<std::string>(), std::string("kernel"));
    CHECK(ev[0].fields["would"] == json::array({"kill"}));
    CHECK_EQ(ev[0].fields["region"]["prot"].get<int>(), 7);
  }

  /* Protected: reported, never frozen. */
  auto h = hit_for(child.pid, MF_HOOK_CREDS, MF_S9);
  h.flags = MF_F_PROTECTED;
  c->handle_hit(h, 'B', 1700000003000, sink);
  ev = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["frozen"].get<std::string>(), std::string("no"));
    CHECK(ev[0].fields["protected"].get<bool>());
  }

  /* A weak signal alone: a suspect, not frozen. */
  c->handle_hit(hit_for(child.pid, MF_HOOK_MMAP, MF_S1), 'B', 1700000004000, sink);
  ev = of_type(drain_events(sink), "rce.suspect");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK(ev[0].fields["would"].empty());

  /* Nothing at all: no event. */
  c->handle_hit(hit_for(child.pid, MF_HOOK_MMAP, 0), 'B', 1700000005000, sink);
  CHECK(drain_events(sink).empty());

  /* The agent itself and pid 0 are ignored. */
  c->handle_hit(hit_for(::getpid(), MF_HOOK_CREDS, MF_S9), 'B', 1700000006000, sink);
  c->handle_hit(hit_for(0, MF_HOOK_CREDS, MF_S9), 'B', 1700000006000, sink);
  CHECK(drain_events(sink).empty());

  /* S8 candidates are decided by the agent and marked in the kernel map. */
  auto s8 = hit_for(child.pid, MF_HOOK_EXEC, 0);
  s8.flags = MF_F_S8_CAND | MF_F_WEB;
  s8.path = "/bin/sh";
  c->handle_hit(s8, 'B', 1700000007000, sink);
  CHECK_EQ(seen.marks.size(), 1u);
  /* No learning period here (test_options): a service that never ran sh
     now runs it, which combines (27c.2). The learning case is its own test. */
  ev = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK(ev[0].fields["signals"] == json::array({"S8"}));
    CHECK(ev[0].fields["learned"]["new_programs"] == json::array({"sh"}));
  }
  s8.path = "/usr/bin/convert";
  c->handle_hit(s8, 'B', 1700000008000, sink);
  CHECK(drain_events(sink).empty());

  /* S5 from a relative path resolved against the process's cwd. */
  auto s5 = hit_for(child.pid, MF_HOOK_EXEC, 0);
  s5.flags = MF_F_S5_CAND;
  s5.path = "../../../../../../../../tmp/payload";
  c->handle_hit(s5, 'B', 1700000009000, sink);
  ev = of_type(drain_events(sink), "rce.suspect");
  CHECK_EQ(ev.size(), 1u);

  c.reset();
  /* A clean stop is recorded. */
  bool clean = false;
  std::vector<memf::Ledger::Entry> stopped;
  memf::Ledger(dir + "/memforensics.json").load(clean, stopped);
  CHECK(clean && stopped.empty());
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf collector combination budget and storm") {
  const std::string dir = temp_dir();
  Sink sink;
  FakeProbe::Seen seen;
  auto o = test_options();
  o.max_actions_per_minute = 1;
  auto c = started(o, dir, sink, &seen);
  CHECK_EQ(seen.combo, 1u);
  drain_events(sink);
  Child child;
  auto combo = [&]() {
    auto h = hit_for(child.pid, MF_HOOK_CONNECT, 0);
    h.prior = MF_S1;
    set_v4(h, "203.0.113.9", 4444);
    return h;
  };
  const std::int64_t t = 1700000040000; /* the same minute throughout */
  c->handle_hit(combo(), 'B', t, sink);
  c->handle_hit(combo(), 'B', t + 1, sink);
  c->handle_hit(combo(), 'B', t + 2, sink);
  auto ev = drain_events(sink);
  auto in = of_type(ev, "rce.intercepted");
  auto st = of_type(ev, "rce.storm");
  CHECK_EQ(in.size(), 1u);
  CHECK_EQ(st.size(), 1u); /* the third is counted, not sent */
  if (!in.empty()) {
    CHECK(in[0].fields["verdict"]["combo"].get<bool>());
    CHECK(in[0].fields["would"] == json::array({"kill", "block"}));
  }
  if (!st.empty()) {
    CHECK_EQ(st[0].severity, 8);
    CHECK_EQ(st[0].fields["frozen"].get<std::string>(), std::string("no"));
  }
  CHECK_EQ(c->counts().storm, 2u);
  CHECK_EQ(c->counts().storm_suppressed, 1u);
  CHECK(child.state() != 'T');

  /* A high signal is never held back by the combination budget. */
  c->handle_hit(hit_for(child.pid, MF_HOOK_CREDS, MF_S9), 'B', t + 3, sink);
  CHECK_EQ(of_type(drain_events(sink), "rce.intercepted").size(), 1u);
  /* The next minute has a fresh budget. */
  c->handle_hit(combo(), 'B', t + 60000, sink);
  CHECK_EQ(of_type(drain_events(sink), "rce.intercepted").size(), 1u);
  c.reset();
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf collector tamper") {
  const std::string dir = temp_dir();
  Sink sink;
  FakeProbe::Seen seen;
  auto c = started(test_options(), dir, sink, &seen);
  drain_events(sink);
  mf_tamper r{};
  r.type = MF_EV_TAMPER;
  r.kind = MF_T_SIGNAL;
  r.pid = static_cast<std::uint32_t>(::getpid());
  r.uid = 0;
  r.sig = 19;
  std::memcpy(r.comm, "kill", 4);
  c->handle_record(&r, sizeof r, 1700000000000, sink);
  c->handle_record(&r, sizeof r, 1700000001000, sink); /* the same within a minute */
  auto ev = of_type(drain_events(sink), "agent.tamper");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].severity, 9);
    CHECK_EQ(ev[0].fields["kind"].get<std::string>(), std::string("signal"));
    CHECK_EQ(ev[0].fields["signal"].get<int>(), 19);
  }
  c->handle_record(&r, sizeof r, 1700000070000, sink); /* a minute later */
  CHECK_EQ(of_type(drain_events(sink), "agent.tamper").size(), 1u);
  r.pid = 1; /* systemd */
  c->handle_record(&r, sizeof r, 1700000080000, sink);
  CHECK(drain_events(sink).empty());
  r.pid = 77;
  r.kind = MF_T_PTRACE;
  r.sig = 0x4206; /* PTRACE_SEIZE */
  c->handle_record(&r, sizeof r, 1700000080000, sink);
  ev = of_type(drain_events(sink), "agent.tamper");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK_EQ(ev[0].fields["request"].get<int>(), 0x4206);
  r.type = 99;
  c->handle_record(&r, sizeof r, 1700000090000, sink);
  c->handle_record(&r, 2, 1700000090000, sink);
  CHECK(drain_events(sink).empty());
  c.reset();
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf collector recovers stopped processes") {
  const std::string dir = temp_dir();
  Child child;
  ::kill(child.pid, SIGSTOP);
  CHECK_EQ(child.wait_for('T'), 'T');
  {
    memf::Ledger l(dir + "/memforensics.json");
    CHECK(l.begin());
    CHECK(l.add({child.pid, memf::proc_start("/proc", child.pid), 1}));
    CHECK(l.add({0x3ffffff0, 12345, 1})); /* gone */
  }
  Sink sink;
  FakeProbe::Seen seen;
  auto c = started(test_options(), dir, sink, &seen);
  CHECK(child.state('T') != 'T');
  auto ev = of_type(drain_events(sink), "memf.recovery");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK(ev[0].fields["unclean_stop"].get<bool>());
    CHECK(ev[0].fields["resumed"] == json::array({child.pid}));
    CHECK_EQ(ev[0].fields["gone"].size(), 1u);
  }
  CHECK(sink.sections()["memforensics"]["unclean_stop"].get<bool>());
  c.reset();
  std::filesystem::remove_all(dir);
}

/* PLAN 23e: a stopped wrapper (the parent) of a stopped child is resumed
   with it after a crash; the child's ledger entry alone was not enough. */
TEST_CASE("memf collector resumes the stopped parent of a frozen child") {
  const std::string dir = temp_dir();
  int fds[2] = {-1, -1};
  CHECK(::pipe(fds) == 0);
  const pid_t parent = ::fork();
  if (parent == 0) {
    ::close(fds[0]);
    const pid_t kid = ::fork();
    if (kid == 0)
      for (;;) ::pause();
    (void)!::write(fds[1], &kid, sizeof kid);
    for (;;) ::pause();
  }
  ::close(fds[1]);
  pid_t kid = 0;
  CHECK(::read(fds[0], &kid, sizeof kid) == static_cast<ssize_t>(sizeof kid));
  ::close(fds[0]);
  ::usleep(20000);
  ::kill(kid, SIGSTOP);
  ::kill(parent, SIGSTOP);
  auto state_of = [](pid_t p) {
    memf::Stat st;
    for (int i = 0; i < 50; ++i) {
      auto t = fs::read_file("/proc/" + std::to_string(p) + "/stat", 4096);
      if (t && memf::parse_stat(*t, st) && (st.state == 'T' || st.state == 't')) return st.state;
      ::usleep(2000);
    }
    return '?';
  };
  CHECK_EQ(state_of(parent), 'T');
  CHECK_EQ(state_of(kid), 'T');
  {
    memf::Ledger l(dir + "/memforensics.json");
    CHECK(l.begin());
    CHECK(l.add({kid, memf::proc_start("/proc", kid), 1}));
    CHECK(l.add({parent, memf::proc_start("/proc", parent), 1, kid, memf::proc_start("/proc", kid)}));
  }
  Sink sink;
  FakeProbe::Seen seen;
  auto c = started(test_options(), dir, sink, &seen);
  CHECK(state_of(kid) != 'T');
  CHECK(state_of(parent) != 'T');
  auto ev = of_type(drain_events(sink), "memf.recovery");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK(ev[0].fields["resumed"] == json::array({kid}));
    CHECK(ev[0].fields["parents"] == json::array({parent}));
  }
  c.reset();
  ::kill(kid, SIGKILL);
  ::kill(parent, SIGKILL);
  ::waitpid(parent, nullptr, 0);
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf collector tier C audit") {
  const std::string dir = temp_dir();
  Sink sink;
  auto o = test_options();
  auto c = std::make_unique<MemfCollector>(o, dir);
  c->set_probe(nullptr); /* tier C, no audit sockets */
  c->tick(1700000000000, sink);
  CHECK_EQ(c->tier(), 'C');
  auto sec = sink.sections()["memforensics"];
  CHECK_EQ(sec["tier"].get<std::string>(), std::string("C"));
  CHECK_EQ(sec["audit"].get<std::string>(), std::string("off"));
  drain_events(sink);
  if (!c->web_uids().count(65534)) {
    std::printf("  (skipped: no user nobody)\n");
    c.reset();
    std::filesystem::remove_all(dir);
    return;
  }
  Child child;
  const std::string pid = std::to_string(child.pid);
  auto feed = [&](std::uint64_t serial, const std::string& body, const std::string& saddr = "") {
    const std::string head = "audit(1700000000.000:" + std::to_string(serial) + "): ";
    c->handle_audit(1300, head + body, 1700000001000, sink);
    if (!saddr.empty()) c->handle_audit(1306, head + "saddr=" + saddr, 1700000001000, sink);
    c->handle_audit(1320, head, 1700000001000, sink);
  };
  /* A web worker runs a shell: S8 (the agent decides it in tier C). No
     learning period here (test_options), so a service that never ran it
     combines (27c.2). */
  feed(1, "arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 ppid=1 pid=" + pid +
              " uid=65534 euid=65534 comm=\"sh\" exe=\"/usr/bin/dash\" key=\"eclipse_memf\"");
  auto ev = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK(ev[0].fields["signals"] == json::array({"S8"}));
    CHECK_EQ(ev[0].fields["tier"].get<std::string>(), std::string("C"));
    CHECK(ev[0].fields["learned"].contains("new_programs"));
  }
  CHECK(child.state() != 'T');
  /* Not our key: ignored. */
  feed(2, "arch=c000003e syscall=59 success=yes exit=0 pid=" + pid + " uid=65534 euid=65534 comm=\"sh\" "
          "exe=\"/tmp/x\" key=\"other\"");
  CHECK(drain_events(sink).empty());
  /* Loopback after the weak signal: no combination. */
  feed(3, "arch=c000003e syscall=42 success=yes exit=0 a0=3 pid=" + pid + " uid=65534 euid=65534 comm=\"sh\" "
          "exe=\"/usr/bin/dash\" key=\"eclipse_memf\"", "02001F907F0000010000000000000000");
  CHECK(drain_events(sink).empty());
  /* Outbound after it, non-blocking (EINPROGRESS): the combination acts. */
  feed(4, "arch=c000003e syscall=42 success=no exit=-115 a0=3 pid=" + pid + " uid=65534 euid=65534 comm=\"sh\" "
          "exe=\"/usr/bin/dash\" key=\"eclipse_memf\"", "0200115CCB0071090000000000000000");
  ev = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["frozen"].get<std::string>(), std::string("agent"));
    CHECK_EQ(ev[0].fields["connect"]["addr"].get<std::string>(), std::string("203.0.113.9"));
    CHECK(ev[0].fields["prior"] == json::array({"S8"}));
  }
  CHECK(child.state() != 'T');
  /* dup2 onto stdout of something that is not a TCP socket: nothing. */
  feed(5, "arch=c000003e syscall=33 success=yes exit=1 a0=3 a1=1 pid=" + pid + " uid=0 euid=0 comm=\"x\" "
          "exe=\"/usr/bin/x\" key=\"eclipse_memf\"");
  CHECK(drain_events(sink).empty());
  /* A record without EOE is dropped after kAuditGroupMs on a tick. */
  c->handle_audit(1300, "audit(1.0:6): arch=c000003e syscall=59 success=yes pid=" + pid +
                            " uid=65534 euid=65534 exe=\"/bin/sh\" key=\"eclipse_memf\"",
                  1700000001000, sink);
  CHECK(drain_events(sink).empty());
  c.reset();
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf collector scanner finding") {
  const std::string dir = temp_dir();
  Sink sink;
  FakeProbe::Seen seen;
  auto c = started(test_options(), dir, sink, &seen);
  drain_events(sink);
  Child child;
  memf::Finding f;
  f.pid = child.pid;
  f.start = memf::proc_start("/proc", child.pid);
  f.signal = MF_S1;
  f.flags = MF_F_WEB | MF_F_STACK;
  f.detail = "[stack]";
  f.addr = 0x7ffd00000000;
  f.end = 0x7ffd00021000;
  c->handle_finding(f, 1700000001000, sink);
  auto ev = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK_EQ(ev[0].fields["hook"].get<std::string>(), std::string("scan"));
    CHECK_EQ(ev[0].fields["origins"][0]["kind"].get<std::string>(), std::string("mapping"));
  }
  CHECK(child.state() != 'T');
  f.start += 1000; /* the pid was reused: nothing */
  c->handle_finding(f, 1700000002000, sink);
  CHECK(drain_events(sink).empty());
  c.reset();
  std::filesystem::remove_all(dir);
}

/*
 * The real sensor on this kernel. Needs root and a BTF kernel, so it runs
 * only with ECLIPSE_MEMF_KERNEL=1: the san stage of ci/agent-ci.sh in a
 * container started with --privileged --pid=host. Three children as the web user nobody: an
 * anonymous mapping made executable (S1, reported), an anonymous RWX
 * mmap (S1, reported) and the stack made executable (S1 on the stack,
 * high: the kernel stops the child).
 */
namespace {

std::vector<memf::Hit> kernel_hits(memf::Probe& p, pid_t pid, int ms) {
  std::vector<memf::Hit> out;
  for (int waited = 0; waited < ms; waited += 50) {
    pollfd pf{p.fd(), POLLIN, 0};
    ::poll(&pf, 1, 50);
    p.consume([&](const void* data, std::size_t size) {
      memf::Hit h;
      if (memf::decode_hit(data, size, h) && h.pid == static_cast<std::uint32_t>(pid)) out.push_back(h);
    });
    if (!out.empty()) break;
  }
  return out;
}

void as_nobody() {
  if (::setresgid(65534, 65534, 65534) != 0 || ::setresuid(65534, 65534, 65534) != 0) ::_exit(3);
}

}

TEST_CASE("memf kernel probe") {
  const char* on = std::getenv("ECLIPSE_MEMF_KERNEL");
  if (!on || std::string(on) != "1") return;
  CHECK_EQ(::geteuid(), 0u);
  std::string reason;
  auto p = memf::Probe::open(reason);
  CHECK(p != nullptr);
  if (!p) {
    std::fprintf(stderr, "memf kernel: no tier: %s\n", reason.c_str());
    return;
  }
  const auto info = p->info();
  std::fprintf(stderr, "memf kernel: tier %c flavour %s creds %s find_vma %d%s%s\n", info.tier,
               info.flavour.c_str(), info.creds.c_str(), info.find_vma ? 1 : 0,
               info.fallback.empty() ? "" : " fallback: ", info.fallback.c_str());
  for (const auto& h : info.hooks)
    std::fprintf(stderr, "memf kernel:   %-9s %s%s%s%s\n", h.name.c_str(), h.attached ? "attached" : "missing",
                 h.via.empty() ? "" : " via ", h.via.c_str(), h.error.empty() ? "" : (" " + h.error).c_str());
  CHECK(info.tier == 'A' || info.tier == 'B');
  CHECK(p->configure(MF_MODE_SHADOW, 10, {65534}));
  CHECK(p->set_protected({}));
  CHECK(p->set_jit({}));

  /* An anonymous mapping made executable: S1, reported, not stopped. */
  pid_t a = ::fork();
  if (a == 0) {
    as_nobody();
    void* m = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) ::_exit(4);
    ::_exit(::mprotect(m, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) == 0 ? 0 : 5);
  }
  int st = 0;
  ::waitpid(a, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
  auto hits = kernel_hits(*p, a, 2000);
  CHECK_EQ(hits.size(), 1u);
  if (!hits.empty()) {
    const auto& h = hits[0];
    CHECK_EQ(h.hook, static_cast<std::uint32_t>(MF_HOOK_MPROTECT));
    CHECK((h.signals & MF_S1) != 0);
    CHECK_EQ(h.uid, 65534u);
    CHECK((h.flags & MF_F_WEB) != 0);
    CHECK((h.flags & (MF_F_ACT | MF_F_FROZEN)) == 0);
    CHECK_EQ(h.a2 & 7, 7u);
    CHECK(h.a1 > h.a0);
  }

  /* An anonymous RWX mmap: S1 through the mmap hook. */
  pid_t b = ::fork();
  if (b == 0) {
    as_nobody();
    void* m = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ::_exit(m == MAP_FAILED ? 4 : 0);
  }
  ::waitpid(b, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
  hits = kernel_hits(*p, b, 2000);
  CHECK_EQ(hits.size(), 1u);
  if (!hits.empty()) {
    CHECK_EQ(hits[0].hook, static_cast<std::uint32_t>(MF_HOOK_MMAP));
    CHECK((hits[0].signals & MF_S1) != 0);
    CHECK_EQ(hits[0].maint_tool, 0u);
  }

  /* The same below a running package manager (PLAN 16.2.6): the hit names it. */
  int go[2];
  CHECK(::pipe(go) == 0);
  pid_t d = ::fork();
  if (d == 0) {
    char x = 0;
    if (::read(go[0], &x, 1) != 1) ::_exit(3);
    const pid_t kid = ::fork();
    if (kid == 0) {
      as_nobody();
      void* m = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      ::_exit(m == MAP_FAILED ? 4 : 0);
    }
    int ks = 0;
    ::waitpid(kid, &ks, 0);
    ::_exit(WIFEXITED(ks) ? WEXITSTATUS(ks) : 9);
  }
  memf::Stat ds;
  const auto dstat = fs::read_file("/proc/" + std::to_string(d) + "/stat", 4096);
  CHECK(dstat && memf::parse_stat(*dstat, ds));
  CHECK(p->set_maint({}, {{static_cast<std::uint32_t>(d), ds.start_time, 7}}));
  CHECK(::write(go[1], "g", 1) == 1);
  ::waitpid(d, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
  ::close(go[0]);
  ::close(go[1]);
  int below = 0;
  for (int waited = 0; waited < 2000 && below == 0; waited += 50) {
    pollfd pf{p->fd(), POLLIN, 0};
    ::poll(&pf, 1, 50);
    p->consume([&](const void* data, std::size_t size) {
      memf::Hit h;
      if (!memf::decode_hit(data, size, h) || h.ppid != static_cast<std::uint32_t>(d)) return;
      ++below;
      CHECK_EQ(h.maint_tool, 7u);
      CHECK_EQ(h.maint_pid, static_cast<std::uint32_t>(d));
    });
  }
  CHECK_EQ(below, 1);

  /* The stack made executable: high, so the kernel stops the child. */
  pid_t c = ::fork();
  if (c == 0) {
    as_nobody();
    /* The [stack] mapping itself: under ASan a local may sit on its fake stack. */
    auto maps = fs::read_file("/proc/self/maps", 1u << 20);
    if (!maps) ::_exit(6);
    const long pg = ::sysconf(_SC_PAGESIZE);
    for (const auto& m : memf::parse_maps(*maps, nullptr)) {
      if (!m.stack()) continue;
      auto* page = reinterpret_cast<void*>(m.end - static_cast<std::uint64_t>(pg));
      ::_exit(::mprotect(page, static_cast<std::size_t>(pg), PROT_READ | PROT_WRITE | PROT_EXEC) == 0 ? 0 : 5);
    }
    ::_exit(7);
  }
  hits = kernel_hits(*p, c, 2000);
  CHECK_EQ(hits.size(), 1u);
  if (!hits.empty()) {
    const auto& h = hits[0];
    CHECK_EQ(h.hook, static_cast<std::uint32_t>(MF_HOOK_MPROTECT));
    CHECK((h.flags & MF_F_STACK) != 0);
    CHECK((h.flags & MF_F_ACT) != 0);
    CHECK((h.flags & MF_F_FROZEN) != 0);
  }
  /* Stopped by the kernel; the agent would collect it here. */
  ::waitpid(c, &st, WUNTRACED);
  CHECK(WIFSTOPPED(st));
  ::kill(c, SIGCONT);
  ::waitpid(c, &st, 0);
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
  std::fprintf(stderr, "memf kernel: drops %llu\n", static_cast<unsigned long long>(p->drops()));
}

/* ---- 23b: enforce ---- */

TEST_CASE("memf enforce helpers") {
  /* 2 s ago on the monotonic clock is 98 s after boot: 9800 ticks at 100 Hz. */
  CHECK_EQ(memf::trigger_ticks_at(10000000000ull, 12000000000ull, 100000000000ull, 100), 9800u);
  CHECK_EQ(memf::trigger_ticks_at(10000000000ull, 12000000000ull, 100000000000ull, 100, 1000000000ull), 9700u);
  CHECK_EQ(memf::trigger_ticks_at(13000000000ull, 12000000000ull, 100000000000ull, 100), 10000u);
  CHECK_EQ(memf::trigger_ticks_at(0, 200000000000ull, 100000000000ull, 100), 0u);

  actions::ProcTable t;
  auto put = [&](int pid, int ppid, std::uint64_t start) {
    actions::Proc p;
    p.st.comm = "x";
    p.st.state = 'S';
    p.st.ppid = ppid;
    p.st.start = start;
    t[pid] = p;
  };
  put(100, 1, 500);
  put(101, 100, 400); /* older than the trigger: kept */
  put(102, 100, 600);
  put(103, 102, 700);
  put(104, 1, 800); /* not a descendant */
  auto kids = memf::later_descendants(t, 100, 500);
  CHECK(std::set<int>(kids.begin(), kids.end()) == std::set<int>({102, 103}));
  CHECK(memf::later_descendants(t, 999, 0).empty());

  const std::string tcp =
      "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
      "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1\n"
      "   1: 0100007F:0050 0A000001:D431 01 00000000:00000000 00:00000000 00000000     0        0 12 1\n"
      "   2: 00000000:01bb 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 13 1\n"
      "   3: junk\n";
  CHECK(memf::listen_ports(tcp) == std::set<int>({8080, 443}));
  CHECK(memf::listen_ports("").empty());

  memf::Cidr c;
  std::uint8_t a[16];
  CHECK(memf::parse_cidr("10.0.0.0/8", c));
  CHECK_EQ(c.prefix, 104);
  CHECK(memf::parse_addr16("10.1.2.3", a) && memf::cidr_contains(c, a));
  CHECK(memf::parse_addr16("11.0.0.1", a) && !memf::cidr_contains(c, a));
  CHECK(memf::parse_cidr(" 2001:db8::/32 ", c));
  CHECK_EQ(c.prefix, 32);
  CHECK(memf::parse_addr16("2001:db8::1", a) && memf::cidr_contains(c, a));
  CHECK(memf::parse_addr16("2001:db9::1", a) && !memf::cidr_contains(c, a));
  CHECK(memf::parse_cidr("192.0.2.1", c));
  CHECK_EQ(c.prefix, 128);
  CHECK(!memf::parse_cidr("10.0.0.0/33", c));
  CHECK(!memf::parse_cidr("2001:db8::/129", c));
  CHECK(!memf::parse_cidr("bogus", c));
  CHECK(!memf::parse_cidr("10.0.0.0/x", c));
  CHECK(!memf::parse_addr16("", a));

  for (const char* s : {"127.0.0.1", "0.0.0.0", "169.254.1.1", "224.0.0.1", "255.255.255.255", "::", "::1",
                        "fe80::1", "ff02::1"}) {
    CHECK(memf::parse_addr16(s, a));
    CHECK(memf::never_block(a));
  }
  for (const char* s : {"203.0.113.9", "10.0.0.1", "2001:db8::1"}) {
    CHECK(memf::parse_addr16(s, a));
    CHECK(!memf::never_block(a));
  }

  /* D381: the cloud metadata address. */
  for (const char* s : {"169.254.169.254", "fd00:ec2::254"}) {
    CHECK(memf::parse_addr16(s, a));
    CHECK(memf::metadata_addr(a));
  }
  for (const char* s : {"169.254.169.253", "169.254.170.2", "fd00:ec2::253", "10.0.0.1", "::ffff:0:0"}) {
    CHECK(memf::parse_addr16(s, a));
    CHECK(!memf::metadata_addr(a));
  }
  for (const char* s : {"169.254.169.254", "169.254.0.0/16", "0.0.0.0/0", "fd00:ec2::/32", "::/0"}) {
    CHECK(memf::parse_cidr(s, c));
    CHECK(memf::cidr_covers_metadata(c));
  }
  for (const char* s : {"10.0.0.0/8", "169.254.170.0/24", "2001:db8::/32"}) {
    CHECK(memf::parse_cidr(s, c));
    CHECK(!memf::cidr_covers_metadata(c));
  }

  memf::Hit h;
  CHECK(!memf::soft_target(h, false, false));
  CHECK(memf::soft_target(h, true, false));
  CHECK(memf::soft_target(h, false, true));
  h.flags = MF_F_PROTECTED;
  CHECK(memf::soft_target(h, false, false));
  h.flags = MF_F_THREADED;
  CHECK(memf::soft_target(h, false, false));
}

TEST_CASE("memf nft script") {
  const std::int64_t now = 1700000000000;
  auto empty = memf::memf_nft_script({}, now);
  CHECK(empty.find("delete table inet eclipse_memf") != std::string::npos);
  CHECK(empty.find("set b4") == std::string::npos);

  std::vector<memf::MemfBlock> b(3);
  b[0].address = "203.0.113.9";
  b[0].family = AF_INET;
  b[0].until_ms = now + 1500;
  b[1].address = "2001:db8::1";
  b[1].family = AF_INET6;
  b[1].until_ms = now + 60000;
  b[2].address = "198.51.100.1";
  b[2].family = AF_INET;
  b[2].until_ms = now; /* expired */
  auto s = memf::memf_nft_script(b, now);
  /* Deleted first, so a restart never doubles the table. */
  CHECK(s.find("delete table") < s.find("table inet eclipse_memf {\n"));
  CHECK(s.find("203.0.113.9 timeout 2s") != std::string::npos);
  CHECK(s.find("2001:db8::1 timeout 60s") != std::string::npos);
  CHECK(s.find("198.51.100.1") == std::string::npos);
  CHECK(s.find("hook input") != std::string::npos);
  CHECK(s.find("hook output") != std::string::npos);
  CHECK(s.find("hook forward") != std::string::npos);
  /* Only expired blocks: as empty. */
  CHECK(memf::memf_nft_script({b[2]}, now) == empty);
}

TEST_CASE("memf stack redaction") {
  std::string s = "keepkeepkeepkeepBearer abcdefghijklmnopqrst";
  auto r = memf::redact_stack(s, {});
  CHECK(r.words > 0);
  CHECK(std::find(r.kinds.begin(), r.kinds.end(), "bearer") != r.kinds.end());
  CHECK(s.find("abcdefghijklmnop") == std::string::npos);
  CHECK_EQ(s.substr(0, 16), std::string("keepkeepkeepkeep"));

  s = "xxxxxxxx eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlX2hlcmU yyyyyyyy";
  r = memf::redact_stack(s, {});
  CHECK(std::find(r.kinds.begin(), r.kinds.end(), "jwt") != r.kinds.end());
  CHECK(s.find("eyJzdWIiOiIxIn0") == std::string::npos);

  s = "........user=alice&password=hunter2hunter2&x=1";
  r = memf::redact_stack(s, {});
  CHECK(std::find(r.kinds.begin(), r.kinds.end(), "secret") != r.kinds.end());
  CHECK(s.find("hunter2") == std::string::npos);

  s = "{\"id\":7,\"api_token\":\"s3cr3tvalue12345\"}";
  r = memf::redact_stack(s, {});
  CHECK(s.find("s3cr3tvalue") == std::string::npos);

  /* A database redact_columns glob (D174); without it the value stays. */
  s = "xxxxxxx ssn_no=123456789&";
  r = memf::redact_stack(s, {});
  CHECK_EQ(r.words, 0);
  CHECK(s.find("123456789") != std::string::npos);
  r = memf::redact_stack(s, {"SSN*"});
  CHECK(r.words > 0);
  CHECK(s.find("123456789") == std::string::npos);

  /* Short tokens and plain text are left alone. */
  s = "Bearer abc and nothing else here at all";
  r = memf::redact_stack(s, {});
  CHECK_EQ(r.words, 0);
  std::string none;
  CHECK_EQ(memf::redact_stack(none, {}).words, 0);
}

TEST_CASE("memf egress and payload fields") {
  CHECK_EQ(std::string(memf::hook_name(MF_HOOK_EGRESS)), std::string("egress"));
  CHECK_EQ(std::string(memf::hook_name(MF_HOOK_PAYLOAD)), std::string("payload"));
  CHECK_EQ(std::string(memf::tamper_kind_name(MF_T_BPF)), std::string("bpf"));

  memf::Hit e = hit_for(4242, MF_HOOK_EGRESS, MF_S11);
  set_v4(e, "198.51.100.7", 443);
  e.a0 = 55;
  e.a1 = 9;
  e.a2 = 2;
  e.flags = MF_F_DENIED;
  auto f = memf::hit_fields(e, "enforce", 'A');
  CHECK_EQ(f["hook"].get<std::string>(), std::string("egress"));
  CHECK_EQ(f["egress"]["addr"].get<std::string>(), std::string("198.51.100.7"));
  CHECK_EQ(f["egress"]["port"].get<int>(), 443);
  CHECK_EQ(f["egress"]["service"].get<int>(), 2);
  CHECK(f["egress"]["denied"].get<bool>());
  CHECK(f["flags"] == json::array({"denied"}));
  CHECK(memf::would(e, 'A', false, false) == json::array({"deny"}));

  memf::Hit p = hit_for(4242, MF_HOOK_PAYLOAD, MF_S7);
  p.a0 = 55;
  p.a1 = 9;
  p.fd = 64;
  p.path = std::string("sh -i\n\x01", 7);
  f = memf::hit_fields(p, "shadow", 'A');
  CHECK_EQ(f["payload"]["bytes"].get<int>(), 64);
  CHECK(!f["payload"]["denied"].get<bool>());
  CHECK(f["payload"].contains("head"));
  CHECK(!f.contains("path"));
  CHECK(memf::would(p, 'A', true, false) == json::array({"drop"}));
}

TEST_CASE("memf enforcer blocks") {
  const std::string dir = temp_dir();
  const std::string proc = dir + "/proc";
  std::filesystem::create_directories(proc);
  const std::string state = dir + "/state";
  const std::int64_t now = 1700000000000;
  MemforensicsOptions o;
  o.block_ttl_sec = 120;
  o.allow_cidrs = {"198.51.100.0/24", "not a cidr"};

  memf::Enforcer en(proc, state, "/bin/true");
  en.configure(o);
  en.set_own_peers_for_tests({"192.0.2.10"});
  auto req_to = [](const char* addr) {
    memf::EnforceRequest r;
    r.hit = hit_for(4242, MF_HOOK_CONNECT, MF_S9);
    set_v4(r.hit, addr, 4444);
    return r;
  };
  /* The process is gone (no identity): only the address is blocked. */
  auto out = en.act(req_to("203.0.113.9"), now);
  CHECK(out["killed"].empty());
  CHECK_EQ(out["destroyed"].get<int>(), 0);
  CHECK(out["blocked"] == json::array({"203.0.113.9"}));
  CHECK(out["errors"].empty());
  CHECK_EQ(en.blocks(), 1u);
  /* The same address again extends it. */
  out = en.act(req_to("203.0.113.9"), now + 1000);
  CHECK_EQ(en.blocks(), 1u);
  /* Never blocked: allow_cidrs, the agent's own peers, loopback. */
  CHECK(en.act(req_to("198.51.100.7"), now)["blocked"].empty());
  CHECK(en.act(req_to("192.0.2.10"), now)["blocked"].empty());
  CHECK(en.act(req_to("127.0.0.1"), now)["blocked"].empty());
  /* pid 1 and below: nothing at all. */
  auto r1 = req_to("203.0.113.10");
  r1.hit.pid = 1;
  CHECK(en.act(r1, now)["blocked"].empty());
  /* Not outbound: nothing to block. */
  memf::EnforceRequest cr;
  cr.hit = hit_for(4242, MF_HOOK_CREDS, MF_S9);
  CHECK(en.act(cr, now)["blocked"].empty());
  CHECK_EQ(en.blocks(), 1u);
  CHECK_EQ(en.status(now)["blocks"].get<int>(), 1);
  CHECK_EQ(en.status(now)["block_ttl_sec"].get<int>(), 120);
  CHECK(fs::exists(state + "/memforensics/blocks.json"));

  /* A restart puts the blocks back with the time they have left. */
  memf::Enforcer again(proc, state, "/bin/true");
  again.configure(o);
  again.load(now + 60000);
  CHECK_EQ(again.blocks(), 1u);
  memf::Enforcer later(proc, state, "/bin/true");
  later.load(now + 1000 + 121000);
  CHECK_EQ(later.blocks(), 0u);
  again.expire(now + 1000 + 121000);
  CHECK_EQ(again.blocks(), 0u);

  /* nft missing: an error, and nothing reported blocked. */
  memf::Enforcer nonft(proc, dir + "/state2", dir + "/no-nft");
  nonft.configure(o);
  nonft.set_own_peers_for_tests({});
  out = nonft.act(req_to("203.0.113.11"), now);
  CHECK(out["blocked"].empty());
  CHECK_EQ(out["errors"].size(), 1u);
  CHECK_EQ(nonft.blocks(), 0u);

  /* A broken file restores nothing. */
  fs::write_file_atomic(state + "/memforensics/blocks.json",
                        "{\"blocks\": [{\"address\": \"127.0.0.1\", \"until\": 1}, 7]}", 0600);
  memf::Enforcer broken(proc, state, "/bin/true");
  broken.load(0);
  CHECK_EQ(broken.blocks(), 0u);
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf agent peers cache") {
  /* Phase 26 criterion 3: the fd walk of the agent's processes is reused
     until a pid or a candidate socket changes, or it is too old. */
  memf::PeerCache c;
  const std::vector<int> pids{10, 20, 30};
  const std::int64_t t = 1000000;
  CHECK(!c.fresh("/proc", pids, {1, 2}, t));
  c.store("/proc", pids, {1, 2, 3}, {2}, t);
  CHECK(c.fresh("/proc", pids, {1, 2, 3}, t + 30000));
  CHECK(c.fresh("/proc", pids, {1, 3}, t + 30000)); /* a socket closed */
  CHECK(c.fresh("/proc", pids, {}, t + 30000));
  CHECK(!c.fresh("/proc", pids, {1, 2, 4}, t + 30000));        /* a new socket: a reconnect? */
  CHECK(!c.fresh("/proc", {10, 20, 31}, {1, 2}, t + 30000));  /* a restarted child */
  CHECK(!c.fresh("/other", pids, {1, 2}, t + 30000));
  CHECK(!c.fresh("/proc", pids, {1, 2}, t + memf::PeerCache::kMaxAgeMs));
  CHECK(!c.fresh("/proc", pids, {1, 2}, t - 1)); /* a clock that went back */
  CHECK_EQ(c.own().size(), std::size_t{1});
  CHECK_EQ(*c.own().begin(), std::uint64_t{2});

  const auto u = memf::status_uids("Name:\teclipse-agent\nUmask:\t0077\nUid:\t996\t996\t996\t996\nGid:\t993\t993\t993\t993\n");
  CHECK_EQ(u.size(), std::size_t{1});
  CHECK(u.count(996) == 1);
  const auto v = memf::status_uids("Uid:\t0\t0\t0\t0\nUid:\t5\t5\t5\t5\n");
  CHECK(v.size() == 1 && v.count(0) == 1);
  CHECK(memf::status_uids("Name:\tx\n").empty());
  CHECK(memf::status_uids("Uid:\t1000\t0\t1000\t0\n").size() == 2);
}

TEST_CASE("memf agent peers cache: fresh() over every small case") {
  /* docs/research/phase26-proofs.md P1: fresh is exactly "same root, same
     pids, 0 <= age < kMaxAgeMs, and every candidate was seen", over all
     seen and candidate subsets of four inodes, two roots, two pid lists
     and the ages around both ends. */
  const std::int64_t t = 5000000, A = memf::PeerCache::kMaxAgeMs;
  const std::vector<std::int64_t> ages{-1, 0, 1, A - 1, A, A + 1};
  const std::vector<std::vector<int>> pl{{1, 2}, {1, 3}};
  auto subset = [](int m) {
    std::set<std::uint64_t> s;
    for (int i = 0; i < 4; ++i)
      if (m & (1 << i)) s.insert(static_cast<std::uint64_t>(i + 1));
    return s;
  };
  std::uint64_t bad = 0, n = 0;
  for (int sm = 0; sm < 16; ++sm) {
    memf::PeerCache c;
    for (int cm = 0; cm < 16; ++cm) CHECK(!c.fresh("/proc", pl[0], subset(cm), t)); /* never before a walk */
    c.store("/proc", pl[0], subset(sm), {}, t);
    for (int cm = 0; cm < 16; ++cm)
      for (const char* root : {"/proc", "/x"})
        for (const auto& p : pl)
          for (auto a : ages) {
            const auto seen = subset(sm), cand = subset(cm);
            const bool want = std::string(root) == "/proc" && p == pl[0] && a >= 0 && a < A &&
                              std::includes(seen.begin(), seen.end(), cand.begin(), cand.end());
            ++n;
            if (c.fresh(root, p, cand, t + a) != want) ++bad;
          }
  }
  CHECK_EQ(n, 16u * 16u * 2u * 2u * 6u);
  CHECK_EQ(bad, 0u);
}

TEST_CASE("memf agent peers: a model with colliding socket inodes") {
  /* docs/research/phase26-proofs.md P1. Random runs over a host where the
     agent (pids 10 and 20, uids 0 and 996), an attacker (uid 1000) and
     another root process open and close TCP sockets, a child restarts
     and the clock moves. In half the runs inodes come from a space of 5
     values, so they collide as after a 32-bit wrap, live ones included.
     S1 no attacker or orphan (inode 0) connection ever passes;
     S2 with unique inodes, only the agent's connections pass;
     L1 with unique inodes, every agent connection passes;
     L2 always: a connection the agent held at the last walk passes, and
        the last walk is younger than kMaxAgeMs;
     E1 nothing changed and the walk is young: no new walk. */
  struct Sock {
    std::uint64_t inode;
    std::uint32_t uid;
    int who; /* 0 agent, 1 attacker, 2 another root process, 3 orphan */
    std::string remote;
    int opened_step;
  };
  std::uint64_t s1 = 0, s2 = 0, l1 = 0, l2 = 0, l2age = 0, e1 = 0, steps = 0, walks_total = 0;
  for (int run = 0; run < 400; ++run) {
    std::mt19937 rng(static_cast<unsigned>(run * 7919 + 1));
    const bool wrap = run % 2 == 1;
    std::uint64_t next_ino = 100;
    auto ino = [&]() -> std::uint64_t { return wrap ? 1 + rng() % 5 : next_ino++; };
    std::vector<Sock> socks;
    int name = 0, net_pid = 20;
    std::int64_t now = 1000000;
    memf::PeerCache cache;
    int walks = 0, last_walk_step = -1;
    std::int64_t last_walk_at = 0;
    for (int step = 0; step < 80; ++step) {
      const int op = static_cast<int>(rng() % 9);
      bool changed = true;
      auto close_one = [&](int who) {
        std::vector<std::size_t> idx;
        for (std::size_t i = 0; i < socks.size(); ++i)
          if (socks[i].who == who) idx.push_back(i);
        if (idx.empty()) {
          changed = false;
          return;
        }
        socks.erase(socks.begin() + static_cast<long>(idx[rng() % idx.size()]));
      };
      switch (op) {
        case 0: socks.push_back({ino(), rng() % 2 ? 0u : 996u, 0, "10.0.0." + std::to_string(++name), step}); break;
        case 1: close_one(0); break;
        case 2: socks.push_back({ino(), 1000u, 1, "66.6.6." + std::to_string(++name), step}); break;
        case 3: close_one(1); break;
        case 4: socks.push_back({ino(), 0u, 2, "192.0.2." + std::to_string(++name), step}); break;
        case 5: close_one(2); break;
        case 6: /* an orphan: never a candidate, so it is no change to the cache (E1) */
          socks.push_back({0, 996u, 3, "0.0.0." + std::to_string(++name), step});
          changed = false;
          break;
        case 7: { /* net restarts: its sockets go with it */
          ++net_pid;
          std::vector<Sock> keep;
          for (auto& s : socks)
            if (!(s.who == 0 && s.uid == 996)) keep.push_back(s);
          socks = keep;
          break;
        }
        default: changed = false; break;
      }
      static const std::int64_t adv[] = {0, 1000, 30000, 120000, 299999, 300000, 400000};
      now += adv[rng() % 7];
      std::vector<actions::TcpConn> conns;
      for (const auto& s : socks) {
        actions::TcpConn c;
        c.inode = s.inode;
        c.uid = s.uid;
        c.remote = s.remote;
        conns.push_back(c);
      }
      const std::vector<int> pids{10, net_pid};
      const int before = walks;
      const bool young = last_walk_step >= 0 && now - last_walk_at < memf::PeerCache::kMaxAgeMs;
      auto out = cache.peers("/proc", pids, conns, {0u, 996u}, now, [&] {
        ++walks;
        last_walk_step = step;
        last_walk_at = now;
        std::set<std::uint64_t> own;
        for (const auto& s : socks)
          if (s.who == 0) own.insert(s.inode);
        return own;
      });
      ++steps;
      const std::set<std::string> got(out.begin(), out.end());
      std::set<std::string> agent;
      for (const auto& s : socks)
        if (s.who == 0) agent.insert(s.remote);
      for (const auto& r : got) {
        if (r.rfind("66.", 0) == 0 || r.rfind("0.0.0.", 0) == 0) ++s1;
        if (!wrap && !agent.count(r)) ++s2;
      }
      if (!wrap && got != agent) ++l1;
      for (const auto& s : socks)
        if (s.who == 0 && s.opened_step <= last_walk_step && !got.count(s.remote)) ++l2;
      if (now - last_walk_at >= memf::PeerCache::kMaxAgeMs) ++l2age;
      if (!changed && young && walks != before) ++e1;
    }
    walks_total += static_cast<std::uint64_t>(walks);
  }
  CHECK_EQ(steps, 400u * 80u);
  CHECK(walks_total < steps); /* the cache is used */
  CHECK_EQ(s1, 0u);
  CHECK_EQ(s2, 0u);
  CHECK_EQ(l1, 0u);
  CHECK_EQ(l2, 0u);
  CHECK_EQ(l2age, 0u);
  CHECK_EQ(e1, 0u);

  /* No uid readable: every call walks and checks the inode only. */
  memf::PeerCache c;
  int w = 0;
  actions::TcpConn a;
  a.inode = 7;
  a.uid = 996;
  a.remote = "10.0.0.1";
  actions::TcpConn z = a;
  z.inode = 0;
  z.remote = "0.0.0.1";
  for (int i = 0; i < 3; ++i) {
    auto o = c.peers("/proc", {1}, {a, z}, {}, 1000 + i, [&] {
      ++w;
      return std::set<std::uint64_t>{7, 0};
    });
    CHECK(o.size() == 1 && o[0] == "10.0.0.1");
  }
  CHECK_EQ(w, 3);
}

TEST_CASE("memf collector network hits without a pid") {
  const std::string dir = temp_dir();
  Sink sink;
  FakeProbe::Seen seen;
  auto c = started(test_options(), dir, sink, &seen);
  drain_events(sink);
  memf::Hit e;
  e.hook = MF_HOOK_EGRESS;
  e.signals = MF_S11;
  e.flags = MF_F_ACT | MF_F_DENIED;
  set_v4(e, "203.0.113.9", 443);
  c->handle_hit(e, 'B', 1700000001000, sink);
  auto ev = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK(!ev[0].fields["pid_known"].get<bool>());
    CHECK_EQ(ev[0].fields["enforced"].get<std::string>(), std::string("denied"));
    CHECK(ev[0].fields["would"] == json::array({"deny"}));
    CHECK(ev[0].raw.find("S11") != std::string::npos);
  }
  memf::Hit p;
  p.hook = MF_HOOK_PAYLOAD;
  p.signals = MF_S7;
  p.fd = 32;
  c->handle_hit(p, 'B', 1700000002000, sink);
  ev = of_type(drain_events(sink), "rce.suspect");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK(!ev[0].fields.contains("enforced"));
  CHECK_EQ(c->counts().egress, 1u);
  CHECK_EQ(c->counts().egress_denied, 1u);
  CHECK_EQ(c->counts().payload, 1u);
  CHECK_EQ(c->counts().payload_dropped, 0u);
  c.reset();
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf collector rate limit") {
  const std::string dir = temp_dir();
  Sink sink;
  FakeProbe::Seen seen;
  auto o = test_options();
  o.mode = "shadow";
  auto c = started(o, dir, sink, &seen);
  drain_events(sink);
  Child child;
  const std::int64_t t = 1700000100000;
  for (int i = 0; i < 5; ++i) c->handle_hit(hit_for(child.pid, MF_HOOK_MMAP, MF_S1), 'B', t + i, sink);
  /* Three of one program and signal set in five minutes, then summarised. */
  CHECK_EQ(of_type(drain_events(sink), "rce.suspect").size(), 3u);
  CHECK_EQ(c->counts().rate_limited, 2u);
  /* Another program has its own bucket. */
  auto other = hit_for(child.pid, MF_HOOK_MMAP, MF_S1);
  other.comm = "other";
  c->handle_hit(other, 'B', t + 10, sink);
  CHECK_EQ(of_type(drain_events(sink), "rce.suspect").size(), 1u);
  /* An acting hit is never rate limited. */
  c->handle_hit(hit_for(child.pid, MF_HOOK_CREDS, MF_S9), 'B', t + 11, sink);
  CHECK_EQ(of_type(drain_events(sink), "rce.intercepted").size(), 1u);
  c->tick(t + 61000, sink);
  auto rl = of_type(drain_events(sink), "memf.rate_limited");
  CHECK_EQ(rl.size(), 1u);
  if (!rl.empty()) CHECK_EQ(rl[0].fields["count"].get<int>(), 2);
  c->tick(t + 122000, sink);
  CHECK(of_type(drain_events(sink), "memf.rate_limited").empty());
  /* The bucket refills: one more after the window. */
  c->handle_hit(hit_for(child.pid, MF_HOOK_MMAP, MF_S1), 'B', t + 400000, sink);
  CHECK_EQ(of_type(drain_events(sink), "rce.suspect").size(), 1u);
  c.reset();
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf collector rate limit keys exec hits by the program run") {
  /* PLAN 16.2.3 F3: one caller (sh) running many programs must not share
     one bucket, or three harmless commands hide the next ones. */
  const std::string dir = temp_dir();
  Sink sink;
  FakeProbe::Seen seen;
  auto o = test_options();
  o.mode = "shadow";
  auto c = started(o, dir, sink, &seen);
  drain_events(sink);
  Child child;
  const std::int64_t t = 1700000200000;
  auto run = [&](const std::string& path, std::int64_t at) {
    auto h = hit_for(child.pid, MF_HOOK_EXEC, MF_S5);
    h.comm = "sh";
    h.path = path;
    c->handle_hit(h, 'B', at, sink);
  };
  for (int i = 0; i < 5; ++i) run("/tmp/p27-a", t + i);
  CHECK_EQ(of_type(drain_events(sink), "rce.suspect").size(), 3u);
  /* The same caller running another program: its own bucket. */
  for (int i = 0; i < 3; ++i) run("/tmp/p27-b", t + 10 + i);
  CHECK_EQ(of_type(drain_events(sink), "rce.suspect").size(), 3u);
  CHECK_EQ(c->counts().rate_limited, 2u);
  c.reset();
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf learned: destinations, command programs and the store") {
  /* PLAN 16.2.4 27c.2 (D394, D396 to D398). */
  std::uint8_t a[16];
  CHECK(memf::parse_addr16("203.0.113.9", a));
  CHECK_EQ(memf::dest_key(a, 443), std::string("203.0.113.0/24:443"));
  CHECK(memf::parse_addr16("2001:db8:1:2::5", a));
  CHECK_EQ(memf::dest_key(a, 5432), std::string("2001:db8:1::/48:5432"));

  using V = std::vector<std::string>;
  CHECK(memf::command_programs("sh -c ping -c 1 127.0.0.1;id") == V({"ping", "id"}));
  CHECK(memf::command_programs("sh -c -- curl -s -m 2 http://169.254.169.254/x; echo ran-$?") == V({"curl", "echo"}));
  CHECK(memf::command_programs("/bin/sh -c cd /tmp && git init -q lab-git && FOO=1 /usr/bin/convert a b") ==
        V({"cd", "git", "convert"}));
  CHECK(memf::command_programs("sh -c -- cp /bin/sh /tmp/dpkg; /tmp/dpkg -c 'id; echo x'; rm -f /tmp/dpkg") ==
        V({"cp", "dpkg", "echo", "rm"}));
  CHECK(memf::command_programs("sh -c echo $(whoami) `uname`") == V({"echo", "whoami", "uname"}));
  CHECK(memf::command_programs("python3 -c print(1)").empty());
  CHECK(memf::command_programs("sh /tmp/x.sh").empty());
  CHECK(memf::command_programs("").empty());

  memf::LearnLimits lim;
  lim.programs = 2;
  lim.dests = 2;
  memf::Learned l(lim);
  l.set_learn_ms(1000);
  const std::int64_t t = 1700000000000;
  CHECK(l.destination("/usr/bin/java", "10.0.0.0/24:443", t) == memf::Seen::Learning);
  CHECK(l.destination("/usr/bin/java", "10.0.1.0/24:5432", t + 500) == memf::Seen::Learning);
  CHECK(l.destination("/usr/bin/java", "10.0.2.0/24:80", t + 600) == memf::Seen::Learning); /* over the bound */
  CHECK(l.full());
  CHECK(l.destination("/usr/bin/java", "10.0.0.0/24:443", t + 1000) == memf::Seen::Known);
  CHECK(l.destination("/usr/bin/java", "10.0.2.0/24:80", t + 1000) == memf::Seen::New);
  CHECK(l.destination("/usr/bin/curl", "10.0.0.0/24:443", t + 2000) == memf::Seen::Learning); /* its own period */
  CHECK(l.destination("/usr/bin/nc", "10.0.0.0/24:443", t + 2000) == memf::Seen::Full);
  CHECK(memf::is_new(memf::Seen::Full));
  CHECK(!memf::is_new(memf::Seen::Learning));

  std::vector<std::string> unknown;
  CHECK(l.children("php8.3-fpm", {"sh", "convert"}, t, unknown) == memf::Seen::Learning);
  CHECK(l.children("php8.3-fpm", {"sh", "convert"}, t + 5000, unknown) == memf::Seen::Known);
  CHECK(unknown.empty());
  CHECK(l.children("php8.3-fpm", {"sh", "ping", "id"}, t + 5000, unknown) == memf::Seen::New);
  CHECK(unknown == V({"ping", "id"}));

  /* No learning period: everything not in the lists is new. */
  memf::Learned z;
  z.set_learn_ms(0);
  CHECK(z.destination("/usr/bin/java", "10.0.0.0/24:443", t) == memf::Seen::New);

  /* Round trip, and bad input changes nothing. */
  const std::string text = l.serialize();
  memf::Learned r;
  r.set_learn_ms(1000);
  std::string err;
  CHECK(r.parse(text, err));
  CHECK(r.destination("/usr/bin/java", "10.0.1.0/24:5432", t + 9000) == memf::Seen::Known);
  CHECK(!r.parse("[]", err));
  CHECK(!r.parse("{\"version\":2}", err));
  CHECK(!r.parse("{\"version\":1,\"programs\":{\"/x\":{\"first\":-5,\"items\":[]}}}", err));
  CHECK(!r.parse("{\"version\":1,\"programs\":{\"/x\":{\"first\":1,\"items\":[1]}}}", err));
  CHECK(!r.parse("not json", err));
  CHECK(r.destination("/usr/bin/java", "10.0.1.0/24:5432", t + 9000) == memf::Seen::Known);
  const auto s = r.summary(t + 9000, 1, 1);
  CHECK_EQ(s["programs"].get<int>(), 2);
  CHECK_EQ(s["destinations"].size(), 1u);
  CHECK_EQ(s["destinations"][0]["items"].size(), 1u);
}

TEST_CASE("memf collector combines only with a new destination after learning") {
  /* PLAN 16.2.4 AC27c.8: a weak signal then a connect to a learned
     destination is not a combination (and the kernel's is taken back); a
     new destination and the metadata address are. */
  const std::string dir = temp_dir();
  Child child;
  const std::string exe = std::filesystem::read_symlink("/proc/" + std::to_string(child.pid) + "/exe").string();
  json store = json::object();
  store["version"] = 1;
  store["programs"][exe]["first"] = 0;
  store["programs"][exe]["items"] = json::array({"203.0.113.0/24:443"});
  fs::write_file_atomic(fs::join(dir, "learned.json"), store.dump(), 0600);
  Sink sink;
  FakeProbe::Seen seen;
  auto o = test_options();
  o.mode = "shadow";
  auto c = started(o, dir, sink, &seen);
  drain_events(sink);
  auto connect = [&](const char* addr, std::uint16_t port) {
    auto h = hit_for(child.pid, MF_HOOK_CONNECT, 0);
    h.prior = MF_S1;
    h.flags = MF_F_ACT | MF_F_COMBO; /* what the kernel says without the lists */
    set_v4(h, addr, port);
    return h;
  };
  const std::int64_t t = 1700000300000;
  /* A connect carries no signal of its own: taken back, nothing to send. */
  c->handle_hit(connect("203.0.113.9", 443), 'B', t, sink);
  auto ev = drain_events(sink);
  CHECK(of_type(ev, "rce.intercepted").empty());
  CHECK(of_type(ev, "rce.suspect").empty());
  CHECK_EQ(c->counts().intercepted, 0u);
  c->handle_hit(connect("198.51.100.7", 443), 'B', t + 1, sink);
  auto in = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(in.size(), 1u);
  if (!in.empty()) CHECK(in[0].fields["learned"]["new_destination"].get<bool>());
  c->handle_hit(connect("169.254.169.254", 80), 'B', t + 70000, sink);
  in = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(in.size(), 1u);
  if (!in.empty()) CHECK_EQ(in[0].fields["learned"]["reason"].get<std::string>(), std::string("metadata"));
  c.reset();
  /* The lists were saved at the stop. */
  CHECK(fs::read_file(fs::join(dir, "learned.json"), 1u << 20).has_value());
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf collector web child programs: learned, then new") {
  /* PLAN 16.2.4 AC27c.8: S8 combines only with a program the service never
     ran, once its learning period is over. */
  const std::string dir = temp_dir();
  Child child;
  Sink sink;
  FakeProbe::Seen seen;
  auto o = test_options();
  o.mode = "shadow";
  o.learn_days = 1;
  auto c = started(o, dir, sink, &seen);
  drain_events(sink);
  auto s8 = [&](const char* path) {
    auto h = hit_for(child.pid, MF_HOOK_EXEC, 0);
    h.flags = MF_F_S8_CAND | MF_F_WEB;
    h.path = path;
    return h;
  };
  const std::int64_t t = 1700000500000, day = 86400000;
  c->handle_hit(s8("/bin/sh"), 'B', t, sink); /* learning */
  auto ev = drain_events(sink);
  CHECK(of_type(ev, "rce.intercepted").empty());
  CHECK_EQ(of_type(ev, "rce.suspect").size(), 1u);
  c->handle_hit(s8("/bin/sh"), 'B', t + 2 * day, sink); /* learned */
  ev = drain_events(sink);
  CHECK(of_type(ev, "rce.intercepted").empty());
  auto su = of_type(ev, "rce.suspect");
  CHECK_EQ(su.size(), 1u);
  if (!su.empty()) CHECK_EQ(su[0].fields["learned"]["children_state"].get<std::string>(), std::string("known"));
  c->handle_hit(s8("/usr/bin/curl"), 'B', t + 2 * day + 1, sink); /* never run */
  auto in = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(in.size(), 1u);
  if (!in.empty()) CHECK(in[0].fields["learned"]["new_programs"] == json::array({"curl"}));
  c.reset();
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf collector learning: nothing combines but the D377 cases") {
  const std::string dir = temp_dir();
  Child child;
  Sink sink;
  FakeProbe::Seen seen;
  auto o = test_options();
  o.mode = "shadow";
  o.learn_days = 14;
  auto c = started(o, dir, sink, &seen);
  drain_events(sink);
  auto connect = [&](const char* addr, std::uint16_t port) {
    auto h = hit_for(child.pid, MF_HOOK_CONNECT, 0);
    h.prior = MF_S1;
    set_v4(h, addr, port);
    return h;
  };
  const std::int64_t t = 1700000400000;
  c->handle_hit(connect("198.51.100.7", 443), 'B', t, sink);
  CHECK(of_type(drain_events(sink), "rce.intercepted").empty());
  c->handle_hit(connect("169.254.169.254", 80), 'B', t + 1, sink);
  CHECK_EQ(of_type(drain_events(sink), "rce.intercepted").size(), 1u);
  c.reset();
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf collector enforce is withdrawn") {
  /* D234 / PLAN 14.18: a configured enforce runs as shadow, in the kernel
     too, and never kills, whatever the load. */
  static_assert(!memf::kAutoEnforce, "automatic enforcement is withdrawn (D234)");
  load::reset_for_tests();
  const std::string dir = temp_dir();
  Sink sink;
  FakeProbe::Seen seen;
  auto o = test_options();
  o.mode = "enforce";
  load::publish(2, true, "manual: test");
  auto c = std::make_unique<MemfCollector>(o, dir);
  c->set_probe(std::make_unique<FakeProbe>(&seen));
  c->set_enforcer_for_tests("/bin/true", {});
  c->tick(1700000000000, sink);
  CHECK_EQ(c->effective_mode(), static_cast<std::uint32_t>(MF_MODE_SHADOW));
  CHECK_EQ(seen.mode, static_cast<std::uint32_t>(MF_MODE_SHADOW));
  CHECK(c->enforce_withdrawn());
  auto sec = sink.sections()["memforensics"];
  CHECK_EQ(sec["mode"].get<std::string>(), std::string("shadow"));
  CHECK_EQ(sec["configured_mode"].get<std::string>(), std::string("enforce"));
  CHECK(sec["enforce_withdrawn"].get<bool>());
  CHECK_EQ(sec["mode_source"].get<std::string>(), std::string("agent.conf"));
  CHECK(!sec.contains("load_shadow")); /* the heavy-load rule does not apply (D234) */
  drain_events(sink);

  Child child;
  c->handle_hit(hit_for(child.pid, MF_HOOK_CREDS, MF_S9), 'B', 1700000001000, sink);
  auto ev = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    const auto& f = ev[0].fields;
    CHECK_EQ(f["mode"].get<std::string>(), std::string("shadow"));
    CHECK(f.contains("configured_mode"));
    if (f.contains("configured_mode")) CHECK_EQ(f["configured_mode"].get<std::string>(), std::string("enforce"));
    CHECK(f.contains("enforce_withdrawn"));
    CHECK(!f.contains("enforce"));
    CHECK(!f.contains("load_shadow"));
  }
  CHECK(child.state() != 'T');
  CHECK(child.state() != 'Z');

  /* The load ends: still shadow. Nothing is killed or blocked. */
  load::publish(0, false, "");
  c->tick(1700000003000, sink);
  CHECK_EQ(c->effective_mode(), static_cast<std::uint32_t>(MF_MODE_SHADOW));
  CHECK_EQ(seen.mode, static_cast<std::uint32_t>(MF_MODE_SHADOW));
  drain_events(sink);
  c->handle_hit(hit_for(child.pid, MF_HOOK_CREDS, MF_S9), 'B', 1700000004000, sink);
  ev = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) CHECK(!ev[0].fields.contains("enforce"));
  CHECK(child.state() != 'Z');
  CHECK_EQ(c->counts().enforced, 0u);
  CHECK_EQ(c->counts().killed, 0u);
  c.reset();
  load::reset_for_tests();
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf auth chain follows the ancestors") {
  /* D228 / PLAN 14.19 stage 2, on a fake procfs: the pid or an ancestor below
     PID 1 has an auth-chain name. PID 1 never matches by name. */
  const std::string dir = temp_dir();
  auto put = [&](int pid, const std::string& comm, int ppid) {
    const std::string base = dir + "/" + std::to_string(pid);
    std::filesystem::create_directories(base);
    std::ofstream(base + "/comm") << comm << "\n";
    std::ofstream(base + "/stat") << pid << " (" << comm << ") S " << ppid << " " << pid << " " << pid
                                  << " 0 -1 4194560 0 0\n";
  };
  put(1, "systemd", 0);
  put(100, "sshd-session", 1);
  put(200, "bash", 100);
  put(300, "sudo", 200);
  put(400, "bash", 300);
  put(500, "cron", 1);
  put(600, "bash", 500);
  put(700, "my (odd) name", 600);
  CHECK(memf::in_auth_chain(dir, 400));  /* bash under sudo */
  CHECK(memf::in_auth_chain(dir, 300));  /* sudo itself */
  CHECK(memf::in_auth_chain(dir, 200));  /* bash under sshd-session */
  CHECK(!memf::in_auth_chain(dir, 600)); /* a cron job */
  CHECK(!memf::in_auth_chain(dir, 700)); /* a comm with spaces and parentheses */
  CHECK(!memf::in_auth_chain(dir, 1));
  CHECK(!memf::in_auth_chain(dir, 999)); /* no such process */
  CHECK(memf::auth_chain_name("sshd-session"));
  CHECK(memf::auth_chain_name("eclipse-agent"));
  CHECK(!memf::auth_chain_name("systemd"));
  CHECK(!memf::auth_chain_name("bash"));
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf auth chain: sudo over SSH is not frozen") {
  /* D228 regression: a process under sudo under sshd-session is never frozen
     or killed. The tree is real: each program's comm is set with prctl. */
  load::reset_for_tests();
  const std::string dir = temp_dir();
  int fds[2] = {-1, -1};
  if (::pipe(fds) != 0) {
    CHECK(false);
    return;
  }
  const pid_t sshd = ::fork();
  if (sshd == 0) {
    ::close(fds[0]);
    ::prctl(PR_SET_NAME, "sshd-session", 0, 0, 0);
    const pid_t sudo = ::fork();
    if (sudo == 0) {
      ::prctl(PR_SET_NAME, "sudo", 0, 0, 0);
      const pid_t target = ::fork();
      if (target == 0) {
        ::prctl(PR_SET_NAME, "bash", 0, 0, 0);
        const pid_t me = ::getpid();
        (void)!::write(fds[1], &me, sizeof me);
        for (;;) ::pause();
      }
      int st = 0;
      ::waitpid(target, &st, 0);
      ::_exit(0);
    }
    int st = 0;
    ::waitpid(sudo, &st, 0);
    ::_exit(0);
  }
  ::close(fds[1]);
  pid_t target = 0;
  const bool got = ::read(fds[0], &target, sizeof target) == static_cast<ssize_t>(sizeof target);
  ::close(fds[0]);
  CHECK(got);
  if (!got || target <= 0) {
    ::kill(sshd, SIGKILL);
    ::waitpid(sshd, nullptr, 0);
    std::filesystem::remove_all(dir);
    return;
  }

  Sink sink;
  FakeProbe::Seen seen;
  auto o = test_options();
  o.mode = "shadow";
  auto c = started(o, dir, sink, &seen);
  CHECK(memf::in_auth_chain("/proc", static_cast<int>(target)));
  CHECK(std::find(seen.protected_pids.begin(), seen.protected_pids.end(), static_cast<std::uint32_t>(sshd)) !=
        seen.protected_pids.end()); /* sshd-session is protected by name, D228 */
  drain_events(sink);

  c->handle_hit(hit_for(target, MF_HOOK_CREDS, MF_S9), 'B', 1700000001000, sink);
  auto ev = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    const auto& f = ev[0].fields;
    CHECK(f["auth_chain"].get<bool>());
    CHECK(f["protected"].get<bool>());
    CHECK_EQ(f["frozen"].get<std::string>(), std::string("no"));
  }
  CHECK_EQ(c->counts().agent_frozen, 0u);
  CHECK_EQ(c->counts().killed, 0u);

  /* The same hit on a plain child is frozen by the agent: the control. */
  Child child;
  c->handle_hit(hit_for(child.pid, MF_HOOK_CREDS, MF_S9), 'B', 1700000002000, sink);
  ev = of_type(drain_events(sink), "rce.intercepted");
  CHECK_EQ(ev.size(), 1u);
  if (!ev.empty()) {
    CHECK(!ev[0].fields["auth_chain"].get<bool>());
    CHECK_EQ(ev[0].fields["frozen"].get<std::string>(), std::string("agent"));
  }

  ::kill(target, SIGKILL);
  ::waitpid(sshd, nullptr, 0);
  c.reset();
  load::reset_for_tests();
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf JIT runtime is alert only") {
  /* D229 / PLAN 14.19 stage 2: an allowed JIT runtime gets an alert, never a
     freeze, a kill or a block, whatever the signals. */
  load::reset_for_tests();
  const std::string dir = temp_dir();
  Sink sink;
  FakeProbe::Seen seen;
  auto o = test_options();
  o.mode = "shadow";
  auto c = started(o, dir, sink, &seen);
  drain_events(sink);
  Child child;
  auto h = hit_for(child.pid, MF_HOOK_CREDS, MF_S9);
  h.flags |= MF_F_JIT;
  c->handle_hit(h, 'B', 1700000001000, sink);
  auto ev = drain_events(sink);
  CHECK(of_type(ev, "rce.intercepted").empty());
  auto sus = of_type(ev, "rce.suspect");
  CHECK_EQ(sus.size(), 1u);
  if (!sus.empty()) {
    CHECK(!sus[0].fields["verdict"]["acts"].get<bool>());
    CHECK_EQ(sus[0].fields["alert_only"].get<std::string>(), std::string("jit"));
    CHECK_EQ(sus[0].fields["frozen"].get<std::string>(), std::string("no"));
  }
  CHECK_EQ(c->counts().frozen, 0u);
  CHECK_EQ(c->counts().killed, 0u);
  c.reset();
  load::reset_for_tests();
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf enforcer withdraw clears saved blocks") {
  const std::string dir = temp_dir();
  const std::string proc = dir + "/proc";
  std::filesystem::create_directories(proc);
  std::filesystem::create_directories(dir + "/state/memforensics");
  const std::int64_t now = 1700000000000;
  {
    std::ofstream f(dir + "/state/memforensics/blocks.json");
    f << R"({"blocks":[{"address":"203.0.113.9","family":4,"created":1700000000000,"until":4102444800000,"reason":"test"}]})";
  }
  memf::Enforcer en(proc, dir + "/state", "/bin/true");
  en.load(now);
  CHECK_EQ(en.blocks(), 1u);
  en.withdraw();
  CHECK_EQ(en.blocks(), 0u);
  std::ifstream in(dir + "/state/memforensics/blocks.json");
  std::stringstream buf;
  buf << in.rdbuf();
  const auto j = json::parse(buf.str(), nullptr, false);
  CHECK(j.is_object());
  CHECK(j.contains("blocks"));
  if (j.contains("blocks")) CHECK(j["blocks"].empty());
  std::filesystem::remove_all(dir);
}

TEST_CASE("memf collector bpf tamper") {
  const std::string dir = temp_dir();
  Sink sink;
  FakeProbe::Seen seen;
  auto c = started(test_options(), dir, sink, &seen);
  drain_events(sink);
  mf_tamper r{};
  r.type = MF_EV_TAMPER;
  r.kind = MF_T_BPF;
  r.pid = 31337;
  r.sig = MF_BPF_MAP_WRITE;
  r.target = 88;
  std::memcpy(r.comm, "bpftool", 7);
  c->handle_record(&r, sizeof r, 1700000000000, sink);
  r.sig = 3; /* a bpf command on one of our links */
  r.target = 12;
  c->handle_record(&r, sizeof r, 1700000000000, sink);
  auto ev = of_type(drain_events(sink), "agent.tamper");
  CHECK_EQ(ev.size(), 2u);
  if (ev.size() == 2) {
    CHECK_EQ(ev[0].fields["kind"].get<std::string>(), std::string("bpf"));
    CHECK(ev[0].fields["map_write"].get<bool>());
    CHECK_EQ(ev[0].fields["object_id"].get<int>(), 88);
    CHECK(!ev[0].fields.contains("command"));
    CHECK(!ev[1].fields["map_write"].get<bool>());
    CHECK_EQ(ev[1].fields["command"].get<int>(), 3);
    CHECK(ev[1].raw.find("bpf command 3") != std::string::npos);
  }
  c.reset();
  std::filesystem::remove_all(dir);
}

#if defined(ECLIPSE_HAVE_EDR) && defined(LIBBPF_MAJOR_VERSION) && LIBBPF_MAJOR_VERSION >= 1
/*
 * D258: only the global function mf_vma_at calls bpf_find_vma, so the
 * verifier checks its callback once. Called inline from the hooks, each
 * call copied the hook's whole verifier state, and Linux 7.0 needed over
 * 250 MB of kernel memory to load the connect hook. Reads the embedded
 * object only; no kernel is needed.
 */
TEST_CASE("memf hooks reach bpf_find_vma only through mf_vma_at") {
  bpf_object* obj = bpf_object__open_mem(memf::kMemfBpfObject, sizeof(memf::kMemfBpfObject), nullptr);
  CHECK(obj != nullptr);
  if (!obj) return;
  constexpr int kFindVma = 180;
  int connects = 0, through = 0, inline_calls = 0;
  bpf_program* p = nullptr;
  bpf_object__for_each_program(p, obj) {
    const std::string name = bpf_program__name(p);
    const bpf_insn* in = bpf_program__insns(p);
    const std::size_t n = bpf_program__insn_cnt(p);
    bool calls = false;
    for (std::size_t i = 0; i < n; ++i) {
      if (in[i].code != (BPF_JMP | BPF_CALL)) continue;
      if (in[i].src_reg == 0 && in[i].imm == kFindVma) {
        std::fprintf(stderr, "memf: %s calls bpf_find_vma inline\n", name.c_str());
        ++inline_calls;
      }
      if (in[i].src_reg == BPF_PSEUDO_CALL) calls = true;
    }
    /* The connect hooks with find_vma: lsm, fmod_ret, fentry and kprobe. */
    if (name.find("_connect_1") != std::string::npos) {
      ++connects;
      if (calls) ++through;
    }
  }
  CHECK_EQ(inline_calls, 0);
  CHECK_EQ(connects, 4);
  CHECK_EQ(through, connects);
  bpf_object__close(obj);
}
#endif

TEST_CASE("memf link check: a removed cgroup is not tampering (D310)") {
  using memf::LinkCheck;
  /* Attached as made. */
  CHECK(memf::link_check(true, 4242, 4242) == LinkCheck::Ok);
  /* The same live cgroup lost or changed its link. */
  CHECK(memf::link_check(false, 4242, 4242) == LinkCheck::Tamper);
  /* The cgroup folder is gone (a session scope at logout). */
  CHECK(memf::link_check(false, 4242, 0) == LinkCheck::Gone);
  /* A new cgroup at the same path (a restarted service). */
  CHECK(memf::link_check(false, 4242, 5150) == LinkCheck::Replaced);
  /* An id unknown at attach time still lets a detached link count. */
  CHECK(memf::link_check(false, 0, 5150) == LinkCheck::Tamper);
}
