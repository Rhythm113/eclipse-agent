/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Tests for Phase 7: the ELF checker, the memory safety scanner, crash
 * detection and the dpkg package inventory.
 */

#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <map>
#include <random>
#include <set>
#include <filesystem>
#include <fstream>
#include <string>

#include "check.hpp"
#include "collectors/crash.hpp"
#include "collectors/elfcheck.hpp"
#include "collectors/memsec.hpp"
#include "collectors/packages.hpp"
#include "core/state.hpp"

using namespace eclipse;
using namespace eclipse::collectors;
using nlohmann::json;

/* Sanitizer builds turn _FORTIFY_SOURCE off on purpose (it hides bugs
   from ASan), so the self check accepts that one weakness there. */
#if defined(__SANITIZE_ADDRESS__)
#define ECLIPSE_TEST_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define ECLIPSE_TEST_SANITIZED 1
#endif
#endif

namespace {

std::string temp_root(const char* tag) {
  auto p = std::string("/tmp/eclipse-p7-") + tag + "-" + std::to_string(::getpid());
  std::filesystem::remove_all(p);
  std::filesystem::create_directories(p);
  return p;
}

void put(const std::string& path, const std::string& text) {
  std::filesystem::create_directories(std::filesystem::path(path).parent_path());
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  f << text;
}

std::string slurp(const std::string& path) {
  std::ifstream f(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

const KernelCheck* find_check(const std::vector<KernelCheck>& v, const std::string& id) {
  for (const auto& c : v) {
    if (c.id == id) return &c;
  }
  return nullptr;
}

CrashContext kernel_ctx() {
  CrashContext c;
  c.ts = 1;
  c.kernel = true;
  c.root = true;
  return c;
}

CrashContext user_ctx(const std::string& ident, long pid, bool root = false) {
  CrashContext c;
  c.ts = 1;
  c.identifier = ident;
  c.comm = ident;
  c.pid = pid;
  c.root = root;
  return c;
}

/* A minimal 64 bit little endian ELF header with no program headers. */
std::string tiny_elf(std::uint16_t type) {
  std::string h(64, '\0');
  h[0] = 0x7f;
  h[1] = 'E';
  h[2] = 'L';
  h[3] = 'F';
  h[4] = 2; /* 64 bit */
  h[5] = 1; /* little endian */
  h[6] = 1;
  h[16] = static_cast<char>(type & 0xff);
  h[18] = 62; /* x86_64 */
  h[20] = 1;
  h[52] = 64; /* e_ehsize */
  h[54] = 56; /* e_phentsize */
  h[58] = 64; /* e_shentsize */
  return h;
}

}

TEST_CASE("elfcheck: the test binary itself is hardened") {
  auto r = check_elf("/proc/self/exe");
  CHECK(r.ok);
  CHECK_EQ(r.bits, 64);
  CHECK(r.pie);
  CHECK(r.nx);
  CHECK(!r.execstack);
  CHECK(!r.rwx);
  CHECK_EQ(r.relro, std::string("full"));
  CHECK(r.canary);
#if defined(ECLIPSE_TEST_SANITIZED) || !defined(__OPTIMIZE__) || !defined(__GLIBC__)
  /* Sanitized and Debug (-O0) builds have no _FORTIFY_SOURCE, see CMakeLists.txt;
     musl (the universal static build) has no __*_chk functions at all. */
  for (const auto& w : r.weaknesses()) CHECK_EQ(w, std::string("no-fortify"));
#else
  CHECK(r.weaknesses().empty());
#endif
}

TEST_CASE("elfcheck: rejects garbage and truncated images") {
  CHECK(!check_elf_bytes("").ok);
  CHECK(!check_elf_bytes("not an elf file at all").ok);
  auto self = slurp("/proc/self/exe");
  CHECK(self.size() > 1024);
  for (std::size_t cut : {4u, 16u, 63u, 64u, 100u, 200u, 1000u}) {
    auto r = check_elf_bytes(self.substr(0, cut));
    (void)r; /* must not crash; a short image can not be fully checked */
  }
  CHECK(!check_elf_bytes(self.substr(0, 40)).ok);
}

TEST_CASE("elfcheck: crafted headers with bad offsets are refused safely") {
  auto h = tiny_elf(3);
  /* program header table far beyond the image */
  h[32] = static_cast<char>(0xff);
  h[33] = static_cast<char>(0xff);
  h[34] = static_cast<char>(0xff);
  h[56] = 10; /* e_phnum */
  auto r = check_elf_bytes(h);
  CHECK(!r.ok);
  /* section headers with an absurd count */
  auto s = tiny_elf(2);
  s[40] = 64;
  s[60] = static_cast<char>(0xff);
  s[61] = static_cast<char>(0xff);
  auto r2 = check_elf_bytes(s);
  (void)r2;
  /* big endian and 32 bit class bytes that do not match the rest */
  auto b = tiny_elf(3);
  b[5] = 2;
  (void)check_elf_bytes(b);
  b[4] = 7;
  CHECK(!check_elf_bytes(b).ok);
}

TEST_CASE("elfcheck: a header without PT_GNU_STACK means an executable stack") {
  auto r = check_elf_bytes(tiny_elf(2));
  if (r.ok) {
    CHECK(r.execstack);
    CHECK(!r.pie);
    CHECK(!r.weaknesses().empty());
  }
}

TEST_CASE("elfcheck: only risky search paths are weaknesses") {
  CHECK(!unsafe_search_path(""));
  CHECK(!unsafe_search_path("/usr/lib/x86_64-linux-gnu/systemd"));
  CHECK(!unsafe_search_path("$ORIGIN/../lib:/opt/app/lib"));
  CHECK(!unsafe_search_path("${ORIGIN}"));
  CHECK(unsafe_search_path("lib"));
  CHECK(unsafe_search_path("/usr/lib:"));
  CHECK(unsafe_search_path("/usr/lib::/lib"));
  CHECK(unsafe_search_path("/tmp/build/lib"));
  CHECK(unsafe_search_path("/home/dev/lib"));
  CHECK(unsafe_search_path("/usr/lib/../../tmp"));
  CHECK(!unsafe_search_path("/usr"));
  CHECK(unsafe_search_path("/usrlocal/lib"));
}

TEST_CASE("memsec: binary event severity") {
  ElfReport good;
  good.ok = true;
  good.pie = true;
  good.nx = true;
  good.canary = true;
  good.relro = "full";
  good.symbols_read = true;
  CHECK_EQ(binary_event_severity(good, true, true), 0);
  CHECK_EQ(binary_event_severity(good, false, false), 0);

  ElfReport nopie = good;
  nopie.pie = false;
  CHECK_EQ(binary_event_severity(nopie, false, true), 0);
  CHECK_EQ(binary_event_severity(nopie, true, false), 5);
  CHECK_EQ(binary_event_severity(nopie, true, true), 6);

  ElfReport exec = good;
  exec.execstack = true;
  CHECK_EQ(binary_event_severity(exec, false, false), 7);
  CHECK_EQ(binary_event_severity(exec, true, false), 8);
  CHECK_EQ(binary_event_severity(exec, true, true), 9);
}

TEST_CASE("memsec: listen table parsing") {
  const std::string tcp =
      "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
      "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0\n"
      "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2222 1 0\n"
      "   2: 0100007F:1F91 0100007F:9C40 01 00000000:00000000 00:00000000 00000000     0        0 3333 1 0\n";
  std::map<std::uint64_t, ListenSocket> out;
  parse_listen_table(tcp, "tcp", out);
  CHECK_EQ(out.size(), 2u);
  CHECK_EQ(out[1111].port, 22);
  CHECK(!out[1111].loopback);
  CHECK_EQ(out[2222].port, 8080);
  CHECK(out[2222].loopback);
  CHECK(out.find(3333) == out.end());

  const std::string tcp6 =
      "  sl  local_address                         remote_address                        st\n"
      "   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 "
      "00:00000000 00000000     0        0 4444 1 0\n";
  parse_listen_table(tcp6, "tcp6", out);
  CHECK_EQ(out[4444].port, 80);
  CHECK(out[4444].loopback);
  parse_listen_table("garbage\n\n 0: zz", "udp", out);
  CHECK_EQ(out.size(), 3u);
}

TEST_CASE("memsec: cpu flags") {
  auto f = parse_cpu_flags("processor\t: 0\nflags\t\t: fpu vme nx smep smap\nflags\t\t: other\n");
  CHECK(f.count("nx") == 1);
  CHECK(f.count("smap") == 1);
  CHECK(f.count("other") == 0);
  auto a = parse_cpu_flags("Features\t: fp asimd evtstrm\n");
  CHECK(a.count("asimd") == 1);
}

TEST_CASE("memsec: kernel checks under a fake root") {
  auto root = temp_root("kern");
  put(root + "/proc/sys/kernel/randomize_va_space", "1\n");
  put(root + "/proc/sys/kernel/kptr_restrict", "0\n");
  put(root + "/proc/sys/kernel/dmesg_restrict", "1\n");
  put(root + "/proc/sys/vm/mmap_min_addr", "65536\n");
  put(root + "/proc/sys/fs/suid_dumpable", "2\n");
  put(root + "/proc/cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/sda1 nokaslr quiet\n");
  put(root + "/proc/cpuinfo", "processor\t: 0\nflags\t\t: fpu nx smep\n");
  put(root + "/sys/devices/system/cpu/vulnerabilities/spectre_v2", "Vulnerable\n");
  put(root + "/sys/devices/system/cpu/vulnerabilities/meltdown", "Not affected\n");
  auto v = kernel_checks(root);

  auto aslr = find_check(v, "kernel.randomize_va_space");
  CHECK(aslr && !aslr->ok && aslr->severity == 6);
  auto kptr = find_check(v, "kernel.kptr_restrict");
  CHECK(kptr && !kptr->ok);
  auto dmesg = find_check(v, "kernel.dmesg_restrict");
  CHECK(dmesg && dmesg->ok);
  auto mmap = find_check(v, "vm.mmap_min_addr");
  CHECK(mmap && mmap->ok);
  auto dump = find_check(v, "fs.suid_dumpable");
  CHECK(dump && dump->ok);
  auto kaslr = find_check(v, "boot.kaslr");
  CHECK(kaslr && !kaslr->ok);
  auto nx = find_check(v, "cpu.nx");
  CHECK(nx && nx->ok);
  auto smap = find_check(v, "cpu.smap");
  CHECK(smap && !smap->ok);
  auto sp = find_check(v, "cpu.vuln.spectre_v2");
  CHECK(sp && !sp->ok);
  auto md = find_check(v, "cpu.vuln.meltdown");
  CHECK(md && md->ok);
  /* settings the fake root does not have are left out */
  CHECK(find_check(v, "kernel.yama.ptrace_scope") == nullptr);
  std::filesystem::remove_all(root);
}

TEST_CASE("memsec: collector reports weak kernel settings once") {
  auto root = temp_root("coll");
  put(root + "/proc/sys/kernel/randomize_va_space", "0\n");
  put(root + "/proc/sys/kernel/kptr_restrict", "1\n");
  StateStore st("");
  MemsecOptions opt;
  MemsecCollector c(opt, &st, root);
  Sink sink;
  c.tick(1000, sink);
  std::vector<Sample> s;
  std::vector<Event> e;
  sink.drain(s, e);
  int weak = 0;
  for (const auto& ev : e) weak += ev.type == "memsec.kernel.weak";
  CHECK_EQ(weak, 1);
  auto sec = sink.sections();
  CHECK(sec.contains("memsec"));
  c.tick(2000, sink);
  std::vector<Sample> s1;
  std::vector<Event> e1;
  sink.drain(s1, e1);
  weak = 0;
  for (const auto& ev : e1) weak += ev.type == "memsec.kernel.weak";
  CHECK_EQ(weak, 0);
  put(root + "/proc/sys/kernel/randomize_va_space", "2\n");
  c.tick(3000, sink);
  std::vector<Sample> s2;
  std::vector<Event> e2;
  sink.drain(s2, e2);
  int fixed = 0;
  for (const auto& ev : e2) fixed += ev.type == "memsec.kernel.fixed";
  CHECK_EQ(fixed, 1);
  std::filesystem::remove_all(root);
}

TEST_CASE("memsec: listening sockets are walked again only when needed") {
  /* Phase 26 criterion 3: a recreated socket walks only its process; a
     socket nobody known holds walks every kept process once; a socket no
     process holds after that stays unowned. */
  auto root = temp_root("fdw");
  /* The exe link names bin, which the scan checks again as root + bin:
     both lead to this test binary. */
  const std::string self = std::filesystem::read_symlink("/proc/self/exe").string();
  const std::string bin = root + "/bin/srv";
  std::filesystem::create_directories(root + "/bin");
  std::filesystem::create_symlink(self, bin);
  std::filesystem::create_directories(std::filesystem::path(root + bin).parent_path());
  std::filesystem::create_symlink(self, root + bin);
  auto proc = [&](int pid, const char* comm) {
    const std::string d = root + "/proc/" + std::to_string(pid);
    put(d + "/comm", std::string(comm) + "\n");
    put(d + "/stat", std::to_string(pid) + " (" + comm + ") S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0\n");
    put(d + "/status", std::string("Name:\t") + comm + "\nUid:\t0\t0\t0\t0\n");
    std::filesystem::create_symlink(bin, d + "/exe");
    std::filesystem::create_directories(d + "/fd");
  };
  auto fd = [&](int pid, int n, std::uint64_t ino) {
    const std::string l = root + "/proc/" + std::to_string(pid) + "/fd/" + std::to_string(n);
    std::filesystem::remove(l);
    std::filesystem::create_symlink("socket:[" + std::to_string(ino) + "]", l);
  };
  const std::string head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
  auto row = [](int sl, const char* port, const char* st, std::uint64_t ino) {
    return "   " + std::to_string(sl) + ": 00000000:" + port + " 00000000:0000 " + st +
           " 00000000:00000000 00:00000000 00000000     0        0 " + std::to_string(ino) + " 1 0\n";
  };
  proc(100, "srv");
  proc(200, "dhcp");
  fd(100, 3, 1111);
  fd(200, 4, 2222);
  put(root + "/proc/net/tcp", head + row(0, "0016", "0A", 1111));
  put(root + "/proc/net/udp", head + row(0, "0044", "07", 2222));

  StateStore st("");
  MemsecOptions opt;
  MemsecCollector c(opt, &st, root);
  Sink sink;
  auto scan = [&](std::int64_t t) {
    c.tick(t, sink);
    std::vector<Sample> s;
    std::vector<Event> e;
    sink.drain(s, e);
    return sink.sections().dump();
  };
  std::string sec = scan(1000);
  CHECK_EQ(c.fd_walks(), 2u);
  CHECK(sec.find("tcp/22") != std::string::npos);
  CHECK(sec.find("udp/68") != std::string::npos);
  scan(2000);
  CHECK_EQ(c.fd_walks(), 2u); /* nothing changed: no walk */

  /* The DHCP client makes its socket again: only that process. */
  fd(200, 4, 2223);
  put(root + "/proc/net/udp", head + row(0, "0044", "07", 2223));
  sec = scan(3000);
  CHECK_EQ(c.fd_walks(), 3u);
  CHECK(sec.find("udp/68") != std::string::npos);

  /* A kept process opens another listener: every kept process again. */
  fd(100, 5, 3333);
  put(root + "/proc/net/tcp", head + row(0, "0016", "0A", 1111) + row(1, "0D05", "0A", 3333));
  sec = scan(4000);
  CHECK_EQ(c.fd_walks(), 5u);
  CHECK(sec.find("tcp/3333") != std::string::npos);
  scan(5000);
  CHECK_EQ(c.fd_walks(), 5u);

  /* A socket no visible process holds: one more full look, then quiet. */
  put(root + "/proc/net/tcp",
      head + row(0, "0016", "0A", 1111) + row(1, "0D05", "0A", 3333) + row(2, "1F90", "0A", 9999));
  scan(6000);
  CHECK_EQ(c.fd_walks(), 7u);
  scan(7000);
  CHECK_EQ(c.fd_walks(), 7u);

  /* A process that closed its listener is walked again at once. */
  put(root + "/proc/net/tcp", head + row(0, "0016", "0A", 1111) + row(2, "1F90", "0A", 9999));
  std::filesystem::remove(root + "/proc/100/fd/5");
  sec = scan(8000);
  CHECK_EQ(c.fd_walks(), 8u);
  CHECK(sec.find("tcp/3333") == std::string::npos);
  std::filesystem::remove_all(root);
}

TEST_CASE("memsec: listening sockets, a model of processes and sockets") {
  /* docs/research/phase26-proofs.md P3. Random runs over seven pid slots
     running three binaries: processes open and close listening sockets,
     fork (and exec), exit, are replaced at the same pid, hand a socket to
     another running process, and sockets of another namespace come and
     go. After every scan the listening ports reported per binary are
     compared with the truth:
     M1 exact after every scan, unless since the last full look a socket
        was handed to a running process or closed by one of several
        holders (no fd walk can be skipped and still see those);
     M2 exact after every full look (kFullLookMs);
     M3 a scan where nothing changed walks no fd folder;
     M4 exact after any scan that walked every process (the second pass
        builds the ports again, even after an unclean change). */
  /* Three real ELF files with their own inodes (memsec keys a binary by
     device and inode): copies of this test binary. System tools cannot be
     used: on Ubuntu 25.10 and later true, false, env, cat and ls are all
     one multi-call binary (Rust coreutils). */
  auto root = temp_root("model");
  std::vector<std::string> elf;
  std::set<std::pair<std::uint64_t, std::uint64_t>> ids;
  std::filesystem::create_directories(root + "/elf");
  for (int b = 0; b < 3; ++b) {
    const std::string e = root + "/elf/e" + std::to_string(b);
    std::filesystem::copy_file("/proc/self/exe", e);
    struct stat s {};
    if (::stat(e.c_str(), &s) == 0 && ids.insert({s.st_dev, s.st_ino}).second) elf.push_back(e);
  }
  CHECK_EQ(elf.size(), std::size_t{3});
  if (elf.size() != 3) return;

  std::vector<std::string> bin;
  for (int b = 0; b < 3; ++b) {
    const std::string path = root + "/bin/b" + std::to_string(b);
    std::filesystem::create_directories(root + "/bin");
    std::filesystem::create_symlink(elf[static_cast<std::size_t>(b)], path);
    std::filesystem::create_directories(std::filesystem::path(root + path).parent_path());
    std::filesystem::create_symlink(elf[static_cast<std::size_t>(b)], root + path);
    bin.push_back(path);
  }
  struct Proc {
    bool alive = false;
    std::uint64_t start = 0;
    std::set<std::uint64_t> fds;
  };
  const int kSlots = 7;
  auto slot_pid = [](int i) { return 100 + i; };
  auto slot_bin = [](int i) { return i % 3; };
  const std::string head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
  auto hex4 = [](std::uint64_t v) {
    char b[8];
    std::snprintf(b, sizeof b, "%04X", static_cast<unsigned>(v & 0xffff));
    return std::string(b);
  };

  std::uint64_t m1 = 0, m2 = 0, m3 = 0, m4 = 0, scans = 0, exact_checks = 0, full_checks = 0, all_checks = 0;
  for (int run = 0; run < 60; ++run) {
    std::mt19937 rng(static_cast<unsigned>(run * 104729 + 3));
    std::vector<Proc> pr(kSlots);
    std::set<std::uint64_t> foreign;
    std::uint64_t next_ino = 2000, next_start = 5000;
    for (int i = 0; i < 4; ++i) pr[static_cast<std::size_t>(i)] = {true, next_start++, {}};
    StateStore st("");
    MemsecOptions opt;
    MemsecCollector c(opt, &st, root);
    Sink sink;
    std::int64_t t = 1000000;
    bool dirty = false;
    auto pick = [&](bool alive) {
      std::vector<int> v;
      for (int i = 0; i < kSlots; ++i)
        if (pr[static_cast<std::size_t>(i)].alive == alive) v.push_back(i);
      return v.empty() ? -1 : v[rng() % v.size()];
    };
    auto holders = [&](std::uint64_t ino) {
      int n = 0;
      for (const auto& q : pr) n += q.alive && q.fds.count(ino);
      return n;
    };
    for (int step = 0; step < 40; ++step) {
      const int op = static_cast<int>(rng() % 10);
      bool changed = true;
      const int p = pick(true), q = pick(false);
      auto P = [&](int i) -> Proc& { return pr[static_cast<std::size_t>(i)]; };
      switch (op) {
        case 0: if (p >= 0) P(p).fds.insert(next_ino++); else changed = false; break;
        case 1:
          if (p >= 0 && !P(p).fds.empty()) {
            auto it = P(p).fds.begin();
            std::advance(it, static_cast<long>(rng() % P(p).fds.size()));
            if (holders(*it) > 1) dirty = true;
            P(p).fds.erase(it);
          } else {
            changed = false;
          }
          break;
        case 2: if (p >= 0 && q >= 0) P(q) = {true, next_start++, P(p).fds}; else changed = false; break;
        case 3: if (p >= 0) P(p) = {}; else changed = false; break;
        case 4: {
          const int r = pick(true);
          if (p >= 0 && r >= 0 && r != p && !P(p).fds.empty()) {
            auto it = P(p).fds.begin();
            std::advance(it, static_cast<long>(rng() % P(p).fds.size()));
            P(r).fds.insert(*it);
            dirty = true;
          } else {
            changed = false;
          }
          break;
        }
        case 5: if (p >= 0) P(p) = {true, next_start++, {}}; else changed = false; break;
        case 6: foreign.insert(next_ino++); break;
        case 7:
          if (!foreign.empty()) foreign.erase(foreign.begin());
          else changed = false;
          break;
        case 8: /* socket activation: open, then fork (and exec) */
          if (p >= 0 && q >= 0) {
            P(p).fds.insert(next_ino++);
            P(q) = {true, next_start++, P(p).fds};
          } else {
            changed = false;
          }
          break;
        default: changed = false; break;
      }
      const bool full = rng() % 8 == 0;
      t += full ? MemsecCollector::kFullLookMs : 1000;

      std::filesystem::remove_all(root + "/proc");
      std::set<std::uint64_t> listening = foreign;
      std::map<std::string, std::set<std::string>> truth;
      for (int i = 0; i < kSlots; ++i) {
        const Proc& x = pr[static_cast<std::size_t>(i)];
        if (!x.alive) continue;
        const int pid = slot_pid(i);
        const std::string d = root + "/proc/" + std::to_string(pid);
        const std::string comm = "p" + std::to_string(pid);
        put(d + "/comm", comm + "\n");
        put(d + "/stat", std::to_string(pid) + " (" + comm + ") S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 " +
                             std::to_string(x.start) + " 0 0\n");
        put(d + "/status", "Name:\t" + comm + "\nUid:\t0\t0\t0\t0\n");
        std::filesystem::create_symlink(bin[static_cast<std::size_t>(slot_bin(i))], d + "/exe");
        std::filesystem::create_directories(d + "/fd");
        int n = 3;
        for (auto ino : x.fds) {
          std::filesystem::create_symlink("socket:[" + std::to_string(ino) + "]", d + "/fd/" + std::to_string(n++));
          listening.insert(ino);
          truth[bin[static_cast<std::size_t>(slot_bin(i))]].insert("tcp/" + std::to_string(ino));
        }
      }
      std::string tcp = head;
      int sl = 0;
      for (auto ino : listening)
        tcp += "   " + std::to_string(sl++) + ": 00000000:" + hex4(ino) + " 00000000:0000 0A 00000000:00000000 " +
               "00:00000000 00000000     0        0 " + std::to_string(ino) + " 1 0\n";
      put(root + "/proc/net/tcp", tcp);

      const auto walks_before = c.fd_walks();
      c.tick(t, sink);
      std::vector<Sample> ss;
      std::vector<Event> ee;
      sink.drain(ss, ee);
      ++scans;
      std::map<std::string, std::set<std::string>> got;
      const auto sec = sink.sections();
      for (const auto& b : sec["memsec"]["binaries"]) {
        if (!b.contains("listen")) continue;
        for (const auto& l : b["listen"]) got[b["path"].get<std::string>()].insert(l.get<std::string>());
      }
      for (auto it = truth.begin(); it != truth.end();) it = it->second.empty() ? truth.erase(it) : std::next(it);
      int alive = 0;
      for (const auto& x : pr) alive += x.alive;
      const bool all_walked = !listening.empty() && c.fd_walks() - walks_before == static_cast<std::uint64_t>(alive);
      if (all_walked && !full) {
        ++all_checks;
        if (got != truth) ++m4;
        dirty = false;
      }
      if (full) {
        ++full_checks;
        if (got != truth) ++m2;
        dirty = false;
      } else if (!dirty) {
        ++exact_checks;
        if (got != truth) ++m1;
      }
      if (!changed && !full && c.fd_walks() != walks_before) ++m3;
    }
  }
  CHECK_EQ(scans, 60u * 40u);
  CHECK(exact_checks > 1000u);
  CHECK(full_checks > 100u);
  CHECK_EQ(m1, 0u);
  CHECK_EQ(m2, 0u);
  CHECK_EQ(m3, 0u);
  CHECK(all_checks > 20u);
  CHECK_EQ(m4, 0u);
  std::filesystem::remove_all(root);
}

TEST_CASE("crash: kernel segfault and traps") {
  auto e = parse_crash_message(
      "vuln[4242]: segfault at 41414141 ip 0000000041414141 sp 00007ffc1d2e0a10 error 14 in vuln[400000+1000] "
      "likely on CPU 0 (core 0, socket 0)",
      kernel_ctx());
  CHECK(e.has_value());
  CHECK_EQ(e->type, std::string("crash.process.segfault"));
  CHECK_EQ(e->fields["process"].get<std::string>(), std::string("vuln"));
  CHECK_EQ(e->fields["pid"].get<long>(), 4242L);
  CHECK_EQ(e->fields["addr"].get<std::string>(), std::string("41414141"));
  CHECK_EQ(e->fields["module"].get<std::string>(), std::string("vuln"));

  auto g = parse_crash_message("traps: srv[77] general protection fault ip:55d0c0 sp:7ffd error:0 in srv[55d000+2000]",
                               kernel_ctx());
  CHECK(g.has_value());
  CHECK_EQ(g->type, std::string("crash.process.gpf"));
  CHECK_EQ(g->fields["process"].get<std::string>(), std::string("srv"));

  auto t = parse_crash_message("traps: app[9] trap invalid opcode ip:401000 sp:7ffd error:0 in app[400000+2000]",
                               kernel_ctx());
  CHECK(t.has_value());
  CHECK_EQ(t->type, std::string("crash.process.trap"));
  CHECK_EQ(t->fields["trap"].get<std::string>(), std::string("invalid opcode"));
}

TEST_CASE("crash: kernel patterns are not trusted from users") {
  auto forged = user_ctx("logger", 100);
  CHECK(!parse_crash_message("vuln[4242]: segfault at 0 ip 0 sp 0 error 4 in vuln[400000+1000]", forged));
  CHECK(!parse_crash_message("BUG: KASAN: slab-out-of-bounds in foo+0x10/0x20", forged));
  CHECK(!parse_crash_message("Process 5 (x) of user 0 dumped core.", forged));
  CHECK(!parse_crash_message("x.service: Main process exited, code=dumped, status=11/SEGV", forged));
}

TEST_CASE("crash: kernel memory errors") {
  auto k = parse_crash_message("BUG: KASAN: use-after-free in tcp_close+0x10/0x20", kernel_ctx());
  CHECK(k && k->type == "crash.kernel.kasan" && k->severity == 9);
  CHECK_EQ(k->fields["kind"].get<std::string>(), std::string("use-after-free"));
  auto s = parse_crash_message("Kernel panic - not syncing: stack-protector: Kernel stack is corrupted in: foo",
                               kernel_ctx());
  CHECK(s && s->type == "crash.kernel.stack_smash" && s->severity == 10);
  auto o = parse_crash_message("Oops: general protection fault, probably for non-canonical address", kernel_ctx());
  CHECK(o && o->type == "crash.kernel.oops");
  auto b = parse_crash_message("BUG: kernel NULL pointer dereference, address: 0000000000000000", kernel_ctx());
  CHECK(b && b->type == "crash.kernel.bug");
  auto u = parse_crash_message("UBSAN: array-index-out-of-bounds in drivers/x.c:10:5", kernel_ctx());
  CHECK(u && u->type == "crash.kernel.ubsan");
  CHECK(!parse_crash_message("usb 1-1: new high-speed USB device number 2", kernel_ctx()));
}

TEST_CASE("crash: glibc aborts") {
  auto ctx = user_ctx("smash", 31337, true);
  auto s = parse_crash_message("*** stack smashing detected ***: terminated", ctx);
  CHECK(s && s->type == "crash.process.stack_smash" && s->severity == 10);
  CHECK(!s->fields.contains("sender"));
  /* Anyone can log these words: from a plain user they stay low. */
  auto forged = user_ctx("logger", 4242);
  auto fake = parse_crash_message("*** stack smashing detected ***: terminated", forged);
  CHECK(fake && fake->severity == 5);
  CHECK_EQ(fake->fields["sender"].get<std::string>(), std::string("unverified"));
  forged.service = true; /* stderr of a system service */
  auto sv = parse_crash_message("*** stack smashing detected ***: terminated", forged);
  CHECK(sv && sv->severity == 10);
  CHECK_EQ(s->fields["process"].get<std::string>(), std::string("smash"));
  CHECK_EQ(s->fields["pid"].get<long>(), 31337L);
  auto f = parse_crash_message("*** buffer overflow detected ***: terminated", ctx);
  CHECK(f && f->type == "crash.process.fortify");
  auto h = parse_crash_message("free(): double free detected in tcache 2", ctx);
  CHECK(h && h->type == "crash.process.heap");
  auto old = parse_crash_message("*** Error in `./prog': double free or corruption (fasttop): 0x0000000001 ***", ctx);
  CHECK(old && old->type == "crash.process.heap");
  auto m = parse_crash_message("malloc(): corrupted top size", ctx);
  CHECK(m && m->type == "crash.process.heap");
  CHECK(!parse_crash_message("started malloc arena tuning", ctx));
  CHECK(!parse_crash_message("Accepted publickey for root", ctx));
}

TEST_CASE("crash: coredump and service reports from root") {
  auto ctx = user_ctx("systemd-coredump", 900, true);
  ctx.coredump = {{"COREDUMP_PID", "4242"}, {"COREDUMP_SIGNAL", "11"}, {"COREDUMP_SIGNAL_NAME", "SIGSEGV"},
                  {"COREDUMP_COMM", "vuln"}, {"COREDUMP_EXE", "/opt/vuln"}};
  auto c = parse_crash_message("Process 4242 (vuln) of user 0 dumped core.\n\nStack trace of thread 4242:", ctx);
  CHECK(c && c->type == "crash.coredump");
  CHECK_EQ(c->fields["process"].get<std::string>(), std::string("vuln"));
  CHECK_EQ(c->fields["signal"].get<long>(), 11L);
  CHECK_EQ(c->fields["exe"].get<std::string>(), std::string("/opt/vuln"));

  auto sys = user_ctx("systemd", 1, true);
  auto s = parse_crash_message("web.service: Main process exited, code=killed, status=11/SEGV", sys);
  CHECK(s && s->type == "crash.service");
  CHECK_EQ(s->fields["unit"].get<std::string>(), std::string("web.service"));
  CHECK_EQ(s->fields["signal_name"].get<std::string>(), std::string("SIGSEGV"));
  CHECK(!parse_crash_message("web.service: Main process exited, code=killed, status=15/TERM", sys));
  CHECK(!parse_crash_message("web.service: Main process exited, code=exited, status=1/FAILURE", sys));
}

TEST_CASE("crash: kmsg records") {
  KmsgRecord r;
  CHECK(parse_kmsg_record("6,1234,5678901,-;vuln[1]: segfault at 0 ip 0 sp 0 error 4\n SUBSYSTEM=x\n", r));
  CHECK_EQ(r.priority, 6);
  CHECK_EQ(r.seq, 1234u);
  CHECK_EQ(r.usec, 5678901u);
  CHECK_EQ(r.text, std::string("vuln[1]: segfault at 0 ip 0 sp 0 error 4"));
  CHECK(!parse_kmsg_record("no semicolon", r));
  CHECK(!parse_kmsg_record("x,y,z;text", r));
  CHECK(!parse_kmsg_record("6,1;text", r));
}

TEST_CASE("crash: journal lines through the collector") {
  StateStore st("");
  CrashOptions opt;
  CrashCollector c(opt, &st);
  Sink sink;
  c.handle_journal_line(
      R"({"__CURSOR":"s=abc;i=1","MESSAGE":"*** stack smashing detected ***: terminated","SYSLOG_IDENTIFIER":"smash","_PID":"77","_UID":"1000","_COMM":"smash","_TRANSPORT":"stdout","_SYSTEMD_UNIT":"smash.service"})",
      sink);
  c.handle_journal_line(
      R"({"__CURSOR":"s=abc;i=2","MESSAGE":"vuln[5]: segfault at 0 ip 0 sp 0 error 4 in vuln[400000+1000]","_TRANSPORT":"kernel"})",
      sink);
  c.handle_journal_line(
      R"({"__CURSOR":"s=abc;i=3","MESSAGE":"vuln[5]: segfault at 0 ip 0 sp 0 error 4 in vuln[400000+1000]","_TRANSPORT":"syslog","_UID":"1000"})",
      sink);
  c.handle_journal_line(R"({"MESSAGE":[42,42,42,32,115,116,97,99,107,32,115,109,97,115,104,105,110,103,32,100,101,116,101,99,116,101,100,32,42,42,42]})", sink);
  c.handle_journal_line("not json", sink);
  std::vector<Sample> s;
  std::vector<Event> e;
  sink.drain(s, e);
  CHECK_EQ(e.size(), 3u);
  if (e.size() == 3) {
    CHECK_EQ(e[0].type, std::string("crash.process.stack_smash"));
    CHECK_EQ(e[0].severity, 10);
    CHECK_EQ(e[1].type, std::string("crash.process.segfault"));
    CHECK_EQ(e[2].type, std::string("crash.process.stack_smash"));
    CHECK_EQ(e[2].severity, 5);
  }
  /* The journal Feed keeps the one cursor since Phase 26a (D348). */
  CHECK(st.get("crash_journal_cursor").is_null());
}

TEST_CASE("crash: rate limit") {
  StateStore st("");
  CrashOptions opt;
  CrashCollector c(opt, &st);
  Sink sink;
  for (int i = 0; i < 200; ++i) {
    c.handle_journal_line(R"({"MESSAGE":"*** stack smashing detected ***: terminated","SYSLOG_IDENTIFIER":"x"})", sink);
  }
  std::vector<Sample> s;
  std::vector<Event> e;
  sink.drain(s, e);
  CHECK_EQ(e.size(), 120u);
}

TEST_CASE("packages: dpkg status parsing") {
  const std::string status =
      "Package: zlib1g\n"
      "Status: install ok installed\n"
      "Architecture: amd64\n"
      "Version: 1:1.3.dfsg-3.1ubuntu2\n"
      "Description: compression library\n"
      " continuation line\n"
      " Package: fake\n"
      "\n"
      "Package: removed-pkg\n"
      "Status: deinstall ok config-files\n"
      "Architecture: amd64\n"
      "Version: 1.0\n"
      "\n"
      "Package: bash\n"
      "Status: install ok installed\n"
      "Architecture: amd64\n"
      "Version: 5.2.21-2ubuntu4\n"
      "\n"
      "Package: zlib1g\n"
      "Status: install ok installed\n"
      "Architecture: i386\n"
      "Version: 1:1.3.dfsg-3.1ubuntu2\n";
  auto p = parse_dpkg_status(status);
  CHECK_EQ(p.size(), 3u);
  if (p.size() == 3) {
    CHECK_EQ(p[0].name, std::string("bash"));
    CHECK_EQ(p[1].name, std::string("zlib1g"));
    CHECK_EQ(p[1].arch, std::string("amd64"));
    CHECK_EQ(p[2].arch, std::string("i386"));
    CHECK_EQ(p[1].version, std::string("1:1.3.dfsg-3.1ubuntu2"));
  }
  auto d1 = packages_digest(p);
  CHECK_EQ(d1.size(), 64u);
  p[0].version = "5.2.21-2ubuntu5";
  CHECK(packages_digest(p) != d1);
  CHECK(parse_dpkg_status(status, 1).size() == 1);
  CHECK(parse_dpkg_status("").empty());
}

TEST_CASE("packages: collector publishes the list") {
  auto root = temp_root("pkg");
  put(root + "/var/lib/dpkg/status",
      "Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2\n");
  PackagesOptions opt;
  PackagesCollector c(opt, root);
  Sink sink;
  c.tick(1000, sink);
  auto sec = sink.sections();
  CHECK(sec.contains("packages"));
  CHECK_EQ(sec["packages"]["count"].get<int>(), 1);
  CHECK_EQ(sec["packages"]["list"][0][0].get<std::string>(), std::string("bash"));
  CHECK(sink.take_changed());
  c.tick(2000, sink);
  CHECK(!sink.take_changed());
  std::filesystem::remove_all(root);
}
