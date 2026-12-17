/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The child sandbox, see sandbox.hpp.
 */

#include "privsep/sandbox.hpp"

#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <map>
#include <mutex>
#include <fstream>
#include <sstream>

#include "core/fsutil.hpp"
#include "core/log.hpp"
#include "core/process.hpp"

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif
#ifndef PR_GET_NO_NEW_PRIVS
#define PR_GET_NO_NEW_PRIVS 39
#endif
/* New system calls share one number on every architecture. */
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif
#ifndef __NR_close_range
#define __NR_close_range 436
#endif
/* The universal build compiles against old kernel headers (glibc 2.17),
   but runs on the host's glibc, which calls these newer system calls.
   Without the numbers they would silently miss from the allowlist
   (getrandom did: OpenSSL could not seed). Numbers per architecture. */
#if defined(__x86_64__)
#ifndef __NR_renameat2
#define __NR_renameat2 316
#endif
#ifndef __NR_getrandom
#define __NR_getrandom 318
#endif
#ifndef __NR_membarrier
#define __NR_membarrier 324
#endif
#ifndef __NR_statx
#define __NR_statx 332
#endif
#ifndef __NR_rseq
#define __NR_rseq 334
#endif
#elif defined(__aarch64__)
#ifndef __NR_renameat2
#define __NR_renameat2 276
#endif
#ifndef __NR_getrandom
#define __NR_getrandom 278
#endif
#ifndef __NR_membarrier
#define __NR_membarrier 283
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef __NR_rseq
#define __NR_rseq 293
#endif
#endif
#ifndef __NR_clone3
#define __NR_clone3 435
#endif
/* The bpf child's calls (glibc 2.17 headers predate bpf()). */
#if defined(__x86_64__)
#ifndef __NR_bpf
#define __NR_bpf 321
#endif
#ifndef __NR_perf_event_open
#define __NR_perf_event_open 298
#endif
#ifndef __NR_memfd_create
#define __NR_memfd_create 319
#endif
#elif defined(__aarch64__)
#ifndef __NR_bpf
#define __NR_bpf 280
#endif
#ifndef __NR_perf_event_open
#define __NR_perf_event_open 241
#endif
#ifndef __NR_memfd_create
#define __NR_memfd_create 279
#endif
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif
#ifndef __NR_execveat
#if defined(__x86_64__)
#define __NR_execveat 322
#elif defined(__aarch64__)
#define __NR_execveat 281
#endif
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#endif
#ifndef PR_CAP_AMBIENT_CLEAR_ALL
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif
#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif
#ifndef PR_CAP_AMBIENT_RAISE
#define PR_CAP_AMBIENT_RAISE 2
#endif
#ifndef PR_SET_KEEPCAPS
#define PR_SET_KEEPCAPS 8
#endif
#ifndef PR_CAPBSET_DROP
#define PR_CAPBSET_DROP 24
#endif

namespace eclipse::privsep {

namespace {

/* ---- accounts ---- */

std::string first_file(std::initializer_list<const char*> paths) {
  for (const char* p : paths) {
    if (fs::exists(p)) return p;
  }
  return "";
}

/* ---- spawn ---- */

/* Raw system calls only between clone and exec: glibc still thinks the
   broker's other threads exist, and its set*id wrappers would wait for
   them. */
[[noreturn]] void child_fail(int code) { ::_exit(code); }

void close_from(int first) {
  if (::syscall(__NR_close_range, first, ~0U, 0) == 0) return;
  rlimit rl{};
  int top = 65536;
  if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur < 1048576) {
    top = static_cast<int>(rl.rlim_cur);
  }
  for (int fd = first; fd < top; ++fd) (void)::close(fd);
}

[[noreturn]] void child_main(int chan, int exe, int cwd, const SpawnSpec& spec, bool new_mnt, bool new_pid,
                             char* const* argv, char* const* envp) {
  (void)::prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
  if (cwd >= 0 && ::fchdir(cwd) != 0) child_fail(123);
  if (cwd < 0 && ::chdir("/") != 0) child_fail(123);
  /* The channel becomes fd 3; stdin and stdout read and write nothing. */
  if (chan == 3) {
    (void)::fcntl(3, F_SETFD, 0);
  } else if (::dup2(chan, 3) != 3) {
    child_fail(118);
  }
  if (exe == 3) child_fail(118);
  const int null = ::open("/dev/null", O_RDWR | O_CLOEXEC);
  if (null >= 0) {
    (void)::dup2(null, 0);
    (void)::dup2(null, 1);
  }
  /* exe stays open (CLOEXEC) for execveat; every other fd above 3 goes. */
  if (exe > 4) {
    if (::dup2(exe, 4) != 4) child_fail(118);
    (void)::fcntl(4, F_SETFD, FD_CLOEXEC);
    exe = 4;
  } else if (exe == 4) {
    (void)::fcntl(4, F_SETFD, FD_CLOEXEC);
  }
  /* The pin folder of the bpf child: fd 5, kept across the exec. */
  if (spec.extra_fd >= 0) {
    if (::dup2(spec.extra_fd, kChildPinFd) != kChildPinFd) child_fail(118);
    close_from(kChildPinFd + 1);
  } else {
    close_from(exe >= 0 ? 5 : 4);
  }
  if (spec.memlock) {
    rlimit rl{RLIM_INFINITY, RLIM_INFINITY};
    (void)::syscall(SYS_prlimit64, 0, RLIMIT_MEMLOCK, &rl, nullptr);
  }
  if (new_mnt) {
    /* Nothing mounted here reaches the host, and the PID namespace gets
       its own /proc, so net sees only itself there. */
    (void)::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr);
    if (new_pid) (void)::mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr);
  }
  const bool keep = spec.caps != 0;
  if (keep) {
    /* Only the named capabilities may ever come back (best effort: needs
       CAP_SETPCAP, which the units drop), and the permitted set survives
       the uid change. */
    for (int c = 0; c <= 63; ++c) {
      if ((spec.caps & cap_bit(c)) == 0) (void)::prctl(PR_CAPBSET_DROP, c, 0, 0, 0);
    }
    if (::prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0) child_fail(120);
  }
  if (spec.change_user) {
    if (::syscall(SYS_setgroups, spec.groups.size(), spec.groups.empty() ? nullptr : spec.groups.data()) != 0)
      child_fail(119);
    const auto g = spec.account.gid;
    const auto u = spec.account.uid;
    if (::syscall(SYS_setresgid, g, g, g) != 0) child_fail(119);
    if (::syscall(SYS_setresuid, u, u, u) != 0) child_fail(119);
    if (::syscall(SYS_getuid) == 0 || ::syscall(SYS_geteuid) == 0) child_fail(119);
  }
  /* The uid change empties the permitted and effective sets, but systemd
     leaves CAP_SYS_ADMIN in the inheritable set, and the ambient set may
     hold some too. Both go, so the child holds no capability at all. */
  (void)::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
  if (keep) {
    /* The bpf child: exactly spec.caps in every set, raised as ambient so
       they survive the exec of a file without capabilities. */
    __user_cap_header_struct hdr{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct data[2] = {};
    const auto lo = static_cast<std::uint32_t>(spec.caps & 0xffffffffULL);
    const auto hi = static_cast<std::uint32_t>(spec.caps >> 32);
    data[0].effective = data[0].permitted = data[0].inheritable = lo;
    data[1].effective = data[1].permitted = data[1].inheritable = hi;
    if (::syscall(SYS_capset, &hdr, data) != 0) child_fail(120);
    for (int c = 0; c <= 63; ++c) {
      if ((spec.caps & cap_bit(c)) && ::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, c, 0, 0) != 0) child_fail(120);
    }
  } else {
    __user_cap_header_struct hdr{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct data[2] = {};
    if (::syscall(SYS_capget, &hdr, data) == 0) {
      data[0].inheritable = 0;
      data[1].inheritable = 0;
      if (::syscall(SYS_capset, &hdr, data) != 0) child_fail(120);
    }
  }
  if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) child_fail(121);
#ifdef __NR_execveat
  if (exe >= 0) ::syscall(__NR_execveat, exe, "", argv, envp, AT_EMPTY_PATH);
#endif
  ::execve("/proc/self/exe", argv, envp);
  child_fail(122);
}

/* ---- Landlock (ABI 1 to 3) ---- */

struct LlRulesetAttr {
  std::uint64_t handled_access_fs;
};
struct __attribute__((packed)) LlPathBeneath {
  std::uint64_t allowed_access;
  std::int32_t parent_fd;
};
constexpr std::uint64_t kLlExecute = 1ULL << 0;
constexpr std::uint64_t kLlWriteFile = 1ULL << 1;
constexpr std::uint64_t kLlReadFile = 1ULL << 2;
constexpr std::uint64_t kLlReadDir = 1ULL << 3;
constexpr std::uint64_t kLlAbi1All = (1ULL << 13) - 1;
constexpr std::uint64_t kLlRefer = 1ULL << 13;
constexpr std::uint64_t kLlTruncate = 1ULL << 14;
constexpr int kLlRulePathBeneath = 1;
constexpr unsigned kLlCreateVersion = 1U << 0;

int landlock(const std::vector<std::string>& read, const std::vector<std::string>& rw, std::string& why) {
  const long abi = ::syscall(__NR_landlock_create_ruleset, nullptr, 0, kLlCreateVersion);
  if (abi < 1) {
    why = errno == ENOSYS ? "the kernel has no Landlock" : (errno == EOPNOTSUPP ? "Landlock is turned off" : "Landlock refused");
    return 0;
  }
  std::uint64_t handled = kLlAbi1All;
  if (abi >= 2) handled |= kLlRefer;
  if (abi >= 3) handled |= kLlTruncate;
  LlRulesetAttr attr{handled};
  const int rs = static_cast<int>(::syscall(__NR_landlock_create_ruleset, &attr, sizeof attr, 0));
  if (rs < 0) {
    why = "landlock_create_ruleset failed";
    return 0;
  }
  auto add = [&](const std::string& path, std::uint64_t access) {
    const int fd = ::open(path.c_str(), O_PATH | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st{};
    if (::fstat(fd, &st) == 0 && !S_ISDIR(st.st_mode)) access &= kLlExecute | kLlWriteFile | kLlReadFile | kLlTruncate;
    LlPathBeneath pb{access & handled, fd};
    (void)::syscall(__NR_landlock_add_rule, rs, kLlRulePathBeneath, &pb, 0);
    ::close(fd);
  };
  for (const auto& p : read) add(p, kLlReadFile | kLlReadDir);
  for (const auto& p : rw) {
    if (!p.empty()) add(p, handled & ~kLlExecute);
  }
  add("/dev/null", kLlReadFile | kLlWriteFile);
  const long r = ::syscall(__NR_landlock_restrict_self, rs, 0);
  ::close(rs);
  if (r != 0) {
    why = "landlock_restrict_self failed";
    return 0;
  }
  return static_cast<int>(abi);
}

/* ---- seccomp ---- */

#if defined(__x86_64__)
constexpr std::uint32_t kArch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
constexpr std::uint32_t kArch = AUDIT_ARCH_AARCH64;
#else
#error "privsep: add the seccomp audit arch of this architecture"
#endif

constexpr std::uint32_t kAllow = SECCOMP_RET_ALLOW;
constexpr std::uint32_t kDeny = SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);
constexpr std::uint32_t kNoSys = SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA);
constexpr std::uint32_t kArgLo0 = offsetof(seccomp_data, args);

class Filter {
 public:
  void allow(long nr) {
    if (nr < 0) return;
    ins_.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(nr), 0, 1));
    ins_.push_back(BPF_STMT(BPF_RET | BPF_K, kAllow));
  }
  void answer(long nr, std::uint32_t ret) {
    if (nr < 0) return;
    ins_.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(nr), 0, 1));
    ins_.push_back(BPF_STMT(BPF_RET | BPF_K, ret));
  }
  /* Allowed when the low 32 bits of arg n equal one of values. */
  void allow_arg(long nr, unsigned n, std::initializer_list<std::uint32_t> values) {
    if (nr < 0) return;
    const auto block = static_cast<std::uint8_t>(1 + 2 * values.size() + 1);
    ins_.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(nr), 0, block));
    ins_.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgLo0 + 8 * n));
    for (auto v : values) {
      ins_.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, v, 0, 1));
      ins_.push_back(BPF_STMT(BPF_RET | BPF_K, kAllow));
    }
    ins_.push_back(BPF_STMT(BPF_RET | BPF_K, kDeny));
  }
  /* socket(domain, type, protocol): allowed for this domain with one of
     the protocols. */
  void allow_socket(long nr, std::uint32_t domain, std::initializer_list<std::uint32_t> protocols) {
    if (nr < 0) return;
    const auto block = static_cast<std::uint8_t>(3 + 2 * protocols.size() + 1);
    ins_.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(nr), 0, block));
    ins_.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgLo0));
    ins_.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, domain, 0, static_cast<std::uint8_t>(1 + 2 * protocols.size())));
    ins_.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgLo0 + 16));
    for (auto v : protocols) {
      ins_.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, v, 0, 1));
      ins_.push_back(BPF_STMT(BPF_RET | BPF_K, kAllow));
    }
    ins_.push_back(BPF_STMT(BPF_RET | BPF_K, kDeny));
  }
  /* Allowed when no bit of mask is set in the low 32 bits of arg n. */
  void allow_without(long nr, unsigned n, std::uint32_t mask) {
    if (nr < 0) return;
    ins_.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(nr), 0, 4));
    ins_.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgLo0 + 8 * n));
    ins_.push_back(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, mask, 0, 1));
    ins_.push_back(BPF_STMT(BPF_RET | BPF_K, kDeny));
    ins_.push_back(BPF_STMT(BPF_RET | BPF_K, kAllow));
  }
  bool install(std::string& why) {
    std::vector<sock_filter> prog;
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)));
    prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kArch, 1, 0));
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
#if defined(__x86_64__)
    /* x32 calls carry bit 30. */
    prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1));
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, kDeny));
#endif
    prog.insert(prog.end(), ins_.begin(), ins_.end());
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, kDeny));
    sock_fprog fp{static_cast<unsigned short>(prog.size()), prog.data()};
    if (prog.size() > 4096) {
      why = "seccomp program too long";
      return false;
    }
    if (::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fp, 0, 0) != 0) {
      why = std::string("seccomp: ") + std::strerror(errno);
      return false;
    }
    return true;
  }

 private:
  std::vector<sock_filter> ins_;
};

#define NR(name) static_cast<long>(__NR_##name)

bool is_bpf(Profile p) { return p == Profile::Bpf || p == Profile::BpfAttack; }
bool is_collect(Profile p) { return p == Profile::Collect || p == Profile::CollectAttack; }

void common_calls(Filter& f, Profile p) {
  const bool bpf = is_bpf(p);
  const bool collect = is_collect(p);
  /* The bpf and collect children talk only over the sockets the broker
     gave them: no connect, no bind (D300, D312). */
  if (!bpf && !collect) {
    for (long nr : {
#ifdef __NR_connect
             NR(connect),
#endif
#ifdef __NR_bind
             NR(bind),
#endif
         }) {
      f.allow(nr);
    }
  } else if (bpf) {
    /* What libbpf loads, attaches and pins with (D300). libbpf 1.5 and
       later open an object with a placeholder fd from memfd_create. */
    for (long nr : {
#ifdef __NR_bpf
             NR(bpf),
#endif
#ifdef __NR_memfd_create
             NR(memfd_create),
#endif
#ifdef __NR_perf_event_open
             NR(perf_event_open),
#endif
#ifdef __NR_setrlimit
             NR(setrlimit),
#endif
         }) {
      f.allow(nr);
    }
  }
  for (long nr : {
#ifdef __NR_read
           NR(read),
#endif
#ifdef __NR_write
           NR(write),
#endif
#ifdef __NR_readv
           NR(readv),
#endif
#ifdef __NR_writev
           NR(writev),
#endif
#ifdef __NR_pread64
           NR(pread64),
#endif
#ifdef __NR_pwrite64
           NR(pwrite64),
#endif
#ifdef __NR_close
           NR(close),
#endif
#ifdef __NR_openat
           NR(openat),
#endif
#ifdef __NR_open
           NR(open),
#endif
#ifdef __NR_stat
           NR(stat),
#endif
#ifdef __NR_fstat
           NR(fstat),
#endif
#ifdef __NR_lstat
           NR(lstat),
#endif
#ifdef __NR_newfstatat
           NR(newfstatat),
#endif
#ifdef __NR_statx
           NR(statx),
#endif
#ifdef __NR_statfs
           NR(statfs),
#endif
#ifdef __NR_fstatfs
           NR(fstatfs),
#endif
#ifdef __NR_lseek
           NR(lseek),
#endif
#ifdef __NR_mmap
           NR(mmap),
#endif
#ifdef __NR_munmap
           NR(munmap),
#endif
#ifdef __NR_mprotect
           NR(mprotect),
#endif
#ifdef __NR_brk
           NR(brk),
#endif
#ifdef __NR_mremap
           NR(mremap),
#endif
#ifdef __NR_madvise
           NR(madvise),
#endif
#ifdef __NR_rt_sigaction
           NR(rt_sigaction),
#endif
#ifdef __NR_rt_sigprocmask
           NR(rt_sigprocmask),
#endif
#ifdef __NR_rt_sigreturn
           NR(rt_sigreturn),
#endif
#ifdef __NR_sigaltstack
           NR(sigaltstack),
#endif
#ifdef __NR_poll
           NR(poll),
#endif
#ifdef __NR_ppoll
           NR(ppoll),
#endif
#ifdef __NR_select
           NR(select),
#endif
#ifdef __NR_pselect6
           NR(pselect6),
#endif
#ifdef __NR_epoll_create1
           NR(epoll_create1),
#endif
#ifdef __NR_epoll_ctl
           NR(epoll_ctl),
#endif
#ifdef __NR_epoll_wait
           NR(epoll_wait),
#endif
#ifdef __NR_epoll_pwait
           NR(epoll_pwait),
#endif
#ifdef __NR_access
           NR(access),
#endif
#ifdef __NR_faccessat
           NR(faccessat),
#endif
#ifdef __NR_faccessat2
           NR(faccessat2),
#endif
#ifdef __NR_pipe
           NR(pipe),
#endif
#ifdef __NR_pipe2
           NR(pipe2),
#endif
#ifdef __NR_dup
           NR(dup),
#endif
#ifdef __NR_dup2
           NR(dup2),
#endif
#ifdef __NR_dup3
           NR(dup3),
#endif
#ifdef __NR_nanosleep
           NR(nanosleep),
#endif
#ifdef __NR_clock_nanosleep
           NR(clock_nanosleep),
#endif
#ifdef __NR_clock_gettime
           NR(clock_gettime),
#endif
#ifdef __NR_clock_getres
           NR(clock_getres),
#endif
#ifdef __NR_gettimeofday
           NR(gettimeofday),
#endif
#ifdef __NR_time
           NR(time),
#endif
#ifdef __NR_getpid
           NR(getpid),
#endif
#ifdef __NR_gettid
           NR(gettid),
#endif
#ifdef __NR_getppid
           NR(getppid),
#endif
#ifdef __NR_getuid
           NR(getuid),
#endif
#ifdef __NR_geteuid
           NR(geteuid),
#endif
#ifdef __NR_getgid
           NR(getgid),
#endif
#ifdef __NR_getegid
           NR(getegid),
#endif
#ifdef __NR_getresuid
           NR(getresuid),
#endif
#ifdef __NR_getresgid
           NR(getresgid),
#endif
#ifdef __NR_getgroups
           NR(getgroups),
#endif
#ifdef __NR_capget
           NR(capget),
#endif
#ifdef __NR_sendto
           NR(sendto),
#endif
#ifdef __NR_recvfrom
           NR(recvfrom),
#endif
#ifdef __NR_sendmsg
           NR(sendmsg),
#endif
#ifdef __NR_recvmsg
           NR(recvmsg),
#endif
#ifdef __NR_sendmmsg
           NR(sendmmsg),
#endif
#ifdef __NR_recvmmsg
           NR(recvmmsg),
#endif
#ifdef __NR_shutdown
           NR(shutdown),
#endif
#ifdef __NR_getsockname
           NR(getsockname),
#endif
#ifdef __NR_getpeername
           NR(getpeername),
#endif
#ifdef __NR_setsockopt
           NR(setsockopt),
#endif
#ifdef __NR_getsockopt
           NR(getsockopt),
#endif
#ifdef __NR_fcntl
           NR(fcntl),
#endif
#ifdef __NR_flock
           NR(flock),
#endif
#ifdef __NR_fsync
           NR(fsync),
#endif
#ifdef __NR_fdatasync
           NR(fdatasync),
#endif
#ifdef __NR_ftruncate
           NR(ftruncate),
#endif
#ifdef __NR_rename
           NR(rename),
#endif
#ifdef __NR_renameat
           NR(renameat),
#endif
#ifdef __NR_renameat2
           NR(renameat2),
#endif
#ifdef __NR_unlink
           NR(unlink),
#endif
#ifdef __NR_unlinkat
           NR(unlinkat),
#endif
#ifdef __NR_mkdir
           NR(mkdir),
#endif
#ifdef __NR_mkdirat
           NR(mkdirat),
#endif
#ifdef __NR_rmdir
           NR(rmdir),
#endif
#ifdef __NR_getdents
           NR(getdents),
#endif
#ifdef __NR_getdents64
           NR(getdents64),
#endif
#ifdef __NR_fchmod
           NR(fchmod),
#endif
#ifdef __NR_fchmodat
           NR(fchmodat),
#endif
#ifdef __NR_chmod
           NR(chmod),
#endif
#ifdef __NR_umask
           NR(umask),
#endif
#ifdef __NR_uname
           NR(uname),
#endif
#ifdef __NR_getrandom
           NR(getrandom),
#endif
#ifdef __NR_futex
           NR(futex),
#endif
#ifdef __NR_set_robust_list
           NR(set_robust_list),
#endif
#ifdef __NR_get_robust_list
           NR(get_robust_list),
#endif
#ifdef __NR_rseq
           NR(rseq),
#endif
#ifdef __NR_set_tid_address
           NR(set_tid_address),
#endif
#ifdef __NR_exit
           NR(exit),
#endif
#ifdef __NR_exit_group
           NR(exit_group),
#endif
#ifdef __NR_tgkill
           NR(tgkill),
#endif
#ifdef __NR_tkill
           NR(tkill),
#endif
#ifdef __NR_sched_getaffinity
           NR(sched_getaffinity),
#endif
#ifdef __NR_sched_yield
           NR(sched_yield),
#endif
#ifdef __NR_prlimit64
           NR(prlimit64),
#endif
#ifdef __NR_getrlimit
           NR(getrlimit),
#endif
#ifdef __NR_sysinfo
           NR(sysinfo),
#endif
#ifdef __NR_getcwd
           NR(getcwd),
#endif
#ifdef __NR_readlink
           NR(readlink),
#endif
#ifdef __NR_readlinkat
           NR(readlinkat),
#endif
#ifdef __NR_membarrier
           NR(membarrier),
#endif
#ifdef __NR_eventfd2
           NR(eventfd2),
#endif
#ifdef __NR_restart_syscall
           NR(restart_syscall),
#endif
#ifdef __NR_fadvise64
           NR(fadvise64),
#endif
       }) {
    f.allow(nr);
  }
  /* The collect child's journal reader: sd-journal watches the journal
     folders with inotify (Phase 26a, D348). */
  if (collect) {
    for (long nr : {
#ifdef __NR_inotify_init
             NR(inotify_init),
#endif
#ifdef __NR_inotify_init1
             NR(inotify_init1),
#endif
#ifdef __NR_inotify_add_watch
             NR(inotify_add_watch),
#endif
#ifdef __NR_inotify_rm_watch
             NR(inotify_rm_watch),
#endif
         }) {
      f.allow(nr);
    }
  }
  /* Sockets: local, IPv4, IPv6 and netlink (glibc's resolver) only; the
     bpf child local only. */
#ifdef __NR_socket
  if (bpf) {
    f.allow_arg(NR(socket), 0, {AF_UNIX});
  } else if (collect) {
    /* D312: netlink route and sock_diag only, which an ordinary user can
       only read; no IP or Unix socket of its own. */
    f.allow_socket(NR(socket), AF_NETLINK, {0 /* NETLINK_ROUTE */, 4 /* NETLINK_SOCK_DIAG */});
  } else {
    f.allow_arg(NR(socket), 0, {AF_UNIX, AF_INET, AF_INET6, AF_NETLINK});
  }
#endif
  /* Terminal and non-blocking queries; nothing that reaches a device. The
     bpf child also turns its perf events on and gives them a program. */
#ifdef __NR_ioctl
  if (bpf) {
    f.allow_arg(NR(ioctl), 1,
                {0x5401 /* TCGETS */, 0x5413 /* TIOCGWINSZ */, 0x541B /* FIONREAD */, 0x5421 /* FIONBIO */,
                 0x2400 /* PERF_EVENT_IOC_ENABLE */, 0x2401 /* PERF_EVENT_IOC_DISABLE */,
                 0x40042408 /* PERF_EVENT_IOC_SET_BPF */});
  } else {
    f.allow_arg(NR(ioctl), 1, {0x5401 /* TCGETS */, 0x5413 /* TIOCGWINSZ */, 0x541B /* FIONREAD */, 0x5421 /* FIONBIO */});
  }
#endif
  /* Thread names and reading the dumpable flag; never setting it again. */
#ifdef __NR_prctl
  f.allow_arg(NR(prctl), 0, {PR_SET_NAME, PR_GET_NAME, PR_GET_DUMPABLE, PR_GET_NO_NEW_PRIVS});
#endif
  /* Threads, but no new namespaces through clone; clone3 hides its flags
     in memory, so glibc is told it does not exist and uses clone. */
#ifdef __NR_clone
  f.allow_without(NR(clone), 0,
                  CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET |
                      CLONE_NEWCGROUP);
#endif
#ifdef __NR_clone3
  f.answer(NR(clone3), kNoSys);
#endif
}

#undef NR

/* The capability sets of this process from /proc/self/status. */
struct CapSets {
  bool ok = false;
  std::uint64_t inh = 0, prm = 0, eff = 0, amb = 0;
};

CapSets read_caps() {
  CapSets c;
  std::ifstream in("/proc/self/status");
  std::string line;
  int seen = 0;
  while (std::getline(in, line)) {
    std::uint64_t* dst = nullptr;
    const char* k = nullptr;
    if (line.rfind("CapInh:", 0) == 0) dst = &c.inh, k = "CapInh:";
    if (line.rfind("CapPrm:", 0) == 0) dst = &c.prm, k = "CapPrm:";
    if (line.rfind("CapEff:", 0) == 0) dst = &c.eff, k = "CapEff:";
    if (line.rfind("CapAmb:", 0) == 0) dst = &c.amb, k = "CapAmb:";
    if (!dst) continue;
    try {
      *dst = std::stoull(line.substr(std::strlen(k)), nullptr, 16);
      ++seen;
    } catch (const std::exception&) {
      return c;
    }
  }
  c.ok = seen >= 3;
  return c;
}

bool caps_empty() {
  const CapSets c = read_caps();
  return c.ok && c.inh == 0 && c.prm == 0 && c.eff == 0 && c.amb == 0;
}

}

std::optional<Account> find_account(const std::string& name) {
  auto text = fs::read_file("/etc/passwd", 4u << 20);
  if (!text || name.empty()) return std::nullopt;
  std::istringstream in(*text);
  std::string line;
  while (std::getline(in, line)) {
    if (line.compare(0, name.size() + 1, name + ":") != 0) continue;
    std::vector<std::string> f;
    std::size_t at = 0;
    for (int i = 0; i < 4; ++i) {
      const auto c = line.find(':', at);
      if (c == std::string::npos) return std::nullopt;
      f.push_back(line.substr(at, c - at));
      at = c + 1;
    }
    try {
      Account a;
      a.uid = static_cast<uid_t>(std::stoul(f[2]));
      a.gid = static_cast<gid_t>(std::stoul(f[3]));
      return a;
    } catch (const std::exception&) {
      return std::nullopt;
    }
  }
  return std::nullopt;
}

std::optional<gid_t> find_group(const std::string& name) {
  auto text = fs::read_file("/etc/group", 4u << 20);
  if (!text || name.empty()) return std::nullopt;
  std::istringstream in(*text);
  std::string line;
  while (std::getline(in, line)) {
    if (line.compare(0, name.size() + 1, name + ":") != 0) continue;
    const auto a = line.find(':', name.size() + 1);
    if (a == std::string::npos) return std::nullopt;
    const auto b = line.find(':', a + 1);
    try {
      return static_cast<gid_t>(std::stoul(line.substr(a + 1, b == std::string::npos ? b : b - a - 1)));
    } catch (const std::exception&) {
      return std::nullopt;
    }
  }
  return std::nullopt;
}

bool create_system_user(const std::string& name, const std::string& comment) {
  std::string shell = first_file({"/usr/sbin/nologin", "/sbin/nologin"});
  if (shell.empty()) shell = "/bin/false";
  const std::string useradd = first_file({"/usr/sbin/useradd", "/sbin/useradd"});
  if (!useradd.empty()) {
    (void)proc::run({useradd, "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", shell,
                     "--user-group", "--comment", comment, name},
                    30000);
    return find_account(name).has_value();
  }
  const std::string addgroup = first_file({"/usr/sbin/addgroup", "/sbin/addgroup", "/bin/addgroup"});
  const std::string adduser = first_file({"/usr/sbin/adduser", "/sbin/adduser", "/bin/adduser"});
  if (addgroup.empty() || adduser.empty()) return false;
  (void)proc::run({addgroup, "-S", name}, 30000);
  (void)proc::run({adduser, "-S", "-D", "-H", "-h", "/nonexistent", "-s", shell, "-G", name, "-g", comment, name},
                  30000);
  return find_account(name).has_value();
}

std::optional<Account> ensure_account(const std::string& name, const std::string& comment, std::string& err) {
  if (auto a = find_account(name)) return a;
  if (::geteuid() != 0) {
    err = "user " + name + " does not exist";
    return std::nullopt;
  }
  log::info("privsep: creating system user ", name);
  if (!create_system_user(name, comment)) {
    err = "user " + name + " does not exist and could not be created";
    return std::nullopt;
  }
  auto a = find_account(name);
  if (!a) err = "user " + name + " was created but is not in /etc/passwd";
  if (a && a->uid == 0) {
    err = "user " + name + " has uid 0";
    return std::nullopt;
  }
  return a;
}

std::optional<Child> spawn(const SpawnSpec& spec, std::string& err) {
  if (spec.change_user && spec.account.uid == 0) {
    err = "refusing to start a child as root";
    return std::nullopt;
  }
  int sv[2];
  if (::socketpair(AF_UNIX, (spec.seqpacket ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC, 0, sv) != 0) {
    err = std::string("socketpair: ") + std::strerror(errno);
    return std::nullopt;
  }
  const int exe = ::open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
  int cwd = -1;
  if (!spec.cwd.empty()) {
    cwd = ::open(spec.cwd.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (cwd < 0) {
      err = "open " + spec.cwd + ": " + std::strerror(errno);
      ::close(sv[0]);
      ::close(sv[1]);
      if (exe >= 0) ::close(exe);
      return std::nullopt;
    }
  }
  /* Kept out of 0 to 5, where the child places its own fds. */
  SpawnSpec sp = spec;
  if (spec.extra_fd >= 0) {
    sp.extra_fd = ::fcntl(spec.extra_fd, F_DUPFD_CLOEXEC, 10);
    if (sp.extra_fd < 0) {
      err = std::string("dup of the pin folder: ") + std::strerror(errno);
      ::close(sv[0]);
      ::close(sv[1]);
      if (exe >= 0) ::close(exe);
      if (cwd >= 0) ::close(cwd);
      return std::nullopt;
    }
  }
  /* Everything the child needs is built before the clone. */
  std::vector<std::string> args{"eclipse-agent"};
  args.insert(args.end(), spec.args.begin(), spec.args.end());
  std::vector<char*> argv;
  for (auto& a : args) argv.push_back(a.data());
  argv.push_back(nullptr);
  char* envp[] = {nullptr};

  const unsigned long ns =
      spec.host_view ? (CLONE_NEWIPC | CLONE_NEWUTS) : (CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWPID);
  long pid = -1;
  bool with_ns = false;
  /* The bpf child tries an empty network namespace first (D300). */
  if (spec.namespaces && spec.new_net) {
    pid = ::syscall(SYS_clone, SIGCHLD | ns | CLONE_NEWNET, nullptr, nullptr, nullptr, nullptr);
    with_ns = pid >= 0;
  }
  if (pid < 0 && spec.namespaces) {
    pid = ::syscall(SYS_clone, SIGCHLD | ns, nullptr, nullptr, nullptr, nullptr);
    with_ns = pid >= 0;
  }
  if (pid < 0) pid = ::syscall(SYS_clone, SIGCHLD, nullptr, nullptr, nullptr, nullptr);
  const bool own_view = with_ns && !spec.host_view;
  if (pid == 0) child_main(sv[1], exe, cwd, sp, own_view, own_view, argv.data(), envp);
  const int saved = errno;
  if (sp.extra_fd >= 0) ::close(sp.extra_fd);
  ::close(sv[1]);
  if (exe >= 0) ::close(exe);
  if (cwd >= 0) ::close(cwd);
  if (pid < 0) {
    ::close(sv[0]);
    err = std::string("clone: ") + std::strerror(saved);
    return std::nullopt;
  }
  (void)::fcntl(sv[0], F_SETFL, ::fcntl(sv[0], F_GETFL) | O_NONBLOCK);
  return Child{static_cast<pid_t>(pid), sv[0]};
}

bool lock_down(Profile p, const std::string& rw_dir, LockFacts& facts, std::string& err) {
  return lock_down(p, std::vector<std::string>{rw_dir}, 0, facts, err);
}

bool lock_down(Profile p, const std::vector<std::string>& rw_dirs, std::uint64_t caps, LockFacts& facts,
               std::string& err) {
  (void)::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
  if (::getuid() == 0 || ::geteuid() == 0) {
    err = "refusing to run as root";
    return false;
  }
  if (is_bpf(p)) {
    /* Exactly the named set, and nothing an exec could pass on (D301). */
    (void)::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    __user_cap_header_struct hdr{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct data[2] = {};
    if (::syscall(SYS_capget, &hdr, data) == 0) {
      data[0].inheritable = 0;
      data[1].inheritable = 0;
      (void)::syscall(SYS_capset, &hdr, data);
    }
    const CapSets c = read_caps();
    const std::uint64_t allowed = cap_bit(kCapBpf) | cap_bit(kCapPerfmon) | cap_bit(kCapNetAdmin) | cap_bit(kCapSysAdmin);
    if (caps == 0 || (caps & ~allowed) != 0) {
      err = "the capability set asked for is not one of the bpf sets";
      return false;
    }
    if (!c.ok || c.eff != caps || c.prm != caps || c.inh != 0 || c.amb != 0) {
      err = "the process does not hold exactly " + cap_names(caps);
      return false;
    }
  } else if (!caps_empty()) {
    err = "the process holds a capability";
    return false;
  }
  if (::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) {
    err = "no-new-privs is not set";
    return false;
  }
  std::string why;
  std::vector<std::string> read = {"/etc", "/usr", "/lib", "/lib64", "/run", "/proc/self",
                                   "/sys/devices/system/cpu", "/dev/urandom", "/dev/random"};
  if (is_bpf(p)) {
    /* The kernel BTF, the perf PMUs (kprobe type and format, reached
       through /sys/bus and resolved to /sys/devices), the cgroups egress
       attaches to, the LSM list and the kernel symbols. */
    for (const char* x : {"/sys/kernel/btf", "/sys/bus/event_source", "/sys/devices", "/sys/fs/cgroup",
                          "/sys/kernel/security", "/proc/kallsyms", "/proc/version_signature"}) {
      read.emplace_back(x);
    }
  }
  if (is_collect(p)) {
    /* D312: what the file modes let any local user read; writes only to
       its folder, and nothing executed. */
    read = {"/"};
  }
  std::vector<std::string> rw;
  if (p == Profile::Net || p == Profile::Bpf || p == Profile::Collect) rw = rw_dirs;
  facts.landlock_abi = landlock(read, rw, why);
  facts.landlock = facts.landlock_abi > 0;
  Filter f;
  common_calls(f, p);
  if (!f.install(err)) return false;
  facts.seccomp = true;
  return true;
}

int cap_last_cap() {
  auto t = fs::read_file("/proc/sys/kernel/cap_last_cap", 64);
  if (!t) return -1;
  try {
    return std::stoi(*t);
  } catch (const std::exception&) {
    return -1;
  }
}

std::uint64_t own_permitted() {
  __user_cap_header_struct hdr{_LINUX_CAPABILITY_VERSION_3, 0};
  __user_cap_data_struct data[2] = {};
  if (::syscall(SYS_capget, &hdr, data) != 0) return 0;
  return static_cast<std::uint64_t>(data[0].permitted) | (static_cast<std::uint64_t>(data[1].permitted) << 32);
}

std::uint64_t bpf_caps(std::string& why) {
  const std::uint64_t have = own_permitted();
  const std::uint64_t modern = cap_bit(kCapBpf) | cap_bit(kCapPerfmon) | cap_bit(kCapNetAdmin);
  const std::uint64_t legacy = cap_bit(kCapSysAdmin) | cap_bit(kCapNetAdmin);
  if (cap_last_cap() >= kCapBpf) {
    if ((have & modern) == modern) {
      why = "cap_bpf, cap_perfmon and cap_net_admin";
      return modern;
    }
    why = "the agent does not hold " + cap_names(modern & ~have) + " (its unit or container bounds them away), so ";
  } else {
    why = "this kernel has no CAP_BPF, so ";
  }
  if ((have & legacy) == legacy) {
    why += "cap_sys_admin and cap_net_admin";
    return legacy;
  }
  if (have & cap_bit(kCapSysAdmin)) {
    why += "cap_sys_admin only (cap_net_admin is missing: no egress programs)";
    return cap_bit(kCapSysAdmin);
  }
  why += "nothing: the agent holds neither cap_bpf nor cap_sys_admin";
  return 0;
}

std::string cap_names(std::uint64_t caps) {
  struct Name {
    int bit;
    const char* name;
  };
  static const Name names[] = {{kCapBpf, "cap_bpf"},
                               {kCapPerfmon, "cap_perfmon"},
                               {kCapNetAdmin, "cap_net_admin"},
                               {kCapSysAdmin, "cap_sys_admin"}};
  std::string out;
  std::uint64_t rest = caps;
  for (const auto& n : names) {
    if (!(caps & cap_bit(n.bit))) continue;
    out += (out.empty() ? "" : ",") + std::string(n.name);
    rest &= ~cap_bit(n.bit);
  }
  for (int c = 0; c < 64; ++c) {
    if (rest & cap_bit(c)) out += (out.empty() ? "cap_" : ",cap_") + std::to_string(c);
  }
  return out.empty() ? "none" : out;
}

nlohmann::json process_facts(pid_t pid) {
  nlohmann::json j = {{"pid", pid}};
  std::ifstream in("/proc/" + std::to_string(pid) + "/status");
  if (!in) {
    j["running"] = false;
    return j;
  }
  j["running"] = true;
  std::string line;
  while (std::getline(in, line)) {
    auto value = [&](const char* k) {
      std::string v = line.substr(std::strlen(k));
      const auto b = v.find_first_not_of(" \t");
      return b == std::string::npos ? std::string() : v.substr(b);
    };
    if (line.rfind("Uid:", 0) == 0) {
      std::istringstream s(value("Uid:"));
      long r = -1, e = -1;
      s >> r >> e;
      j["uid"] = r;
      j["euid"] = e;
    } else if (line.rfind("CapEff:", 0) == 0) {
      j["cap_eff"] = value("CapEff:");
    } else if (line.rfind("NoNewPrivs:", 0) == 0) {
      j["no_new_privs"] = value("NoNewPrivs:") == "1";
    } else if (line.rfind("Seccomp:", 0) == 0) {
      j["seccomp"] = value("Seccomp:") == "2" ? "filter" : value("Seccomp:");
    }
  }
  /* A process keeps its namespaces: read once per pid (Phase 26b). */
  static std::mutex ns_mu;
  static std::map<pid_t, nlohmann::json> ns_seen;
  {
    std::lock_guard<std::mutex> lk(ns_mu);
    if (auto it = ns_seen.find(pid); it != ns_seen.end()) {
      j["namespaces"] = it->second;
      return j;
    }
  }
  nlohmann::json ns = nlohmann::json::array();
  bool complete = true;
  for (const char* n : {"mnt", "ipc", "uts", "pid", "net", "user"}) {
    char a[128] = {0}, b[128] = {0};
    const auto ours = ::readlink((std::string("/proc/self/ns/") + n).c_str(), a, sizeof a - 1);
    const auto theirs = ::readlink(("/proc/" + std::to_string(pid) + "/ns/" + n).c_str(), b, sizeof b - 1);
    if (ours <= 0 || theirs <= 0) complete = false;
    if (ours > 0 && theirs > 0 && std::strcmp(a, b) != 0) ns.push_back(n);
  }
  j["namespaces"] = ns;
  if (complete) {
    std::lock_guard<std::mutex> lk(ns_mu);
    if (ns_seen.size() > 64) ns_seen.clear();
    ns_seen[pid] = ns;
  }
  return j;
}

}
