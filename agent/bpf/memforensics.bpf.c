/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Memory forensics and exploit interdiction eBPF program (Phase 23, PLAN
 * section 14). It watches for the signals of PLAN 14.3. A process that
 * acts on the rules is frozen with SIGSTOP so the agent can copy its
 * registers and memory, but never a protected or a threaded one (D169),
 * and only while the agent's lease in mf_lease is fresh (D168). In shadow
 * mode the agent then resumes it. In enforce mode the hooks that can
 * refuse a call (the LSM programs, and fmod_ret from Linux 5.7) refuse it
 * as well, and the agent kills the process (src/memf/enforce.cpp).
 *
 * Hooks, in three flavours the loader picks from (src/memf/probe_bpf.cpp):
 *   lsm     BPF LSM: file_mprotect, mmap_file, socket_connect,
 *           bprm_check_security (tier A, needs "bpf" in the LSM list)
 *   fentry  the same security_* functions and commit_creds (tier B); the
 *           security_* ones as fmod_ret programs, which can refuse, where
 *           the kernel allows them, as fentry otherwise
 *   kprobe  the same functions where fentry is missing (arm64 before 6.0,
 *           libbpf 0.5); reported as tier B with the reason
 * Each comes in two builds. The "fv" programs use bpf_find_vma and
 * bpf_task_pt_regs (Linux 5.17 on) and decide S2 here. The others find the
 * user registers at the top of the kernel stack, mark the record unchecked
 * and leave the address checks to the agent, which reads /proc/PID/maps.
 *
 * Always loaded, attached where the kernel allows:
 *   tracepoints syscalls/sys_exit_dup, dup2, dup3 (S3), sys_enter_memfd_create,
 *               ptrace, process_vm_writev, io_uring_setup (S10, tamper);
 *               kprobes on the syscall entry points where the kernel has
 *               no syscall tracepoints
 *   raw_tp      signal_generate (tamper), sched_process_fork (the original
 *               parent for S6; suspicion, executable ranges and the web
 *               tree passed to children), sched_process_exec (a new image
 *               starts with no executable ranges)
 *   kprobe      security_bprm_check, and raw_tp sched_process_exit: the
 *               maintenance lineage of maint.bpf.h (Phase 27a); hits and
 *               tamper records name the package manager they run below
 *   lsm         bpf and bpf_map, where the BPF LSM is active: another
 *               process detaching our links or writing our maps (D178)
 *
 * Egress (PLAN 14.5) is a second instance of this object, loaded by the
 * agent with the maps of the first: cgroup/connect4 and 6 check the
 * connections of the web services against their allowlists (S11), and
 * cgroup_skb/egress reads the first 64 bytes a worker sends for shell
 * traffic (S7).
 *
 * Signals (memf_events.h): S1 mprotect or mmap making anonymous memory
 * executable; S2 a syscall made from anonymous or writable executable
 * memory; S3 a TCP socket on fd 0 to 2; S4 a user process named like a
 * kernel thread; S5 a program run from a temporary path or a memfd; S6 a
 * daemonised process connecting within 10 s of its start; S8 is decided by
 * the agent from the exec candidates of web users; S9 uid 0 or new
 * capabilities outside the calls that grant them; S10 ptrace,
 * process_vm_writev or io_uring_setup by a web user; S7 shell traffic in
 * the first bytes a worker sends; S11 a worker's connection outside the
 * allowlist.
 *
 * The kernel only offers the probe-read and signal helpers to programs with
 * a GPL compatible license string, hence the license below; it covers this
 * object only.
 */

#include <linux/bpf.h>
#include <asm/ptrace.h> /* struct pt_regs for BPF_KPROBE */
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#include "memf_events.h"
#include "maint.bpf.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define PAI __attribute__((preserve_access_index))

/* Kernel structures, only the fields used, matched by name at load. */
typedef struct {
  __u32 val;
} kuid_t___mf;

/* kernel_cap_t: two __u32 words before 6.3, one __u64 since; the same 8
   bytes either way, read raw. */
typedef struct {
  __u64 val;
} kernel_cap_t___mf;

struct user_namespace {
  int level;
} PAI;

struct cred {
  kuid_t___mf uid;
  kuid_t___mf euid;
  kernel_cap_t___mf cap_effective;
  struct user_namespace *user_ns;
} PAI;

struct qstr {
  const unsigned char *name;
} PAI;

struct dentry {
  struct qstr d_name;
  struct dentry *d_parent;
} PAI;

struct super_block {
  __u32 s_dev;
} PAI;

struct inode {
  unsigned short i_mode;
  unsigned long i_ino;
  struct super_block *i_sb;
} PAI;

struct path {
  void *mnt;
  struct dentry *dentry;
} PAI;

struct file {
  struct path f_path;
  struct inode *f_inode;
  void *private_data;
} PAI;

struct fdtable {
  unsigned int max_fds;
  struct file **fd;
} PAI;

struct files_struct {
  struct fdtable *fdt;
} PAI;

struct mm_struct {
  struct file *exe_file;
  unsigned long start_brk;
  unsigned long brk;
  unsigned long start_stack;
} PAI;

struct vm_area_struct {
  unsigned long vm_start;
  unsigned long vm_end;
  unsigned long vm_flags;
  struct file *vm_file;
  const void *vm_ops;
} PAI;

struct signal_struct {
  int nr_threads;
} PAI;

struct task_struct {
  unsigned int flags;
  int pid;
  int tgid;
  struct task_struct *real_parent;
  struct mm_struct *mm;
  const struct cred *cred;
  struct files_struct *files;
  __u64 start_boottime;
  char comm[MF_COMM_MAX];
  void *stack;
  struct signal_struct *signal;
  struct task_struct *group_leader;
} PAI;

struct in6_addr___mf {
  __u8 b[16];
} PAI;

struct sock_common {
  __be32 skc_daddr;
  __be16 skc_dport;
  __u16 skc_num; /* local port, host order (PLAN 23d S3 exemption) */
  unsigned short skc_family;
  struct in6_addr___mf skc_v6_daddr;
} PAI;

struct sock {
  struct sock_common __sk_common;
  __u16 sk_protocol;
} PAI;

struct socket {
  struct sock *sk;
} PAI;

struct linux_binprm {
  const char *filename;
  const char *interp;
  struct file *file;
} PAI;

struct sockaddr;

/* For the self protection hooks (D178). */
struct bpf_prog_aux___mf {
  char name[16];
} PAI;

struct bpf_prog___mf {
  struct bpf_prog_aux___mf *aux;
} PAI;

struct bpf_link___mf {
  __u32 id;
  struct bpf_prog___mf *prog;
} PAI;

struct bpf_map___mf {
  char name[16];
  __u32 id;
} PAI;

/* The user registers saved on entry to the kernel. */
#if defined(__TARGET_ARCH_x86)
struct pt_regs___mf {
  unsigned long orig_ax;
  unsigned long ip;
  unsigned long sp;
} PAI;
#define MF_REG_IP(r) BPF_CORE_READ(r, ip)
#define MF_REG_SP(r) BPF_CORE_READ(r, sp)
#define MF_REG_NR(r) ((__s32)BPF_CORE_READ(r, orig_ax))
#elif defined(__TARGET_ARCH_arm64)
struct pt_regs___mf {
  __u64 regs[31];
  __u64 sp;
  __u64 pc;
  __s32 syscallno;
} PAI;
#define MF_REG_IP(r) BPF_CORE_READ(r, pc)
#define MF_REG_SP(r) BPF_CORE_READ(r, sp)
#define MF_REG_NR(r) BPF_CORE_READ(r, syscallno)
#else
#error "memforensics.bpf.c: build with -D__TARGET_ARCH_x86 or -D__TARGET_ARCH_arm64"
#endif

struct sockaddr_in___mf {
  __u16 family;
  __be16 port;
  __u8 addr[4];
};

struct sockaddr_in6___mf {
  __u16 family;
  __be16 port;
  __u32 flowinfo;
  __u8 addr[16];
};

/* Syscall tracepoint records (the format files under events/syscalls). */
struct mf_sys_enter {
  __u64 common;
  __s32 nr;
  __u32 pad;
  __u64 args[6];
};

struct mf_sys_exit {
  __u64 common;
  __s32 nr;
  __u32 pad;
  __s64 ret;
};

/*
 * Helpers named by number so the object also builds against libbpf
 * headers older than them. The programs that call the first three load
 * only on Linux 5.17 and later; the loader tries them first.
 */
static long (*mf_find_vma)(struct task_struct *task, __u64 addr, void *callback_fn, void *callback_ctx,
                           __u64 flags) = (void *)180;
static struct pt_regs___mf *(*mf_task_pt_regs)(struct task_struct *task) = (void *)175;
static struct task_struct *(*mf_current_task_btf)(void) = (void *)158;
static __u64 (*mf_ktime_boot)(void) = (void *)125;

#define MF_AF_INET 2
#define MF_AF_INET6 10
#define MF_IPPROTO_TCP 6
#define MF_PROT_WRITE 0x2
#define MF_PROT_EXEC 0x4
#define MF_MAP_ANONYMOUS 0x20 /* the same value on x86_64 and aarch64 */
#define MF_VM_WRITE 0x2
#define MF_VM_EXEC 0x4
#define MF_VM_GROWSDOWN 0x100
#define MF_PF_IO_WORKER 0x10
#define MF_PF_KTHREAD 0x00200000
#define MF_S_IFMT 0170000
#define MF_S_IFSOCK 0140000
#define MF_SIGSTOP 19
#define MF_EBUSY 16
#define MF_THREAD_SIZE 16384
#define MF_WINDOW_NS 30000000000ULL
#define MF_S6_NS 10000000000ULL
#define MF_MINUTE_NS 60000000000ULL
/* Signals that, earlier in the window, make an outbound connect act. */
#define MF_WEAK (MF_S1 | MF_S2 | MF_S5 | MF_S6 | MF_S8 | MF_S10)
#define MF_ENOENT 2
#define MF_SOCK_STREAM 1
#define MF_LEASE_NS 1000000000ULL
#define MF_BPF_LINK_UPDATE 29
#define MF_BPF_LINK_DETACH 34
#define MF_FMODE_WRITE 2

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1024 * 1024);
} mf_events SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct mf_cfg);
} mf_config SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} mf_drops SEC(".maps");

/* Processes never frozen or killed (the agent's list); in enforce mode
   their calls are still refused. Pid 1, kernel threads and the agent
   itself are spared entirely. */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);
  __type(value, __u8);
} mf_protected SEC(".maps");

/* Executables of the allowed JIT runtimes: S1 is expected of them. */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 256);
  __type(key, struct mf_inode);
  __type(value, __u8);
} mf_jit_inodes SEC(".maps");

/* S3 exemptions (PLAN 23d): an executable and the local port of a TCP
   socket it may hold on fd 0 to 2. The agent fills it from
   memforensics.socket_exempt; the default is sshd's accepted connection on
   22, which sshd's pre-auth child puts on stdio for every login. */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 64);
  __type(key, struct mf_exempt_key);
  __type(value, __u8);
} mf_socket_exempt SEC(".maps");

/* Weak signals of the last 30 s by thread group id; the agent adds S8. */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, __u32);
  __type(value, struct mf_susp);
} suspicious_pids SEC(".maps");

/* The parent a process was forked by, for S6 (only those forked since the
   program was loaded). */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 32768);
  __type(key, __u32);
  __type(value, __u32);
} mf_orig_parent SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct mf_budget);
} mf_budget SEC(".maps");

/* The agent's lease (D168): CLOCK_MONOTONIC ns of its last heartbeat,
   written every 250 ms. Older than a second, nothing is frozen. */
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} mf_lease SEC(".maps");

/* Processes the kernel stopped, pinned so a new agent resumes them (D176). */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, __u32);
  __type(value, struct mf_frozen_v);
} mf_frozen SEC(".maps");

/* Anonymous ranges each process made executable (D166). */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, __u32);
  __type(value, struct mf_xrange);
} mf_xranges SEC(".maps");

/* Generation of each process's address space for the origin cache (D161). */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, __u32);
  __type(value, __u32);
} mf_gen SEC(".maps");

/* Origins found clean, by process, generation and addresses (D161). */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct mf_okey);
  __type(value, __u8);
} mf_origin_cache SEC(".maps");

/* Descendants of web workers, for S6 (D173) and the heap pivot (D167). */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, __u32);
  __type(value, __u8);
} mf_web_tree SEC(".maps");

/* Executables whose threaded processes may still be frozen and killed
   (D169). */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 256);
  __type(key, struct mf_inode);
  __type(value, __u8);
} mf_kill_threaded SEC(".maps");

/* ---- Egress maps (PLAN 14.5), written by the agent. ---- */

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 256);
  __type(key, __u64);
  __type(value, struct eg_svc);
} eg_services SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, 16384);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, struct eg_lpm_key);
  __type(value, struct eg_ports);
} eg_allow SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, 1024);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, struct eg_net_key);
  __type(value, __u8);
} eg_nets SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, __u64);
  __type(value, struct eg_flow);
} eg_flows SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct eg_dst);
  __type(value, __u64);
} eg_seen SEC(".maps");

static __always_inline struct mf_cfg *config(void) {
  __u32 k = 0;
  return bpf_map_lookup_elem(&mf_config, &k);
}

static __always_inline void dropped(void) {
  __u32 k = 0;
  __u64 *n = bpf_map_lookup_elem(&mf_drops, &k);
  if (n) *n += 1;
}

static __always_inline int starts(const char *s, const char *p, int n) {
#pragma unroll
  for (int i = 0; i < 16; i++) {
    if (i >= n) break;
    if (s[i] != p[i]) return 0;
  }
  return 1;
}

static __always_inline int web_user(struct mf_cfg *c, __u32 uid) {
#pragma unroll
  for (int i = 0; i < MF_WEB_UIDS; i++) {
    if (i >= c->nweb) break;
    if (c->web_uids[i] == uid) return 1;
  }
  return 0;
}

/* Pid 1, the agent and kernel threads: never refused, frozen or killed. */
static __always_inline int hard_protected(struct mf_cfg *c, struct task_struct *t, __u32 tgid) {
  if (tgid <= 1 || tgid == c->self_tgid) return 1;
  return (BPF_CORE_READ(t, flags) & MF_PF_KTHREAD) != 0;
}

static __always_inline __u32 prior_bits(__u32 tgid, __u64 now) {
  struct mf_susp *s = bpf_map_lookup_elem(&suspicious_pids, &tgid);
  if (!s || now - s->ts > MF_WINDOW_NS) return 0;
  return s->bits;
}

static __always_inline void note(__u32 tgid, __u32 bits, __u64 now) {
  if (!bits) return;
  struct mf_susp v = {};
  struct mf_susp *s = bpf_map_lookup_elem(&suspicious_pids, &tgid);
  if (s && now - s->ts <= MF_WINDOW_NS) bits |= s->bits;
  v.ts = now;
  v.bits = bits;
  bpf_map_update_elem(&suspicious_pids, &tgid, &v, BPF_ANY);
}

/* A freeze caused by a combination: at most combo_per_min a minute. */
static __always_inline int budget_ok(struct mf_cfg *c, __u64 now) {
  __u32 k = 0;
  struct mf_budget *b = bpf_map_lookup_elem(&mf_budget, &k);
  if (!b) return 0;
  __u64 m = now / MF_MINUTE_NS;
  if (b->minute != m) {
    b->minute = m;
    b->count = 0;
    b->storm = 0;
  }
  if (b->count >= c->combo_per_min) {
    b->storm = 1;
    return 0;
  }
  __sync_fetch_and_add(&b->count, 1);
  return 1;
}

/* The agent heartbeat is fresh: a frozen process will be resumed or killed. */
static __always_inline int lease_ok(__u64 now) {
  __u32 k = 0;
  __u64 *l = bpf_map_lookup_elem(&mf_lease, &k);
  return l && *l && (now <= *l || now - *l < MF_LEASE_NS);
}

/* start_boottime of the thread group, so every thread reports the same. */
static __always_inline __u64 task_start(struct task_struct *t) {
  if (!bpf_core_field_exists(t->start_boottime)) return 0;
  return BPF_CORE_READ(t, group_leader, start_boottime);
}

static __always_inline int in_web_tree(__u32 tgid) {
  return bpf_map_lookup_elem(&mf_web_tree, &tgid) != 0;
}

/* The address space changed: cached origins no longer hold. */
static __always_inline void gen_bump(__u32 tgid) {
  __u32 *g = bpf_map_lookup_elem(&mf_gen, &tgid);
  if (g) __sync_fetch_and_add(g, 1);
}

/* The process's generation, created on first use; 0 when there is none. */
static __always_inline __u32 gen_get(__u32 tgid) {
  __u32 *g = bpf_map_lookup_elem(&mf_gen, &tgid);
  if (g) return *g;
  __u32 v = (__u32)bpf_ktime_get_ns() | 1;
  bpf_map_update_elem(&mf_gen, &tgid, &v, BPF_NOEXIST);
  g = bpf_map_lookup_elem(&mf_gen, &tgid);
  return g ? *g : 0;
}

/* The process's executable ranges, created empty on first use. A process
   started before tracking began may have ranges we never saw: many. */
static __always_inline struct mf_xrange *xr_get(struct mf_cfg *c, struct task_struct *t, __u32 tgid) {
  struct mf_xrange *x = bpf_map_lookup_elem(&mf_xranges, &tgid);
  if (x) return x;
  struct mf_xrange z = {};
  z.many = !c->track_boot || task_start(t) < c->track_boot;
  bpf_map_update_elem(&mf_xranges, &tgid, &z, BPF_NOEXIST);
  return bpf_map_lookup_elem(&mf_xranges, &tgid);
}

static __always_inline void xr_add(struct mf_cfg *c, struct task_struct *t, __u32 tgid, __u64 start, __u64 end) {
  struct mf_xrange *x = xr_get(c, t, tgid);
  if (!x) return;
  __u32 slot = x->n & (MF_XRANGES - 1);
  x->start[slot] = start;
  x->end[slot] = end;
  x->n += 1;
  if (x->n > MF_XRANGES) x->many = 1;
}

static __always_inline void xr_many(struct mf_cfg *c, struct task_struct *t, __u32 tgid) {
  struct mf_xrange *x = xr_get(c, t, tgid);
  if (x) x->many = 1;
}

static __always_inline int xr_hit(struct mf_xrange *x, __u64 addr) {
  if (!x || !addr) return 0;
#pragma unroll
  for (int i = 0; i < MF_XRANGES; i++) {
    if (addr >= x->start[i] && addr < x->end[i]) return 1;
  }
  return 0;
}

/* The executable's inode and device; 1 when it is an allowed JIT runtime. */
static __always_inline int exe_id(struct task_struct *t, struct mf_hit *e) {
  struct file *f = BPF_CORE_READ(t, mm, exe_file);
  if (!f) return 0;
  struct mf_inode k = {};
  k.ino = BPF_CORE_READ(f, f_inode, i_ino);
  k.dev = BPF_CORE_READ(f, f_inode, i_sb, s_dev);
  e->exe_ino = k.ino;
  e->exe_dev = k.dev;
  return bpf_map_lookup_elem(&mf_jit_inodes, &k) != 0;
}

static __always_inline int kthread_name(const char *s) {
  return starts(s, "kworker/", 8) || starts(s, "migration/", 10) || starts(s, "ksoftirqd/", 10) ||
         starts(s, "kthreadd", 8) || starts(s, "rcu_", 4) || starts(s, "watchdog/", 9) || starts(s, "kswapd", 6) ||
         starts(s, "jbd2/", 5) || s[0] == '[';
}

/* S4: a process with an address space named like a kernel thread. */
static __always_inline int s4(struct task_struct *t, const char *comm) {
  if (!BPF_CORE_READ(t, mm)) return 0;
  return kthread_name(comm);
}

/* Parents that put an accepted TCP socket on fd 0 to 2 on purpose. */
static __always_inline int socket_server(const char *comm, const char *pcomm, __u32 ppid) {
  if (ppid == 1) return 1;
  return starts(comm, "xinetd", 7) || starts(comm, "inetd", 6) || starts(comm, "tcpserver", 10) ||
         starts(pcomm, "xinetd", 7) || starts(pcomm, "inetd", 6) || starts(pcomm, "tcpserver", 10);
}

/* The open file at fd, or 0. */
static __always_inline struct file *fd_file(struct task_struct *t, __u32 fd) {
  struct fdtable *fdt = BPF_CORE_READ(t, files, fdt);
  if (!fdt) return 0;
  if (fd >= BPF_CORE_READ(fdt, max_fds)) return 0;
  struct file **arr = BPF_CORE_READ(fdt, fd);
  struct file *f = 0;
  if (bpf_probe_read_kernel(&f, sizeof(f), arr + fd) != 0) return 0;
  return f;
}

/* 1 when fd is a TCP socket; its peer goes into e. */
static __always_inline int fd_tcp(struct task_struct *t, __u32 fd, struct mf_hit *e) {
  struct file *f = fd_file(t, fd);
  if (!f) return 0;
  unsigned short mode = BPF_CORE_READ(f, f_inode, i_mode);
  if ((mode & MF_S_IFMT) != MF_S_IFSOCK) return 0;
  struct socket *sock = BPF_CORE_READ(f, private_data);
  struct sock *sk = BPF_CORE_READ(sock, sk);
  if (!sk) return 0;
  __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
  if (family != MF_AF_INET && family != MF_AF_INET6) return 0;
  if (BPF_CORE_READ(sk, sk_protocol) != MF_IPPROTO_TCP) return 0;
  e->family = family;
  e->rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
  if (family == MF_AF_INET)
    BPF_CORE_READ_INTO((__be32 *)e->raddr, sk, __sk_common.skc_daddr);
  else
    BPF_CORE_READ_INTO((struct in6_addr___mf *)e->raddr, sk, __sk_common.skc_v6_daddr);
  return 1;
}

/* 1 when the socket at fd is exempt from S3 for this executable: its
   program and its local port are both in mf_socket_exempt. Only for a TCP
   socket that fd_tcp already accepted. */
static __always_inline int socket_exempt(struct task_struct *t, __u32 fd) {
  struct file *f = fd_file(t, fd);
  if (!f) return 0;
  struct socket *sock = BPF_CORE_READ(f, private_data);
  struct sock *sk = BPF_CORE_READ(sock, sk);
  if (!sk) return 0;
  struct file *ef = BPF_CORE_READ(t, mm, exe_file);
  if (!ef) return 0;
  struct mf_exempt_key k = {};
  k.ino = BPF_CORE_READ(ef, f_inode, i_ino);
  k.dev = BPF_CORE_READ(ef, f_inode, i_sb, s_dev);
  k.port = BPF_CORE_READ(sk, __sk_common.skc_num);
  return bpf_map_lookup_elem(&mf_socket_exempt, &k) != 0;
}

/* Reserves a record and fills what every hook reports. */
static __always_inline struct mf_hit *begin(struct task_struct *t, __u32 hook, __u64 now) {
  struct mf_hit *e = bpf_ringbuf_reserve(&mf_events, sizeof(*e), 0);
  if (!e) {
    dropped();
    return 0;
  }
  __u64 id = bpf_get_current_pid_tgid();
  __u64 ug = bpf_get_current_uid_gid();
  /* Ring buffer memory is not cleared: zero the head and the origins;
     regs counts by regs_words and the strings end in a NUL. */
  __builtin_memset(e, 0, __builtin_offsetof(struct mf_hit, origins));
  __builtin_memset(e->origins, 0, sizeof(e->origins));
  e->pcomm[0] = 0;
  e->path[0] = 0;
  e->maint_pid = 0;
  e->type = MF_EV_HIT;
  e->hook = hook;
  e->pid = id >> 32;
  e->tid = (__u32)id;
  e->ppid = BPF_CORE_READ(t, real_parent, tgid);
  e->uid = (__u32)ug;
  e->euid = BPF_CORE_READ(t, cred, euid.val);
  e->nr = -1;
  e->ts = now;
  e->start_time = task_start(t);
  bpf_get_current_comm(e->comm, sizeof(e->comm));
  struct task_struct *p = BPF_CORE_READ(t, real_parent);
  if (p) bpf_probe_read_kernel_str(e->pcomm, sizeof(e->pcomm), __builtin_preserve_access_index(&p->comm));
  return e;
}

/* The package manager the caller runs below, just before a hit is sent. */
static __always_inline void maintenance(struct mf_hit *e) {
  __u32 tool, root;
  mt_tag(&tool, &root);
  e->maint_tool = tool;
  e->maint_pid = root;
}

/* What an address points into, filled by bpf_find_vma's callback. */
struct mf_vctx {
  __u64 start;
  __u64 end;
  __u32 what;
  __u32 grows; /* VM_GROWSDOWN: a main thread stack */
};

static long vma_what(struct task_struct *task, struct vm_area_struct *vma, void *data) {
  struct mf_vctx *v = data;
  (void)task;
  v->start = BPF_CORE_READ(vma, vm_start);
  v->end = BPF_CORE_READ(vma, vm_end);
  unsigned long fl = BPF_CORE_READ(vma, vm_flags);
  struct file *f = BPF_CORE_READ(vma, vm_file);
  v->grows = (fl & MF_VM_GROWSDOWN) != 0;
  if (!(fl & MF_VM_EXEC)) {
    v->what = MF_W_NOEXEC;
  } else if (fl & MF_VM_WRITE) {
    v->what = MF_W_WX;
  } else if (!f) {
    v->what = BPF_CORE_READ(vma, vm_ops) ? MF_W_SPECIAL : MF_W_ANON;
  } else {
    char n[8] = {};
    const unsigned char *name = BPF_CORE_READ(f, f_path.dentry, d_name.name);
    bpf_probe_read_kernel_str(n, sizeof(n), name);
    v->what = starts(n, "memfd:", 6) ? MF_W_MEMFD : MF_W_FILE;
  }
  return 0;
}

/* The range mf_vma_at found last on this CPU. */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct mf_vctx);
} mf_vscan SEC(".maps");

#define MF_VMA_GROWS 0x100

/*
 * D258: the mapping at addr in the current address space, looked up with
 * bpf_find_vma and tried once more when it is busy. Returns what it is
 * (MF_W_*, with MF_VMA_GROWS for a main thread stack) and leaves its range
 * in mf_vscan, or returns the find_vma error. The function is global so the
 * verifier checks it once, apart from its callers. Inlined into every hook
 * and every origin, each find_vma call copied the caller's whole verifier
 * state for the callback: Linux 7.0 needed over 250 MB of kernel memory to
 * verify the connect hook, and a 1 GB host ran out of memory.
 */
__attribute__((noinline)) int mf_vma_at(__u64 addr) {
  struct mf_vctx v = {};
  struct task_struct *bt = mf_current_task_btf();
  long rc = mf_find_vma(bt, addr, vma_what, &v, 0);
  if (rc == -MF_EBUSY) rc = mf_find_vma(bt, addr, vma_what, &v, 0);
  if (rc != 0) return rc < 0 ? (int)rc : -MF_ENOENT;
  __u32 k = 0;
  struct mf_vctx *s = bpf_map_lookup_elem(&mf_vscan, &k);
  if (s) {
    s->start = v.start;
    s->end = v.end;
  }
  return (int)v.what | (v.grows ? MF_VMA_GROWS : 0);
}

static __always_inline int bad_what(__u32 w) {
  return w == MF_W_ANON || w == MF_W_WX || w == MF_W_MEMFD;
}

/* Frames 2 to 5 folded into one word for the origin cache key. */
static __always_inline __u64 frames_hash(struct mf_hit *e) {
  __u64 h = 0xcbf29ce484222325ULL;
#pragma unroll
  for (int i = 2; i < MF_ORIGINS; i++) h = (h ^ e->origins[i].addr) * 0x100000001b3ULL;
  return h;
}

/*
 * D167: the stack pointer outside any stack. On the heap it is a pivot,
 * S2 for web workers and their children only (coroutine libraries keep
 * small stacks on the heap). In no mapping, or in executable memory that
 * is no main stack and is a file, a memfd, a special mapping or a range
 * the process made executable, it is S2.
 */
static __always_inline void pivot(struct task_struct *t, struct mf_hit *e, struct mf_xrange *x, int lookup,
                                  const int fv) {
  __u64 sp = e->sp;
  if (!sp) return;
  struct mm_struct *mm = BPF_CORE_READ(t, mm);
  if (sp >= BPF_CORE_READ(mm, start_brk) && sp < BPF_CORE_READ(mm, brk)) {
    e->flags |= MF_F_PIVOT;
    if ((e->flags & MF_F_WEB) || in_web_tree(e->pid)) e->signals |= MF_S2;
    return;
  }
  int bad = 0;
  if (fv && lookup) {
    int r = mf_vma_at(sp);
    __u32 w = (__u32)r & 0xff;
    if (r == -MF_ENOENT) {
      bad = 1;
    } else if (r >= 0 && w != MF_W_NOEXEC && !(r & MF_VMA_GROWS)) {
      bad = w == MF_W_FILE || w == MF_W_MEMFD || w == MF_W_SPECIAL || xr_hit(x, sp);
    }
  } else {
    bad = xr_hit(x, sp);
  }
  if (bad) {
    e->flags |= MF_F_PIVOT;
    e->signals |= MF_S2;
  }
}

/*
 * The user registers, the return address and four more user frames. With
 * fv the addresses are looked up here and S2 decided: bad memory at the
 * instruction pointer or the return address is S2 (high); only in a deeper
 * frame it is S2 with MF_F_S2_FRAME (medium, never acts alone). A JIT
 * runtime is judged on its instruction pointer alone. Without fv, or when
 * the address space is locked (mprotect holds it), the agent checks; an
 * address inside a range the process made executable (D166) is S2 either
 * way. Clean answers are cached per address space generation (D161).
 */
static __always_inline void origins(void *ctx, struct task_struct *t, struct mf_hit *e, const int fv, int lookup,
                                    int jit) {
  struct pt_regs___mf *r;
  __u32 sz = bpf_core_type_size(struct pt_regs___mf);
  if (fv) {
    r = mf_task_pt_regs(mf_current_task_btf());
  } else {
    void *stack = BPF_CORE_READ(t, stack);
    if (!stack) return;
    r = (struct pt_regs___mf *)((char *)stack + MF_THREAD_SIZE - sz);
  }
  if (!r) return;
  if (sz > sizeof(e->regs)) sz = sizeof(e->regs);
  if (bpf_probe_read_kernel(e->regs, sz, r) == 0) {
    e->regs_words = sz / 8;
    e->flags |= MF_F_REGS;
  }
  e->ip = MF_REG_IP(r);
  e->sp = MF_REG_SP(r);
  e->nr = MF_REG_NR(r);
#if defined(__TARGET_ARCH_x86)
  if (bpf_probe_read_user(&e->ret, sizeof(e->ret), (void *)e->sp) != 0) e->ret = 0;
#else
  e->ret = BPF_CORE_READ(r, regs[30]);
#endif
  __u64 frames[MF_FRAMES] = {};
  long n = bpf_get_stack(ctx, frames, sizeof(frames), BPF_F_USER_STACK);
  e->origins[0].addr = e->ip;
  e->origins[0].kind = MF_O_IP;
  e->origins[1].addr = e->ret;
  e->origins[1].kind = MF_O_RET;
  e->norigins = 2;
#pragma unroll
  for (int i = 1; i < MF_FRAMES; i++) {
    if (n >= (long)((i + 1) * sizeof(__u64))) {
      e->origins[i + 1].addr = frames[i];
      e->origins[i + 1].kind = MF_O_FRAME;
      e->norigins = i + 2;
    }
  }
  __u32 tgid = e->pid;
  struct mf_xrange *x = 0;
  if (!jit) x = bpf_map_lookup_elem(&mf_xranges, &tgid);
  int xip = xr_hit(x, e->ip);
  int xret = xr_hit(x, e->ret);
  if (xip || xret) e->flags |= MF_F_XRANGE;
  if (fv && !jit) pivot(t, e, x, lookup, fv);
  if (!fv || !lookup) {
    e->flags |= fv ? MF_F_BUSY : MF_F_UNCHECKED;
    if (xip || xret) e->signals |= MF_S2;
    return;
  }
  /* Complete: a miss in the ranges proves the address is not one. */
  struct mf_cfg *c = config();
  int complete = 0;
  if (!jit) complete = x ? !x->many : (c && c->track_boot && e->start_time >= c->track_boot);
  struct mf_okey ok = {};
  int cache = 0;
  if (!xip && !xret) {
    ok.gen = gen_get(tgid);
    if (ok.gen) {
      ok.tgid = tgid;
      ok.ip = e->ip;
      ok.ret = e->ret ^ frames_hash(e);
      cache = 1;
      if (bpf_map_lookup_elem(&mf_origin_cache, &ok)) {
        e->flags |= MF_F_CACHED;
        return;
      }
    }
  }
  int main = 0, frame = 0, busy = 0;
  __u32 k = 0;
  struct mf_vctx *s = bpf_map_lookup_elem(&mf_vscan, &k);
  if (!s) return;
#pragma unroll
  for (int i = 0; i < MF_ORIGINS; i++) {
    struct mf_origin *o = &e->origins[i];
    if (o->addr == 0 || (jit && i > 0)) continue;
    int r = mf_vma_at(o->addr);
    if (r >= 0) {
      o->start = s->start;
      o->end = s->end;
      o->what = (__u32)r & 0xff;
    } else if (r == -MF_EBUSY) {
      if ((i == 0 && xip) || (i == 1 && xret))
        o->what = MF_W_ANON;
      else if (!complete)
        busy = 1;
    } else {
      o->what = MF_W_NONE;
    }
    if (bad_what(o->what)) {
      if (o->kind == MF_O_FRAME)
        frame = 1;
      else
        main = 1;
    }
  }
  if (busy) e->flags |= MF_F_BUSY;
  if (main) {
    e->signals |= MF_S2;
  } else if (frame) {
    e->signals |= MF_S2;
    e->flags |= MF_F_S2_FRAME;
  } else if (cache && !busy) {
    __u8 one = 1;
    bpf_map_update_elem(&mf_origin_cache, &ok, &one, BPF_ANY);
  }
}

/*
 * Decides, refuses, freezes and submits; returns the verdict for the hook
 * (0, or -EPERM when enforce refuses the call). outbound: a connect to a
 * non-loopback address. can_deny: the hook can refuse (LSM, fmod_ret).
 * Weak signals are remembered for 30 s; a weak signal earlier in the window
 * followed by an outbound connect, or an S8 verdict followed by a program
 * run from a temporary path, acts as a combination. S6 counts only for web
 * workers and their children (D173).
 */
static __always_inline int finish(struct mf_cfg *c, struct task_struct *t, struct mf_hit *e, int outbound,
                                  __u32 pending, int keep, const int can_deny) {
  __u32 tgid = e->pid;
  __u32 sig = e->signals;
  __u32 high = sig & MF_HIGH;
  if (e->flags & MF_F_S2_FRAME) high &= ~MF_S2;
  if ((sig & MF_S1) && (e->flags & MF_F_STACK)) high |= MF_S1;
  int combo = 0;
  if (!high) {
    __u32 weak = e->prior & MF_WEAK;
    if ((weak & MF_S6) && !(e->flags & MF_F_WEB) && !in_web_tree(tgid)) weak &= ~MF_S6;
    if (weak && outbound) combo = 1;
    if ((e->prior & MF_S8) && (sig & MF_S5)) combo = 1;
  }
  int deny = 0;
  if (high || combo) {
    e->flags |= MF_F_ACT;
    if (combo) e->flags |= MF_F_COMBO;
    if (hard_protected(c, t, tgid)) {
      e->flags |= MF_F_PROTECTED;
    } else if (c->mode != MF_MODE_OFF) {
      if (combo && !budget_ok(c, e->ts)) {
        e->flags |= MF_F_STORM;
      } else {
        if (c->mode == MF_MODE_ENFORCE && can_deny) {
          e->flags |= MF_F_DENIED;
          deny = -1;
        }
        struct mf_inode ek = {};
        ek.ino = e->exe_ino;
        ek.dev = e->exe_dev;
        if (bpf_map_lookup_elem(&mf_protected, &tgid)) {
          e->flags |= MF_F_PROTECTED;
        } else if (BPF_CORE_READ(t, signal, nr_threads) > 1 && !bpf_map_lookup_elem(&mf_kill_threaded, &ek)) {
          e->flags |= MF_F_THREADED;
        } else if (!lease_ok(e->ts)) {
          e->flags |= MF_F_NOT_FROZEN_AGENT;
        } else {
          struct mf_frozen_v fz = {};
          fz.start_time = e->start_time;
          fz.ts = e->ts;
          bpf_map_update_elem(&mf_frozen, &tgid, &fz, BPF_ANY);
          if (bpf_send_signal(MF_SIGSTOP) == 0)
            e->flags |= MF_F_FROZEN;
          else
            bpf_map_delete_elem(&mf_frozen, &tgid);
        }
      }
    }
  }
  note(tgid, sig | pending, e->ts);
  if (!sig && !keep && !(e->flags & (MF_F_S5_CAND | MF_F_S8_CAND))) {
    bpf_ringbuf_discard(e, 0);
    return deny;
  }
  maintenance(e);
  bpf_ringbuf_submit(e, 0);
  return deny;
}

/* S1 through mprotect: an anonymous mapping, not yet executable, made so.
   The range is remembered unless the call was refused (D166). */
static __always_inline int on_mprotect(void *ctx, struct vm_area_struct *vma, unsigned long prot, const int fv,
                                       const int can_deny) {
  if (!(prot & MF_PROT_EXEC)) return 0;
  unsigned long fl = BPF_CORE_READ(vma, vm_flags);
  if (fl & MF_VM_EXEC) return 0;
  if (BPF_CORE_READ(vma, vm_file)) return 0;
  struct mf_cfg *c = config();
  if (!c || c->mode == MF_MODE_OFF) return 0;
  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  if (tgid == c->self_tgid) return 0;
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  __u64 now = bpf_ktime_get_ns();
  __u64 a0 = BPF_CORE_READ(vma, vm_start);
  __u64 a1 = BPF_CORE_READ(vma, vm_end);
  struct mf_hit *e = begin(t, MF_HOOK_MPROTECT, now);
  if (!e) {
    xr_add(c, t, tgid, a0, a1);
    gen_bump(tgid);
    return 0;
  }
  if (exe_id(t, e)) {
    bpf_ringbuf_discard(e, 0);
    xr_add(c, t, tgid, a0, a1);
    gen_bump(tgid);
    return 0;
  }
  e->a0 = a0;
  e->a1 = a1;
  e->a2 = prot;
  e->signals = MF_S1;
  struct mm_struct *mm = BPF_CORE_READ(t, mm);
  unsigned long stk = BPF_CORE_READ(mm, start_stack);
  if ((fl & MF_VM_GROWSDOWN) || (stk >= a0 && stk < a1))
    e->flags |= MF_F_STACK;
  else if (a0 >= BPF_CORE_READ(mm, start_brk) && a1 <= BPF_CORE_READ(mm, brk))
    e->flags |= MF_F_HEAP;
  if (web_user(c, e->uid)) e->flags |= MF_F_WEB;
  e->prior = prior_bits(tgid, now);
  /* The address space is locked for writing during mprotect. */
  origins(ctx, t, e, fv, 0, 0);
  int deny = finish(c, t, e, 0, 0, 1, can_deny);
  if (!deny) {
    xr_add(c, t, tgid, a0, a1);
    gen_bump(tgid);
  }
  return deny;
}

/* S1 through mmap: anonymous memory mapped writable and executable. Any
   anonymous or memfd executable mapping makes the process's ranges
   incomplete, as its address is not known here (D166).

   Anonymous is told by MAP_ANONYMOUS, not by file == NULL alone (PLAN
   16.2.3 F1): in an LSM program the verifier types the file argument as a
   trusted pointer that is never NULL and removed the whole anonymous path
   as dead code, so tier A never saw S1 through mmap. flags is a plain
   scalar it cannot prune. On the mmap syscall path file is NULL exactly
   when MAP_ANONYMOUS is set; an anonymous huge-page mapping has a hugetlbfs
   file and MAP_ANONYMOUS, and is anonymous memory too. The !file test stays
   for the kprobe tier and other callers. */
static __always_inline int on_mmap(void *ctx, struct file *file, unsigned long prot, unsigned long flags,
                                   const int fv, const int can_deny) {
  if (!(prot & MF_PROT_EXEC)) return 0;
  struct mf_cfg *c = config();
  if (!c || c->mode == MF_MODE_OFF) return 0;
  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  if (tgid == c->self_tgid) return 0;
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  const int anon = (flags & MF_MAP_ANONYMOUS) != 0 || !file;
  if (!anon) {
    char n[8] = {};
    bpf_probe_read_kernel_str(n, sizeof(n), BPF_CORE_READ(file, f_path.dentry, d_name.name));
    if (starts(n, "memfd:", 6)) {
      xr_many(c, t, tgid);
      gen_bump(tgid);
    }
    return 0;
  }
  xr_many(c, t, tgid);
  gen_bump(tgid);
  if (!(prot & MF_PROT_WRITE)) return 0;
  __u64 now = bpf_ktime_get_ns();
  struct mf_hit *e = begin(t, MF_HOOK_MMAP, now);
  if (!e) return 0;
  if (exe_id(t, e)) {
    bpf_ringbuf_discard(e, 0);
    return 0;
  }
  e->a0 = prot;
  e->a1 = flags;
  e->signals = MF_S1;
  if (web_user(c, e->uid)) e->flags |= MF_F_WEB;
  e->prior = prior_bits(tgid, now);
  origins(ctx, t, e, fv, 1, 0);
  return finish(c, t, e, 0, 0, 1, can_deny);
}

static __always_inline int loopback(__u16 family, const __u8 *a) {
  if (family == MF_AF_INET) return a[0] == 127 || (a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0);
  __u32 w[4];
  __builtin_memcpy(w, a, 16);
  if (w[0] != 0 || w[1] != 0) return 0;
  if (w[2] == 0) return w[3] == 0 || w[3] == bpf_htonl(1);
  return w[2] == bpf_htonl(0xffff) && a[12] == 127;
}

/*
 * connect: S2 for non-loopback destinations (and loopback ones from web
 * users or suspicious processes), S4, S6, and the combination of earlier
 * weak signals with an outbound connect. Connects with none of these in
 * play return before a record is reserved.
 */
static __always_inline int on_connect(void *ctx, struct socket *sock, struct sockaddr *address, int addrlen,
                                      const int fv, const int can_deny) {
  struct mf_cfg *c = config();
  if (!c || c->mode == MF_MODE_OFF) return 0;
  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  if (tgid == c->self_tgid) return 0;
  struct sockaddr_in6___mf sa = {};
  if (bpf_probe_read_kernel(&sa, sizeof(sa), address) != 0) return 0;
  if (sa.family != MF_AF_INET && sa.family != MF_AF_INET6) return 0;
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  if (BPF_CORE_READ(t, flags) & (MF_PF_KTHREAD | MF_PF_IO_WORKER)) return 0;
  __u8 raddr[16] = {};
  if (sa.family == MF_AF_INET)
    __builtin_memcpy(raddr, &sa.flowinfo, 4);
  else
    __builtin_memcpy(raddr, sa.addr, 16);
  int out = !loopback(sa.family, raddr);
  __u64 now = bpf_ktime_get_ns();
  __u32 prior = prior_bits(tgid, now);
  int web = web_user(c, (__u32)bpf_get_current_uid_gid());
  char comm[MF_COMM_MAX] = {};
  bpf_get_current_comm(comm, sizeof(comm));
  int k4 = s4(t, comm);
  __u32 ppid = BPF_CORE_READ(t, real_parent, tgid);
  if (!out && !web && !prior && !k4) return 0;
  if (!fv && !web && !prior && !k4 && ppid != 1) return 0;
  struct mf_hit *e = begin(t, MF_HOOK_CONNECT, now);
  if (!e) return 0;
  e->family = sa.family;
  e->rport = bpf_ntohs(sa.port);
  __builtin_memcpy(e->raddr, raddr, 16);
  e->a0 = (__u64)addrlen;
  struct sock *sk = BPF_CORE_READ(sock, sk);
  if (sk) e->a2 = BPF_CORE_READ(sk, sk_protocol);
  if (web) e->flags |= MF_F_WEB;
  int jit = exe_id(t, e);
  if (jit) e->flags |= MF_F_JIT;
  e->prior = prior;
  if (k4) e->signals |= MF_S4;
  if (ppid == 1) {
    __u32 *op = bpf_map_lookup_elem(&mf_orig_parent, &tgid);
    if (op && *op != 1 && e->start_time && mf_ktime_boot() - e->start_time < MF_S6_NS) e->signals |= MF_S6;
  }
  int keep = out && prior;
  /* One inlined copy of origins, with lookup decided at run time (D258). */
  int lookup = fv && (out || web || prior);
  if (lookup || web || prior) {
    origins(ctx, t, e, fv, lookup, jit);
    if (!lookup) keep = 1;
  }
  return finish(c, t, e, out, 0, keep, can_deny);
}

/* Files under /tmp, /var/tmp and /dev/shm, and memfds. A relative path
   whose directory is named tmp or shm is left to the agent. */
static __always_inline void temp_path(struct linux_binprm *bprm, struct mf_hit *e) {
  if (starts(e->path, "/tmp/", 5) || starts(e->path, "/var/tmp/", 9) || starts(e->path, "/dev/shm/", 9)) {
    e->signals |= MF_S5;
    return;
  }
  struct dentry *d = BPF_CORE_READ(bprm, file, f_path.dentry);
  char n[8] = {};
  bpf_probe_read_kernel_str(n, sizeof(n), BPF_CORE_READ(d, d_name.name));
  if (starts(n, "memfd:", 6)) {
    e->signals |= MF_S5;
    return;
  }
  char pn[8] = {};
  bpf_probe_read_kernel_str(pn, sizeof(pn), BPF_CORE_READ(d, d_parent, d_name.name));
  if (starts(pn, "tmp", 4) || starts(pn, "shm", 4)) e->flags |= MF_F_S5_CAND;
}

/*
 * exec (the caller, before the new program replaces it): S2 for the
 * execve itself, S3 with a TCP socket on fd 0 to 2, S4, S5, and the S8
 * candidates of web users.
 */
static __always_inline int on_exec(void *ctx, struct linux_binprm *bprm, const int fv, const int can_deny) {
  /* A script's interpreter is checked on a second pass; the first is enough. */
  if (BPF_CORE_READ(bprm, interp) != BPF_CORE_READ(bprm, filename)) return 0;
  struct mf_cfg *c = config();
  if (!c || c->mode == MF_MODE_OFF) return 0;
  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  if (tgid == c->self_tgid) return 0;
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  if (BPF_CORE_READ(t, flags) & MF_PF_KTHREAD) return 0;
  __u64 now = bpf_ktime_get_ns();
  struct mf_hit *e = begin(t, MF_HOOK_EXEC, now);
  if (!e) return 0;
  if (bpf_probe_read_kernel_str(e->path, sizeof(e->path), BPF_CORE_READ(bprm, filename)) < 0) e->path[0] = 0;
  int jit = exe_id(t, e);
  if (jit) e->flags |= MF_F_JIT;
  e->prior = prior_bits(tgid, now);
  if (!socket_server(e->comm, e->pcomm, e->ppid)) {
#pragma unroll
    for (__u32 fd = 0; fd < 3; fd++) {
      if (fd_tcp(t, fd, e)) {
        if (socket_exempt(t, fd)) {
          /* An exempt socket is not reported: drop the peer fd_tcp filled in. */
          e->family = 0;
          e->rport = 0;
          __builtin_memset(e->raddr, 0, sizeof(e->raddr));
          continue;
        }
        e->signals |= MF_S3;
        e->fd = fd;
        break;
      }
    }
  }
  if (s4(t, e->comm)) e->signals |= MF_S4;
  temp_path(bprm, e);
  __u32 pending = 0;
  if (web_user(c, e->uid)) {
    e->flags |= MF_F_WEB | MF_F_S8_CAND;
    pending = MF_PENDING_WEBEXEC;
  }
  if (fv)
    origins(ctx, t, e, fv, 1, jit);
  else if (e->signals || e->prior || (e->flags & MF_F_WEB))
    origins(ctx, t, e, fv, 0, jit);
  return finish(c, t, e, 0, pending, e->prior != 0, can_deny);
}

/* Syscalls that grant uid 0 or capabilities legitimately. */
static __always_inline int creds_call(__s32 nr) {
#if defined(__TARGET_ARCH_x86)
  return nr == 105 || nr == 106 || nr == 113 || nr == 114 || nr == 116 || nr == 117 || nr == 119 || nr == 122 ||
         nr == 123 || nr == 126 || nr == 59 || nr == 322;
#else
  return nr == 143 || nr == 144 || nr == 145 || nr == 146 || nr == 147 || nr == 149 || nr == 151 || nr == 152 ||
         nr == 159 || nr == 91 || nr == 221 || nr == 281;
#endif
}

/* The exec syscalls. commit_creds of an exec runs after the new image has
   replaced the old one (see on_creds). */
static __always_inline int exec_call(__s32 nr) {
#if defined(__TARGET_ARCH_x86)
  return nr == 59 || nr == 322;
#else
  return nr == 221 || nr == 281;
#endif
}

/* S9: commit_creds giving uid 0 or new capabilities in the initial user
   namespace, from a syscall that does not grant them. */
static __always_inline int on_creds(void *ctx, struct cred *new, const int fv) {
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  if (BPF_CORE_READ(t, flags) & MF_PF_KTHREAD) return 0;
  const struct cred *old = BPF_CORE_READ(t, cred);
  if (!old) return 0;
  __u32 oe = BPF_CORE_READ(old, euid.val);
  __u32 ne = BPF_CORE_READ(new, euid.val);
  __u64 oc = 0, nc = 0;
  bpf_probe_read_kernel(&oc, sizeof(oc), __builtin_preserve_access_index(&old->cap_effective));
  bpf_probe_read_kernel(&nc, sizeof(nc), __builtin_preserve_access_index(&new->cap_effective));
  int gained = (oe != 0 && ne == 0) || ((nc & ~oc) && BPF_CORE_READ(new, user_ns, level) == 0);
  if (!gained) return 0;
  struct mf_cfg *c = config();
  if (!c || c->mode == MF_MODE_OFF) return 0;
  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  if (tgid == c->self_tgid) return 0;
  __u64 now = bpf_ktime_get_ns();
  struct mf_hit *e = begin(t, MF_HOOK_CREDS, now);
  if (!e) return 0;
  int jit = exe_id(t, e);
  if (jit) e->flags |= MF_F_JIT;
  if (web_user(c, e->uid)) e->flags |= MF_F_WEB;
  e->prior = prior_bits(tgid, now);
  e->a0 = oe;
  e->a1 = ne;
  e->a2 = nc;
  origins(ctx, t, e, fv, 1, jit);
  /* PLAN 23e: the exec hook judges the execve itself before the new image
     replaces the old one. Here the mm already belongs to the new program
     while the registers are still the old image's, so the S2 origin and
     pivot checks read the wrong address space and report every setuid or
     capability run. The exec hook has already judged this execve. */
  if (exec_call(e->nr)) {
    e->signals &= ~MF_S2;
    e->flags &= ~(MF_F_PIVOT | MF_F_S2_FRAME);
  }
  if (e->nr < 0 || !creds_call(e->nr)) e->signals |= MF_S9;
  /* A setuid program run the usual way: nothing to report. */
  return finish(c, t, e, 0, 0, 0, 0);
}

/* ---- Tier A: BPF LSM. An earlier refusal stands; enforce adds ours. ---- */

#define MF_LSM_SET(fv)                                                                                       \
  SEC("lsm/file_mprotect")                                                                                   \
  int BPF_PROG(mf_lsm_mprotect_##fv, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot, \
               int ret) {                                                                                    \
    (void)reqprot;                                                                                           \
    if (ret) return ret;                                                                                     \
    return on_mprotect(ctx, vma, prot, fv, 1);                                                               \
  }                                                                                                          \
  SEC("lsm/mmap_file")                                                                                       \
  int BPF_PROG(mf_lsm_mmap_##fv, struct file *file, unsigned long reqprot, unsigned long prot,              \
               unsigned long flags, int ret) {                                                               \
    (void)reqprot;                                                                                           \
    if (ret) return ret;                                                                                     \
    return on_mmap(ctx, file, prot, flags, fv, 1);                                                           \
  }                                                                                                          \
  SEC("lsm/socket_connect")                                                                                  \
  int BPF_PROG(mf_lsm_connect_##fv, struct socket *sock, struct sockaddr *address, int addrlen, int ret) {   \
    if (ret) return ret;                                                                                     \
    return on_connect(ctx, sock, address, addrlen, fv, 1);                                                   \
  }                                                                                                          \
  SEC("lsm/bprm_check_security")                                                                             \
  int BPF_PROG(mf_lsm_exec_##fv, struct linux_binprm *bprm, int ret) {                                       \
    if (ret) return ret;                                                                                     \
    return on_exec(ctx, bprm, fv, 1);                                                                        \
  }

/* ---- Tier B: fmod_ret on the security_* functions (Linux 5.7), which can
   refuse the call. ---- */

#define MF_FMODRET_SET(fv)                                                                                    \
  SEC("fmod_ret/security_file_mprotect")                                                                      \
  int BPF_PROG(mf_fm_mprotect_##fv, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot,   \
               int ret) {                                                                                     \
    (void)reqprot;                                                                                            \
    if (ret) return ret;                                                                                      \
    return on_mprotect(ctx, vma, prot, fv, 1);                                                                \
  }                                                                                                           \
  SEC("fmod_ret/security_mmap_file")                                                                          \
  int BPF_PROG(mf_fm_mmap_##fv, struct file *file, unsigned long prot, unsigned long flags, int ret) {        \
    if (ret) return ret;                                                                                      \
    return on_mmap(ctx, file, prot, flags, fv, 1);                                                            \
  }                                                                                                           \
  SEC("fmod_ret/security_socket_connect")                                                                     \
  int BPF_PROG(mf_fm_connect_##fv, struct socket *sock, struct sockaddr *address, int addrlen, int ret) {     \
    if (ret) return ret;                                                                                      \
    return on_connect(ctx, sock, address, addrlen, fv, 1);                                                    \
  }                                                                                                           \
  SEC("fmod_ret/security_bprm_check")                                                                         \
  int BPF_PROG(mf_fm_exec_##fv, struct linux_binprm *bprm, int ret) {                                         \
    if (ret) return ret;                                                                                      \
    return on_exec(ctx, bprm, fv, 1);                                                                         \
  }

/* ---- Tier B where fmod_ret is refused: fentry, which only watches. ---- */

#define MF_FENTRY_SET(fv)                                                                                   \
  SEC("fentry/security_file_mprotect")                                                                      \
  int BPF_PROG(mf_fe_mprotect_##fv, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot) { \
    (void)reqprot;                                                                                          \
    on_mprotect(ctx, vma, prot, fv, 0);                                                                     \
    return 0;                                                                                               \
  }                                                                                                         \
  SEC("fentry/security_mmap_file")                                                                          \
  int BPF_PROG(mf_fe_mmap_##fv, struct file *file, unsigned long prot, unsigned long flags) {               \
    on_mmap(ctx, file, prot, flags, fv, 0);                                                                 \
    return 0;                                                                                               \
  }                                                                                                         \
  SEC("fentry/security_socket_connect")                                                                     \
  int BPF_PROG(mf_fe_connect_##fv, struct socket *sock, struct sockaddr *address, int addrlen) {            \
    on_connect(ctx, sock, address, addrlen, fv, 0);                                                         \
    return 0;                                                                                               \
  }                                                                                                         \
  SEC("fentry/security_bprm_check")                                                                         \
  int BPF_PROG(mf_fe_exec_##fv, struct linux_binprm *bprm) {                                                \
    on_exec(ctx, bprm, fv, 0);                                                                              \
    return 0;                                                                                               \
  }                                                                                                         \
  SEC("fentry/commit_creds")                                                                                \
  int BPF_PROG(mf_fe_creds_##fv, struct cred *new) {                                                        \
    return on_creds(ctx, new, fv);                                                                          \
  }

/* ---- Tier B fallback: kprobes on the same functions, which only watch. ---- */

#define MF_KPROBE_SET(fv)                                                                                       \
  SEC("kprobe/security_file_mprotect")                                                                          \
  int BPF_KPROBE(mf_kp_mprotect_##fv, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot) { \
    (void)reqprot;                                                                                              \
    on_mprotect(ctx, vma, prot, fv, 0);                                                                         \
    return 0;                                                                                                   \
  }                                                                                                             \
  SEC("kprobe/security_mmap_file")                                                                              \
  int BPF_KPROBE(mf_kp_mmap_##fv, struct file *file, unsigned long prot, unsigned long flags) {                 \
    on_mmap(ctx, file, prot, flags, fv, 0);                                                                     \
    return 0;                                                                                                   \
  }                                                                                                             \
  SEC("kprobe/security_socket_connect")                                                                         \
  int BPF_KPROBE(mf_kp_connect_##fv, struct socket *sock, struct sockaddr *address, int addrlen) {              \
    on_connect(ctx, sock, address, addrlen, fv, 0);                                                             \
    return 0;                                                                                                   \
  }                                                                                                             \
  SEC("kprobe/security_bprm_check")                                                                             \
  int BPF_KPROBE(mf_kp_exec_##fv, struct linux_binprm *bprm) {                                                  \
    on_exec(ctx, bprm, fv, 0);                                                                                  \
    return 0;                                                                                                   \
  }                                                                                                             \
  SEC("kprobe/commit_creds")                                                                                    \
  int BPF_KPROBE(mf_kp_creds_##fv, struct cred *new) {                                                          \
    return on_creds(ctx, new, fv);                                                                              \
  }

MF_LSM_SET(1)
MF_LSM_SET(0)
MF_FMODRET_SET(1)
MF_FMODRET_SET(0)
MF_FENTRY_SET(1)
MF_FENTRY_SET(0)
MF_KPROBE_SET(1)
MF_KPROBE_SET(0)

/* ---- Always loaded. ---- */

/* S3 after dup, dup2 or dup3: a TCP socket now on fd 0, 1 or 2. */
static __always_inline int on_dup(__s64 fd, __s32 nr) {
  if (fd < 0 || fd > 2) return 0;
  struct mf_cfg *c = config();
  if (!c || c->mode == MF_MODE_OFF) return 0;
  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  if (tgid == c->self_tgid) return 0;
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  __u64 now = bpf_ktime_get_ns();
  struct mf_hit *e = begin(t, MF_HOOK_DUP, now);
  if (!e) return 0;
  e->fd = (__u32)fd;
  if (socket_server(e->comm, e->pcomm, e->ppid) || !fd_tcp(t, (__u32)fd, e) || socket_exempt(t, (__u32)fd)) {
    bpf_ringbuf_discard(e, 0);
    return 0;
  }
  e->nr = nr;
  e->signals = MF_S3;
  if (web_user(c, e->uid)) e->flags |= MF_F_WEB;
  if (exe_id(t, e)) e->flags |= MF_F_JIT;
  e->prior = prior_bits(tgid, now);
  return finish(c, t, e, 0, 0, 1, 0);
}

SEC("tracepoint/syscalls/sys_exit_dup")
int mf_dup(struct mf_sys_exit *ctx) {
  return on_dup(ctx->ret, ctx->nr);
}

SEC("tracepoint/syscalls/sys_exit_dup2")
int mf_dup2(struct mf_sys_exit *ctx) {
  return on_dup(ctx->ret, ctx->nr);
}

SEC("tracepoint/syscalls/sys_exit_dup3")
int mf_dup3(struct mf_sys_exit *ctx) {
  return on_dup(ctx->ret, ctx->nr);
}

/* memfd_create by a web user or a suspicious process: context for the
   agent (the name), and S5 should the memfd be run. */
static __always_inline int on_memfd(__u64 name, __u64 flags, __s32 nr) {
  struct mf_cfg *c = config();
  if (!c || c->mode == MF_MODE_OFF) return 0;
  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  if (tgid == c->self_tgid) return 0;
  __u64 now = bpf_ktime_get_ns();
  __u32 uid = (__u32)bpf_get_current_uid_gid();
  __u32 prior = prior_bits(tgid, now);
  int web = web_user(c, uid);
  if (!web && !prior) return 0;
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  struct mf_hit *e = begin(t, MF_HOOK_MEMFD, now);
  if (!e) return 0;
  e->nr = nr;
  e->prior = prior;
  e->fd = (__u32)flags;
  if (web) e->flags |= MF_F_WEB;
  if (bpf_probe_read_user_str(e->path, sizeof(e->path), (void *)name) < 0) e->path[0] = 0;
  maintenance(e);
  bpf_ringbuf_submit(e, 0);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int mf_memfd(struct mf_sys_enter *ctx) {
  return on_memfd(ctx->args[0], ctx->args[1], ctx->nr);
}

static __always_inline void tamper(__u32 kind, __u32 sig, __u32 target) {
  struct mf_tamper *e = bpf_ringbuf_reserve(&mf_events, sizeof(*e), 0);
  if (!e) {
    dropped();
    return;
  }
  e->type = MF_EV_TAMPER;
  e->kind = kind;
  e->pid = bpf_get_current_pid_tgid() >> 32;
  e->uid = (__u32)bpf_get_current_uid_gid();
  e->sig = sig;
  e->target = target;
  e->ts = bpf_ktime_get_ns();
  bpf_get_current_comm(e->comm, sizeof(e->comm));
  __u32 tool, root;
  mt_tag(&tool, &root);
  e->maint_tool = tool;
  e->maint_pid = root;
  bpf_ringbuf_submit(e, 0);
}

/* The caller is the agent, or another run of its executable (its CLI). */
static __always_inline int agent_caller(struct mf_cfg *c) {
  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  if (tgid == c->self_tgid) return 1;
  if (!c->agent_ino) return 0;
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  struct file *f = BPF_CORE_READ(t, mm, exe_file);
  if (!f) return 0;
  return BPF_CORE_READ(f, f_inode, i_ino) == c->agent_ino && BPF_CORE_READ(f, f_inode, i_sb, s_dev) == c->agent_dev;
}

static __always_inline int our_name(const char *n) {
  return starts(n, "mf_", 3) || starts(n, "eg_", 3) || starts(n, "mt_", 3);
}

/*
 * D178: another process detaching or replacing one of our links. Always a
 * tamper record; refused in enforce mode while the agent's lease is fresh,
 * so a dead agent's programs can still be removed. The verdict of an
 * earlier program is not read (the hook's arguments differ by kernel).
 */
SEC("lsm/bpf")
int BPF_PROG(mf_lsm_bpf, int cmd, union bpf_attr *attr, unsigned int size) {
  (void)size;
  if (cmd != MF_BPF_LINK_DETACH && cmd != MF_BPF_LINK_UPDATE) return 0;
  struct mf_cfg *c = config();
  if (!c || c->mode == MF_MODE_OFF || agent_caller(c)) return 0;
  __u32 fd = 0;
  if (bpf_probe_read_kernel(&fd, sizeof(fd), attr) != 0) return 0;
  struct file *f = fd_file((struct task_struct *)bpf_get_current_task(), fd);
  if (!f) return 0;
  char dn[9] = {};
  bpf_probe_read_kernel_str(dn, sizeof(dn), BPF_CORE_READ(f, f_path.dentry, d_name.name));
  if (!starts(dn, "bpf_link", 8)) return 0;
  struct bpf_link___mf *link = BPF_CORE_READ(f, private_data);
  if (!link) return 0;
  struct bpf_prog_aux___mf *aux = BPF_CORE_READ(link, prog, aux);
  if (!aux) return 0;
  char pn[4] = {};
  bpf_probe_read_kernel_str(pn, sizeof(pn), aux->name);
  if (!our_name(pn)) return 0;
  tamper(MF_T_BPF, (__u32)cmd, BPF_CORE_READ(link, id));
  return c->mode == MF_MODE_ENFORCE && lease_ok(bpf_ktime_get_ns()) ? -1 : 0;
}

/* D178: another process opening one of our maps for writing. */
SEC("lsm/bpf_map")
int BPF_PROG(mf_lsm_bpf_map, struct bpf_map___mf *map, unsigned int fmode) {
  if (!(fmode & MF_FMODE_WRITE)) return 0;
  struct mf_cfg *c = config();
  if (!c || c->mode == MF_MODE_OFF || agent_caller(c)) return 0;
  char n[12] = {};
  bpf_probe_read_kernel_str(n, sizeof(n), __builtin_preserve_access_index(&map->name));
  if (!our_name(n) && !starts(n, "suspicious_", 11)) return 0;
  tamper(MF_T_BPF, MF_BPF_MAP_WRITE, BPF_CORE_READ(map, id));
  return c->mode == MF_MODE_ENFORCE && lease_ok(bpf_ktime_get_ns()) ? -1 : 0;
}

/* S10, or tamper when the target is the agent. */
static __always_inline int on_s10(__s32 nr, __u32 hook, __u32 tkind, __u64 a0, __u32 target) {
  struct mf_cfg *c = config();
  if (!c) return 0;
  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  if (tgid == c->self_tgid) return 0;
  if (target && target == c->self_tgid) {
    tamper(tkind, (__u32)a0, target);
    return 0;
  }
  if (c->mode == MF_MODE_OFF) return 0;
  __u32 uid = (__u32)bpf_get_current_uid_gid();
  if (!web_user(c, uid)) return 0;
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  __u64 now = bpf_ktime_get_ns();
  struct mf_hit *e = begin(t, hook, now);
  if (!e) return 0;
  e->nr = nr;
  e->a0 = a0;
  e->a1 = target;
  e->flags |= MF_F_WEB;
  e->signals = MF_S10;
  if (exe_id(t, e)) e->flags |= MF_F_JIT;
  e->prior = prior_bits(tgid, now);
  return finish(c, t, e, 0, 0, 1, 0);
}

#define MF_PTRACE_TRACEME 0

SEC("tracepoint/syscalls/sys_enter_ptrace")
int mf_ptrace(struct mf_sys_enter *ctx) {
  __u64 req = ctx->args[0];
  __u32 target = req == MF_PTRACE_TRACEME ? 0 : (__u32)ctx->args[1];
  return on_s10(ctx->nr, MF_HOOK_PTRACE, MF_T_PTRACE, req, target);
}

SEC("tracepoint/syscalls/sys_enter_process_vm_writev")
int mf_vmwrite(struct mf_sys_enter *ctx) {
  return on_s10(ctx->nr, MF_HOOK_VMWRITE, MF_T_VMWRITE, 0, (__u32)ctx->args[0]);
}

SEC("tracepoint/syscalls/sys_enter_io_uring_setup")
int mf_uring(struct mf_sys_enter *ctx) {
  return on_s10(ctx->nr, MF_HOOK_URING, 0, ctx->args[0], 0);
}

/* The same hooks as kprobes on the syscall entry points, for kernels built
   without syscall tracepoints (CONFIG_FTRACE_SYSCALLS off, as in Docker
   Desktop's). The loader attaches them by name (__x64_sys_dup2,
   __arm64_sys_dup3) only when the tracepoint will not attach. Every
   kernel with a BPF ring buffer (5.8) wraps its syscalls, so the one
   argument is the user register frame the arguments are read from. */
#if defined(__TARGET_ARCH_x86)
#define MF_NR_DUP 32
#define MF_NR_DUP2 33
#define MF_NR_DUP3 292
#define MF_NR_MEMFD 319
#define MF_NR_PTRACE 101
#define MF_NR_VMWRITE 311
#else
#define MF_NR_DUP 23
#define MF_NR_DUP2 -1
#define MF_NR_DUP3 24
#define MF_NR_MEMFD 279
#define MF_NR_PTRACE 117
#define MF_NR_VMWRITE 271
#endif
#define MF_NR_URING 425

/* The user registers as the uapi names them: user_pt_regs on arm64. */
#if defined(__TARGET_ARCH_arm64)
typedef struct user_pt_regs mf_uregs;
#else
typedef struct pt_regs mf_uregs;
#endif

static __always_inline void sys_args(struct pt_regs *ctx, __u64 *a0, __u64 *a1) {
  const void *u = (const void *)PT_REGS_PARM1(ctx);
  mf_uregs r;
  if (bpf_probe_read_kernel(&r, sizeof(r), u) < 0) {
    *a0 = 0;
    *a1 = 0;
    return;
  }
  *a0 = PT_REGS_PARM1(&r);
  *a1 = PT_REGS_PARM2(&r);
}

SEC("kretprobe/mf_sys_dup")
int mf_dup_k(struct pt_regs *ctx) {
  return on_dup((__s64)PT_REGS_RC(ctx), MF_NR_DUP);
}

SEC("kretprobe/mf_sys_dup2")
int mf_dup2_k(struct pt_regs *ctx) {
  return on_dup((__s64)PT_REGS_RC(ctx), MF_NR_DUP2);
}

SEC("kretprobe/mf_sys_dup3")
int mf_dup3_k(struct pt_regs *ctx) {
  return on_dup((__s64)PT_REGS_RC(ctx), MF_NR_DUP3);
}

SEC("kprobe/mf_sys_memfd_create")
int mf_memfd_k(struct pt_regs *ctx) {
  __u64 a0, a1;
  sys_args(ctx, &a0, &a1);
  return on_memfd(a0, a1, MF_NR_MEMFD);
}

SEC("kprobe/mf_sys_ptrace")
int mf_ptrace_k(struct pt_regs *ctx) {
  __u64 a0, a1;
  sys_args(ctx, &a0, &a1);
  return on_s10(MF_NR_PTRACE, MF_HOOK_PTRACE, MF_T_PTRACE, a0, a0 == MF_PTRACE_TRACEME ? 0 : (__u32)a1);
}

SEC("kprobe/mf_sys_process_vm_writev")
int mf_vmwrite_k(struct pt_regs *ctx) {
  __u64 a0, a1;
  sys_args(ctx, &a0, &a1);
  return on_s10(MF_NR_VMWRITE, MF_HOOK_VMWRITE, MF_T_VMWRITE, 0, (__u32)a0);
}

SEC("kprobe/mf_sys_io_uring_setup")
int mf_uring_k(struct pt_regs *ctx) {
  __u64 a0, a1;
  sys_args(ctx, &a0, &a1);
  return on_s10(MF_NR_URING, MF_HOOK_URING, 0, a0, 0);
}

/* Signals sent to the agent: KILL, TERM, STOP, INT and QUIT. */
SEC("raw_tp/signal_generate")
int BPF_PROG(mf_signal, int sig, void *info, struct task_struct *task, int group, int result) {
  (void)info;
  (void)group;
  (void)result;
  if (sig != 9 && sig != 15 && sig != 19 && sig != 2 && sig != 3) return 0;
  struct mf_cfg *c = config();
  if (!c || !c->self_tgid) return 0;
  __u32 target = BPF_CORE_READ(task, tgid);
  if (target != c->self_tgid) return 0;
  if ((bpf_get_current_pid_tgid() >> 32) == c->self_tgid) return 0;
  tamper(MF_T_SIGNAL, (__u32)sig, target);
  return 0;
}

/* New processes: remember the parent (S6); pass suspicion, the executable
   ranges and membership of the web tree on. */
SEC("raw_tp/sched_process_fork")
int BPF_PROG(mf_fork, struct task_struct *parent, struct task_struct *child) {
  __u32 ptgid = BPF_CORE_READ(parent, tgid);
  __u32 ctgid = BPF_CORE_READ(child, tgid);
  if (ptgid == ctgid) return 0;
  bpf_map_update_elem(&mf_orig_parent, &ctgid, &ptgid, BPF_ANY);
  struct mf_susp *s = bpf_map_lookup_elem(&suspicious_pids, &ptgid);
  if (s) {
    struct mf_susp v = *s;
    bpf_map_update_elem(&suspicious_pids, &ctgid, &v, BPF_ANY);
  }
  struct mf_cfg *c = config();
  if (!c || c->mode == MF_MODE_OFF) return 0;
  bpf_map_delete_elem(&mf_gen, &ctgid);
  struct mf_xrange *x = bpf_map_lookup_elem(&mf_xranges, &ptgid);
  if (x || !c->track_boot || task_start(parent) < c->track_boot) {
    struct mf_xrange v = {};
    if (x)
      __builtin_memcpy(&v, x, sizeof(v));
    else
      v.many = 1;
    bpf_map_update_elem(&mf_xranges, &ctgid, &v, BPF_ANY);
  } else {
    bpf_map_delete_elem(&mf_xranges, &ctgid);
  }
  __u32 puid = BPF_CORE_READ(parent, cred, uid.val);
  if (web_user(c, puid) || in_web_tree(ptgid)) {
    __u8 one = 1;
    bpf_map_update_elem(&mf_web_tree, &ctgid, &one, BPF_ANY);
  } else {
    bpf_map_delete_elem(&mf_web_tree, &ctgid);
  }
  return 0;
}

/* A new program image: no executable ranges yet (a memfd image is one we
   cannot see), and a new generation. */
SEC("raw_tp/sched_process_exec")
int BPF_PROG(mf_execd, struct task_struct *p, int old_pid, struct linux_binprm *bprm) {
  (void)old_pid;
  struct mf_cfg *c = config();
  mt_exec(); /* the lineage is kept in every mode */
  if (!c || c->mode == MF_MODE_OFF) return 0;
  __u32 tgid = BPF_CORE_READ(p, tgid);
  bpf_map_delete_elem(&mf_gen, &tgid);
  char n[8] = {};
  bpf_probe_read_kernel_str(n, sizeof(n), BPF_CORE_READ(bprm, file, f_path.dentry, d_name.name));
  int memfd = starts(n, "memfd:", 6);
  struct mf_xrange *x = bpf_map_lookup_elem(&mf_xranges, &tgid);
  if (x || memfd || !c->track_boot || task_start(p) < c->track_boot) {
    struct mf_xrange v = {};
    v.many = memfd;
    bpf_map_update_elem(&mf_xranges, &tgid, &v, BPF_ANY);
  }
  return 0;
}

/* ---- Egress (PLAN 14.5): loaded as a second instance by the agent. ---- */

static __always_inline struct mf_hit *eg_begin(__u32 hook) {
  struct mf_hit *e = bpf_ringbuf_reserve(&mf_events, sizeof(*e), 0);
  if (!e) {
    dropped();
    return 0;
  }
  __builtin_memset(e, 0, __builtin_offsetof(struct mf_hit, origins));
  __builtin_memset(e->origins, 0, sizeof(e->origins));
  e->comm[0] = 0;
  e->pcomm[0] = 0;
  e->path[0] = 0;
  e->maint_pid = 0;
  e->type = MF_EV_HIT;
  e->hook = hook;
  e->nr = -1;
  e->ts = bpf_ktime_get_ns();
  return e;
}

/*
 * A TCP connect by a web service (its cgroup is in eg_services): loopback,
 * the server and allow_cidrs pass; otherwise the destination and port must
 * be in the service's allowlist. Outside it the connection is reported
 * (S11, once a minute per destination) and, in enforce mode with an
 * accepted allowlist, refused. A connection that goes ahead is remembered
 * by socket cookie so its first payload is read (S7).
 */
/* The cloud metadata address, 16 bytes (IPv4 mapped): 169.254.169.254
   (AWS, GCP, Azure, most clouds) or fd00:ec2::254 (AWS IPv6). D381. */
static __always_inline int metadata_addr(const __u8 *a) {
  __u32 w[4];
  __builtin_memcpy(w, a, 16);
  if (w[0] == 0 && w[1] == 0 && w[2] == bpf_htonl(0xffff)) return w[3] == bpf_htonl(0xa9fea9fe);
  return w[0] == bpf_htonl(0xfd000ec2) && w[1] == 0 && w[2] == 0 && w[3] == bpf_htonl(0x254);
}

static __always_inline int eg_connect(struct bpf_sock_addr *ctx, const int v6, const int withpid) {
  if (ctx->type != MF_SOCK_STREAM) return 1;
  struct mf_cfg *c = config();
  if (!c || c->mode == MF_MODE_OFF) return 1;
  __u64 cgid = bpf_get_current_cgroup_id();
  struct eg_svc *svc = bpf_map_lookup_elem(&eg_services, &cgid);
  if (!svc) return 1;
  struct eg_lpm_key k = {};
  __builtin_memcpy(k.data, &cgid, 8);
  if (v6) {
    __u32 w[4];
    w[0] = ctx->user_ip6[0];
    w[1] = ctx->user_ip6[1];
    w[2] = ctx->user_ip6[2];
    w[3] = ctx->user_ip6[3];
    __builtin_memcpy(k.data + 8, w, 16);
  } else {
    __u32 ip = ctx->user_ip4;
    k.data[18] = 0xff;
    k.data[19] = 0xff;
    __builtin_memcpy(k.data + 20, &ip, 4);
  }
  if (loopback(MF_AF_INET6, k.data + 8)) return 1;
  /* D381: a web worker's connection to the cloud metadata address is S11
     whatever the allowlist or a passed network says. */
  const int meta = metadata_addr(k.data + 8);
  struct eg_net_key nk = {};
  nk.prefixlen = 128;
  __builtin_memcpy(nk.addr, k.data + 8, 16);
  __u8 *nf = bpf_map_lookup_elem(&eg_nets, &nk);
  __u8 nflags = nf ? *nf : 0;
  if ((nflags & EG_NET_PASS) && !meta) return 1;
  __u16 port = bpf_ntohs((__u16)ctx->user_port);
  k.prefixlen = 192;
  struct eg_ports *pp = meta ? 0 : bpf_map_lookup_elem(&eg_allow, &k);
  int ok = 0;
  if (pp) {
    __u32 n = pp->n;
    if (n == 0) ok = 1;
#pragma unroll
    for (int i = 0; i < EG_PORTS; i++) {
      if (i < n && pp->port[i] == port) ok = 1;
    }
  }
  __u32 pid = 0, uid = 0;
  if (withpid) {
    pid = bpf_get_current_pid_tgid() >> 32;
    uid = (__u32)bpf_get_current_uid_gid();
  }
  __u64 cookie = bpf_get_socket_cookie(ctx);
  int deny = !ok && c->mode == MF_MODE_ENFORCE && (svc->flags & EG_SVC_ACCEPTED);
  if (!deny && !(nflags & EG_NET_NOPAYLOAD)) {
    struct eg_flow f = {};
    f.cgid = cgid;
    f.pid = pid;
    f.uid = uid;
    f.state = EG_FLOW_READ;
    bpf_map_update_elem(&eg_flows, &cookie, &f, BPF_ANY);
  }
  if (ok) return 1;
  struct eg_dst d = {};
  d.cgid = cgid;
  __builtin_memcpy(d.addr, k.data + 8, 16);
  d.port = port;
  __u64 now = bpf_ktime_get_ns();
  __u64 *last = bpf_map_lookup_elem(&eg_seen, &d);
  if (!last || now - *last >= MF_MINUTE_NS) {
    bpf_map_update_elem(&eg_seen, &d, &now, BPF_ANY);
    struct mf_hit *e = eg_begin(MF_HOOK_EGRESS);
    if (e) {
      e->pid = pid;
      e->tid = pid;
      e->uid = uid;
      e->euid = uid;
      e->signals = MF_S11;
      e->a0 = cgid;
      e->a1 = cookie;
      e->a2 = svc->id;
      e->rport = port;
      if (v6) {
        e->family = MF_AF_INET6;
        __builtin_memcpy(e->raddr, k.data + 8, 16);
      } else {
        e->family = MF_AF_INET;
        __builtin_memcpy(e->raddr, k.data + 20, 4);
      }
      if (deny) e->flags |= MF_F_DENIED;
      if (withpid) bpf_get_current_comm(e->comm, sizeof(e->comm));
      bpf_ringbuf_submit(e, 0);
    }
  }
  return deny ? 0 : 1;
}

/* Linux 6.1 and later: the caller's pid and name too. */
SEC("cgroup/connect4")
int eg_connect4_p(struct bpf_sock_addr *ctx) {
  return eg_connect(ctx, 0, 1);
}

SEC("cgroup/connect6")
int eg_connect6_p(struct bpf_sock_addr *ctx) {
  return eg_connect(ctx, 1, 1);
}

SEC("cgroup/connect4")
int eg_connect4(struct bpf_sock_addr *ctx) {
  return eg_connect(ctx, 0, 0);
}

SEC("cgroup/connect6")
int eg_connect6(struct bpf_sock_addr *ctx) {
  return eg_connect(ctx, 1, 0);
}

static __always_inline int eg_shell(const __u8 *b) {
  if ((b[0] == '$' || b[0] == '#') && b[1] == ' ') return 1;
  if (b[0] == 'u' && b[1] == 'i' && b[2] == 'd' && b[3] == '=') return 1;
  if (b[0] == 's' && b[1] == 'h' && b[2] == ':' && b[3] == ' ') return 1;
  if (b[0] == 'b' && b[1] == 'a' && b[2] == 's' && b[3] == 'h' && b[4] == ':' && b[5] == ' ') return 1;
  if (b[0] == '/' && b[1] == 'b' && b[2] == 'i' && b[3] == 'n' && b[4] == '/' && b[5] == 's' && b[6] == 'h')
    return 1;
  if (b[0] == 'L' && b[1] == 'i' && b[2] == 'n' && b[3] == 'u' && b[4] == 'x' && b[5] == ' ' && b[6] >= '0' &&
      b[6] <= '9' && (b[7] == '.' || b[8] == '.'))
    return 1;
  return 0;
}

/*
 * The first payload of a worker's TCP connection: a shell prompt, error or
 * banner at its start is S7. Enforce mode drops the flow from then on.
 * Every other first payload ends the reading.
 */
SEC("cgroup_skb/egress")
int eg_payload(struct __sk_buff *skb) {
  __u64 cookie = bpf_get_socket_cookie(skb);
  struct eg_flow *f = bpf_map_lookup_elem(&eg_flows, &cookie);
  if (!f) return 1;
  if (f->state == EG_FLOW_DROP) return 0;
  if (f->state != EG_FLOW_READ) return 1;
  __u8 b0 = 0;
  if (bpf_skb_load_bytes(skb, 0, &b0, 1) < 0) return 1;
  __u32 off;
  __u8 proto = 0;
  if ((b0 >> 4) == 4) {
    off = (__u32)(b0 & 0xf) * 4;
    if (bpf_skb_load_bytes(skb, 9, &proto, 1) < 0) return 1;
  } else if ((b0 >> 4) == 6) {
    off = 40;
    if (bpf_skb_load_bytes(skb, 6, &proto, 1) < 0) return 1;
  } else {
    return 1;
  }
  if (proto != MF_IPPROTO_TCP || off < 20 || off > 60) return 1;
  __u8 db = 0;
  if (bpf_skb_load_bytes(skb, off + 12, &db, 1) < 0) return 1;
  __u32 poff = off + (__u32)(db >> 4) * 4;
  if (skb->len <= poff) return 1;
  __u32 n = skb->len - poff;
  if (n > MF_PAYLOAD) n = MF_PAYLOAD;
  n = ((n - 1) & (MF_PAYLOAD - 1)) + 1;
  __u8 buf[MF_PAYLOAD] = {};
  if (bpf_skb_load_bytes(skb, poff, buf, n) < 0) return 1;
  if (!eg_shell(buf)) {
    f->state = EG_FLOW_DONE;
    return 1;
  }
  struct mf_cfg *c = config();
  int drop = c && c->mode == MF_MODE_ENFORCE;
  f->state = drop ? EG_FLOW_DROP : EG_FLOW_DONE;
  struct mf_hit *e = eg_begin(MF_HOOK_PAYLOAD);
  if (e) {
    e->pid = f->pid;
    e->tid = f->pid;
    e->uid = f->uid;
    e->euid = f->uid;
    e->signals = MF_S7;
    e->flags = MF_F_ACT | (drop ? MF_F_DENIED : 0);
    e->a0 = f->cgid;
    e->a1 = cookie;
    e->fd = n;
    __builtin_memcpy(e->path, buf, MF_PAYLOAD);
    bpf_ringbuf_submit(e, 0);
  }
  return drop ? 0 : 1;
}
