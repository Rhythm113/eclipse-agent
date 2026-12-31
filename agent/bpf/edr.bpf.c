/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * EDR eBPF program (Phase 14). Observes, never blocks:
 *   exec    raw tracepoint sched_process_exec: path, parent, user, args,
 *           and for command monitoring the loginuid, session and terminal
 *   exit    raw tracepoint sched_process_exit: the exit status of a
 *           process of a login session (command monitoring only)
 *   connect raw tracepoint inet_sock_set_state, CLOSE -> SYN_SENT (TCP)
 *   listen  the same tracepoint, any state -> LISTEN
 *   accept  kretprobe on inet_csk_accept, the accepted socket
 *           connect and accept records are deduplicated here (edr_seen,
 *           PLAN 14.13 D161): a tuple is sent at first sight and then at
 *           most once a minute with the number of connections it stands for
 *   file    fentry on security_file_open: regular files opened for
 *           writing below the watched prefixes, path from bpf_d_path
 *   rename, link, symlink, mode   change.bpf.h: the same places changed
 *           without opening a file, and setuid bits set anywhere (Phase 27g)
 *   dns     kprobes on udp_sendmsg, udpv6_sendmsg and tcp_sendmsg: the
 *           first bytes of a message sent to port 53 (the question; the
 *           agent parses it). Attached only while DNS logging is on.
 *   maint   maint.bpf.h: the package manager a process runs below, put in
 *           every record (Phase 27a)
 * Records go to one ring buffer; when it is full the record is counted in
 * edr_drops instead. Built once with clang as a CO-RE object: the kernel
 * structures below list only the fields used and are relocated against
 * the running kernel's BTF (/sys/kernel/btf/vmlinux) when loaded. The two
 * tracepoints are attached as raw tracepoints (raw_tp): they take the
 * kernel's own arguments and need no tracefs, so they also attach where
 * /sys/kernel/tracing is not mounted, such as inside a container. Unlike
 * BTF tracepoints they need no attach target from the kernel BTF, so they
 * also load where libbpf cannot read that BTF (libbpf 0.5 on a kernel
 * whose BTF uses kinds newer than 0.5, see probe_bpf.cpp); every pointer
 * is read with BPF_CORE_READ.
 *
 * The kernel only offers the probe-read helpers to programs with a GPL
 * compatible license string, hence the license below; it covers this
 * object only.
 */

#include <linux/bpf.h>
#include <asm/ptrace.h> /* struct pt_regs (user_pt_regs on arm64) for BPF_KPROBE */
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#include "edr_events.h"
#include "maint.bpf.h"

/*
 * The kprobes read their arguments with BPF_KPROBE and BPF_KRETPROBE, so
 * the object is built per CPU (PLAN 14.12): the registers differ.
 */
#if !defined(__TARGET_ARCH_x86) && !defined(__TARGET_ARCH_arm64)
#error "edr.bpf.c: build with -D__TARGET_ARCH_x86 or -D__TARGET_ARCH_arm64"
#endif

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define PAI __attribute__((preserve_access_index))

/* Kernel structures, only the fields used, matched by name at load. */
struct linux_binprm {
  const char *filename;
} PAI;

struct file;

struct mm_struct {
  unsigned long arg_start;
  unsigned long arg_end;
  struct file *exe_file;
} PAI;

typedef struct {
  __u32 val;
} kuid_t___edr;

struct cred {
  kuid_t___edr euid;
} PAI;

struct tty_struct {
  char name[64];
} PAI;

struct signal_struct {
  struct tty_struct *tty;
} PAI;

/*
 * loginuid and sessionid exist only on kernels built with audit syscall
 * support; bpf_core_field_exists checks before they are read.
 */
struct pid {
  unsigned int level;
} PAI;

struct task_struct {
  struct task_struct *real_parent;
  int tgid;
  int pid;
  int exit_code;
  struct mm_struct *mm;
  const struct cred *cred;
  struct signal_struct *signal;
  struct pid *thread_pid;
  kuid_t___edr loginuid;
  unsigned int sessionid;
} PAI;

struct in6_addr___edr {
  __u8 b[16];
} PAI;

struct sock_common {
  __be32 skc_daddr;
  __be32 skc_rcv_saddr;
  __be16 skc_dport;
  __u16 skc_num;
  unsigned short skc_family;
  struct in6_addr___edr skc_v6_daddr;
  struct in6_addr___edr skc_v6_rcv_saddr;
} PAI;

struct sock {
  struct sock_common __sk_common;
  __u16 sk_protocol; /* a plain field since Linux 5.6 */
} PAI;

struct super_block {
  __u32 s_dev; /* dev_t */
} PAI;

struct inode {
  unsigned short i_mode;
  unsigned long i_ino;
  struct super_block *i_sb;
} PAI;

struct path {
  void *mnt;
  void *dentry;
} PAI;

struct file {
  struct path f_path;
  unsigned int f_mode;
  struct inode *f_inode;
} PAI;

/*
 * Socket sends (DNS). msghdr.msg_iter says where the payload is. Its
 * layout changed over time, so it is read through flavours (the ___
 * suffix is dropped when matching names) and bpf_core_field_exists:
 *   before 5.14  unsigned int type (ITER_IOVEC is 4, bit 0 the direction)
 *   5.14 on      u8 iter_type (enum iter_type)
 *   6.0 on       ITER_UBUF: one user buffer, ubuf and count
 *   6.4 on       iov renamed __iov
 * Fields inside anonymous unions are found by libbpf as well.
 */
struct iovec___edr {
  void *iov_base;
  __u64 iov_len;
} PAI;

struct iov_iter {
  __u8 iter_type;
} PAI;

struct iov_iter___old {
  unsigned int type;
} PAI;

struct iov_iter___iov {
  __u64 count;
  struct iovec___edr *iov;
  unsigned long nr_segs;
} PAI;

struct iov_iter___v64 {
  __u64 count;
  struct iovec___edr *__iov;
  void *ubuf;
  unsigned long nr_segs;
} PAI;

/* Only the names matter; the values are taken from the kernel. */
enum iter_type {
  ITER_IOVEC = 0,
  ITER_UBUF = 1,
};

struct msghdr {
  void *msg_name;
  struct iov_iter msg_iter;
} PAI;

struct sockaddr_in___edr {
  __u16 family;
  __be16 port;
  __be32 addr;
};

struct sockaddr_in6___edr {
  __u16 family;
  __be16 port;
  __u32 flowinfo;
  __u8 addr[16];
};

#define EDR_AF_INET 2
#define EDR_AF_INET6 10
#define EDR_IPPROTO_TCP 6
#define EDR_TCP_SYN_SENT 2
#define EDR_TCP_CLOSE 7
#define EDR_TCP_LISTEN 10
#define EDR_FMODE_WRITE 0x2
#define EDR_S_IFMT 0170000
#define EDR_S_IFREG 0100000

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4 * 1024 * 1024);
} edr_events SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct edr_cfg);
} edr_config SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} edr_drops SEC(".maps");

/*
 * Connect and accept tuples already reported (D161). The value holds the
 * time the tuple was last sent, the connections seen in total and that
 * total at the last send; a send reports the difference. count only ever
 * grows (an atomic add per connection, its result unused so kernels before
 * 5.12 take it), so two CPUs sending at once can at worst count a few
 * connections twice, never underflow.
 */
struct edr_seen_key {
  __u64 ino;      /* the program's inode */
  __u32 dev;
  __u32 uid;      /* part of the learned and profiled item */
  __u8 addr[16];  /* connect: the remote; accept: zero */
  __u16 port;     /* connect: the remote port; accept: the local port */
  __u8 dir;       /* EDR_EV_CONNECT or EDR_EV_ACCEPT */
  __u8 proto;
  __u32 pad;
};

struct edr_seen_v {
  __u64 sent;     /* CLOCK_MONOTONIC ns of the last send */
  __u64 count;    /* connections seen since the tuple was added */
  __u64 reported; /* count at the last send */
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, EDR_SEEN_MAX);
  __type(key, struct edr_seen_key);
  __type(value, struct edr_seen_v);
} edr_seen SEC(".maps");

struct edr_scratch {
  char path[EDR_PATH_MAX];
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct edr_scratch);
} edr_scratch SEC(".maps");

static __always_inline struct edr_cfg *config(void) {
  __u32 k = 0;
  return bpf_map_lookup_elem(&edr_config, &k);
}

static __always_inline int wanted(__u32 kind) {
  struct edr_cfg *c = config();
  return c && (c->kinds & kind);
}

static __always_inline void dropped(void) {
  __u32 k = 0;
  __u64 *n = bpf_map_lookup_elem(&edr_drops, &k);
  if (n) *n += 1;
}

static __always_inline void head(struct edr_head *h, __u32 type) {
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  h->type = type;
  h->pid = bpf_get_current_pid_tgid() >> 32;
  h->ppid = BPF_CORE_READ(t, real_parent, tgid);
  h->uid = (__u32)bpf_get_current_uid_gid();
  h->ts = bpf_ktime_get_ns();
  bpf_get_current_comm(h->comm, sizeof(h->comm));
  __u32 tool, root;
  mt_tag(&tool, &root);
  h->maint_tool = tool;
  h->maint_pid = root;
  h->container = bpf_core_field_exists(t->thread_pid) && BPF_CORE_READ(t, thread_pid, level) > 0;
  h->pad = 0;
}

/*
 * Whether a connect or accept record is sent (D161). Returns the number of
 * connections the record stands for, or 0 when the connection is only
 * counted. k->ino stays 0 when the tuple is not tracked (kernel threads
 * have no program file); the caller calls unseen() when the ring buffer is
 * full, so a lost first sighting is sent again by the next connection.
 */
static __always_inline __u32 seen(struct edr_seen_key *k, __u32 dir, const __u8 *addr, __u16 port) {
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  struct file *exe = BPF_CORE_READ(t, mm, exe_file);
  __builtin_memset(k, 0, sizeof(*k));
  if (!exe) return 1;
  __u64 ino = BPF_CORE_READ(exe, f_inode, i_ino);
  if (!ino) return 1;
  k->ino = ino;
  k->dev = BPF_CORE_READ(exe, f_inode, i_sb, s_dev);
  k->uid = (__u32)bpf_get_current_uid_gid();
  if (addr) __builtin_memcpy(k->addr, addr, 16);
  k->port = port;
  k->dir = (__u8)dir;
  k->proto = EDR_IPPROTO_TCP;
  __u64 now = bpf_ktime_get_ns();
  struct edr_seen_v *v = bpf_map_lookup_elem(&edr_seen, k);
  if (!v) {
    struct edr_seen_v nv = {now, 1, 1};
    bpf_map_update_elem(&edr_seen, k, &nv, BPF_ANY);
    return 1;
  }
  __sync_fetch_and_add(&v->count, 1);
  if (now - v->sent < EDR_SEEN_NS) return 0;
  __u64 total = v->count;
  __u64 n = total > v->reported ? total - v->reported : 1;
  v->reported = total;
  v->sent = now;
  return n > 0xffffffffull ? 0xffffffffu : (__u32)n;
}

static __always_inline void unseen(struct edr_seen_key *k) {
  if (k->ino) bpf_map_delete_elem(&edr_seen, k);
}

static __always_inline __u32 login_uid(struct task_struct *t) {
  if (!bpf_core_field_exists(t->loginuid)) return EDR_NO_AUID;
  return BPF_CORE_READ(t, loginuid.val);
}

static __always_inline __u32 session_id(struct task_struct *t) {
  if (!bpf_core_field_exists(t->sessionid)) return 0xffffffffu;
  return BPF_CORE_READ(t, sessionid);
}

SEC("raw_tp/sched_process_exec")
int BPF_PROG(edr_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm) {
  (void)old_pid;
  mt_exec(); /* whatever is reported now, so a tool that is running is known later */
  struct edr_cfg *c = config();
  if (!c) return 0;
  __u32 auid = login_uid(p);
  /* EDR wants every exec; command monitoring only those of a session. */
  if (!(c->kinds & EDR_KIND_EXEC) && !((c->kinds & EDR_KIND_CMD) && auid != EDR_NO_AUID)) return 0;
  struct edr_exec *e = bpf_ringbuf_reserve(&edr_events, sizeof(*e), 0);
  if (!e) {
    dropped();
    return 0;
  }
  head(&e->h, EDR_EV_EXEC);
  e->auid = auid;
  e->ses = session_id(p);
  e->euid = BPF_CORE_READ(p, cred, euid.val);
  e->tty[0] = 0;
  struct tty_struct *tty = BPF_CORE_READ(p, signal, tty);
  if (tty && bpf_probe_read_kernel_str(e->tty, sizeof(e->tty), __builtin_preserve_access_index(&tty->name)) < 0)
    e->tty[0] = 0;
  const char *filename = BPF_CORE_READ(bprm, filename);
  if (bpf_probe_read_kernel_str(e->path, sizeof(e->path), filename) < 0) e->path[0] = 0;

  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  unsigned long a0 = BPF_CORE_READ(t, mm, arg_start);
  unsigned long a1 = BPF_CORE_READ(t, mm, arg_end);
  __u64 n = a1 > a0 ? a1 - a0 : 0;
  if (n > EDR_ARGS_MAX) n = EDR_ARGS_MAX;
  e->args_len = 0;
  if (n > 0 && bpf_probe_read_user(e->args, n, (void *)a0) == 0) e->args_len = n;
  bpf_ringbuf_submit(e, 0);
  return 0;
}

/*
 * A process of a login session ends. The tracepoint runs for every thread;
 * only the thread group leader is reported. After exit_group (the usual
 * way a program ends) its exit_code is the status of the whole group.
 */
SEC("raw_tp/sched_process_exit")
int BPF_PROG(edr_exit, struct task_struct *p) {
  if (!wanted(EDR_KIND_CMD)) return 0;
  if (BPF_CORE_READ(p, pid) != BPF_CORE_READ(p, tgid)) return 0;
  __u32 auid = login_uid(p);
  if (auid == EDR_NO_AUID) return 0;
  struct edr_exit *e = bpf_ringbuf_reserve(&edr_events, sizeof(*e), 0);
  if (!e) {
    dropped();
    return 0;
  }
  head(&e->h, EDR_EV_EXIT);
  e->code = (__u32)BPF_CORE_READ(p, exit_code);
  e->auid = auid;
  e->ses = session_id(p);
  e->pad = 0;
  bpf_ringbuf_submit(e, 0);
  return 0;
}

/*
 * One connect, listen or accept record. Connects and accepts pass the
 * edr_seen check first; listens are rare and always sent.
 */
static __always_inline int net_record(struct sock *sk, __u32 type) {
  __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
  __u16 lport = BPF_CORE_READ(sk, __sk_common.skc_num);
  __u16 rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
  __u8 laddr[16] = {};
  __u8 raddr[16] = {};
  if (family == EDR_AF_INET) {
    BPF_CORE_READ_INTO((__be32 *)laddr, sk, __sk_common.skc_rcv_saddr);
    BPF_CORE_READ_INTO((__be32 *)raddr, sk, __sk_common.skc_daddr);
  } else {
    BPF_CORE_READ_INTO((struct in6_addr___edr *)laddr, sk, __sk_common.skc_v6_rcv_saddr);
    BPF_CORE_READ_INTO((struct in6_addr___edr *)raddr, sk, __sk_common.skc_v6_daddr);
  }
  struct edr_seen_key k;
  __builtin_memset(&k, 0, sizeof(k));
  __u32 count = 1;
  if (type == EDR_EV_CONNECT)
    count = seen(&k, type, raddr, rport);
  else if (type == EDR_EV_ACCEPT)
    count = seen(&k, type, 0, lport);
  if (!count) return 0;
  struct edr_net *e = bpf_ringbuf_reserve(&edr_events, sizeof(*e), 0);
  if (!e) {
    dropped();
    unseen(&k);
    return 0;
  }
  head(&e->h, type);
  e->family = family;
  e->lport = lport;
  e->rport = rport;
  e->pad = 0;
  e->count = count;
  e->pad2 = 0;
  __builtin_memcpy(e->laddr, laddr, sizeof(e->laddr));
  __builtin_memcpy(e->raddr, raddr, sizeof(e->raddr));
  bpf_ringbuf_submit(e, 0);
  return 0;
}

SEC("raw_tp/inet_sock_set_state")
int BPF_PROG(edr_sock_state, struct sock *sk, int oldstate, int newstate) {
  if (BPF_CORE_READ(sk, sk_protocol) != EDR_IPPROTO_TCP) return 0;
  int from = oldstate;
  int to = newstate;
  __u32 type;
  if (from == EDR_TCP_CLOSE && to == EDR_TCP_SYN_SENT)
    type = EDR_EV_CONNECT;
  else if (to == EDR_TCP_LISTEN && from != EDR_TCP_LISTEN)
    type = EDR_EV_LISTEN;
  else
    return 0;
  if (!wanted(EDR_KIND_NET)) return 0;
  return net_record(sk, type);
}

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(edr_accept, struct sock *sk) {
  if (!sk) return 0;
  if (!wanted(EDR_KIND_NET)) return 0;
  unsigned short family = BPF_CORE_READ(sk, __sk_common.skc_family);
  if (family != EDR_AF_INET && family != EDR_AF_INET6) return 0;
  return net_record(sk, EDR_EV_ACCEPT);
}

static __always_inline int prefix(const char *s, const char *p, int n) {
#pragma unroll
  for (int i = 0; i < 16; i++) {
    if (i >= n) break;
    if (s[i] != p[i]) return 0;
  }
  return 1;
}

/* The trees whose writes matter; the agent narrows /home and /root down
   to SSH keys and shell startup files. */
static __always_inline int watched(const char *s) {
  if (s[0] != '/') return 0;
  return prefix(s, "/etc/", 5) || prefix(s, "/usr/", 5) || prefix(s, "/opt/", 5) || prefix(s, "/boot/", 6) ||
         prefix(s, "/bin/", 5) || prefix(s, "/sbin/", 6) || prefix(s, "/lib/", 5) || prefix(s, "/root/", 6) ||
         prefix(s, "/home/", 6) || prefix(s, "/var/spool/cron", 15);
}

#include "change.bpf.h"

SEC("fentry/security_file_open")
int BPF_PROG(edr_file_open, struct file *file) {
  if (!(file->f_mode & EDR_FMODE_WRITE)) return 0;
  struct edr_cfg *c = config();
  if (!c || !(c->kinds & EDR_KIND_FILE)) return 0;
  if ((bpf_get_current_pid_tgid() >> 32) == c->self_tgid) return 0;
  unsigned short mode = BPF_CORE_READ(file, f_inode, i_mode);
  if ((mode & EDR_S_IFMT) != EDR_S_IFREG) return 0;

  __u32 k = 0;
  struct edr_scratch *s = bpf_map_lookup_elem(&edr_scratch, &k);
  if (!s) return 0;
  long n = bpf_d_path(&file->f_path, s->path, sizeof(s->path));
  if (n <= 0) return 0;
  /* A setuid file is of interest wherever it is: it can be created with the
     bit, which no mode change shows. */
  if (!chg_setid(mode) && !watched(s->path)) return 0;

  struct edr_file *e = bpf_ringbuf_reserve(&edr_events, sizeof(*e), 0);
  if (!e) {
    dropped();
    return 0;
  }
  head(&e->h, EDR_EV_FILE);
  e->flags = file->f_mode;
  e->mode = mode;
  if (bpf_probe_read_kernel_str(e->path, sizeof(e->path), s->path) < 0) e->path[0] = 0;
  bpf_ringbuf_submit(e, 0);
  return 0;
}

/*
 * DNS. Called on every UDP and TCP send, so the port test comes first and
 * nothing is reserved for other traffic.
 */
#define EDR_DNS_PORT 53
#define EDR_IPPROTO_UDP 17
#define EDR_OLD_ITER_IOVEC 4

/* The user buffer a send carries, or 0. prefixed reports a TCP message
   whose 2 byte length shares the buffer with the query. */
static __always_inline void *payload(struct msghdr *msg, int tcp, __u64 *len, __u8 *prefixed) {
  void *it = (void *)__builtin_preserve_access_index(&msg->msg_iter);
  struct iovec___edr *iov = 0;
  unsigned long segs = 0;
  *prefixed = tcp ? 1 : 0;
  *len = 0;
  if (bpf_core_field_exists(((struct iov_iter *)it)->iter_type)) {
    __u8 t = BPF_CORE_READ((struct iov_iter *)it, iter_type);
    if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) && t == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
      struct iov_iter___v64 *v = it;
      if (!bpf_core_field_exists(v->ubuf)) return 0;
      *len = BPF_CORE_READ(v, count);
      return BPF_CORE_READ(v, ubuf);
    }
    if (!bpf_core_enum_value_exists(enum iter_type, ITER_IOVEC) || t != bpf_core_enum_value(enum iter_type, ITER_IOVEC))
      return 0;
  } else if (bpf_core_field_exists(((struct iov_iter___old *)it)->type)) {
    unsigned int t = BPF_CORE_READ((struct iov_iter___old *)it, type);
    if (!(t & EDR_OLD_ITER_IOVEC)) return 0;
  } else {
    return 0;
  }
  if (bpf_core_field_exists(((struct iov_iter___v64 *)it)->__iov)) {
    iov = BPF_CORE_READ((struct iov_iter___v64 *)it, __iov);
    segs = BPF_CORE_READ((struct iov_iter___v64 *)it, nr_segs);
  } else if (bpf_core_field_exists(((struct iov_iter___iov *)it)->iov)) {
    iov = BPF_CORE_READ((struct iov_iter___iov *)it, iov);
    segs = BPF_CORE_READ((struct iov_iter___iov *)it, nr_segs);
  }
  if (!iov || segs == 0) return 0;
  struct iovec___edr v0 = {};
  if (bpf_probe_read_kernel(&v0, sizeof(v0), iov) != 0) return 0;
  /* glibc writes a TCP query as [length][message] in two segments. */
  if (tcp && v0.iov_len <= 2 && segs >= 2) {
    struct iovec___edr v1 = {};
    if (bpf_probe_read_kernel(&v1, sizeof(v1), iov + 1) != 0) return 0;
    *prefixed = 0;
    *len = v1.iov_len;
    return v1.iov_base;
  }
  *len = v0.iov_len;
  return v0.iov_base;
}

static __always_inline int dns_send(struct sock *sk, struct msghdr *msg, int tcp, int v6) {
  __u16 family = 0;
  __u16 port = 0;
  __u8 addr[16] = {};
  void *name = tcp ? 0 : BPF_CORE_READ(msg, msg_name);
  if (name) {
    if (!v6) {
      struct sockaddr_in___edr sin = {};
      if (bpf_probe_read_kernel(&sin, sizeof(sin), name) != 0 || sin.family != EDR_AF_INET) return 0;
      family = EDR_AF_INET;
      port = bpf_ntohs(sin.port);
      __builtin_memcpy(addr, &sin.addr, 4);
    } else {
      struct sockaddr_in6___edr sin6 = {};
      if (bpf_probe_read_kernel(&sin6, sizeof(sin6), name) != 0 || sin6.family != EDR_AF_INET6) return 0;
      family = EDR_AF_INET6;
      port = bpf_ntohs(sin6.port);
      __builtin_memcpy(addr, sin6.addr, 16);
    }
  } else {
    family = BPF_CORE_READ(sk, __sk_common.skc_family);
    port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    if (family == EDR_AF_INET)
      BPF_CORE_READ_INTO((__be32 *)addr, sk, __sk_common.skc_daddr);
    else if (family == EDR_AF_INET6)
      BPF_CORE_READ_INTO((struct in6_addr___edr *)addr, sk, __sk_common.skc_v6_daddr);
    else
      return 0;
  }
  if (port != EDR_DNS_PORT) return 0;
  /* udpv6_sendmsg hands IPv4 mapped destinations to udp_sendmsg, which
     reports them; skip them here so they are not seen twice. */
  if (v6 && !tcp && family == EDR_AF_INET6) {
    __u32 w[3];
    __builtin_memcpy(w, addr, 12);
    if (w[0] == 0 && w[1] == 0 && w[2] == bpf_htonl(0xffff)) return 0;
  }
  struct edr_cfg *c = config();
  if (!c || !(c->kinds & EDR_KIND_DNS)) return 0;
  if ((bpf_get_current_pid_tgid() >> 32) == c->self_tgid) return 0;

  __u64 len = 0;
  __u8 prefixed = 0;
  void *buf = payload(msg, tcp, &len, &prefixed);
  if (!buf || len == 0) return 0;

  struct edr_dns *e = bpf_ringbuf_reserve(&edr_events, sizeof(*e), 0);
  if (!e) {
    dropped();
    return 0;
  }
  head(&e->h, EDR_EV_DNS);
  e->family = family;
  e->rport = port;
  e->proto = tcp ? EDR_IPPROTO_TCP : EDR_IPPROTO_UDP;
  e->prefixed = prefixed;
  e->pad[0] = 0;
  e->pad[1] = 0;
  __builtin_memcpy(e->raddr, addr, 16);
  __u64 n = len;
  if (n > EDR_DNS_MAX) n = EDR_DNS_MAX;
  if (bpf_probe_read_user(e->data, n, buf) != 0) {
    bpf_ringbuf_discard(e, 0);
    return 0;
  }
  e->len = (__u32)n;
  bpf_ringbuf_submit(e, 0);
  return 0;
}

SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(edr_dns_udp, struct sock *sk, struct msghdr *msg) {
  return dns_send(sk, msg, 0, 0);
}

SEC("kprobe/udpv6_sendmsg")
int BPF_KPROBE(edr_dns_udp6, struct sock *sk, struct msghdr *msg) {
  return dns_send(sk, msg, 0, 1);
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(edr_dns_tcp, struct sock *sk, struct msghdr *msg) {
  return dns_send(sk, msg, 1, 0);
}
