/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Records the memory forensics eBPF program (memforensics.bpf.c, Phase 23)
 * writes to its own ring buffer and the agent reads (src/memf/probe_bpf.cpp),
 * and the maps both sides share. Plain C with fixed width types so both
 * sides agree on the layout.
 */

#ifndef ECLIPSE_MEMF_EVENTS_H
#define ECLIPSE_MEMF_EVENTS_H

#include <linux/types.h>

#define MF_COMM_MAX 16
#define MF_PATH_MAX 256
#define MF_FRAMES 5    /* user frames from bpf_get_stack, the first is the ip */
#define MF_ORIGINS 6   /* ip, return address and MF_FRAMES - 1 frames */
#define MF_REGS 34     /* raw user register words (21 used on x86_64) */
#define MF_WEB_UIDS 8

/* Record types. */
#define MF_EV_HIT 1    /* a hook saw a signal, a candidate, or an address to check */
#define MF_EV_TAMPER 2 /* someone signalled, traced or wrote to the agent */

/* Signals (PLAN 14.3); bit n-1 is Sn. */
#define MF_S1 0x001  /* anonymous memory made executable (low; high on the stack) */
#define MF_S2 0x002  /* syscall from anonymous or writable executable memory (high) */
#define MF_S3 0x004  /* TCP socket on fd 0, 1 or 2 (high) */
#define MF_S4 0x008  /* named like a kernel thread (high) */
#define MF_S5 0x010  /* runs from a temporary path or a memfd (medium) */
#define MF_S6 0x020  /* double fork to init, then connect within 10 s (low) */
#define MF_S7 0x040  /* shell traffic from a web worker (23b) */
#define MF_S8 0x080  /* unexpected child of a web worker (medium, set by the agent) */
#define MF_S9 0x100  /* uid 0 or capabilities without a legitimate call (high) */
#define MF_S10 0x200 /* ptrace, process_vm_writev or io_uring by a web worker (medium) */
#define MF_S11 0x400 /* egress outside the allowlist (23b) */
#define MF_HIGH (MF_S2 | MF_S3 | MF_S4 | MF_S9)
/* suspicious_pids only: a web user's process ran a program; a connect
   that follows is reported so the agent can apply its S8 verdict. */
#define MF_PENDING_WEBEXEC 0x80000000u

/* Hooks. */
#define MF_HOOK_MPROTECT 1
#define MF_HOOK_MMAP 2
#define MF_HOOK_CONNECT 3
#define MF_HOOK_EXEC 4
#define MF_HOOK_CREDS 5
#define MF_HOOK_DUP 6
#define MF_HOOK_MEMFD 7
#define MF_HOOK_PTRACE 8
#define MF_HOOK_VMWRITE 9
#define MF_HOOK_URING 10
#define MF_HOOK_EGRESS 11  /* cgroup/connect4 and 6: a destination outside the allowlist (S11) */
#define MF_HOOK_PAYLOAD 12 /* cgroup_skb/egress: shell traffic in the first bytes (S7) */

/* mf_hit.flags */
#define MF_F_ACT 0x0001        /* would act: a high signal or a combination */
#define MF_F_FROZEN 0x0002     /* the kernel sent SIGSTOP */
#define MF_F_PROTECTED 0x0004  /* a protected process: never frozen */
#define MF_F_STORM 0x0008      /* a combination over the per-minute budget */
#define MF_F_COMBO 0x0010      /* acts because of earlier weak signals */
#define MF_F_UNCHECKED 0x0020  /* no bpf_find_vma: the agent checks the origins */
#define MF_F_S2_FRAME 0x0040   /* S2 only from a stack frame (medium, never acts alone) */
#define MF_F_STACK 0x0080      /* S1 on the stack */
#define MF_F_HEAP 0x0100       /* S1 on the heap */
#define MF_F_S5_CAND 0x0200    /* exec maybe from a temporary path: the agent checks */
#define MF_F_S8_CAND 0x0400    /* exec by a web user: the agent checks the profile */
#define MF_F_WEB 0x0800        /* the process runs as a web user */
#define MF_F_JIT 0x1000        /* the executable is an allowed JIT runtime */
#define MF_F_REGS 0x2000       /* regs holds the user registers */
#define MF_F_BUSY 0x4000       /* bpf_find_vma could not lock the address space */
#define MF_F_NOT_FROZEN_AGENT 0x8000 /* the agent's lease ran out: the kernel did not stop it (D168) */
#define MF_F_THREADED 0x10000  /* more than one thread: never frozen or killed (D169) */
#define MF_F_PIVOT 0x20000     /* the stack pointer is outside a stack (D167) */
#define MF_F_DENIED 0x40000    /* enforce: the hook refused the call */
#define MF_F_XRANGE 0x80000    /* the ip is inside a range made executable earlier (D166) */
#define MF_F_CACHED 0x100000   /* the origins came from mf_origin_cache (D161) */

/* mf_origin.kind */
#define MF_O_IP 1
#define MF_O_RET 2
#define MF_O_FRAME 3

/* mf_origin.what, filled where bpf_find_vma ran */
#define MF_W_UNKNOWN 0
#define MF_W_FILE 1  /* file backed, not writable */
#define MF_W_ANON 2  /* anonymous executable: bad */
#define MF_W_WX 3    /* writable and executable: bad */
#define MF_W_NONE 4  /* no mapping */
#define MF_W_SPECIAL 5 /* vdso and other special mappings */
#define MF_W_NOEXEC 6  /* not executable: not code, ignored */
#define MF_W_MEMFD 7   /* executable memfd mapping: bad */

struct mf_origin {
  __u64 addr;
  __u64 start; /* the mapping, when found */
  __u64 end;
  __u32 kind;  /* MF_O_* */
  __u32 what;  /* MF_W_* */
};

struct mf_hit {
  __u32 type;  /* MF_EV_HIT */
  __u32 hook;  /* MF_HOOK_* */
  __u32 pid;   /* thread group id */
  __u32 tid;
  __u32 ppid;  /* thread group id of the real parent */
  __u32 uid;
  __u32 euid;
  __u32 signals; /* MF_S* that fired here */
  __u32 prior;   /* MF_S* seen in the last 30 s (suspicious_pids) */
  __u32 flags;   /* MF_F_* */
  __s32 nr;      /* syscall number from the user registers, -1 unknown */
  __u32 norigins;
  __u64 ts;         /* CLOCK_MONOTONIC ns */
  __u64 start_time; /* start_boottime of the process, ns */
  __u64 ip, sp, ret; /* user instruction pointer, stack pointer, return address */
  __u64 a0, a1, a2;  /* hook arguments: see each hook */
  __u64 exe_ino;     /* the executable's inode and device (kernel dev_t) */
  __u32 exe_dev;
  __u32 fd;          /* dup: the new fd; memfd: flags */
  __u16 family;      /* connect */
  __u16 rport;
  __u8 raddr[16];
  __u32 regs_words;
  __u32 maint_tool; /* the package manager it runs below (maint.bpf.h, 27a), 0 for none */
  struct mf_origin origins[MF_ORIGINS];
  __u64 regs[MF_REGS];
  char comm[MF_COMM_MAX];
  char pcomm[MF_COMM_MAX];
  char path[MF_PATH_MAX]; /* exec: the file; memfd: its name */
  __u32 maint_pid; /* that package manager's thread group id */
  __u32 pad;
};

/* Kinds of tamper record. */
#define MF_T_SIGNAL 1
#define MF_T_PTRACE 2
#define MF_T_VMWRITE 3
#define MF_T_BPF 4     /* another process tried to detach our links or write our maps (D178) */
#define MF_BPF_MAP_WRITE 0x100 /* MF_T_BPF sig: a map opened for writing (otherwise the bpf command) */

struct mf_tamper {
  __u32 type; /* MF_EV_TAMPER */
  __u32 kind; /* MF_T_* */
  __u32 pid;  /* the sender */
  __u32 uid;
  __u32 sig;  /* signal number, the ptrace request, or for MF_T_BPF the bpf command */
  __u32 target; /* the process, or for MF_T_BPF the link or map id */
  __u64 ts;
  char comm[MF_COMM_MAX];
  __u32 maint_tool; /* as in mf_hit, of the sender */
  __u32 maint_pid;
};

/* Modes in mf_cfg.mode. */
#define MF_MODE_OFF 0
#define MF_MODE_SHADOW 1
#define MF_MODE_ENFORCE 2

/* The single entry of the mf_config array map, written by the agent. */
struct mf_cfg {
  __u32 self_tgid;
  __u32 mode;
  __u32 combo_per_min; /* freezes on combinations per minute */
  __u32 nweb;
  __u32 web_uids[MF_WEB_UIDS];
  __u64 agent_ino; /* the agent's executable, for the self protection hooks */
  __u32 agent_dev;
  __u32 pad;
  __u64 track_boot; /* start_boottime from which mf_xranges is complete: set
                       when the mode leaves off, with mf_xranges cleared (D166) */
};

/* mf_frozen value: a process the kernel stopped (pinned, so it outlives the agent). */
struct mf_frozen_v {
  __u64 start_time; /* start_boottime, so a reused pid is never resumed */
  __u64 ts;         /* CLOCK_MONOTONIC ns of the stop */
};

/* mf_xranges value: anonymous ranges a process made executable (D166).
   Range n goes into slot n % MF_XRANGES, so once more than MF_XRANGES were
   added the newest replace the oldest and many is 1; an anonymous
   executable mapping whose address the hook could not see (mmap) also sets
   many. */
#define MF_XRANGES 8
struct mf_xrange {
  __u32 n;    /* ranges ever added */
  __u32 many; /* the list may be incomplete: a miss proves nothing */
  __u64 start[MF_XRANGES];
  __u64 end[MF_XRANGES];
};

/* mf_origin_cache key (D161): a file-backed answer for a process's
   instruction and return address; gen is the process's generation in
   mf_gen, bumped whenever it makes memory executable or runs a program. */
struct mf_okey {
  __u32 tgid;
  __u32 gen;
  __u64 ip;
  __u64 ret;
};

/* ---- Egress (PLAN 14.5) ---- */

#define MF_PAYLOAD 64 /* bytes of a flow's first payload that are read */

/* eg_services: the cgroups of the web services, by cgroup id. */
#define EG_SVC_ACCEPTED 1 /* the service has an accepted allowlist: enforce refuses */
struct eg_svc {
  __u32 id; /* the agent's service number */
  __u32 flags;
};

/* eg_allow key: the cgroup id, then the address (IPv4 as ::ffff:a.b.c.d);
   prefixlen counts the 64 cgroup bits too. */
struct eg_lpm_key {
  __u32 prefixlen;
  __u8 data[24];
};

/* eg_allow value: allowed ports, n == 0 for any. */
#define EG_PORTS 8
struct eg_ports {
  __u32 n;
  __u16 port[EG_PORTS];
};

/* eg_nets key: addresses that always pass (the server, allow_cidrs) or
   whose payload is not read (payload_skip_cidrs). */
struct eg_net_key {
  __u32 prefixlen;
  __u8 addr[16];
};
#define EG_NET_PASS 1
#define EG_NET_NOPAYLOAD 2

/* eg_flows value: a connection a worker opened, by socket cookie. */
#define EG_FLOW_READ 0 /* the first payload is still to come */
#define EG_FLOW_DONE 1
#define EG_FLOW_DROP 2 /* enforce: shell traffic, every packet is dropped */
struct eg_flow {
  __u64 cgid;
  __u32 pid;
  __u32 uid;
  __u32 state;
  __u32 pad;
};

/* eg_seen key: a reported destination, so it is reported once a minute. */
struct eg_dst {
  __u64 cgid;
  __u8 addr[16];
  __u16 port;
  __u16 pad;
  __u32 pad2;
};

/* mf_jit_inodes key: an allowed JIT runtime's executable. */
struct mf_inode {
  __u64 ino;
  __u32 dev; /* kernel encoding: major << 20 | minor */
  __u32 pad;
};

/* mf_socket_exempt key (PLAN 23d, sshd): an executable and the local TCP
   port of a socket it may hold on fd 0 to 2. No padding: the agent writes
   the same bytes. */
struct mf_exempt_key {
  __u64 ino;
  __u32 dev; /* kernel encoding, as mf_inode */
  __u32 port; /* the socket's local port, host order */
};

/* suspicious_pids value. */
struct mf_susp {
  __u64 ts;   /* last signal, CLOCK_MONOTONIC ns */
  __u32 bits; /* MF_S* */
  __u32 pad;
};

/* mf_budget value: combination freezes in the current minute. */
struct mf_budget {
  __u64 minute;
  __u32 count;
  __u32 storm; /* 1 once the budget ran out this minute */
};

#endif
