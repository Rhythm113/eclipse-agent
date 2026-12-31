/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Records the EDR eBPF program (edr.bpf.c) writes to its ring buffer and
 * the agent reads (src/edr/probe_bpf.cpp). Plain C with fixed width
 * types so both sides agree on the layout. Every record starts with
 * edr_head; type says which record follows.
 */

#ifndef ECLIPSE_EDR_EVENTS_H
#define ECLIPSE_EDR_EVENTS_H

#include <linux/types.h>

#define EDR_PATH_MAX 256
#define EDR_ARGS_MAX 512
#define EDR_COMM_MAX 16
#define EDR_TTY_MAX 32

/* Record types. */
#define EDR_EV_EXEC 1
#define EDR_EV_CONNECT 2
#define EDR_EV_LISTEN 3
#define EDR_EV_ACCEPT 4
#define EDR_EV_FILE 5
#define EDR_EV_DNS 6
#define EDR_EV_EXIT 7
#define EDR_EV_CHANGE 8

/* Bits of edr_cfg.kinds: which probes report. */
#define EDR_KIND_EXEC 0x1
#define EDR_KIND_NET 0x2
#define EDR_KIND_FILE 0x4
#define EDR_KIND_DNS 0x8
/*
 * Command monitoring (Phase 20): execs and exits of processes that belong
 * to a login session (loginuid set), whatever EDR_KIND_EXEC says.
 */
#define EDR_KIND_CMD 0x10

/* loginuid of a process outside any login session (a daemon). */
#define EDR_NO_AUID 0xffffffffu

/*
 * Bytes of a DNS message copied from a send to port 53: the 12 byte
 * header, a name of at most 255 bytes, type and class, and the 2 byte
 * length a TCP query starts with. Only the question is ever read.
 */
#define EDR_DNS_MAX 288

struct edr_head {
  __u32 type;
  __u32 pid;  /* thread group id */
  __u32 ppid; /* thread group id of the real parent */
  __u32 uid;
  __u64 ts;   /* CLOCK_MONOTONIC ns */
  char comm[EDR_COMM_MAX];
  /* The package manager the process runs below (maint.bpf.h, Phase 27a):
     its tool id and thread group id, 0 for none. */
  __u32 maint_tool;
  __u32 maint_pid;
  __u32 container; /* 1: the process is in a pid namespace of its own */
  __u32 pad;
};

struct edr_exec {
  struct edr_head h;
  __u32 args_len; /* bytes of args used; arguments are NUL separated */
  __u32 euid;     /* effective uid after the exec (setuid programs) */
  __u32 auid;     /* loginuid: who logged in, EDR_NO_AUID for none */
  __u32 ses;      /* audit session id, 0xffffffff for none */
  char tty[EDR_TTY_MAX]; /* controlling terminal name ("pts0"), or empty */
  char path[EDR_PATH_MAX]; /* the file given to execve, may be relative */
  char args[EDR_ARGS_MAX];
};

/* A process (thread group) of a login session ended. */
struct edr_exit {
  struct edr_head h;
  __u32 code; /* wait status: exit code << 8, or the signal number */
  __u32 auid;
  __u32 ses;
  __u32 pad;
};

struct edr_net {
  struct edr_head h;
  __u16 family; /* AF_INET or AF_INET6 */
  __u16 lport;  /* host byte order */
  __u16 rport;  /* host byte order */
  __u16 pad;
  __u8 laddr[16]; /* IPv4 uses the first 4 bytes */
  __u8 raddr[16];
  /*
   * Connections the record stands for, at least 1 (D161). Connects and
   * accepts of one program, user and tuple are sent at first sight and
   * then at most once per EDR_SEEN_NS with the connections seen since the
   * last record; listens are always 1.
   */
  __u32 count;
  __u32 pad2;
};

/* Connect and accept deduplication in the kernel (edr_seen, D161). */
#define EDR_SEEN_MAX 65536
#define EDR_SEEN_NS 60000000000ull

struct edr_file {
  struct edr_head h;
  __u32 flags; /* the file's f_mode */
  __u32 mode;  /* the file's i_mode; setuid files are sent from any path */
  char path[EDR_PATH_MAX];
};

/*
 * A file changed without being opened for writing (change.bpf.h, Phase
 * 27g). names holds the path from the file up to the root of the process,
 * each name ended by a NUL: "job", "cron.d", "etc".
 */
#define EDR_NAMES_MAX 512 /* a power of two */
#define EDR_WALK_MAX 32   /* names and mount points on the way up */

#define EDR_OP_RENAME 1
#define EDR_OP_LINK 2
#define EDR_OP_SYMLINK 3
#define EDR_OP_MODE 4

#define EDR_CHG_ANYWHERE 0x1 /* sent whatever the path */
#define EDR_CHG_SETID 0x2    /* mode: the file gained setuid or setgid */
#define EDR_CHG_HOLDS 0x4    /* a folder or symbolic link: more may lie below */
#define EDR_CHG_SOURCE 0x8   /* link: names is the old name, the new one is elsewhere */
#define EDR_CHG_PARTIAL 0x10 /* names stops before the root */

struct edr_change {
  struct edr_head h;
  __u32 op;    /* EDR_OP_* */
  __u32 mode;  /* mode: the new permission bits */
  __u32 owner; /* mode: the file's user id */
  __u32 flags; /* EDR_CHG_* */
  __u32 len;   /* bytes of names used */
  __u32 pad;
  char names[EDR_NAMES_MAX];
};

/* A DNS query sent over UDP or TCP to port 53. */
struct edr_dns {
  struct edr_head h;
  __u16 family; /* AF_INET or AF_INET6 */
  __u16 rport;  /* host byte order */
  __u8 proto;   /* 17 UDP, 6 TCP */
  __u8 prefixed; /* 1: data starts with the 2 byte TCP length */
  __u8 pad[2];
  __u32 len;    /* bytes of data used */
  __u8 raddr[16]; /* the resolver; IPv4 uses the first 4 bytes */
  __u8 data[EDR_DNS_MAX];
};

/* The single entry of the edr_cfg array map, written by the agent. */
struct edr_cfg {
  __u32 self_tgid; /* the agent itself; its own file writes are skipped */
  __u32 kinds;     /* EDR_KIND_* */
};

#endif
