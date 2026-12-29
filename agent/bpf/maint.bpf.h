/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Maintenance lineage in the kernel (Phase 27a, PLAN 16.2.6), included by
 * both eBPF objects. A process is maintenance when it, or one of its
 * living ancestors, is a package manager the kernel saw start:
 *
 *   mt_check  kprobe on security_bprm_check: the first pass of an exec
 *             names the file given to execve, a script before its
 *             interpreter takes over. When that file is in mt_tools (inode
 *             and device, written by the agent), belongs to root, nobody
 *             else may write it and the caller is root, the tool waits in
 *             mt_pending for the exec to succeed;
 *   mt_exec() called by each object's sched_process_exec program: a waiting
 *             tool becomes a root in mt_roots, unless the process is
 *             already below one;
 *   mt_exit   raw tracepoint sched_process_exit: the last thread of a root
 *             ends, and with it the lineage;
 *   mt_find() walks from the current process up to MT_DEPTH ancestors and
 *             looks each up in mt_roots.
 *
 * No name is ever compared, so /tmp/dpkg is nothing special. The walk uses
 * the living parents: a daemon a package script leaves behind is adopted by
 * init and is no longer maintenance, and nothing is left in the maps for
 * processes that are not package managers. A lookup costs nothing while no
 * event is sent.
 *
 * The includer has bpf_helpers.h, bpf_core_read.h and bpf_tracing.h in
 * place. The kernel structures are flavours (___mt) so they do not clash
 * with the includer's.
 */

#ifndef ECLIPSE_MAINT_BPF_H
#define ECLIPSE_MAINT_BPF_H

#include "maint_events.h"

#define MT_PAI __attribute__((preserve_access_index))

typedef struct {
  __u32 val;
} kuid_t___mt;

typedef struct {
  int counter;
} MT_PAI atomic_t___mt;

struct cred___mt {
  kuid_t___mt euid;
} MT_PAI;

struct signal_struct___mt {
  atomic_t___mt live;
} MT_PAI;

struct task_struct___mt {
  int tgid;
  struct task_struct___mt *real_parent;
  struct task_struct___mt *group_leader;
  __u64 start_boottime;
  const struct cred___mt *cred;
  struct signal_struct___mt *signal;
} MT_PAI;

struct super_block___mt {
  __u32 s_dev;
} MT_PAI;

struct inode___mt {
  unsigned short i_mode;
  kuid_t___mt i_uid;
  unsigned long i_ino;
  struct super_block___mt *i_sb;
} MT_PAI;

struct file___mt {
  struct inode___mt *f_inode;
} MT_PAI;

struct linux_binprm___mt {
  struct file___mt *file;
  const char *filename;
  const char *interp;
} MT_PAI;

/* What mt_find() found last on this CPU. */
struct mt_found {
  __u32 tool; /* 0: not maintenance */
  __u32 pid;  /* the package manager */
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MT_TOOLS_MAX);
  __type(key, struct mt_inode);
  __type(value, __u32);
} mt_tools SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MT_ROOTS_MAX);
  __type(key, __u32);
  __type(value, struct mt_root);
} mt_roots SEC(".maps");

/* A tool whose exec is under way, by thread group id. */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);
  __type(value, __u32);
} mt_pending SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct mt_found);
} mt_last SEC(".maps");

static __always_inline __u64 mt_start(struct task_struct___mt *t) {
  return BPF_CORE_READ(t, group_leader, start_boottime);
}

/* One step up the tree; 1 when t is a running package manager. */
static __always_inline int mt_is_root(struct task_struct___mt *t, __u32 tgid, struct mt_found *f) {
  struct mt_root *r = bpf_map_lookup_elem(&mt_roots, &tgid);
  if (!r) return 0;
  __u64 start = mt_start(t);
  if (r->flags & MT_F_TICKS) start /= MT_NS_PER_TICK;
  if (r->start != start) return 0; /* the pid was used again */
  f->tool = r->tool;
  f->pid = tgid;
  return 1;
}

/*
 * The package manager the current process runs below, in mt_last. A global
 * function: the verifier checks it once, apart from its callers (D258).
 */
__attribute__((noinline)) int mt_find(void) {
  __u32 k = 0;
  struct mt_found *f = bpf_map_lookup_elem(&mt_last, &k);
  if (!f) return 0;
  f->tool = 0;
  f->pid = 0;
  struct task_struct___mt *t = (struct task_struct___mt *)bpf_get_current_task();
#pragma unroll
  for (int i = 0; i < MT_DEPTH; i++) {
    __u32 tgid = BPF_CORE_READ(t, tgid);
    if (tgid <= 1) break;
    if (mt_is_root(t, tgid, f)) return 1;
    t = BPF_CORE_READ(t, real_parent);
    if (!t) break;
  }
  return 0;
}

/* The tool id and pid for an event of the current process; 0 for none. */
static __always_inline void mt_tag(__u32 *tool, __u32 *pid) {
  *tool = 0;
  *pid = 0;
  if (!mt_find()) return;
  __u32 k = 0;
  struct mt_found *f = bpf_map_lookup_elem(&mt_last, &k);
  if (!f) return;
  *tool = f->tool;
  *pid = f->pid;
}

/* In sched_process_exec, before the record is made: the exec succeeded. */
static __always_inline void mt_exec(void) {
  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  __u32 *tool = bpf_map_lookup_elem(&mt_pending, &tgid);
  if (!tool) return;
  struct mt_root r = {};
  r.tool = *tool;
  bpf_map_delete_elem(&mt_pending, &tgid);
  if (mt_find()) return; /* dpkg below apt: the lineage stays apt's */
  r.start = mt_start((struct task_struct___mt *)bpf_get_current_task());
  bpf_map_update_elem(&mt_roots, &tgid, &r, BPF_ANY);
}

SEC("kprobe/security_bprm_check")
int BPF_KPROBE(mt_check, struct linux_binprm___mt *bprm) {
  /* The passes after the first are for the interpreter of a script. */
  if (BPF_CORE_READ(bprm, interp) != BPF_CORE_READ(bprm, filename)) return 0;
  __u32 tgid = bpf_get_current_pid_tgid() >> 32;
  struct task_struct___mt *t = (struct task_struct___mt *)bpf_get_current_task();
  struct mt_inode key = {};
  __u32 *tool = 0;
  if (BPF_CORE_READ(t, cred, euid.val) == 0) {
    struct inode___mt *ino = BPF_CORE_READ(bprm, file, f_inode);
    key.ino = BPF_CORE_READ(ino, i_ino);
    key.dev = BPF_CORE_READ(ino, i_sb, s_dev);
    tool = bpf_map_lookup_elem(&mt_tools, &key);
    /* The agent checked the owner and mode; they are checked again on the
       file that is about to run. */
    if (tool && (BPF_CORE_READ(ino, i_uid.val) != 0 || (BPF_CORE_READ(ino, i_mode) & 022))) tool = 0;
  }
  if (tool) {
    __u32 id = *tool;
    bpf_map_update_elem(&mt_pending, &tgid, &id, BPF_ANY);
  } else {
    /* An earlier exec that failed must not name this one. */
    bpf_map_delete_elem(&mt_pending, &tgid);
  }
  return 0;
}

SEC("raw_tp/sched_process_exit")
int BPF_PROG(mt_exit, struct task_struct___mt *p) {
  if (BPF_CORE_READ(p, signal, live.counter) > 0) return 0;
  __u32 tgid = BPF_CORE_READ(p, tgid);
  bpf_map_delete_elem(&mt_roots, &tgid);
  bpf_map_delete_elem(&mt_pending, &tgid);
  return 0;
}

#endif
