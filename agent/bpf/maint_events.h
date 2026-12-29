/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Maintenance lineage (Phase 27a, PLAN 16.2.6): the map types that the
 * eBPF side (maint.bpf.h, in both objects) and the agent
 * (src/core/maint.hpp and the probes) share. Plain C with fixed width
 * types so both sides agree on the layout.
 */

#ifndef ECLIPSE_MAINT_EVENTS_H
#define ECLIPSE_MAINT_EVENTS_H

#include <linux/types.h>

#define MT_TOOLS_MAX 256  /* package manager files */
#define MT_ROOTS_MAX 1024 /* running package managers */
#define MT_DEPTH 24       /* ancestors walked, the process itself included */

/* mt_tools key: a package manager's file, by inode and device (kernel
   dev_t encoding, major << 20 | minor). Value: its __u32 tool id. */
struct mt_inode {
  __u64 ino;
  __u32 dev;
  __u32 pad;
};

/* mt_roots value, by thread group id: a running package manager. */
struct mt_root {
  __u64 start; /* start_boottime ns; clock ticks when MT_F_TICKS is set */
  __u32 tool;
  __u32 flags;
};

/* start came from /proc/PID/stat (a tool that ran before the probes). */
#define MT_F_TICKS 0x1
#define MT_NS_PER_TICK 10000000ull /* USER_HZ is 100 on x86_64 and arm64 */

#endif
