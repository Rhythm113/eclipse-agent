/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Changes to a file that open nothing for writing (Phase 27g, PLAN
 * 16.2.7), part of the EDR program and included by edr.bpf.c:
 *
 *   rename, link, symlink   two kprobes each. The security_path_* one runs
 *             first and knows the mount; it notes what is about to happen in
 *             chg_pending. The security_inode_* one runs once the kernel's
 *             own permission checks have passed and sends the record, so a
 *             refused attempt is never reported.
 *   mode      kprobe on security_path_chmod, which knows the mount and the
 *             old mode, and kretprobe on notify_change, which says whether
 *             the change was made: a regular file gains setuid, or setgid
 *             with group execute (any path), or becomes writable for its
 *             group or others (watched paths).
 *
 * bpf_d_path is not allowed in kprobes, so chg_send() walks from the file
 * up to the root, over mount points, and copies the names in that order;
 * the agent joins them (edr.cpp). A process in a chroot sees another path
 * than the host: its own is taken when that one is watched, as for a write,
 * else the whole one. The kernel keeps only what lies below the paths
 * file_open watches, and the folders above them.
 *
 * The includer has head(), config(), dropped() and the helpers in place.
 */

#ifndef ECLIPSE_CHANGE_BPF_H
#define ECLIPSE_CHANGE_BPF_H

/* Kernel structures as flavours, only the fields used. */
struct qstr___chg {
  const unsigned char *name;
} PAI;

struct inode___chg {
  unsigned short i_mode;
  kuid_t___edr i_uid;
} PAI;

struct dentry___chg {
  struct dentry___chg *d_parent;
  struct qstr___chg d_name;
  struct inode___chg *d_inode;
} PAI;

struct vfsmount___chg {
  struct dentry___chg *mnt_root;
} PAI;

struct mount___chg {
  struct mount___chg *mnt_parent;
  struct dentry___chg *mnt_mountpoint;
  struct vfsmount___chg mnt;
} PAI;

struct path___chg {
  struct vfsmount___chg *mnt;
  struct dentry___chg *dentry;
} PAI;

struct fs_struct___chg {
  struct path___chg root;
} PAI;

struct task_struct___chg {
  struct fs_struct___chg *fs;
} PAI;

#define CHG_S_ISUID 04000
#define CHG_S_ISGID 02000
#define CHG_S_IXGRP 00010
#define CHG_S_IWGO 00022
#define CHG_S_IFDIR 0040000
#define CHG_S_IFLNK 0120000
#define CHG_RENAME_EXCHANGE 0x2
#define CHG_NAME_MAX 256 /* one name and its NUL */
#define CHG_NOTE_NS 30000000000ull /* a mode change that took longer is not reported */

/* A change the path hook saw and the second hook has not confirmed yet. */
struct chg_wait {
  __u64 mnt;     /* struct vfsmount of the new name */
  __u64 dentry;  /* the new name; compared by the inode hook */
  __u64 old_mnt; /* rename only */
  __u64 at;      /* mode only: when it was noted, 0 for the others */
  __u32 flags;   /* rename flags; mode: the mode before */
  __u32 pad;
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 1024);
  __type(key, __u64); /* pid_tgid */
  __type(value, struct chg_wait);
} chg_pending SEC(".maps");

struct chg_buf {
  struct edr_change rec;
  char slack[CHG_NAME_MAX]; /* room for the last name copied */
  __u64 m, d;               /* where the walk is: vfsmount and dentry */
  __u64 root_mnt, root_dentry;
  __u64 top[3];             /* the first bytes of the topmost names so far */
  __u64 own_top[3];         /* the same at the root of the process */
  __u32 own_len;            /* bytes of names there, 0 while not reached */
  __u32 pad;
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct chg_buf);
} chg_scratch SEC(".maps");

/* The first bytes of a name as a number, to compare without a loop. */
#define CHG_W(a, b, c, d, e, f)                                                                          \
  ((__u64)(a) | (__u64)(b) << 8 | (__u64)(c) << 16 | (__u64)(d) << 24 | (__u64)(e) << 32 | (__u64)(f) << 40)

#define CHG_IS_HOME(a) ((a) == CHG_W('r', 'o', 'o', 't', 0, 0) || (a) == CHG_W('h', 'o', 'm', 'e', 0, 0))

/* The same trees as watched(), from the topmost three names, and the
   folders above /var/spool/cron, which can be replaced as a whole. */
static __always_inline int chg_watched(__u64 a, __u64 b, __u64 c) {
  return a == CHG_W('e', 't', 'c', 0, 0, 0) || a == CHG_W('u', 's', 'r', 0, 0, 0) ||
         a == CHG_W('o', 'p', 't', 0, 0, 0) || a == CHG_W('b', 'o', 'o', 't', 0, 0) ||
         a == CHG_W('b', 'i', 'n', 0, 0, 0) || a == CHG_W('s', 'b', 'i', 'n', 0, 0) ||
         a == CHG_W('l', 'i', 'b', 0, 0, 0) || CHG_IS_HOME(a) ||
         (a == CHG_W('v', 'a', 'r', 0, 0, 0) &&
          (b == 0 || (b == CHG_W('s', 'p', 'o', 'o', 'l', 0) &&
                      (c == 0 || (c & 0xffffffffull) == CHG_W('c', 'r', 'o', 'n', 0, 0)))));
}

static __always_inline struct chg_buf *chg_buf(void) {
  __u32 k = 0;
  return bpf_map_lookup_elem(&chg_scratch, &k);
}

/*
 * One step from the file towards the root: copies a name or crosses a mount
 * point. Returns CHG_MORE, CHG_ROOT when the root of the mount namespace is
 * reached, or CHG_STOP when the path cannot be read to its end. What the
 * path is at the root of the process is kept on the way.
 *
 * A global function with its state in the scratch map: the verifier checks
 * one step once, not every way through all of them.
 */
#define CHG_MORE 0
#define CHG_ROOT 1
#define CHG_STOP 2

__attribute__((noinline)) int chg_step(void) {
  struct chg_buf *b = chg_buf();
  if (!b) return CHG_STOP;
  /* Locals, so that CO-RE relocates the kernel's fields only. */
  const __u64 m = b->m, d = b->d;
  if (d == b->root_dentry && m == b->root_mnt && b->own_len == 0) {
    b->own_len = b->rec.len;
    b->own_top[0] = b->top[0];
    b->own_top[1] = b->top[1];
    b->own_top[2] = b->top[2];
  }
  if (d == (__u64)BPF_CORE_READ((struct vfsmount___chg *)m, mnt_root)) {
    const __u64 in_mount = (__u64)__builtin_preserve_access_index(&((struct mount___chg *)0)->mnt);
    struct mount___chg *mount = (struct mount___chg *)(m - in_mount);
    struct mount___chg *up = BPF_CORE_READ(mount, mnt_parent);
    if (up == mount || !up) return CHG_ROOT;
    b->d = (__u64)BPF_CORE_READ(mount, mnt_mountpoint);
    b->m = (__u64)up + in_mount;
    return CHG_MORE;
  }
  struct dentry___chg *de = (struct dentry___chg *)d;
  __u64 up = (__u64)BPF_CORE_READ(de, d_parent);
  if (up == d || !up) return CHG_STOP; /* not below any root */
  __u32 off = b->rec.len;
  if (off >= EDR_NAMES_MAX) return CHG_STOP;
  const unsigned char *name = BPF_CORE_READ(de, d_name.name);
  long n = bpf_probe_read_kernel_str(&b->rec.names[off & (EDR_NAMES_MAX - 1)], CHG_NAME_MAX, name);
  if (n <= 1 || n > CHG_NAME_MAX) return CHG_STOP;
  b->rec.len = off + (__u32)n;
  b->top[2] = b->top[1];
  b->top[1] = b->top[0];
  b->top[0] = 0;
  bpf_probe_read_kernel_str(&b->top[0], sizeof(b->top[0]), name);
  b->d = up;
  return CHG_MORE;
}

/*
 * Sends one record for the file dentry on the mount mnt. The caller has set
 * op, mode, owner and flags in the scratch record. Returns 0 when nothing
 * was sent, 2 for a path below /root or /home (of which the agent keeps
 * only a few), else 1.
 */
__attribute__((noinline)) int chg_send(__u64 mnt, __u64 dentry) {
  struct chg_buf *b = chg_buf();
  if (!b) return 0;
  struct task_struct___chg *t = (struct task_struct___chg *)bpf_get_current_task();
  b->root_mnt = (__u64)BPF_CORE_READ(t, fs, root.mnt);
  b->root_dentry = (__u64)BPF_CORE_READ(t, fs, root.dentry);
  b->m = mnt;
  b->d = dentry;
  b->top[0] = b->top[1] = b->top[2] = 0;
  b->own_len = 0;
  b->rec.len = 0;
  b->rec.pad = 0;
  int end = CHG_MORE;
  for (int i = 0; i < EDR_WALK_MAX; i++) {
    end = chg_step();
    if (end != CHG_MORE) break;
  }
  int own = b->own_len != 0 && chg_watched(b->own_top[0], b->own_top[1], b->own_top[2]);
  int full = end == CHG_ROOT && chg_watched(b->top[0], b->top[1], b->top[2]);
  if (!own && !full && !(b->rec.flags & EDR_CHG_ANYWHERE)) return 0;
  __u64 first = b->top[0];
  if (own || (!full && b->own_len != 0)) {
    b->rec.len = b->own_len;
    first = b->own_top[0];
  } else if (end != CHG_ROOT) {
    b->rec.flags |= EDR_CHG_PARTIAL;
  }
  if (b->rec.len == 0 || b->rec.len > EDR_NAMES_MAX) return 0;
  head(&b->rec.h, EDR_EV_CHANGE);
  if (bpf_ringbuf_output(&edr_events, &b->rec, sizeof(b->rec), 0) != 0) dropped();
  return CHG_IS_HOME(first) ? 2 : 1;
}

/* Whether file changes are reported for the calling process. */
static __always_inline int chg_on(void) {
  struct edr_cfg *c = config();
  return c && (c->kinds & EDR_KIND_FILE) && (bpf_get_current_pid_tgid() >> 32) != c->self_tgid;
}

static __always_inline int chg_make(__u32 op, __u32 mode, __u32 owner, __u32 flags, __u64 mnt, __u64 dentry) {
  struct chg_buf *b = chg_buf();
  if (!b) return 0;
  b->rec.op = op;
  b->rec.mode = mode;
  b->rec.owner = owner;
  b->rec.flags = flags;
  return chg_send(mnt, dentry);
}

static __always_inline void chg_note(__u64 mnt, __u64 dentry, __u64 old_mnt, __u32 flags, __u64 at) {
  __u64 id = bpf_get_current_pid_tgid();
  struct chg_wait w = {.mnt = mnt, .dentry = dentry, .old_mnt = old_mnt, .at = at, .flags = flags};
  bpf_map_update_elem(&chg_pending, &id, &w, BPF_ANY);
}

/*
 * The note of this thread, taken once. A file system that renames in a
 * layer below (overlayfs) calls the inode hook again with other names, and
 * a refused change leaves its note behind: the name must be the noted one.
 */
static __always_inline int chg_take(__u64 dentry, struct chg_wait *out) {
  __u64 id = bpf_get_current_pid_tgid();
  struct chg_wait *w = bpf_map_lookup_elem(&chg_pending, &id);
  if (!w) return 0;
  *out = *w;
  bpf_map_delete_elem(&chg_pending, &id);
  return out->dentry == dentry;
}

/* A folder, or a link to one, may hold more than its own name says. */
static __always_inline __u32 chg_holds(struct dentry___chg *d) {
  __u32 type = BPF_CORE_READ(d, d_inode, i_mode) & EDR_S_IFMT;
  return type == CHG_S_IFDIR || type == CHG_S_IFLNK ? EDR_CHG_HOLDS : 0;
}

SEC("kprobe/security_path_rename")
int BPF_KPROBE(chg_path_rename, struct path___chg *old_dir, struct dentry___chg *old_dentry,
               struct path___chg *new_dir, struct dentry___chg *new_dentry, unsigned int flags) {
  if (!chg_on()) return 0;
  chg_note((__u64)BPF_CORE_READ(new_dir, mnt), (__u64)new_dentry, (__u64)BPF_CORE_READ(old_dir, mnt), flags, 0);
  return 0;
}

SEC("kprobe/security_inode_rename")
int BPF_KPROBE(chg_inode_rename, void *old_dir, struct dentry___chg *old_dentry, void *new_dir,
               struct dentry___chg *new_dentry) {
  struct chg_wait w;
  if (!chg_take((__u64)new_dentry, &w)) return 0;
  chg_make(EDR_OP_RENAME, 0, 0, chg_holds(old_dentry), w.mnt, (__u64)new_dentry);
  /* Both names change places: the old one gets the other file. */
  if (w.flags & CHG_RENAME_EXCHANGE)
    chg_make(EDR_OP_RENAME, 0, 0, chg_holds(new_dentry), w.old_mnt, (__u64)old_dentry);
  return 0;
}

SEC("kprobe/security_path_link")
int BPF_KPROBE(chg_path_link, struct dentry___chg *old_dentry, struct path___chg *new_dir,
               struct dentry___chg *new_dentry) {
  if (!chg_on()) return 0;
  chg_note((__u64)BPF_CORE_READ(new_dir, mnt), (__u64)new_dentry, 0, 0, 0);
  return 0;
}

SEC("kprobe/security_inode_link")
int BPF_KPROBE(chg_inode_link, struct dentry___chg *old_dentry, void *dir, struct dentry___chg *new_dentry) {
  struct chg_wait w;
  if (!chg_take((__u64)new_dentry, &w)) return 0;
  /* ln gives a symbolic link itself a second name. */
  if (chg_make(EDR_OP_LINK, 0, 0, chg_holds(old_dentry), w.mnt, (__u64)new_dentry) == 1) return 0;
  /* A second name outside, or in a home where the agent ignores most files,
     for a watched file: writes through it are not seen, so the watched
     file is named. Hard links stay on one mount. */
  chg_make(EDR_OP_LINK, 0, 0, EDR_CHG_SOURCE, w.mnt, (__u64)old_dentry);
  return 0;
}

SEC("kprobe/security_path_symlink")
int BPF_KPROBE(chg_path_symlink, struct path___chg *dir, struct dentry___chg *dentry) {
  if (!chg_on()) return 0;
  chg_note((__u64)BPF_CORE_READ(dir, mnt), (__u64)dentry, 0, 0, 0);
  return 0;
}

SEC("kprobe/security_inode_symlink")
int BPF_KPROBE(chg_inode_symlink, void *dir, struct dentry___chg *dentry) {
  struct chg_wait w;
  if (!chg_take((__u64)dentry, &w)) return 0;
  chg_make(EDR_OP_SYMLINK, 0, 0, EDR_CHG_HOLDS, w.mnt, (__u64)dentry);
  return 0;
}

/* Setuid, or setgid on a program: without group execute the bit does nothing. */
static __always_inline __u32 chg_setid(__u32 mode) {
  return (mode & CHG_S_ISUID) | ((mode & (CHG_S_ISGID | CHG_S_IXGRP)) == (CHG_S_ISGID | CHG_S_IXGRP) ? CHG_S_ISGID : 0);
}

/* What a file of mode was gains by becoming now: setuid or setgid bits, and
   write access for its group or others. */
static __always_inline __u32 chg_gain(__u32 was, __u32 now) {
  return (chg_setid(now) & ~chg_setid(was)) | (now & ~was & CHG_S_IWGO);
}

SEC("kprobe/security_path_chmod")
int BPF_KPROBE(chg_path_chmod, struct path___chg *path, unsigned short mode) {
  struct dentry___chg *d = BPF_CORE_READ(path, dentry);
  __u32 was = BPF_CORE_READ(d, d_inode, i_mode);
  if ((was & EDR_S_IFMT) != EDR_S_IFREG || !chg_gain(was, mode) || !chg_on()) return 0;
  chg_note((__u64)BPF_CORE_READ(path, mnt), (__u64)d, 0, was, bpf_ktime_get_ns());
  return 0;
}

/*
 * The attributes of some file were changed, or not. Only the result counts:
 * who may do it depends on user namespaces, mapped mounts, file flags and
 * other security modules, and a setgid bit may be dropped without an error.
 * On overlayfs the layer below returns first, while the noted file still has
 * its old mode; the note then waits for the outer return.
 */
SEC("kretprobe/notify_change")
int BPF_KRETPROBE(chg_mode_done, int ret) {
  __u64 id = bpf_get_current_pid_tgid();
  struct chg_wait *w = bpf_map_lookup_elem(&chg_pending, &id);
  if (!w || !w->at) return 0;
  if (ret != 0 || bpf_ktime_get_ns() - w->at > CHG_NOTE_NS) {
    bpf_map_delete_elem(&chg_pending, &id);
    return 0;
  }
  __u64 mnt = w->mnt, dentry = w->dentry;
  __u32 was = w->flags;
  struct inode___chg *ino = BPF_CORE_READ((struct dentry___chg *)dentry, d_inode);
  __u32 now = BPF_CORE_READ(ino, i_mode);
  __u32 gain = chg_gain(was, now);
  if (!gain) return 0;
  bpf_map_delete_elem(&chg_pending, &id);
  chg_make(EDR_OP_MODE, now & 07777, BPF_CORE_READ(ino, i_uid.val),
           (gain & ~CHG_S_IWGO) ? EDR_CHG_ANYWHERE | EDR_CHG_SETID : 0, mnt, dentry);
  return 0;
}

#endif
