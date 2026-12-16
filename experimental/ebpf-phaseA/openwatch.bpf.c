// openwatch — host-side sensitive-file-open telemetry (#3906, umbrella #3904).
//
// A THIRD BPF object, next to netpolicy.bpf.o and execwatch.bpf.o, kept apart
// for the same reason execwatch is: this hook runs on EVERY open on the host,
// so a verifier rejection or a missing symbol here must never take flow
// enforcement or exec telemetry down with it, and its ring is separate so an
// open flood can never raise exec_events_lost (operators alert on that).
//
// Attach point: fentry on security_file_open. It sees the resolved struct
// file after the path walk, for every open path (including io_uring), with
// no userspace-pointer TOCTOU. It does not see opens that fail before the LSM
// hook (ENOENT, DAC denials) — this is detection of successful opens, not an
// audit log and not enforcement. A hardlink, a rename, or an already-open
// descriptor defeats name matching; documented, accepted.
//
// Filtering is in-kernel and ordered cheapest first, because the program runs
// on host and core-infra opens too:
//   1. cgroup gate: walk the task's cgroup ancestors against watched_cgroups
//      (the same scheme as execwatch). A host open exits here.
//   2. name gate: a hash lookup of (parent directory name, basename) in
//      sensitive_names. Only a hit reserves a ring record.
//   3. workspace gate (#4377): only for a box whose watched_cgroups value
//      carries OPEN_CG_WORKSPACE. The flag rides on the value the cgroup gate
//      already looked up, so a box without a workspace watch pays one branch
//      and no extra map lookup. A watched box resolves the full path with
//      bpf_d_path (relative to the opener's root, so a box's own view such as
//      /workspace/src/a.go) and records the open when it falls under the
//      box's prefix in workspace_prefix.
// Userspace fills the maps. Glob matching, binary allowlists and dedup stay
// in userspace.
//
// Privacy: a sensitive event carries the basename and the parent directory
// NAME (not a full path), the opener's comm, uid, pid, the open flags and the
// matched cgroup id. A workspace record carries the full path, but only for
// opens under the prefix the operator chose for that box. Never file
// contents, and never an open that missed both gates.
//
// Kernel floor: fentry/BPF trampolines (~5.5 on x86), ringbuf (5.8),
// bpf_get_current_ancestor_cgroup_id (5.6), bpf_d_path from
// security_file_open (5.10), and CONFIG_DEBUG_INFO_BTF. The docs assume
// Ubuntu 22.04 / 24.04, which ship all of these.
//
// Build: `make build-bpf` (vmlinux.h from the build host's kernel BTF), then
//   clang -O2 -g -target bpfel -I internal/netbpf -c openwatch.bpf.c -o openwatch.bpf.o

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define OPEN_COMM_LEN      16
#define OPEN_NAME_LEN      32
#define OPEN_PARENT_LEN    16
#define OPEN_CGROUP_LEVELS 12
#define OPEN_RING_BYTES    (1 << 20) /* 1 MiB: ~11,900 records of 88 bytes + header */
#define WS_PATH_MAX        4096      /* PATH_MAX */
#define WS_PREFIX_LEN      256
#define WS_RING_BYTES      (4 << 20) /* 4 MiB: ~26,000 records with a 70-byte path */

// OPEN_CG_WORKSPACE in a watched_cgroups value turns on the workspace gate for
// that box. The rest of the value is the daemon's opaque container index.
#define OPEN_CG_WORKSPACE  (1u << 31)

// Wire layout of struct open_event (88 bytes, natural alignment). The Go side
// pins these offsets in openwatch.go and TestOpenEventWireLayout.
//
//   offset size field
//        0    4 host_pid   tgid in the host pid namespace
//        4    4 uid        real uid of the opener
//        8    8 cgroup_id  the matched watched_cgroups key
//       16    4 f_flags    open flags (O_ACCMODE, O_CREAT, ...)
//       20    4 f_mode     kernel FMODE_* bits
//       24   16 comm
//       40   32 name       basename, NUL-terminated, truncated to 31 bytes
//       72   16 parent     parent directory name, truncated to 15 bytes
struct open_event {
    __u32 host_pid;
    __u32 uid;
    __u64 cgroup_id;
    __u32 f_flags;
    __u32 f_mode;
    char  comm[OPEN_COMM_LEN];
    char  name[OPEN_NAME_LEN];
    char  parent[OPEN_PARENT_LEN];
};

// Wire layout of one workspace open record (#4377): a fixed 80-byte header
// followed by path_len bytes of path (NUL included). The record is exactly
// 80 + path_len bytes long. The Go side pins these offsets in openwatch.go
// and TestWorkspaceOpenWireLayout. Append fields only before path, by
// growing the header and every offset with it.
//
//   offset size field
//        0    4 host_pid       tgid in the host pid namespace
//        4    4 ppid           parent's tgid (host pid namespace)
//        8    4 uid            real uid of the opener
//       12    4 f_flags        open flags (O_ACCMODE, O_CREAT, ...)
//       16    8 cgroup_id      the matched watched_cgroups key
//       24    8 start_boot_ns  task start, CLOCK_BOOTTIME ns (pid reuse guard)
//       32    8 ts_boot_ns     time of the open, CLOCK_BOOTTIME ns
//       40    8 inode          i_ino of the opened inode
//       48    4 dev            s_dev of its superblock, kernel encoding
//       52    4 mnt_id         mount id, as in /proc/<pid>/mountinfo
//       56    4 f_mode         kernel FMODE_* bits
//       60    4 path_len       bytes of path that follow, NUL included
//       64   16 comm
//       80    n path           full path as the opener's root sees it
struct ws_event {
    __u32 host_pid;
    __u32 ppid;
    __u32 uid;
    __u32 f_flags;
    __u64 cgroup_id;
    __u64 start_boot_ns;
    __u64 ts_boot_ns;
    __u64 inode;
    __u32 dev;
    __u32 mnt_id;
    __u32 f_mode;
    __u32 path_len;
    char  comm[OPEN_COMM_LEN];
    char  path[WS_PATH_MAX];
};

#define WS_HDR_BYTES __builtin_offsetof(struct ws_event, path)

// ws_prefix: a box's watched prefix, absolute, no trailing slash unless it is
// "/". len excludes any NUL.
struct ws_prefix {
    __u32 len;
    char  prefix[WS_PREFIX_LEN];
};

// sensitive_key is zero-padded: both strings are read into a memset buffer,
// so bytes after the NUL are zero and equal names hash equal.
struct sensitive_key {
    char parent[OPEN_PARENT_LEN];
    char name[OPEN_NAME_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64);
    __type(value, __u32);
    __uint(max_entries, 4096);
} watched_cgroups SEC(".maps");

// sensitive_names: (parent dir name, basename) → rule index (opaque here).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct sensitive_key);
    __type(value, __u32);
    __uint(max_entries, 256);
} sensitive_names SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, OPEN_RING_BYTES);
} open_events SEC(".maps");

// workspace_prefix: watched cgroup id -> that box's prefix. Read only for a
// box whose watched_cgroups value carries OPEN_CG_WORKSPACE.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64);
    __type(value, struct ws_prefix);
    __uint(max_entries, 4096);
} workspace_prefix SEC(".maps");

// workspace_events: its own ring, so a broad workspace watch can never crowd
// sensitive-name events out of open_events, or raise their lost counter.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, WS_RING_BYTES);
} workspace_events SEC(".maps");

// ws_scratch: one record per CPU, built here and copied into the ring at its
// real length, so a short path does not take 4 KiB of ring.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct ws_event);
    __uint(max_entries, 1);
} ws_scratch SEC(".maps");

// open_stats: 0 = emitted, 1 = lost (ring full), for sensitive events;
// 2 = workspace records emitted, 3 = workspace records lost (ring full),
// 4 = opens in a workspace-watched box whose path could not be resolved, so
// the prefix could not be checked. A lost or unresolved open is counted,
// never blocks the open.
#define OPEN_STAT_EMITTED    0
#define OPEN_STAT_LOST       1
#define WS_STAT_EMITTED      2
#define WS_STAT_LOST         3
#define WS_STAT_UNRESOLVED   4

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 5);
} open_stats SEC(".maps");

static __always_inline void open_bump(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&open_stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

// watched_ancestor returns the first watched ancestor cgroup id and stores
// its watched_cgroups value in *val.
static __always_inline __u64 watched_ancestor(__u32 *val) {
#pragma unroll
    for (int level = 1; level <= OPEN_CGROUP_LEVELS; level++) {
        __u64 id = bpf_get_current_ancestor_cgroup_id(level);
        if (id == 0)
            break;
        __u32 *v = bpf_map_lookup_elem(&watched_cgroups, &id);
        if (v) {
            *val = *v;
            return id;
        }
    }
    return 0;
}

// ws_under reports whether path (NUL-terminated, len bytes with the NUL)
// lies under p: equal to it, or p followed by '/'. "/workspace" does not
// cover "/workspace2".
static __always_inline int ws_under(const char *path, int len, const struct ws_prefix *p) {
    __u32 plen = p->len;
    if (plen == 0 || plen >= WS_PREFIX_LEN || (int)plen >= len)
        return 0;
    // Hide plen's range from the compiler. Knowing plen < WS_PREFIX_LEN, clang
    // drops the loop's own i < WS_PREFIX_LEN test and keeps only i < plen, on
    // a register whose bound the 6.8 verifier does not carry over from the
    // check above: the load is then refused (prefix index 256 out of range),
    // and the whole openwatch object with it, sensitive-name gate included.
    asm volatile("" : "+r"(plen));
    for (int i = 0; i < WS_PREFIX_LEN; i++) {
        if (i >= plen)
            break;
        if (path[i] != p->prefix[i])
            return 0;
    }
    if (p->prefix[(plen - 1) & (WS_PREFIX_LEN - 1)] == '/')
        return 1; // the prefix is "/"
    char next = path[plen & (WS_PREFIX_LEN - 1)];
    return next == '/' || next == '\0';
}

static __always_inline void workspace_open(struct file *file, __u64 cgroup_id) {
    struct ws_prefix *p = bpf_map_lookup_elem(&workspace_prefix, &cgroup_id);
    if (!p)
        return;
    __u32 zero = 0;
    struct ws_event *ev = bpf_map_lookup_elem(&ws_scratch, &zero);
    if (!ev)
        return;
    long len = bpf_d_path(&file->f_path, ev->path, sizeof(ev->path));
    if (len <= 0 || len > WS_PATH_MAX) {
        open_bump(WS_STAT_UNRESOLVED); // too long, or not resolvable
        return;
    }
    if (!ws_under(ev->path, (int)len, p))
        return;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    ev->host_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ev->ppid = (__u32)BPF_CORE_READ(task, real_parent, tgid);
    ev->uid = (__u32)bpf_get_current_uid_gid();
    ev->f_flags = BPF_CORE_READ(file, f_flags);
    ev->cgroup_id = cgroup_id;
    ev->start_boot_ns = BPF_CORE_READ(task, start_boottime);
    ev->ts_boot_ns = bpf_ktime_get_boot_ns();
    ev->inode = BPF_CORE_READ(file, f_inode, i_ino);
    ev->dev = BPF_CORE_READ(file, f_inode, i_sb, s_dev);
    // struct mount embeds the vfsmount; its offset is relocated (CO-RE), not
    // taken from the build host's layout.
    struct vfsmount *vfsmnt = BPF_CORE_READ(file, f_path.mnt);
    __u32 mnt_off = __builtin_preserve_field_info(((struct mount *)0)->mnt, BPF_FIELD_BYTE_OFFSET);
    struct mount *mnt = (struct mount *)((void *)vfsmnt - mnt_off);
    ev->mnt_id = (__u32)BPF_CORE_READ(mnt, mnt_id);
    ev->f_mode = BPF_CORE_READ(file, f_mode);
    ev->path_len = (__u32)len;
    __builtin_memset(&ev->comm, 0, sizeof(ev->comm));
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));

    __u64 size = WS_HDR_BYTES + (__u64)len;
    if (size > sizeof(*ev))
        return;
    if (bpf_ringbuf_output(&workspace_events, ev, size, BPF_RB_NO_WAKEUP) < 0) {
        open_bump(WS_STAT_LOST);
        return;
    }
    open_bump(WS_STAT_EMITTED);
}

static __always_inline void sensitive_open(struct file *file, __u64 cgroup_id, const struct sensitive_key *key) {
    struct open_event *ev = bpf_ringbuf_reserve(&open_events, sizeof(*ev), 0);
    if (!ev) {
        open_bump(OPEN_STAT_LOST);
        return;
    }
    __builtin_memset(ev, 0, sizeof(*ev));
    ev->host_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ev->uid = (__u32)bpf_get_current_uid_gid();
    ev->cgroup_id = cgroup_id;
    ev->f_flags = BPF_CORE_READ(file, f_flags);
    ev->f_mode = BPF_CORE_READ(file, f_mode);
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
    __builtin_memcpy(&ev->name, &key->name, sizeof(ev->name));
    __builtin_memcpy(&ev->parent, &key->parent, sizeof(ev->parent));

    // Same batching as execwatch (#2774): no per-record wakeup; the consumer
    // drains on a timer.
    bpf_ringbuf_submit(ev, BPF_RB_NO_WAKEUP);
    open_bump(OPEN_STAT_EMITTED);
}

SEC("fentry/security_file_open")
int BPF_PROG(openwatch, struct file *file) {
    __u32 cg_val = 0;
    __u64 cgroup_id = watched_ancestor(&cg_val);
    if (cgroup_id == 0)
        return 0; // host / core-infra open: nothing to report

    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    if (!dentry)
        return 0;

    struct sensitive_key key;
    __builtin_memset(&key, 0, sizeof(key));
    const unsigned char *name = BPF_CORE_READ(dentry, d_name.name);
    if (bpf_probe_read_kernel_str(&key.name, sizeof(key.name), name) < 0)
        return 0;
    struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
    if (parent) {
        const unsigned char *pname = BPF_CORE_READ(parent, d_name.name);
        bpf_probe_read_kernel_str(&key.parent, sizeof(key.parent), pname);
    }

    if (bpf_map_lookup_elem(&sensitive_names, &key))
        sensitive_open(file, cgroup_id, &key);

    // A box without a workspace watch stops here: one branch on a value the
    // cgroup gate already read.
    if (cg_val & OPEN_CG_WORKSPACE)
        workspace_open(file, cgroup_id);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
