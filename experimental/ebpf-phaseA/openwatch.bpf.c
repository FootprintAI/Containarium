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
// Userspace fills both maps. Prefix/glob matching, binary allowlists and
// dedup stay in userspace.
//
// Privacy: an event carries the basename and the parent directory NAME (not a
// full path), the opener's comm, uid, pid, the open flags and the matched
// cgroup id. Never file contents, and never an open that missed the
// sensitive set.
//
// Kernel floor: fentry/BPF trampolines (~5.5 on x86), ringbuf (5.8),
// bpf_get_current_ancestor_cgroup_id (5.6), and CONFIG_DEBUG_INFO_BTF. The
// docs assume Ubuntu 22.04 / 24.04, which ship all of these.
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

// open_stats: 0 = emitted, 1 = lost (ring full). A lost record is counted,
// never blocks the open.
#define OPEN_STAT_EMITTED 0
#define OPEN_STAT_LOST    1

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 2);
} open_stats SEC(".maps");

static __always_inline void open_bump(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&open_stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

static __always_inline __u64 watched_ancestor(void) {
#pragma unroll
    for (int level = 1; level <= OPEN_CGROUP_LEVELS; level++) {
        __u64 id = bpf_get_current_ancestor_cgroup_id(level);
        if (id == 0)
            break;
        if (bpf_map_lookup_elem(&watched_cgroups, &id))
            return id;
    }
    return 0;
}

SEC("fentry/security_file_open")
int BPF_PROG(openwatch, struct file *file) {
    __u64 cgroup_id = watched_ancestor();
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

    if (!bpf_map_lookup_elem(&sensitive_names, &key))
        return 0; // not in the sensitive set: no record, no cost beyond here

    struct open_event *ev = bpf_ringbuf_reserve(&open_events, sizeof(*ev), 0);
    if (!ev) {
        open_bump(OPEN_STAT_LOST);
        return 0;
    }
    __builtin_memset(ev, 0, sizeof(*ev));
    ev->host_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ev->uid = (__u32)bpf_get_current_uid_gid();
    ev->cgroup_id = cgroup_id;
    ev->f_flags = BPF_CORE_READ(file, f_flags);
    ev->f_mode = BPF_CORE_READ(file, f_mode);
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
    __builtin_memcpy(&ev->name, &key.name, sizeof(ev->name));
    __builtin_memcpy(&ev->parent, &key.parent, sizeof(ev->parent));

    // Same batching as execwatch (#2774): no per-record wakeup; the consumer
    // drains on a timer.
    bpf_ringbuf_submit(ev, BPF_RB_NO_WAKEUP);
    open_bump(OPEN_STAT_EMITTED);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
