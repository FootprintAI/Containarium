// fmodret — PROTOTYPE: pre-open and pre-exec denial with fmod_ret, no BPF-LSM,
// no boot parameter (docs: see README.md). Not wired into the daemon.
//
// fmod_ret attaches to security_file_open and security_bprm_check, the same
// functions openwatch already traces. A non-zero return skips the function and
// is returned to the caller, so -EPERM denies the open/exec BEFORE it happens.
//
// Safe by construction: nothing matches unless userspace registers BOTH a
// cgroup in watched_cgroups AND an inode in deny_inodes. Matching is by
// (device, inode), not by name, so a hardlink or a rename of a denied file is
// still denied. Per-cgroup mode: LOG records the decision and allows; DENY
// returns -EPERM.
//
// Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c fmodret.bpf.c -o fmodret.bpf.o
// (no vmlinux.h: the four kernel structs below are CO-RE-relocated by name.)

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM        1
#define MODE_LOG     1
#define MODE_DENY    2
#define HOOK_OPEN    1
#define HOOK_EXEC    2
#define CGROUP_LEVELS 12

struct super_block { __u32 s_dev; } __attribute__((preserve_access_index));
struct inode { struct super_block *i_sb; unsigned long i_ino; } __attribute__((preserve_access_index));
struct file { struct inode *f_inode; } __attribute__((preserve_access_index));
struct linux_binprm { struct file *file; } __attribute__((preserve_access_index));

struct inode_key {
	__u32 dev; // kernel dev_t encoding: major<<20 | minor
	__u32 pad;
	__u64 ino;
};

struct decision {
	__u32 pid;
	__u32 hook;
	__u32 denied; // 1 = -EPERM returned, 0 = logged only
	__u32 dev;
	__u64 ino;
	__u64 cgroup_id;
	char comm[16];
};

struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1024); __type(key, __u64); __type(value, __u32); } watched_cgroups SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096); __type(key, struct inode_key); __type(value, __u32); } deny_inodes SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 18); } decisions SEC(".maps");

// Mode of the first watched cgroup among the caller's ancestors, or 0.
static __always_inline __u32 cgroup_mode(__u64 *matched)
{
#pragma unroll
	for (int lvl = 0; lvl < CGROUP_LEVELS; lvl++) {
		__u64 id = bpf_get_current_ancestor_cgroup_id(lvl);
		if (!id)
			break;
		__u32 *m = bpf_map_lookup_elem(&watched_cgroups, &id);
		if (m) {
			*matched = id;
			return *m;
		}
	}
	return 0;
}

static __always_inline int decide(struct file *f, __u32 hook)
{
	__u64 cg = 0;
	__u32 mode = cgroup_mode(&cg);
	if (!mode)
		return 0; // not a watched box: untouched

	struct inode_key k = {};
	k.dev = BPF_CORE_READ(f, f_inode, i_sb, s_dev);
	k.ino = BPF_CORE_READ(f, f_inode, i_ino);
	if (!bpf_map_lookup_elem(&deny_inodes, &k))
		return 0;

	struct decision *d = bpf_ringbuf_reserve(&decisions, sizeof(*d), 0);
	if (d) {
		d->pid = bpf_get_current_pid_tgid() >> 32;
		d->hook = hook;
		d->denied = mode == MODE_DENY;
		d->dev = k.dev;
		d->ino = k.ino;
		d->cgroup_id = cg;
		bpf_get_current_comm(&d->comm, sizeof(d->comm));
		bpf_ringbuf_submit(d, 0);
	}
	return mode == MODE_DENY ? -EPERM : 0;
}

SEC("fmod_ret/security_file_open")
int BPF_PROG(deny_open, struct file *file, int ret)
{
	if (ret)
		return ret; // an earlier hook already refused: keep its answer
	return decide(file, HOOK_OPEN);
}

SEC("fmod_ret/security_bprm_check")
int BPF_PROG(deny_exec, struct linux_binprm *bprm, int ret)
{
	if (ret)
		return ret;
	return decide(BPF_CORE_READ(bprm, file), HOOK_EXEC);
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
