// fmodret — PROTOTYPE: pre-open and pre-exec denial with fmod_ret, no BPF-LSM,
// no boot parameter (docs: see README.md). Not wired into the daemon.
//
// fmod_ret attaches to security_file_open and security_bprm_check, the same
// functions openwatch already traces. A non-zero return skips the function and
// is returned to the caller, so -EPERM denies the open/exec BEFORE it happens.
//
// Cost model (this runs on EVERY open and exec on the host, #3998 overhead data):
//  - Gate: userspace publishes the cgroup depths in use as a bitmask
//    (watch_levels). A task that is not in a watched cgroup pays one array read,
//    plus one ancestor lookup and one hash lookup per published depth (normally
//    one), instead of a walk over every ancestor.
//  - Events: a decision is always enforced, but its ring-buffer record is rate
//    limited per (cgroup, inode, hook) and submitted without waking the reader,
//    so a process hammering a listed file cannot flood the ring or the consumer.
//    stats counts decisions, events emitted, events suppressed and ring-full drops.
//
// Safe by construction: nothing matches unless userspace registers BOTH a
// cgroup in watched_cgroups AND an inode listed FOR THAT CGROUP in deny_inodes.
// Matching is by (cgroup, device, inode), not by name, so a hardlink or a rename
// of a denied file is still denied, and a file listed for one box is untouched
// in every other box. Per-cgroup mode: LOG records the decision and allows;
// DENY returns -EPERM.
//
// Exceptions (#4004): allow_exes lists, per (cgroup, listed file), the
// executables that may touch it anyway, keyed by the CALLER's executable inode
// (current->mm->exe_file), never by comm, which a tenant can set. One decision
// function (decide) serves every hook, so a BPF-LSM entry point can reuse it
// (#4008).
//
// Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c fmodret.bpf.c -o fmodret.bpf.o
// (no vmlinux.h: the kernel structs below are CO-RE-relocated by name.)

#include <stdbool.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM        1
#define MODE_LOG     1
#define MODE_DENY    2
#define HOOK_OPEN    1
#define HOOK_EXEC    2
#define HOOK_WRITE   3 /* allow list: writing to an admitted file */
#define HOOK_MMAP    4 /* allow list: an unadmitted file becoming executable memory */
/* watched_cgroups value: MODE_* in the low bits, plus this flag when the box
 * runs only what exec_admit lists for it (#4009). */
#define MODE_MASK        3
#define FLAG_EXEC_ALLOW  4
#define FMODE_WRITE      2
#define FMODE_BACKING    (1 << 25) /* opened on behalf of another file, as overlayfs does */
#define PROT_READ        1
#define PROT_EXEC        4
#define READ_IMPLIES_EXEC 0x0400000 /* a task personality flag */
#define MNT_NOEXEC       0x04 /* vfsmount mnt_flags */
#define SB_I_NOEXEC      0x02 /* super_block s_iflags */
/* deny_inodes value: which operations are refused on the listed file. */
#define OP_OPEN      1
#define OP_EXEC      2
#define CGROUP_LEVELS 12
#define EVENT_WINDOW_NS 100000000ULL /* one event per (cgroup, inode, hook) per 100 ms */
#define RING_BYTES      (1 << 18)

struct super_block { __u32 s_dev; unsigned long s_iflags; } __attribute__((preserve_access_index));
struct vfsmount { int mnt_flags; struct super_block *mnt_sb; } __attribute__((preserve_access_index));
struct dentry { struct inode *d_inode; } __attribute__((preserve_access_index));
struct path { struct vfsmount *mnt; struct dentry *dentry; } __attribute__((preserve_access_index));
struct inode { struct super_block *i_sb; unsigned long i_ino; } __attribute__((preserve_access_index));
struct file { unsigned int f_mode; struct inode *f_inode; struct path f_path; } __attribute__((preserve_access_index));
struct backing_file { struct file file; struct path user_path; } __attribute__((preserve_access_index));
struct linux_binprm { struct file *file; } __attribute__((preserve_access_index));
struct mm_struct { struct file *exe_file; } __attribute__((preserve_access_index));
struct task_struct { struct mm_struct *mm; unsigned int personality; } __attribute__((preserve_access_index));
struct vm_area_struct { struct file *vm_file; } __attribute__((preserve_access_index));

// A listed file, in one cgroup. Every field is naturally aligned, so the key has
// no padding holes and userspace and the kernel hash the same bytes.
struct inode_key {
	__u64 cgroup_id;
	__u32 dev; // kernel dev_t encoding: major<<20 | minor
	__u32 pad;
	__u64 ino;
};

// An executable allowed to touch a listed file in one cgroup.
struct allow_key {
	__u64 cgroup_id;
	__u32 dev;      // of the listed file
	__u32 exe_dev;  // of the caller's executable
	__u64 ino;      // of the listed file
	__u64 exe_ino;  // of the caller's executable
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
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096); __type(key, struct allow_key); __type(value, __u32); } allow_exes SEC(".maps");
// Files an allow-list box may execute or map executable (#4009).
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192); __type(key, struct inode_key); __type(value, __u32); } exec_admit SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, RING_BYTES); } decisions SEC(".maps");

// Bit L is set when some watched cgroup sits at depth L (root = 0). Written by
// userspace before the programs attach.
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } watch_levels SEC(".maps");

struct event_key {
	__u64 cgroup_id;
	__u64 ino;
	__u32 dev;
	__u32 hook;
};
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 4096); __type(key, struct event_key); __type(value, __u64); } last_event SEC(".maps");

enum { ST_DECISIONS, ST_EMITTED, ST_SUPPRESSED, ST_RING_FULL, ST_ALLOWED, ST_MAX };
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, ST_MAX); __type(key, __u32); __type(value, __u64); } stats SEC(".maps");

static __always_inline void bump(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &idx);
	if (v)
		(*v)++;
}

// Mode of the watched cgroup the caller is in, or 0. Only the depths in
// watch_levels are examined.
static __always_inline __u32 cgroup_mode(__u64 *matched)
{
	__u32 zero = 0;
	__u64 *mask = bpf_map_lookup_elem(&watch_levels, &zero);
	if (!mask || !*mask)
		return 0; // nothing watched anywhere
	__u64 m = *mask;

#pragma unroll
	for (int lvl = 0; lvl < CGROUP_LEVELS; lvl++) {
		if (!(m & (1ULL << lvl)))
			continue;
		__u64 id = bpf_get_current_ancestor_cgroup_id(lvl);
		if (!id)
			return 0; // shallower than every deeper published depth too
		__u32 *mode = bpf_map_lookup_elem(&watched_cgroups, &id);
		if (mode) {
			*matched = id;
			return *mode;
		}
	}
	return 0;
}

static __always_inline void record(struct inode_key *k, __u64 cg, __u32 hook, __u32 mode)
{
	struct event_key ek = {};
	ek.cgroup_id = cg;
	ek.ino = k->ino;
	ek.dev = k->dev;
	ek.hook = hook;

	__u64 now = bpf_ktime_get_ns();
	__u64 *last = bpf_map_lookup_elem(&last_event, &ek);
	if (last && now - *last < EVENT_WINDOW_NS) {
		bump(ST_SUPPRESSED);
		return;
	}
	bpf_map_update_elem(&last_event, &ek, &now, BPF_ANY);

	struct decision *d = bpf_ringbuf_reserve(&decisions, sizeof(*d), 0);
	if (!d) {
		bump(ST_RING_FULL);
		return;
	}
	d->pid = bpf_get_current_pid_tgid() >> 32;
	d->hook = hook;
	d->denied = mode == MODE_DENY;
	d->dev = k->dev;
	d->ino = k->ino;
	d->cgroup_id = cg;
	bpf_get_current_comm(&d->comm, sizeof(d->comm));
	// Do not wake the reader per event: it drains on a timer. Force a wakeup
	// only when the ring is more than half full.
	__u64 flags = BPF_RB_NO_WAKEUP;
	if (bpf_ringbuf_query(&decisions, BPF_RB_AVAIL_DATA) > RING_BYTES / 2)
		flags = BPF_RB_FORCE_WAKEUP;
	bpf_ringbuf_submit(d, flags);
	bump(ST_EMITTED);
}

// True when the caller's executable is on the allow list for this listed file
// in this cgroup. A caller with no mm (a kernel thread) has no executable and
// is therefore never allowed: for a deny list that is the conservative answer.
static __always_inline bool exe_allowed(const struct inode_key *k)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct file *exe = BPF_CORE_READ(task, mm, exe_file);
	if (!exe)
		return false;
	struct allow_key ak = {};
	ak.cgroup_id = k->cgroup_id;
	ak.dev = k->dev;
	ak.ino = k->ino;
	ak.exe_dev = BPF_CORE_READ(exe, f_inode, i_sb, s_dev);
	ak.exe_ino = BPF_CORE_READ(exe, f_inode, i_ino);
	return bpf_map_lookup_elem(&allow_exes, &ak) != NULL;
}

// The one decision function every hook calls. The deny list governs open and
// exec. In an allow-list box (#4009) three more things are refused: executing a
// file that is not admitted, mapping one executable (so "ld.so ./copy" is no way
// round), and opening an admitted file for writing (so its content stays what
// was admitted).
static __always_inline int decide_on(struct file *f, struct inode *inode, __u32 hook)
{
	__u64 cg = 0;
	__u32 val = cgroup_mode(&cg);
	if (!val)
		return 0; // not a watched box: untouched
	__u32 mode = val & MODE_MASK;
	bool allow_list = val & FLAG_EXEC_ALLOW;
	if (hook == HOOK_MMAP && !allow_list)
		return 0;

	struct inode_key k = {};
	k.cgroup_id = cg;
	k.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	k.ino = BPF_CORE_READ(inode, i_ino);

	// The deny list. A listing names the operations it governs: a file listed
	// for EXEC only stays readable. (A file listed for OPEN cannot be executed
	// either: exec opens it through the open hook.)
	__u32 *ops = hook == HOOK_MMAP ? 0 : bpf_map_lookup_elem(&deny_inodes, &k);
	if (ops && (*ops & (hook == HOOK_EXEC ? OP_EXEC : OP_OPEN))) {
		if (!exe_allowed(&k))
			goto refuse;
		bump(ST_ALLOWED);
	}

	if (!allow_list)
		return 0;
	bool admitted = bpf_map_lookup_elem(&exec_admit, &k) != NULL;
	if (hook == HOOK_OPEN) {
		if (!admitted || !(BPF_CORE_READ(f, f_mode) & FMODE_WRITE))
			return 0;
		hook = HOOK_WRITE;
	} else if (admitted) {
		return 0;
	}

refuse:
	bump(ST_DECISIONS);
	record(&k, cg, hook, mode);
	return mode == MODE_DENY ? -EPERM : 0;
}

static __always_inline int decide(struct file *f, __u32 hook)
{
	return decide_on(f, BPF_CORE_READ(f, f_inode), hook);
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

// The inode of the file the process opened, for the file behind a mapping. Under
// overlayfs that is a backing file on the underlying file system, while the
// admitted key is the overlay's. Since 6.8 the opened path is user_path; before
// that it is the backing file's own f_path.
static __always_inline struct inode *mapped_inode(struct file *f)
{
	struct backing_file *bf = (struct backing_file *)f;
	if ((BPF_CORE_READ(f, f_mode) & FMODE_BACKING) && bpf_core_field_exists(bf->user_path))
		return BPF_CORE_READ(bf, user_path.dentry, d_inode);
	return BPF_CORE_READ(f, f_path.dentry, d_inode);
}

// Whether security_mmap_file's caller will get an executable mapping. That
// function is given the protection asked for; under READ_IMPLIES_EXEC the kernel
// adds PROT_EXEC to a read mapping itself, except on a noexec mount (mmap_prot).
// The other hooks below are handed the protection after that adjustment.
static __always_inline bool maps_executable(struct file *file, unsigned long prot)
{
	if (prot & PROT_EXEC)
		return true;
	if (!(prot & PROT_READ))
		return false;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!(BPF_CORE_READ(task, personality) & READ_IMPLIES_EXEC))
		return false;
	return !(BPF_CORE_READ(file, f_path.mnt, mnt_flags) & MNT_NOEXEC) &&
	       !(BPF_CORE_READ(file, f_path.mnt, mnt_sb, s_iflags) & SB_I_NOEXEC);
}

// Execute permission added to an existing mapping is the same act as mapping the
// file executable. Anonymous memory has no file and stays out of scope. Any
// mprotect asking for PROT_EXEC on an unadmitted file is refused, including on a
// mapping that was already executable before the list was armed.
static __always_inline int decide_mprotect(struct vm_area_struct *vma, unsigned long prot)
{
	if (!(prot & PROT_EXEC))
		return 0;
	struct file *file = BPF_CORE_READ(vma, vm_file);
	if (!file)
		return 0;
	return decide_on(file, mapped_inode(file), HOOK_MMAP);
}

SEC("fmod_ret/security_mmap_file")
int BPF_PROG(deny_mmap, struct file *file, unsigned long prot, unsigned long flags, int ret)
{
	if (ret)
		return ret;
	if (!file || !maps_executable(file, prot))
		return 0; // anonymous, or not executable
	return decide(file, HOOK_MMAP);
}

SEC("fmod_ret/security_file_mprotect")
int BPF_PROG(deny_mprotect, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot, int ret)
{
	if (ret)
		return ret;
	return decide_mprotect(vma, prot);
}

// The BPF-LSM entry points (#4008): the same decision function, attached where
// "bpf" is in the active LSM list. ret is an earlier BPF program's answer.
SEC("lsm/file_open")
int BPF_PROG(lsm_deny_open, struct file *file, int ret)
{
	if (ret)
		return ret;
	return decide(file, HOOK_OPEN);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(lsm_deny_exec, struct linux_binprm *bprm, int ret)
{
	if (ret)
		return ret;
	return decide(BPF_CORE_READ(bprm, file), HOOK_EXEC);
}

SEC("lsm/mmap_file")
int BPF_PROG(lsm_deny_mmap, struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags, int ret)
{
	if (ret)
		return ret;
	if (!file || !(prot & PROT_EXEC))
		return 0;
	return decide(file, HOOK_MMAP);
}

SEC("lsm/file_mprotect")
int BPF_PROG(lsm_deny_mprotect, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot, int ret)
{
	if (ret)
		return ret;
	return decide_mprotect(vma, prot);
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
