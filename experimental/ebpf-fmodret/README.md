# fmodret — prototype: deny file open and exec in the kernel, no BPF-LSM

Status: **prototype, not wired into the daemon.** Verified by CI on two real kernels (see below); not run on a real box, other kernels, or under the daemon.

`openwatch` and `execwatch` observe. This prototype attaches `fmod_ret` programs
to the same functions (`security_file_open`, `security_bprm_check`). A non-zero
return skips the function and is returned to the caller, so `-EPERM` denies the
open or exec before it happens. Unlike BPF-LSM it needs no `lsm=bpf` boot
parameter; it needs the BTF/trampoline stack `openwatch` already requires.

Matching is by (device, inode), not by name, so a hardlink or a rename of a
denied file is still denied (the documented blind spots of name matching).
Per-cgroup mode: `log` records and allows, `deny` returns `-EPERM`; nothing
matches until a cgroup and an inode are both registered.

## Run (only on a VM with its own kernel)

    sudo ./test.sh

CI runs it on every PR touching this directory (`.github/workflows/fmodret-load.yml`, Ubuntu 22.04 and 24.04 runners, each result stamped with the kernel it applies to).

`test.sh` refuses inside a container: the attach point is kernel-wide. It checks
log mode, deny mode, hardlink, rename, exec, an unlisted binary, a process
outside the cgroup, the decision stream, and detach on loader exit.

## What CI has answered (PR #3998)

On Ubuntu 22.04 (6.8) and 24.04 (7.0) runners:

- Both hooks attach and the verifier accepts the program.
- `test.sh` passes 16/16 (23 with the per-box, allow-list and per-operation checks of #4004): hardlink, rename, exec, an inline and an async
  (io-wq) io_uring open are all refused; unlisted targets and processes outside
  the cgroup are untouched; the hook detaches on loader exit.
- Overhead per open+close (shared VMs, `bench.sh`): unwatched caller roughly
  +50 to +150 ns, in-cgroup unlisted +220 to +280 ns, listed target +285 to
  +352 ns with the per-key event rate limit and no-wakeup submits.

## Still open

- Other kernels (older LTS, non-Azure, other distros) and lockdown modes.
- A real Incus box end to end, with the cgroup registered by the daemon.
- Per-hook exec cost (needs `bpf_stats`; a wall-clock loop cannot see it).
- Many distinct listed inodes (the rate limiter is an LRU of 4096 keys).
- Policy shape for production: an (exe, path) allow map so legitimate readers
  are not denied, exempting the box's init, and a typed per-box mode in proto.
