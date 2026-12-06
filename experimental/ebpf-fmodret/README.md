# fmodret — prototype: deny file open and exec in the kernel, no BPF-LSM

Status: **prototype, not wired into the daemon, never run on a kernel yet.**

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

## Open questions this must answer on a real kernel

- Does `fmod_ret` attach to both functions on the target kernels, and does the
  verifier accept the program?
- Does the test pass, including the hardlink and rename cases?
- io_uring opens (not covered by `test.sh`): are they denied?
- Overhead per open with and without a watched cgroup (compare `ebpf-load.yml`).
- Policy shape for production: an (exe, path) allow map so legitimate readers
  are not denied, exempting the box's init, and a typed per-box mode in proto.
