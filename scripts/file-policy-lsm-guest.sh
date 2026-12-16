#!/usr/bin/env bash
# Runs INSIDE the throwaway VM of ebpf-load.yml's file-policy-lsm job (#4008),
# as root, on a kernel booted with "bpf" in its LSM list. Both entry points
# attach there, so the same two suites run once through each:
#   - the netbpf TestFilePolicy_* load tests (prebuilt test binary), and
#   - experimental/ebpf-fmodret/test.sh (hardlink, rename, io_uring, detach).
# The openwatch load tests run once beside them, on this second kernel line.
# Args: <repo dir> <expected Go test count> <expected script pass count> [no-bpf].
# Writes <repo>/lsm-vm.ok only if everything passed. With "no-bpf" the VM was
# booted WITHOUT bpf in the list: the load tests run unforced and the loader
# must choose fmod_ret; it writes <repo>/nobpf-vm.ok.
set -euo pipefail
repo=$1 want_go=$2 want_sh=$3 mode=${4:-both}
cd "$repo"

mountpoint -q /sys/kernel/security || mount -t securityfs securityfs /sys/kernel/security
mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
lsms=$(cat /sys/kernel/security/lsm)
echo "kernel: $(uname -r)  lsm: $lsms"
run_go() { # <log> [forced hook]
  (cd internal/netbpf && CONTAINARIUM_TEST_FILE_HOOK="${2:-}" "$repo/netbpf.test" \
    -test.run '^TestFilePolicy_' -test.v -test.count=1 -test.timeout 8m) | tee "$1"
  local got
  got=$(grep -c '^--- PASS: TestFilePolicy_' "$1" || true)
  [ "$got" = "$want_go" ] || { echo "FAIL: $got load tests passed ($1), expected $want_go"; exit 1; }
  if grep -q -- '--- SKIP' "$1"; then echo "FAIL: a load test skipped ($1)"; exit 1; fi
}

has_bpf=no
case ",$lsms," in *,bpf,*) has_bpf=yes ;; esac
if [ "$mode" = no-bpf ]; then
  [ "$has_bpf" = no ] || { echo "FAIL: bpf is in the LSM list, so this boot cannot show the fmod_ret default"; exit 1; }
  run_go go-nobpf.log
  grep -q 'attached through fmod_ret' go-nobpf.log || { echo "FAIL: without bpf in the list the loader did not choose fmod_ret"; exit 1; }
  touch nobpf-vm.ok
  exit 0
fi
[ "$has_bpf" = yes ] || { echo "FAIL: bpf is not in the LSM list, so this run would prove nothing about BPF-LSM"; exit 1; }

# The openwatch object on this kernel line too (#4377): the runner's newer
# kernel accepted a build that Ubuntu's generic 6.8 verifier refuses, and a
# refused object takes the sensitive-name watch down with the workspace watch.
# fentry, not an LSM hook, so once is enough.
echo "==== openwatch load tests"
(cd internal/netbpf && "$repo/netbpf.test" -test.run '^(TestOpenWatch|TestWorkspaceWatch)_' \
  -test.v -test.count=1 -test.timeout 5m) | tee go-openwatch.log
grep -q '^--- PASS: TestOpenWatch_RealObjectLoadsAndAttaches ' go-openwatch.log || { echo "FAIL: the openwatch object did not load on $(uname -r)"; exit 1; }
if grep -q -- '--- SKIP' go-openwatch.log; then echo "FAIL: an openwatch load test skipped"; exit 1; fi

for hook in bpf-lsm fmod_ret; do
  echo "==== netbpf load tests through $hook"
  run_go "go-$hook.log" "$hook"

  echo "==== prototype suite through $hook"
  FMODRET_HOOKS=$hook FMODRET_OBJ="$repo/internal/netbpf/fmodret.bpf.o" FMODRET_LOADER="$repo/fmodret-loader" \
    FMODRET_URING="$repo/uringopen" ./experimental/ebpf-fmodret/test.sh 2>&1 | tee "sh-$hook.log"
  grep -q "^SUMMARY pass=${want_sh} fail=0$" "sh-$hook.log" || { echo "FAIL: suite through $hook"; exit 1; }
done
touch lsm-vm.ok
