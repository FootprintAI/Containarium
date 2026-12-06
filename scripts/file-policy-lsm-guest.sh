#!/usr/bin/env bash
# Runs INSIDE the throwaway VM of ebpf-load.yml's file-policy-lsm job (#4008),
# as root, on a kernel booted with "bpf" in its LSM list. Both entry points
# attach there, so the same two suites run once through each:
#   - the netbpf TestFilePolicy_* load tests (prebuilt test binary), and
#   - experimental/ebpf-fmodret/test.sh (hardlink, rename, io_uring, detach).
# Args: <repo dir> <expected Go test count> <expected script pass count>.
# Writes <repo>/lsm-vm.ok only if everything passed.
set -euo pipefail
repo=$1 want_go=$2 want_sh=$3
cd "$repo"

mountpoint -q /sys/kernel/security || mount -t securityfs securityfs /sys/kernel/security
mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
lsms=$(cat /sys/kernel/security/lsm)
echo "kernel: $(uname -r)  lsm: $lsms"
case ",$lsms," in
  *,bpf,*) ;;
  *) echo "FAIL: bpf is not in the LSM list, so this run would prove nothing about BPF-LSM"; exit 1 ;;
esac

for hook in bpf-lsm fmod_ret; do
  echo "==== netbpf load tests through $hook"
  (cd internal/netbpf && CONTAINARIUM_TEST_FILE_HOOK=$hook "$repo/netbpf.test" \
    -test.run '^TestFilePolicy_' -test.v -test.count=1 -test.timeout 8m) | tee "go-$hook.log"
  got=$(grep -c '^--- PASS: TestFilePolicy_' "go-$hook.log" || true)
  [ "$got" = "$want_go" ] || { echo "FAIL: $got load tests passed through $hook, expected $want_go"; exit 1; }
  if grep -q -- '--- SKIP' "go-$hook.log"; then echo "FAIL: a load test skipped through $hook"; exit 1; fi

  echo "==== prototype suite through $hook"
  FMODRET_HOOKS=$hook FMODRET_OBJ="$repo/internal/netbpf/fmodret.bpf.o" FMODRET_LOADER="$repo/fmodret-loader" \
    FMODRET_URING="$repo/uringopen" ./experimental/ebpf-fmodret/test.sh 2>&1 | tee "sh-$hook.log"
  grep -q "^SUMMARY pass=${want_sh} fail=0$" "sh-$hook.log" || { echo "FAIL: suite through $hook"; exit 1; }
done
touch lsm-vm.ok
