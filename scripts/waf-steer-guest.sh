#!/usr/bin/env bash
# Runs INSIDE the throwaway VM of ebpf-load.yml (#4062), as root: the WAF
# steering go/no-go tests from the prebuilt netbpf test binary, on the VM's
# kernel. It changes bridge, nftables and routing state, so do not run it on a
# host that matters.
# Args: <repo dir> <expected test count>. Writes <repo>/waf-steer-vm.ok only if
# exactly that many passed.
set -euo pipefail
repo=$1 want=$2
mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
echo "kernel: $(uname -r)"
cd "$repo/internal/netbpf"
"$repo/netbpf.test" -test.run '^TestWAFSteer_' -test.v -test.count=1 -test.timeout 5m | tee "$repo/waf-steer-vm.log"
got=$(grep -c '^--- PASS: TestWAFSteer_' "$repo/waf-steer-vm.log" || true)
[ "$got" = "$want" ] || { echo "FAIL: $got WAF steering tests passed, expected $want"; exit 1; }
touch "$repo/waf-steer-vm.ok"
