#!/usr/bin/env bash
# Runs INSIDE the throwaway VM of ebpf-load.yml, as root: the WAF steering
# go/no-go tests (#4062) and the in-host WAF datapath tests (#4084) from the
# prebuilt netbpf and server test binaries, on the VM's kernel. It changes bridge, nftables and routing state, so do not run it on a
# host that matters.
# Args: <repo dir> <expected steering tests> <expected datapath tests>. Writes
# <repo>/waf-steer-vm.ok only if exactly that many of each passed.
set -euo pipefail
repo=$1 want=$2 want_datapath=$3
mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
mountpoint -q /sys/fs/bpf || mount -t bpf none /sys/fs/bpf
echo "kernel: $(uname -r)"
cd "$repo/internal/netbpf"
"$repo/netbpf.test" -test.run '^TestWAFSteer_' -test.v -test.count=1 -test.timeout 5m | tee "$repo/waf-steer-vm.log"
got=$(grep -c '^--- PASS: TestWAFSteer_' "$repo/waf-steer-vm.log" || true)
[ "$got" = "$want" ] || { echo "FAIL: $got WAF steering tests passed, expected $want"; exit 1; }
cd "$repo/internal/server"
"$repo/server.test" -test.run '^TestWAFDatapath_' -test.v -test.count=1 -test.timeout 8m | tee "$repo/waf-datapath-vm.log"
got=$(grep -c '^--- PASS: TestWAFDatapath_' "$repo/waf-datapath-vm.log" || true)
[ "$got" = "$want_datapath" ] || { echo "FAIL: $got WAF datapath tests passed, expected $want_datapath"; exit 1; }
touch "$repo/waf-steer-vm.ok"
