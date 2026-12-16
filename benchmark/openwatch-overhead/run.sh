#!/usr/bin/env bash
# Measures what the openwatch program costs per file open (#4377): on a box
# with no workspace watch, on a box whose opens fall outside its watched
# prefix, and a 10,000 opens/s load on a watched box. Linux >= 5.11 with BTF,
# root, clang and Go. Runs the ebpf_load tests that hold the measurements.
set -euo pipefail
cd "$(dirname "$0")/../.."
make build-bpf
cd internal/netbpf
sudo -E env "PATH=$PATH" go test -tags=ebpf_load -count=1 -v \
  -run '^(TestOpenWatch_OverheadMeasurement|TestWorkspaceWatch_OverheadMeasurement|TestWorkspaceWatch_TenThousandOpensPerSecond)$' . \
  | grep -E 'overhead|opens in|^(--- |ok|FAIL)'
