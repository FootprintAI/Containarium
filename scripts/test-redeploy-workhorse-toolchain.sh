#!/usr/bin/env bash
# Prove redeploy-workhorse.sh reports the host's managed toolchain release
# (#3360): since v0.123.0 BUILD_TOOLS runs are refused without one, and a
# binary-only upgrade does not install it. `status` and a successful `deploy`
# share toolchain_report; this runs `status` against a temporary toolchain
# root, so it needs no root, no daemon and no network.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="$here/redeploy-workhorse.sh"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
fail=0

run_status() { CTN_TOOLCHAIN_ROOT="$1" CTN_BIN="$work/no-such-binary" bash "$script" status 2>&1; }

expect() { # <name> <output> <grep -E pattern> <want: present|absent>
  if printf '%s\n' "$2" | grep -qE -- "$3"; then found=present; else found=absent; fi
  if [ "$found" = "$4" ]; then echo "PASS: $1"; else echo "FAIL: $1 (pattern '$3' $found, want $4)"; printf '%s\n' "$2" | sed 's/^/    /'; fail=1; fi
}

# 1. No toolchain installed: warn, name the consequence and the doc.
out="$(run_status "$work/missing")"
expect "missing release warns" "$out" 'WARNING: no managed toolchain release' present
expect "missing release names BUILD_TOOLS" "$out" 'BUILD_TOOLS runs are refused' present
expect "missing release points at the doc" "$out" 'docs/MANAGED-TOOLCHAINS.md' present

# 2. A release installed: report it, no warning.
mkdir -p "$work/installed/releases/v0.123.0"
printf '{"schema_version":1,"release":"v0.123.0","arch":"amd64"}\n' > "$work/installed/releases/v0.123.0/manifest.json"
ln -s releases/v0.123.0 "$work/installed/current"
out="$(run_status "$work/installed")"
expect "installed release is reported" "$out" 'toolchain: .*releases/v0.123.0' present
expect "installed release does not warn" "$out" 'no managed toolchain release' absent

# 3. `rollback` moves the in-host WAF process back too (#4100). Fake root and
# systemctl; the health gate afterwards fails (no daemon), which is fine here.
mkdir -p "$work/fake" "$work/rb"
printf '#!/bin/sh\necho 0\n' > "$work/fake/id"
printf '#!/bin/sh\necho "systemctl $*" >> "%s"\n' "$work/rb/log" > "$work/fake/systemctl"
printf '#!/bin/sh\nexit 1\n' > "$work/fake/pgrep"
chmod +x "$work/fake/"*
: > "$work/rb/log"
printf '#!/bin/sh\n' > "$work/rb/containariumd"; chmod +x "$work/rb/containariumd"
cp "$work/rb/containariumd" "$work/rb/containariumd.bak-v0.1.0"
out="$(PATH="$work/fake:$PATH" CTN_BIN="$work/rb/containariumd" CTN_LOCK_FILE="$work/rb/lock" CTN_HEALTH_TIMEOUT=1 bash "$script" rollback 2>&1)"
calls="$(grep -E '^systemctl (try-)?restart' "$work/rb/log" | tr '\n' ';')"
expect "rollback restarts the WAF unit, then the daemon" "$calls" '^systemctl try-restart containarium-waf.service;systemctl restart containarium.service;' present

exit "$fail"
