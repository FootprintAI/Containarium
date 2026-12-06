#!/usr/bin/env bash
# Run ONLY on a machine with its own kernel (a VM) that you may reboot. The hook
# is kernel-wide; it is inert unless a cgroup AND an inode are registered, and it
# detaches when the loader exits. Needs root, cgroup v2, clang, go, bpftool-free.
# SC2015: `A && ok || bad` is deliberate. ok() and bad() always return 0, so the
# fallback never runs after a passing check.
# shellcheck disable=SC2015
set -u
cd "$(dirname "$0")" || exit 2
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
if systemd-detect-virt --container -q 2>/dev/null; then
  echo "REFUSING: this is a container; the hook would attach to a kernel shared with other tenants" >&2; exit 2
fi
fail=0; npass=0; nfail=0
ok(){ echo "PASS  $*"; npass=$((npass+1)); }
bad(){ echo "FAIL  $*"; fail=1; nfail=$((nfail+1)); }
summary(){ echo "SUMMARY pass=$npass fail=$nfail"; }
W=$(mktemp -d); CG=/sys/fs/cgroup/fmodret-test
trap 'kill $LP 2>/dev/null; wait $LP 2>/dev/null; rmdir $CG 2>/dev/null; rm -rf "$W"' EXIT
# CI builds both as the unprivileged user and passes them in, so only the
# privileged part runs as root. Locally, with neither set, build here.
if [ -n "${FMODRET_OBJ:-}" ] && [ -n "${FMODRET_LOADER:-}" ]; then
  cp "$FMODRET_OBJ" "$W/fmodret.bpf.o"; cp "$FMODRET_LOADER" "$W/loader"
else
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/"$(uname -m)"-linux-gnu -c fmodret.bpf.c -o "$W/fmodret.bpf.o" || exit 2
  go build -o "$W/loader" ./loader || exit 2
fi
if [ -n "${FMODRET_URING:-}" ]; then
  cp "$FMODRET_URING" "$W/uringopen"
else
  cc -O2 -Wall -o "$W/uringopen" uringopen.c || exit 2
fi
echo "kernel: $(uname -r)  lsm: $(cat /sys/kernel/security/lsm 2>/dev/null)  btf: $(test -e /sys/kernel/btf/vmlinux && echo yes || echo NO)"
mkdir -p $CG
echo secret > "$W/cred"; echo harmless > "$W/other"; cp /bin/true "$W/denied-bin"; cp /bin/true "$W/allowed-bin"
inbox(){ sh -c "echo \$\$ > $CG/cgroup.procs; exec \"\$@\"" _ "$@"; }

# Phase 1: LOG mode records but allows.
"$W/loader" -obj "$W/fmodret.bpf.o" -cgroup $CG -mode log -deny "$W/cred" -deny "$W/denied-bin" >"$W/log1" 2>&1 & LP=$!
sleep 1
inbox cat "$W/cred" >/dev/null 2>&1 && ok "log mode: open allowed" || bad "log mode blocked an open"
sleep 0.3; grep -q "denied=false" "$W/log1" && ok "log mode: decision recorded" || bad "log mode: no decision recorded"
kill $LP; wait $LP 2>/dev/null

# Phase 2: DENY mode.
"$W/loader" -obj "$W/fmodret.bpf.o" -cgroup $CG -mode deny -deny "$W/cred" -deny "$W/denied-bin" >"$W/log2" 2>&1 & LP=$!
sleep 1
inbox cat "$W/cred" >/dev/null 2>&1 && bad "deny: open NOT blocked" || ok "deny: open blocked (EPERM)"
# Negative control: inside the watched cgroup, a file nobody listed still opens.
# Without it a hook that denied every open would pass every check above.
inbox cat "$W/other" >/dev/null 2>&1 && ok "deny: unlisted file still opens" || bad "deny: unlisted file blocked (hook is too broad)"
ln "$W/cred" "$W/hardlink"; inbox cat "$W/hardlink" >/dev/null 2>&1 && bad "deny: hardlink evaded" || ok "deny: hardlink still blocked"
mv "$W/cred" "$W/renamed"; inbox cat "$W/renamed" >/dev/null 2>&1 && bad "deny: rename evaded" || ok "deny: rename still blocked"
inbox "$W/denied-bin" >/dev/null 2>&1 && bad "deny: exec NOT blocked" || ok "deny: exec blocked"
inbox "$W/allowed-bin" >/dev/null 2>&1 && ok "deny: unlisted binary runs" || bad "deny: unlisted binary blocked"
cat "$W/renamed" >/dev/null 2>&1 && ok "outside the cgroup: open allowed" || bad "outside the cgroup was blocked"
"$W/denied-bin" >/dev/null 2>&1 && ok "outside the cgroup: exec allowed" || bad "outside the cgroup exec blocked"
# io_uring reaches security_file_open without an open(2) syscall, and the async
# variant runs it in an io-wq worker. $W/renamed is the denied inode.
for v in inline async; do
  out=$(inbox "$W/uringopen" "$W/renamed" "$v" 2>&1); rc=$?
  if [ $rc -eq 3 ]; then
    bad "deny: io_uring $v: io_uring unavailable, so this proves nothing ($out)"
  elif [ $rc -eq 1 ] && printf '%s' "$out" | grep -q "Operation not permitted"; then
    ok "deny: io_uring $v open blocked (EPERM)"
  else
    bad "deny: io_uring $v open NOT blocked (rc=$rc: $out)"
  fi
done
out=$(inbox "$W/uringopen" "$W/other" async 2>&1); rc=$?
[ $rc -eq 0 ] && ok "deny: io_uring open of an unlisted file works" || bad "deny: io_uring blocked an unlisted file (rc=$rc: $out)"
out=$("$W/uringopen" "$W/renamed" async 2>&1); rc=$?
[ $rc -eq 0 ] && ok "outside the cgroup: io_uring open allowed" || bad "outside the cgroup: io_uring open blocked (rc=$rc: $out)"
sleep 0.3; grep -q "denied=true" "$W/log2" && ok "deny: decision recorded" || bad "deny: no decision recorded"
kill $LP; wait $LP 2>/dev/null
# Phase 3: detach on exit.
inbox cat "$W/renamed" >/dev/null 2>&1 && ok "after loader exit: hook gone" || bad "hook still active after loader exit"
summary
exit $fail
