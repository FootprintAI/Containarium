#!/usr/bin/env bash
# Run ONLY on a machine with its own kernel (a VM) that you may reboot. The hook
# is kernel-wide; it is inert unless a cgroup AND an inode are registered, and it
# detaches when the loader exits. Needs root, cgroup v2, clang, go, bpftool-free.
set -u
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
if systemd-detect-virt --container -q 2>/dev/null; then
  echo "REFUSING: this is a container; the hook would attach to a kernel shared with other tenants" >&2; exit 2
fi
fail=0; ok(){ echo "PASS  $*"; }; bad(){ echo "FAIL  $*"; fail=1; }
W=$(mktemp -d); CG=/sys/fs/cgroup/fmodret-test
trap 'kill $LP 2>/dev/null; wait $LP 2>/dev/null; rmdir $CG 2>/dev/null; rm -rf "$W"' EXIT
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/$(uname -m)-linux-gnu -c fmodret.bpf.c -o "$W/fmodret.bpf.o" || exit 2
go build -o "$W/loader" ./loader || exit 2
mkdir -p $CG
echo secret > "$W/cred"; cp /bin/true "$W/denied-bin"; cp /bin/true "$W/allowed-bin"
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
ln "$W/cred" "$W/hardlink"; inbox cat "$W/hardlink" >/dev/null 2>&1 && bad "deny: hardlink evaded" || ok "deny: hardlink still blocked"
mv "$W/cred" "$W/renamed"; inbox cat "$W/renamed" >/dev/null 2>&1 && bad "deny: rename evaded" || ok "deny: rename still blocked"
inbox "$W/denied-bin" >/dev/null 2>&1 && bad "deny: exec NOT blocked" || ok "deny: exec blocked"
inbox "$W/allowed-bin" >/dev/null 2>&1 && ok "deny: unlisted binary runs" || bad "deny: unlisted binary blocked"
cat "$W/renamed" >/dev/null 2>&1 && ok "outside the cgroup: open allowed" || bad "outside the cgroup was blocked"
"$W/denied-bin" >/dev/null 2>&1 && ok "outside the cgroup: exec allowed" || bad "outside the cgroup exec blocked"
sleep 0.3; grep -q "denied=true" "$W/log2" && ok "deny: decision recorded" || bad "deny: no decision recorded"
kill $LP; wait $LP 2>/dev/null
# Phase 3: detach on exit.
inbox cat "$W/renamed" >/dev/null 2>&1 && ok "after loader exit: hook gone" || bad "hook still active after loader exit"
exit $fail
