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
W=$(mktemp -d); CG=/sys/fs/cgroup/fmodret-test; CG2=/sys/fs/cgroup/fmodret-test2; CG3=/sys/fs/cgroup/fmodret-test3
trap 'kill $LP 2>/dev/null; wait $LP 2>/dev/null; rmdir $CG $CG2 $CG3 2>/dev/null; rm -rf "$W"' EXIT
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
mkdir -p $CG $CG2 $CG3
echo secret > "$W/cred"; echo harmless > "$W/other"; cp /bin/true "$W/denied-bin"; cp /bin/true "$W/allowed-bin"
inbox(){ sh -c "echo \$\$ > $CG/cgroup.procs; exec \"\$@\"" _ "$@"; }
# inbox_in CGROUP CMD...: run CMD inside the given cgroup.
inbox_in(){ c=$1; shift; sh -c "echo \$\$ > $c/cgroup.procs; exec \"\$@\"" _ "$@"; }

# Phase 1: LOG mode records but allows.
"$W/loader" -hooks "${FMODRET_HOOKS:-fmod_ret}" -obj "$W/fmodret.bpf.o" -cgroup $CG -mode log -deny "$W/cred" -deny "$W/denied-bin" >"$W/log1" 2>&1 & LP=$!
sleep 1
inbox cat "$W/cred" >/dev/null 2>&1 && ok "log mode: open allowed" || bad "log mode blocked an open"
sleep 0.3; grep -q "denied=false" "$W/log1" && ok "log mode: decision recorded" || bad "log mode: no decision recorded"
kill $LP; wait $LP 2>/dev/null

# Phase 2: DENY mode.
"$W/loader" -hooks "${FMODRET_HOOKS:-fmod_ret}" -obj "$W/fmodret.bpf.o" -cgroup $CG -mode deny -deny "$W/cred" -deny "$W/denied-bin" >"$W/log2" 2>&1 & LP=$!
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
# Phase 3: per-box lists and the executable allow list (#4004). One loader, three
# boxes: CG lists the file and allows one executable; CG2 is policed but lists
# nothing; CG3 lists the same file with no exception. The same inode must be
# refused only where it is listed, and an allowed executable only where allowed.
echo shared-secret > "$W/shared"; cp /bin/cat "$W/allowed-reader"
"$W/loader" -hooks "${FMODRET_HOOKS:-fmod_ret}" -obj "$W/fmodret.bpf.o" \
  -box "cgroup=$CG;mode=deny;deny=$W/shared;allow=$W/shared:$W/allowed-reader" \
  -box "cgroup=$CG2;mode=deny" \
  -box "cgroup=$CG3;mode=deny;deny=$W/shared" >"$W/log3" 2>&1 & LP=$!
sleep 1
inbox_in $CG "$W/allowed-reader" "$W/shared" >/dev/null 2>&1 && ok "boxes: allowed executable reads the listed file" || bad "boxes: allowed executable was refused"
inbox_in $CG cat "$W/shared" >/dev/null 2>&1 && bad "boxes: another executable read the listed file" || ok "boxes: another executable is refused for the listed file"
inbox_in $CG2 cat "$W/shared" >/dev/null 2>&1 && ok "boxes: the same file opens in a box that does not list it" || bad "boxes: a file listed for another box was refused here"
inbox_in $CG3 cat "$W/shared" >/dev/null 2>&1 && bad "boxes: the file opened in a box that lists it" || ok "boxes: the same file is refused in a second box that lists it"
inbox_in $CG3 "$W/allowed-reader" "$W/shared" >/dev/null 2>&1 && bad "boxes: an exception from another box applied here" || ok "boxes: an allowed executable is allowed only in its own box"
kill $LP; wait $LP 2>/dev/null
# Phase 3b: a listing names the operations it governs (#4004). A binary listed
# for EXEC only must stay readable, and must be refused for exec.
cp /bin/true "$W/exec-only-bin"
"$W/loader" -hooks "${FMODRET_HOOKS:-fmod_ret}" -obj "$W/fmodret.bpf.o" -box "cgroup=$CG;mode=deny;deny=$W/exec-only-bin@exec" >"$W/log3b" 2>&1 & LP=$!
sleep 1
inbox cat "$W/exec-only-bin" >/dev/null 2>&1 && ok "ops: a file listed for exec only is still readable" || bad "ops: a file listed for exec only was refused for open"
inbox "$W/exec-only-bin" >/dev/null 2>&1 && bad "ops: a file listed for exec was executed" || ok "ops: a file listed for exec is refused for exec"
kill $LP; wait $LP 2>/dev/null
# Phase 4: detach on exit.
inbox cat "$W/renamed" >/dev/null 2>&1 && ok "after loader exit: hook gone" || bad "hook still active after loader exit"
summary
exit $fail
