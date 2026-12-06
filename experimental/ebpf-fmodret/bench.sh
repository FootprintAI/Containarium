#!/usr/bin/env bash
# Overhead of the fmod_ret hooks. Run ONLY on a machine with its own kernel that
# you may reboot (the hook is kernel-wide); refuses inside a container.
#
# Configurations, each for open+close and for fork+exec+wait:
#   A  baseline            no hook loaded
#   B  hook, outside       hook loaded, caller NOT in the watched cgroup. This is
#                          what every other process on the host pays.
#   C  hook, inside        caller in the watched cgroup, file/binary not listed
#   D  hook, listed, log   caller in the cgroup, target listed, log mode (records)
#   E  hook, listed, deny  caller in the cgroup, target listed, deny mode (EPERM)
# Rounds interleave the configurations (A B C D, then E, repeat) so drift hits
# them all; the report is the median of ROUNDS with the min-max spread. Counts are
# asserted: E must refuse every operation and the others must allow every one, so
# a configuration cannot silently measure a different path than it claims.
#
# Env: ROUNDS (5)  N_OPEN (1000000)  N_EXEC (1500)
#      FMODRET_OBJ FMODRET_LOADER FMODRET_BENCH  prebuilt artifacts (else built here)
# SC2015: deliberate. SC2317: inside/outside are called through "$where".
# shellcheck disable=SC2015,SC2317
set -u
cd "$(dirname "$0")" || exit 2
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
if systemd-detect-virt --container -q 2>/dev/null; then
  echo "REFUSING: this is a container; the hook would attach to a kernel shared with other tenants" >&2; exit 2
fi
ROUNDS=${ROUNDS:-5}; N_OPEN=${N_OPEN:-1000000}; N_EXEC=${N_EXEC:-1500}
W=$(mktemp -d); CG=/sys/fs/cgroup/fmodret-bench; LP=""; fail=0
trap '[ -n "$LP" ] && kill $LP 2>/dev/null; wait 2>/dev/null; rmdir $CG 2>/dev/null; rm -rf "$W"' EXIT
if [ -n "${FMODRET_OBJ:-}" ] && [ -n "${FMODRET_LOADER:-}" ] && [ -n "${FMODRET_BENCH:-}" ]; then
  cp "$FMODRET_OBJ" "$W/fmodret.bpf.o"; cp "$FMODRET_LOADER" "$W/loader"; cp "$FMODRET_BENCH" "$W/openbench"
else
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/"$(uname -m)"-linux-gnu -c fmodret.bpf.c -o "$W/fmodret.bpf.o" || exit 2
  go build -o "$W/loader" ./loader || exit 2
  cc -O2 -Wall -o "$W/openbench" openbench.c || exit 2
fi
NCPU=$(nproc); BENCH_CPU=$((NCPU > 1 ? 1 : 0)); LOAD_CPU=0
mkdir -p $CG
echo secret > "$W/cred"; echo harmless > "$W/other"
cp /bin/true "$W/listed-bin"; cp /bin/true "$W/other-bin"
echo "kernel: $(uname -r)  cpus: $NCPU  bench cpu: $BENCH_CPU  loader cpu: $LOAD_CPU  rounds: $ROUNDS  n_open: $N_OPEN  n_exec: $N_EXEC"

start_loader() { # mode
  : > "$W/loader.log"
  taskset -c $LOAD_CPU "$W/loader" -obj "$W/fmodret.bpf.o" -cgroup $CG -mode "$1" -quiet \
    -deny "$W/cred" -deny "$W/listed-bin" >"$W/loader.log" 2>&1 & LP=$!
  for _ in $(seq 1 50); do grep -q "(ready)" "$W/loader.log" && return 0; sleep 0.1; done
  echo "loader did not become ready:"; cat "$W/loader.log"; exit 2
}
stop_loader() { kill $LP; wait $LP 2>/dev/null; LP=""; }
# grab_stats SESSION: keep the loader's final counters, and assert the event rate
# limit engaged (some events emitted, some suppressed), so a broken limiter cannot
# hide behind good-looking numbers.
grab_stats() {
  local line em su
  line=$(grep '^stats ' "$W/loader.log" | tail -1)
  echo "$1 $line" >> "$W/stats.txt"
  em=$(sed -n 's/.*emitted=\([0-9]*\).*/\1/p' <<<"$line"); su=$(sed -n 's/.*suppressed=\([0-9]*\).*/\1/p' <<<"$line")
  if [ -z "$em" ] || [ "$em" -lt 1 ] || [ "$su" -lt 1 ]; then
    echo "SANITY-FAIL $1: rate limit did not engage ('$line')"; fail=1
  fi
}
inside()  { sh -c "echo \$\$ > $CG/cgroup.procs; exec taskset -c $BENCH_CPU \"\$@\"" _ "$@"; }
outside() { taskset -c "$BENCH_CPU" "$@"; }

# measure KIND CONFIG WHERE(inside|outside) PATH N EXPECT(allow|refuse)
measure() {
  local kind=$1 cfg=$2 where=$3 path=$4 n=$5 expect=$6 out ns ok refused
  "$where" "$W/openbench" "$kind" "$path" $((n / 10)) >/dev/null   # warm-up, untimed
  out=$("$where" "$W/openbench" "$kind" "$path" "$n")
  ns=$(sed -n 's/.*ns_per_op=\([0-9.]*\).*/\1/p' <<<"$out")
  ok=$(sed -n 's/.*ok=\([0-9]*\).*/\1/p' <<<"$out"); refused=$(sed -n 's/.*refused=\([0-9]*\).*/\1/p' <<<"$out")
  if { [ "$expect" = allow ] && [ "$refused" != 0 ]; } || { [ "$expect" = refuse ] && [ "$ok" != 0 ]; } || [ -z "$ns" ]; then
    echo "SANITY-FAIL $kind $cfg: expected $expect, got '$out'"; fail=1
  fi
  echo "$ns" >> "$W/$kind.$cfg"
}

for r in $(seq 1 "$ROUNDS"); do
  echo "round $r/$ROUNDS"
  measure open A outside "$W/other" "$N_OPEN" allow
  measure exec A outside "$W/other-bin" "$N_EXEC" allow
  start_loader log
  measure open B outside "$W/other"  "$N_OPEN" allow
  measure exec B outside "$W/other-bin" "$N_EXEC" allow
  measure open C inside  "$W/other"  "$N_OPEN" allow
  measure exec C inside  "$W/other-bin" "$N_EXEC" allow
  measure open D inside  "$W/cred"   "$N_OPEN" allow
  measure exec D inside  "$W/listed-bin" "$N_EXEC" allow
  stop_loader; grab_stats log
  start_loader deny
  measure open E inside  "$W/cred"   "$N_OPEN" refuse
  measure exec E inside  "$W/listed-bin" "$N_EXEC" refuse
  stop_loader; grab_stats deny
done

median() { sort -n "$1" | awk '{a[NR]=$1} END{print (NR%2)?a[(NR+1)/2]:(a[NR/2]+a[NR/2+1])/2}'; }
desc() { case $1 in
  A) echo "baseline, no hook";; B) echo "hook loaded, caller outside the cgroup";;
  C) echo "in cgroup, target not listed";; D) echo "in cgroup, listed, log mode";;
  E) echo "in cgroup, listed, deny mode";; esac; }
report() {
  echo "### fmod_ret overhead on $(uname -r) ($ROUNDS rounds, median, min-max)"
  for kind in open exec; do
    base=$(median "$W/$kind.A")
    echo; echo "**$kind** ($([ $kind = open ] && echo "open+close, $N_OPEN ops/round" || echo "fork+exec+wait, $N_EXEC ops/round"))"; echo
    echo "| config | median ns/op | min-max | delta vs A |"; echo "|---|---|---|---|"
    for cfg in A B C D E; do
      m=$(median "$W/$kind.$cfg"); lo=$(sort -n "$W/$kind.$cfg" | head -1); hi=$(sort -n "$W/$kind.$cfg" | tail -1)
      awk -v c="$cfg" -v d="$(desc $cfg)" -v m="$m" -v lo="$lo" -v hi="$hi" -v b="$base" \
        'BEGIN{printf "| %s %s | %.0f | %.0f-%.0f | %+.0f ns (%+.1f%%) |\n", c, d, m, lo, hi, m-b, (m-b)*100/b}'
    done
  done
}
report | tee "$W/report.md"
{ echo; echo "Event counters from the loader, last round of each session:"; echo '```'
  grep '^log ' "$W/stats.txt" | tail -1; grep '^deny ' "$W/stats.txt" | tail -1; echo '```'; } | tee -a "$W/report.md"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && cat "$W/report.md" >> "$GITHUB_STEP_SUMMARY"
[ "$fail" = 0 ] && echo "BENCH-OK" || echo "BENCH-SANITY-FAILED"
exit $fail
