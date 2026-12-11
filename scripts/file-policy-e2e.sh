#!/usr/bin/env bash
# Real-box end-to-end for the file policy (#4007, design #4002). Runs in
# .github/workflows/file-policy-e2e.yml against a real Incus/ZFS backend, the
# real embedded fmod_ret object and the real daemon, never on a developer
# machine: the hooks it attaches are kernel-wide.
#
# Needs: /tmp/containarium (daemon+CLI built with -tags embed_bpf), Incus, and in
# the environment POSTGRES_DSN, JWT_SECRET, NETPOLICY_OBJ and SERVER.
set -euo pipefail

CLI=(/tmp/containarium --server "$SERVER")
RESULTS=0
pass() { echo "PASS  $*"; RESULTS=$((RESULTS + 1)); }
fail() { echo "FAIL  $*"; exit 1; }

# in_box <box> <command...>: run a command in a box, merging stderr.
in_box() { local b=$1; shift; sudo incus exec "$b" -- "$@" 2>&1; }

# eventually <seconds> <description> <command...>: poll until the command
# succeeds. The daemon reconciles every 10 s, so a policy change takes up to a
# pass to reach the kernel.
eventually() {
  local secs=$1 what=$2; shift 2
  local i
  for ((i = 0; i < secs; i += 3)); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 3
  done
  fail "timed out after ${secs}s waiting for: $what"
}

daemon_start() {
  local switch=$1
  local -a env=("PATH=$PATH"
    "CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT=$NETPOLICY_OBJ"
    "CONTAINARIUM_THREAT_SENTRY=1")
  if [ "$switch" = on ]; then env+=("CONTAINARIUM_FILE_POLICY_ENFORCE=1"); fi
  # shellcheck disable=SC2024 # the log is written by the runner user on purpose
  sudo -E env "${env[@]}" /tmp/containarium daemon --standalone --rest \
    --jwt-secret "$JWT_SECRET" --postgres "$POSTGRES_DSN" >>/tmp/daemon.log 2>&1 &
  local i
  for ((i = 0; i < 60; i++)); do
    if "${CLI[@]}" list >/dev/null 2>&1; then return 0; fi
    sleep 3
  done
  fail "the daemon never answered the CLI"
}

daemon_kill() {
  sudo pkill -KILL -f '/tmp/containarium daemon' || true
  sleep 2
}

set_policy() { # <mode> <entry>...
  local mode=$1; shift
  local -a args=(security file-policy set --mode "$mode" --container alice-container)
  local e
  for e in "$@"; do args+=(--entry "$e"); done
  "${CLI[@]}" "${args[@]}"
}

# ---- daemon with the enforce switch ---------------------------------------
daemon_start on

# ---- boxes --------------------------------------------------------------
for t in alice bob; do
  # --wait: a remote create is async (#4236); in_box below needs the finished box.
  "${CLI[@]}" create "$t" --no-ssh-key --podman=false --disk 5GB --image "$CONTAINARIUM_LANE_IMAGE" \
    --wait --wait-timeout 10m
done
for b in alice-container bob-container; do
  in_box "$b" sh -c 'echo hunter2 > /root/secret'
done

"${CLI[@]}" security sentry status | tee /tmp/sentry-status.txt
grep -q '^file-policy: ok' /tmp/sentry-status.txt \
  || fail "the file policy is not running on this kernel: $(grep '^file-policy' /tmp/sentry-status.txt || echo 'no file-policy line')"
pass "sentry status reports file-policy: ok"

# Negative control: with no policy at all, the open works. If this ever fails the
# refusals below prove nothing about the policy.
out=$(in_box alice-container cat /root/secret) || fail "control: an unlisted open failed: $out"
pass "control: no policy, the open works"

# ---- LOG_ONLY: records, refuses nothing -----------------------------------
set_policy log-only open:/root/secret exec:/usr/bin/tac
logged_open() {
  in_box alice-container cat /root/secret >/dev/null
  "${CLI[@]}" security file-policy events --since 10m --container alice-container --json | grep -q 'FILE_POLICY_DECISION_LOGGED'
}
eventually 120 "a LOGGED decision for a listed open" logged_open
pass "LOG_ONLY: the open succeeds and is recorded"
finding_exists() { "${CLI[@]}" security findings --json | grep -q 'FILE_POLICY_MATCH'; }
eventually 60 "a FILE_POLICY_MATCH finding" finding_exists
pass "LOG_ONLY: one finding raised"

# ---- ENFORCE + switch: refuses ---------------------------------------------
set_policy enforce open:/root/secret=/usr/bin/head exec:/usr/bin/tac
refused_open() {
  out=$(in_box alice-container cat /root/secret) && return 1
  echo "$out" | grep -qi 'operation not permitted'
}
eventually 120 "the listed open to be refused with EPERM" refused_open
pass "ENFORCE: a listed open is refused with EPERM"

out=$(in_box alice-container head -c 7 /root/secret) || fail "the allowed program was refused: $out"
pass "ENFORCE: the allowed executable still reads the file"

in_box alice-container ln /root/secret /root/secret.hl >/dev/null
out=$(in_box alice-container cat /root/secret.hl) && fail "a hardlink to the listed file was readable"
echo "$out" | grep -qi 'operation not permitted' || fail "hardlink: refused for another reason: $out"
pass "ENFORCE: a hardlink to the listed file is refused"

in_box alice-container mv /root/secret.hl /root/renamed >/dev/null
out=$(in_box alice-container cat /root/renamed) && fail "a renamed link to the listed file was readable"
echo "$out" | grep -qi 'operation not permitted' || fail "rename: refused for another reason: $out"
pass "ENFORCE: a renamed link is refused"

# Through a shell: incus exec itself prints nothing when the exec is refused, the shell reports the errno.
out=$(in_box alice-container sh -c '/usr/bin/tac /dev/null') && fail "the listed executable ran"
echo "$out" | grep -qi 'operation not permitted' || fail "exec: refused for another reason: $out"
pass "ENFORCE: a listed executable is refused"

in_box alice-container true >/dev/null || fail "the box's own exec path broke"
pass "ENFORCE: the box itself still works"

out=$(in_box bob-container cat /root/secret) || fail "a second box was affected: $out"
pass "ENFORCE: a second box is unaffected"

denied_event() { "${CLI[@]}" security file-policy events --since 10m --container alice-container --json | grep -q 'FILE_POLICY_DECISION_DENIED'; }
eventually 60 "a DENIED decision on the stream" denied_event
pass "ENFORCE: refusals appear on the event stream"

# ---- cost: bpf_stats per hook, stamped with the kernel (#4007) --------------
# Recorded, not thresholded: shared CI VMs are too noisy to gate on. The check
# is that the hooks actually ran, so a vanished hook cannot leave an empty table.
echo "kernel: $(uname -r)"
sudo sysctl -w kernel.bpf_stats_enabled=1 >/dev/null
before=$(sudo bpftool prog show --json)
# shellcheck disable=SC2016 # the loop must expand inside the box, not here
in_box alice-container sh -c 'for i in $(seq 1 2000); do head -c 1 /root/secret >/dev/null; done'
after=$(sudo bpftool prog show --json)
sudo sysctl -w kernel.bpf_stats_enabled=0 >/dev/null
cost() { # <json> <prog> <field>
  jq -r --arg n "$2" --arg f "$3" '[.[] | select(.name == $n) | .[$f] // 0] | add // 0' <<<"$1"
}
# The program names depend on the entry point the daemon chose (#4008).
hook=$(sed -n 's/^file-policy-hook: //p' /tmp/sentry-status.txt)
case "$hook" in
  bpf-lsm) open_prog=lsm_deny_open exec_prog=lsm_deny_exec ;;
  fmod_ret) open_prog=deny_open exec_prog=deny_exec ;;
  *) fail "sentry status names no file-policy hook path: '$hook'" ;;
esac
echo "file-policy hook: $hook"
for prog in "$open_prog" "$exec_prog"; do
  runs=$(( $(cost "$after" "$prog" run_cnt) - $(cost "$before" "$prog" run_cnt) ))
  ns=$(( $(cost "$after" "$prog" run_time_ns) - $(cost "$before" "$prog" run_time_ns) ))
  per=0; [ "$runs" -gt 0 ] && per=$((ns / runs))
  echo "bpf_stats $prog: runs=$runs avg=${per}ns (kernel $(uname -r))"
  if [ "$prog" = "$open_prog" ] && [ "$runs" -lt 2000 ]; then
    fail "$prog ran $runs times for 2000 opens: the hook is not on the open path"
  fi
done
pass "bpf_stats: the $hook open program ran for every open of the listed file"

# ---- exec allow list: a copy of a listed program is refused (#4009) --------
# The daemon pins the named programs plus their loader and libraries from the
# running box, so the box keeps working with only these admitted.
in_box bob-container cp /usr/bin/true /root/true.copy >/dev/null
in_box bob-container /root/true.copy >/dev/null || fail "the copy does not run before the list is set"
"${CLI[@]}" security file-policy set --mode enforce --container bob-container \
  --exec-allow /usr/bin/sh --exec-allow /usr/bin/true >/tmp/exec-allow.txt || fail "setting the allow list: $(cat /tmp/exec-allow.txt)"
cat /tmp/exec-allow.txt
grep -q 'libc.so' /tmp/exec-allow.txt || fail "the C library was not derived and pinned"
copy_refused() {
  local out
  out=$(in_box bob-container sh -c '/root/true.copy') && return 1
  echo "$out" | grep -qiE 'operation not permitted|permission denied'
}
eventually 120 "the copied program to be refused" copy_refused
pass "allow list: a copy of a listed program is refused"

out=$(in_box bob-container sh -c '/usr/bin/true') || fail "a listed program was refused: $out"
pass "allow list: a listed program still runs"

# shellcheck disable=SC2016 # the loop must expand inside the box, not here
out=$(in_box bob-container sh -c 'for l in /lib64/ld-linux*.so.* /lib/ld-linux*.so.*; do [ -x "$l" ] && exec "$l" /root/true.copy; done; echo no-loader') \
  && fail "the loader ran the copy: $out"
case "$out" in *no-loader*) fail "no loader found in the box" ;; esac
pass "allow list: the loader cannot run the copy either"

in_box bob-container sh -c 'echo x >> /usr/bin/true' >/dev/null && fail "a listed program could be written"
pass "allow list: a listed program cannot be written"

unlisted_event() { "${CLI[@]}" security file-policy events --since 10m --container bob-container | grep -q 'DENIED exec (unlisted file, inode'; }
eventually 60 "the refused copy on the event stream" unlisted_event
pass "allow list: the refusal is reported with the file's inode"

"${CLI[@]}" security file-policy clear bob-container >/dev/null
copy_runs() { in_box bob-container sh -c '/root/true.copy' >/dev/null; }
eventually 120 "the copy to run after the list is cleared" copy_runs
pass "allow list: clearing it restores the box"

# ---- the kernel decides, not the daemon: kill it and the hooks go ----------
daemon_kill
out=$(in_box alice-container cat /root/secret) || fail "still refused after the daemon was killed: $out"
pass "daemon killed: nothing is refused afterwards"

# ---- ENFORCE without the switch only records ------------------------------
daemon_start off
set_policy enforce open:/root/secret
logged_only() {
  in_box alice-container cat /root/secret >/dev/null || return 1
  "${CLI[@]}" security file-policy events --since 10m --container alice-container --json | grep -q 'FILE_POLICY_DECISION_LOGGED'
}
eventually 120 "ENFORCE without the switch to record, not refuse" logged_only
pass "ENFORCE without the daemon switch: recorded, not refused"

# ---- burst: the entry cap under load (#4007) ---------------------------
# 1000 distinct listed files (the API caps a policy at 1024 entries), each opened once, with the switch off (so every
# match is recorded, none refused). Counters are read from the daemon the way an
# operator would, and ring-full / suppressed are reported, not thresholded.
N=1000
in_box alice-container sh -c "mkdir -p /root/burst && i=1 && while [ \$i -le $N ]; do echo x > /root/burst/f\$i; i=\$((i+1)); done"
args=()
for ((i = 1; i <= N; i++)); do args+=(--entry "open:/root/burst/f$i"); done
"${CLI[@]}" security file-policy set --mode enforce --container alice-container "${args[@]}" >/dev/null
sleep 25 # one reconcile pass or two, so every inode is keyed
in_box alice-container sh -c "i=1; while [ \$i -le $N ]; do cat /root/burst/f\$i >/dev/null; i=\$((i+1)); done"
sleep 5
status=$("${CLI[@]}" security sentry status --json)
decisions=$(jq -r '.filePolicyCounters.decisions // "0"' <<<"$status")
echo "burst: files=$N decisions=$decisions emitted=$(jq -r '.filePolicyCounters.emitted // "0"' <<<"$status") suppressed=$(jq -r '.filePolicyCounters.suppressed // "0"' <<<"$status") ring_full=$(jq -r '.filePolicyCounters.ringFull // "0"' <<<"$status") (kernel $(uname -r))"
[ "$decisions" -ge "$N" ] || fail "the burst of $N listed opens produced only $decisions decisions"
pass "burst: $N listed opens each reached the hook"

echo "file-policy e2e: $RESULTS checks passed"
echo "$RESULTS" >/tmp/file-policy-e2e.count
