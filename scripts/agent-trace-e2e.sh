#!/usr/bin/env bash
# Real-box end-to-end for the agent task trace (#4384, design: the trace
# sections of docs/architecture/guardrail.md). Runs in
# .github/workflows/agent-trace-e2e.yml against a real Incus/ZFS backend, the
# real daemon with its embedded eBPF objects and a real Postgres, never on a
# developer machine: the exec telemetry it loads is kernel-wide.
#
# A scripted agent (test/e2e/agenttrace/scriptedagent) plays Claude Code's
# client in the box: it starts the hook command the daemon's managed drop-in
# names, the pinned hook binary, for each event, and runs Bash tool calls as
# its own children. No model is called and no API key is used. The hook scans
# through a fixture engine (test/e2e/guardrail/fixtureengine) that flags only
# the fixture literals and claims no detection quality; the mock engine
# (`guardrail engine serve --mock`) is refused by the hook by design.
#
# Needs: /tmp/containarium (daemon+CLI, -tags embed_bpf, CGO_ENABLED=0 so the
# daemon can pin itself into the box), /tmp/scriptedagent, /tmp/fixtureengine
# and /tmp/checktrace (static), Incus, psql/pg_dump, and in the environment
# POSTGRES_DSN, JWT_SECRET, NETPOLICY_OBJ and SERVER.
set -euo pipefail

CLI=(/tmp/containarium --server "$SERVER")
BOX=alice-container
USERNAME=alice
ENGINE_SOCK=/run/fixture-engine/engine.sock
WORK=/home/$USERNAME/work
OUT=/tmp/agent-trace-e2e
mkdir -p "$OUT"
RESULTS=0
pass() { echo "PASS  $*"; RESULTS=$((RESULTS + 1)); }
fail() { echo "FAIL  $*"; exit 1; }

in_box() { sudo incus exec "$BOX" -- "$@" </dev/null 2>&1; }

eventually() { # <seconds> <description> <command...>
  local secs=$1 what=$2; shift 2
  local i
  for ((i = 0; i < secs; i += 3)); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 3
  done
  fail "timed out after ${secs}s waiting for: $what"
}

# ---- daemon -----------------------------------------------------------------
# The engine address is inside the box; the daemon installs no engine (#3952).
# shellcheck disable=SC2024 # the log is written by the runner user on purpose
sudo -E env "PATH=$PATH" \
  "CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT=$NETPOLICY_OBJ" \
  "CONTAINARIUM_THREAT_SENTRY=1" \
  /tmp/containarium daemon --standalone --rest \
  --jwt-secret "$JWT_SECRET" --postgres "$POSTGRES_DSN" \
  --guardrail-hook-engine "unix://$ENGINE_SOCK" >>/tmp/daemon.log 2>&1 &
for ((i = 0; i < 60; i++)); do
  if "${CLI[@]}" list >/dev/null 2>&1; then break; fi
  sleep 3
done
"${CLI[@]}" list >/dev/null || fail "the daemon never answered the CLI"

# ---- box ----------------------------------------------------------------------
"${CLI[@]}" create "$USERNAME" --no-ssh-key --podman=false --disk 5GB --image "$CONTAINARIUM_LANE_IMAGE" \
  --wait --wait-timeout 10m

"${CLI[@]}" security sentry status | tee "$OUT/sentry-status.txt"
grep -q '^exec-telemetry: ok' "$OUT/sentry-status.txt" \
  || fail "exec telemetry is not running on this kernel: $(grep '^exec-telemetry' "$OUT/sentry-status.txt" || echo 'no exec-telemetry line')"
pass "sentry status reports exec-telemetry: ok (kernel $(uname -r))"

uid=$(in_box id -u "$USERNAME")
gid=$(in_box id -g "$USERNAME")
as_user=(sudo incus exec "$BOX" --user "$uid" --group "$gid" --env "HOME=/home/$USERNAME" --cwd "/home/$USERNAME" --)

# ---- the fixture engine, inside the box, as the box user ---------------------
sudo incus file push /tmp/fixtureengine "$BOX/usr/local/bin/fixtureengine" --mode 0755
sudo incus file push /tmp/scriptedagent "$BOX/usr/local/bin/scriptedagent" --mode 0755
sudo incus file push test/e2e/guardrail/testdata/marks.json "$BOX/usr/local/share/fixture-marks.json" --mode 0644
in_box systemd-run --unit=fixture-engine -p "User=$USERNAME" -p RuntimeDirectory=fixture-engine \
  -p RuntimeDirectoryMode=0755 /usr/local/bin/fixtureengine --listen "unix://$ENGINE_SOCK" \
  --marks /usr/local/share/fixture-marks.json >/dev/null
eventually 60 "the fixture engine's socket" in_box test -S "$ENGINE_SOCK"

# ---- the guardrail hook and the one-session trace switch ----------------------
"${CLI[@]}" guardrail dropin enable "$USERNAME" | tee "$OUT/dropin-enable.txt"
eventually 120 "the managed drop-in in the box" in_box test -f /etc/claude-code/managed-settings.d/containarium-guardrail.json
in_box grep -q '"unix:///run/fixture-engine/engine.sock"' /etc/claude-code/managed-settings.d/containarium-guardrail.json \
  || fail "the drop-in does not name the fixture engine"
pass "guardrail dropin enable installed the drop-in and the pinned hook binary"

"${CLI[@]}" guardrail dropin trace "$USERNAME" --one-session | tee "$OUT/trace-switch.txt"
eventually 60 "the trace switch file" in_box test -f /usr/local/lib/containarium-guardrail/trace
pass "guardrail dropin trace --one-session put the switch file in place"

# The exec watcher learns which boxes are in one-session mode on its reconcile
# pass (every 10 s); give it two.
sleep 25

# ---- the session ----------------------------------------------------------------
SESSION=$(cat /proc/sys/kernel/random/uuid)
P1=$(cat /proc/sys/kernel/random/uuid)
P2=$(cat /proc/sys/kernel/random/uuid)
E2E_PROMPT_CANARY="PROMPT-CANARY-$(openssl rand -hex 8)"
E2E_PROMPT_TEXT="$E2E_PROMPT_CANARY please run the setup check"
E2E_SECRET="e2e-canary-secret-$(openssl rand -hex 8)"
export E2E_PROMPT_CANARY E2E_PROMPT_TEXT E2E_SECRET
echo "session $SESSION, prompts $P1 $P2"
"${as_user[@]}" mkdir -p "$WORK" </dev/null

# A shell of the same user that is not the agent's, running across both
# prompts. Its programs must never be attributed to the agent.
# shellcheck disable=SC2016 # expands inside the box
"${as_user[@]}" /bin/sh -c 'i=0; while [ ! -e /tmp/e2e-non-agent.stop ] && [ $i -lt 300 ]; do /bin/echo e2e-non-agent-$i >/dev/null; i=$((i+1)); sleep 1; done' \
  </dev/null >/dev/null 2>&1 &
non_agent=$!
sleep 3

# shellcheck disable=SC2024 # the runner user writes the result on purpose
sudo incus exec "$BOX" --user "$uid" --group "$gid" --cwd "$WORK" \
  --env "HOME=/home/$USERNAME" --env "E2E_PROMPT_TEXT=$E2E_PROMPT_TEXT" --env "E2E_SECRET=$E2E_SECRET" -- \
  /usr/local/bin/scriptedagent -session "$SESSION" -prompt1 "$P1" -prompt2 "$P2" -work "$WORK" \
  </dev/null >"$OUT/agent.json" 2>"$OUT/agent.err" \
  || fail "the scripted agent's session did not run as scripted: $(cat "$OUT/agent.err")"
cat "$OUT/agent.json"
pass "the scripted agent ran two prompts through the real hook with no denial"

sleep 3
in_box touch /tmp/e2e-non-agent.stop >/dev/null
wait "$non_agent" || true

# ---- read the trace back ------------------------------------------------------
# Exec events wait for the box's hook rows to be collected (every 30 s, and a
# round counts only after a clean one), so a session's trace is filed within a
# few minutes. Read until every check passes, then keep that read.
read_trace() {
  "${CLI[@]}" audit trace "$BOX" --session "$SESSION" --json >"$OUT/session.json" &&
    "${CLI[@]}" audit trace "$BOX" --session "$SESSION" --prompt "$P1" --json >"$OUT/prompt1.json" &&
    "${CLI[@]}" audit trace "$BOX" --session "$SESSION" >"$OUT/session.txt"
}
check() {
  /tmp/checktrace -agent "$OUT/agent.json" -session "$OUT/session.json" -prompt1 "$OUT/prompt1.json" \
    -text "$OUT/session.txt" -forbid E2E_PROMPT_CANARY -forbid E2E_SECRET >"$OUT/check.txt" 2>&1
}
ok=""
for ((i = 0; i < 50; i++)); do
  if read_trace && check; then ok=yes; break; fi
  sleep 10
done
cat "$OUT/session.txt" || true
cat "$OUT/check.txt"
[ -n "$ok" ] || fail "the trace did not meet every check within 500s (failures above)"
while IFS= read -r line; do
  case "$line" in PASS\ *) RESULTS=$((RESULTS + 1)) ;; esac
done <"$OUT/check.txt"

# ---- nothing secret was stored anywhere in the database ----------------------
PGPASSWORD="test" pg_dump -h 127.0.0.1 -U containarium -d containarium --data-only >"$OUT/db.sql"
test -s "$OUT/db.sql" || fail "pg_dump wrote nothing"
grep -qF "$SESSION" "$OUT/db.sql" || fail "the session is not in the database dump: the dump checks nothing"
if grep -qF "$E2E_SECRET" "$OUT/db.sql"; then fail "the secret is stored in the database"; fi
if grep -qF "$E2E_PROMPT_CANARY" "$OUT/db.sql"; then fail "the prompt text is stored in the database"; fi
pass "neither the prompt text nor the secret is stored in the database"

echo "agent-trace e2e: $RESULTS checks passed"
