#!/usr/bin/env bash
# Prove the remote install step of deploy-binary.sh keeps the previous binary
# as <bin>.old, checks health after the restart, and restores it on failure (#3060).
# Runs the real command from scripts/lib/deploy-install.sh against fake
# sudo/systemctl/curl, so it needs no host and no network.
# Only this fake systemctl exercises InvocationID; a real systemd is checked in
# the real-host verification pass (#3233, #3239), not in CI.
# Uses GNU `timeout` (coreutils): fine on Linux CI; macOS needs coreutils.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/deploy-install.sh
. "$here/lib/deploy-install.sh"

work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
mkdir -p "$work/fakebin"
cat > "$work/fakebin/sudo" <<'F'
#!/usr/bin/env bash
exec "$@"
F
cat > "$work/fakebin/systemctl" <<'F'
#!/usr/bin/env bash
echo "systemctl $*" >> "$FAKE_LOG"
# FAKE_START_OK=n: only the first n `start` calls succeed (restore-restart failure).
if [ "$1" = start ] && [ -n "${FAKE_START_OK:-}" ]; then
  n=$(grep -c '^systemctl start' "$FAKE_LOG")
  [ "$n" -le "$FAKE_START_OK" ] || exit 1
fi
# is-active: the unit is up on the first FAKE_ACTIVE_POLLS checks, then it has
# crashed. Binary content "good" never crashes (sentinel path, no health URL).
if [ "$1" = is-active ]; then
  grep -q good "$FAKE_BIN" && exit 0
  n=$(grep -c '^systemctl is-active' "$FAKE_LOG")
  [ "$n" -le "${FAKE_ACTIVE_POLLS:-1}" ]; exit $?
fi
# show -p InvocationID --value: a stable id, or a new one after the
# FAKE_RESTART_AFTER-th `show` call (the unit restarted between two probes).
if [ "$1" = show ]; then
  n=$(grep -c '^systemctl show' "$FAKE_LOG")
  # FAKE_SHOW_EMPTY=1: id unreadable on every call (empty output, exit 0).
  # FAKE_SHOW_FAIL_AFTER=n: from the (n+1)-th call on, show fails (exit 1, no output).
  [ -n "${FAKE_SHOW_EMPTY:-}" ] && exit 0
  if [ -n "${FAKE_SHOW_FAIL_AFTER:-}" ] && [ "$n" -gt "$FAKE_SHOW_FAIL_AFTER" ]; then exit 1; fi
  if [ -n "${FAKE_RESTART_AFTER:-}" ] && [ "$n" -gt "$FAKE_RESTART_AFTER" ]; then echo inv-2; else echo inv-1; fi
  exit 0
fi
exit 0
F
# curl succeeds only while the installed binary's content says "good".
# FAKE_HEALTH selects a /health body (#4812):
#   starting-then-fail  first FAKE_STARTING_POLLS answers are 200 starting:true, then curl fails
#   starting-then-ok    those answers, then 200 with starting:false
#   starting-always     every answer is 200 starting:true
#   old                 200 with no starting field
# An empty body on success is the older tests' stand-in for a finished start.
cat > "$work/fakebin/curl" <<'F'
#!/usr/bin/env bash
nfile="${FAKE_CURL_N:-}"
n=0
if [ -n "$nfile" ]; then
  n=$(cat "$nfile" 2>/dev/null || echo 0)
  n=$((n+1))
  echo "$n" > "$nfile"
fi
case "${FAKE_HEALTH:-}" in
  starting-then-fail)
    if [ "$n" -le "${FAKE_STARTING_POLLS:-1}" ]; then
      printf '%s\n' '{"status":"degraded","starting":true}'
      exit 0
    fi
    exit 1
    ;;
  starting-then-ok)
    if [ "$n" -le "${FAKE_STARTING_POLLS:-1}" ]; then
      printf '%s\n' '{"status":"degraded","starting":true}'
      exit 0
    fi
    printf '%s\n' '{"status":"ok","starting":false}'
    exit 0
    ;;
  starting-always)
    printf '%s\n' '{"status":"degraded","starting":true}'
    exit 0
    ;;
  old)
    printf '%s\n' '{"status":"ok"}'
    exit 0
    ;;
esac
grep -q good "$FAKE_BIN"
F
chmod +x "$work/fakebin/"*

pass=0; fail=0
ok() { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }

# run_case <name> <previous-content|-> <new-content> <want-rc>
run_case() {
  local name="$1" prev="$2" new="$3" want="$4" d="$work/$1"
  mkdir -p "$d/bin" "$d/pins"; : > "$d/log"; : > "$d/pins/ingress-7"
  [ "$prev" = "-" ] || printf '%s' "$prev" > "$d/bin/containariumd"
  printf '%s' "$new" > /tmp/containariumd.$$
  local cmd; cmd="$(NETPOLICY_PIN_DIR="$d/pins" BIN_DIR="$d/bin" SRC="/tmp/containariumd.$$" HEALTH_TRIES="${TRIES:-2}" HEALTH_INTERVAL=0 \
    deploy_install_cmd containarium ${URL-http://localhost:8080/health})"
  PATH="$work/fakebin:$PATH" FAKE_LOG="$d/log" FAKE_START_OK="${START_OK:-}" FAKE_BIN="$d/bin/containariumd" bash -c "$cmd" >"$d/out" 2>&1
  local rc=$?; rm -f /tmp/containariumd.$$
  CASE_DIR="$d"
  if { [ "$want" = 0 ] && [ $rc = 0 ]; } || { [ "$want" != 0 ] && [ $rc != 0 ]; }; then ok "$name: exit status ($rc)"; else bad "$name: exit status $rc, want $want"; fi
}

run_case healthy old-good new-good 0
[ "$(cat "$CASE_DIR/bin/containariumd")" = new-good ] && ok "healthy: new binary installed" || bad "healthy: new binary installed"
[ "$(cat "$CASE_DIR/bin/containariumd.old" 2>/dev/null)" = old-good ] && ok "healthy: previous binary kept as .old" || bad "healthy: previous binary kept as .old"

[ -e "$CASE_DIR/pins/ingress-7" ] && ok "healthy: pinned programs left alone" || bad "healthy: pinned programs left alone"

run_case unhealthy old-good new-bad 1
# A previous binary from before the pins would leave them deciding (#4099).
[ ! -e "$CASE_DIR/pins" ] && ok "unhealthy: pinned programs removed after the rollback" || bad "unhealthy: pinned programs removed after the rollback"
[ "$(grep -n 'systemctl start' "$CASE_DIR/log" | tail -1 | cut -d: -f1)" = "$(wc -l < "$CASE_DIR/log" | tr -d ' ')" ] && ok "unhealthy: nothing stops the restored daemon again" || bad "unhealthy: nothing stops the restored daemon again"
[ "$(cat "$CASE_DIR/bin/containariumd")" = old-good ] && ok "unhealthy: previous binary restored" || bad "unhealthy: previous binary restored"
[ "$(grep -c 'systemctl start' "$CASE_DIR/log")" -ge 2 ] && ok "unhealthy: service started again after restore" || bad "unhealthy: service started again after restore"
grep -q 'rolled back' "$CASE_DIR/out" && ok "unhealthy: says it rolled back" || bad "unhealthy: says it rolled back"

# The restored binary's restart fails: must not claim a rollback.
START_OK=1 run_case restart-fails old-good new-bad 1
if grep -q 'rolled back' "$CASE_DIR/out"; then bad "restart fails: must not say rolled back"; else ok "restart fails: does not claim a rollback"; fi
grep -q 'ROLLBACK FAILED' "$CASE_DIR/out" && ok "restart fails: reports the failed rollback" || bad "restart fails: reports the failed rollback"
[ -e "$CASE_DIR/pins/ingress-7" ] && ok "restart fails: pinned programs kept, nothing else is deciding" || bad "restart fails: pinned programs kept, nothing else is deciding"

# The restore itself (mv) fails: .old missing at restore time.
mkdir -p "$work/mvfail/bin"; : > "$work/mvfail/log"
cmd="$(BIN_DIR="$work/mvfail/bin" SRC="$work/mvfail/src" HEALTH_TRIES=1 HEALTH_INTERVAL=0 deploy_install_cmd containarium http://x)"
printf old-good > "$work/mvfail/bin/containariumd"; : > "$work/mvfail/src"
cat > "$work/fakebin/sudo2" <<'F'
#!/usr/bin/env bash
if [ "$1" = mv ]; then exit 1; fi
exec "$@"
F
chmod +x "$work/fakebin/sudo2"; mkdir -p "$work/mvbin"; cp "$work/fakebin/"{systemctl,curl} "$work/mvbin/"; cp "$work/fakebin/sudo2" "$work/mvbin/sudo"
PATH="$work/mvbin:$PATH" FAKE_LOG="$work/mvfail/log" FAKE_BIN="$work/mvfail/bin/containariumd" bash -c "$cmd" >"$work/mvfail/out" 2>&1; rc=$?
[ $rc != 0 ] && ok "mv fails: non-zero exit" || bad "mv fails: non-zero exit"
if grep -q 'rolled back' "$work/mvfail/out"; then bad "mv fails: must not say rolled back"; else ok "mv fails: does not claim a rollback"; fi
grep -q 'ROLLBACK FAILED' "$work/mvfail/out" && ok "mv fails: reports the failed rollback" || bad "mv fails: reports the failed rollback"

# Sentinel path (no health URL): the unit must stay active for the whole poll
# window. A binary that is active right after `systemctl start` and crashes a
# moment later must roll back (#3108).
URL= TRIES=4 run_case sentinel-healthy old-good new-good 0
[ "$(cat "$CASE_DIR/bin/containariumd")" = new-good ] && ok "sentinel healthy: new binary stays" || bad "sentinel healthy: new binary stays"
[ "$(grep -c 'systemctl is-active' "$CASE_DIR/log")" -ge 4 ] && ok "sentinel healthy: polled for the whole window" || bad "sentinel healthy: polled for the whole window"

URL= TRIES=4 run_case sentinel-crash old-good new-bad 1
[ "$(cat "$CASE_DIR/bin/containariumd")" = old-good ] && ok "sentinel crash after start: previous binary restored" || bad "sentinel crash after start: previous binary restored"
grep -q 'rolled back' "$CASE_DIR/out" && ok "sentinel crash after start: says it rolled back" || bad "sentinel crash after start: says it rolled back"

URL= TRIES=4 FAKE_ACTIVE_POLLS=0 run_case sentinel-dead-on-start old-good new-bad 1
[ "$(cat "$CASE_DIR/bin/containariumd")" = old-good ] && ok "sentinel never active: previous binary restored" || bad "sentinel never active: previous binary restored"

# The last in-loop probe passes and the unit dies during the final sleep: the
# window is watched to its end, so this must roll back.
URL= TRIES=4 FAKE_ACTIVE_POLLS=4 run_case sentinel-dies-after-last-probe old-good new-bad 1
[ "$(cat "$CASE_DIR/bin/containariumd")" = old-good ] && ok "sentinel dies after the last in-loop probe: previous binary restored" || bad "sentinel dies after the last in-loop probe: previous binary restored"

# A unit that crashed and was restarted by systemd between two probes looks
# active on every probe; a changed InvocationID is what gives it away.
URL= TRIES=4 FAKE_RESTART_AFTER=2 run_case sentinel-restarted-between-probes old-good new-good 1
[ "$(cat "$CASE_DIR/bin/containariumd")" = old-good ] && ok "sentinel restarted between probes: previous binary restored" || bad "sentinel restarted between probes: previous binary restored"
grep -q 'rolled back' "$CASE_DIR/out" && ok "sentinel restarted between probes: says it rolled back" || bad "sentinel restarted between probes: says it rolled back"

# An unreadable InvocationID must not fail a healthy unit: when the id is empty
# at record time the check degrades to is-active alone (empty == empty). It must
# still catch a crash through is-active (#3239).
URL= TRIES=4 FAKE_SHOW_EMPTY=1 run_case sentinel-id-unreadable-healthy old-good new-good 0
[ "$(cat "$CASE_DIR/bin/containariumd")" = new-good ] && ok "sentinel id unreadable at record time: healthy unit keeps the new binary" || bad "sentinel id unreadable at record time: healthy unit keeps the new binary"
URL= TRIES=4 FAKE_SHOW_EMPTY=1 run_case sentinel-id-unreadable-crash old-good new-bad 1
[ "$(cat "$CASE_DIR/bin/containariumd")" = old-good ] && ok "sentinel id unreadable at record time: crash still rolls back via is-active" || bad "sentinel id unreadable at record time: crash still rolls back via is-active"

# An id that was recorded and then cannot be read mid-window is an unverifiable
# unit, not a healthy one: roll back rather than pass on is-active alone (#3239).
URL= TRIES=4 FAKE_SHOW_FAIL_AFTER=2 run_case sentinel-id-unreadable-later old-good new-good 1
[ "$(cat "$CASE_DIR/bin/containariumd")" = old-good ] && ok "sentinel id unreadable later in the poll: previous binary restored" || bad "sentinel id unreadable later in the poll: previous binary restored"
grep -q 'rolled back' "$CASE_DIR/out" && ok "sentinel id unreadable later in the poll: says it rolled back" || bad "sentinel id unreadable later in the poll: says it rolled back"

# Invalid knobs must fail before anything on the host is touched, never pass vacuously.
check_knob() { # <label> <var> <value> <url|sentinel>
  local d="$work/knob-$1"; mkdir -p "$d/bin"; : > "$d/log"; printf old-good > "$d/bin/containariumd"
  local url=http://localhost:8080/health; [ "$4" = sentinel ] && url=
  local cmd rc crc
  cmd="$(env "$2=$3" BIN_DIR="$d/bin" SRC=/dev/null bash -c ". '$here/lib/deploy-install.sh'; deploy_install_cmd containarium $url" 2>"$d/err")"; crc=$?
  PATH="$work/fakebin:$PATH" FAKE_LOG="$d/log" FAKE_BIN="$d/bin/containariumd" timeout 10 bash -c "$cmd" >"$d/out" 2>&1; rc=$?
  if [ $crc != 0 ] && [ $rc != 0 ] && [ ! -s "$d/log" ] && [ ! -e "$d/bin/containariumd.old" ] && grep -q "$2" "$d/err" "$d/out"; then
    ok "knob $2='$3' ($4): rejected before any host change"; else bad "knob $2='$3' ($4): rejected before any host change (build rc=$crc run rc=$rc)"; fi
}
for mode in url sentinel; do
  for v in 0 -1 abc "" 1.5; do check_knob "t-$mode-$v" HEALTH_TRIES "$v" "$mode"; done
  for v in -1 abc 1.5; do check_knob "i-$mode-$v" HEALTH_INTERVAL "$v" "$mode"; done
done

# Set-but-empty HEALTH_INTERVAL is rejected like any other non-integer (#3108).
for mode in url sentinel; do check_knob "i-$mode-empty" HEALTH_INTERVAL "" "$mode"; done

# Upper bound: at most 4 digits (1..9999 tries, 0..9999 seconds). The boundary
# is accepted and one over is rejected with a clear message, in both modes.
for mode in url sentinel; do
  check_knob "t-$mode-over" HEALTH_TRIES 10000 "$mode"
  check_knob "i-$mode-over" HEALTH_INTERVAL 10000 "$mode"
  check_knob "t-$mode-huge" HEALTH_TRIES 99999999999999999999 "$mode"
  check_knob "i-$mode-huge" HEALTH_INTERVAL 99999999999999999999 "$mode"
  # Leading zeros are rejected for both knobs; a bare 0 stays valid for the interval only.
  check_knob "t-$mode-lz" HEALTH_TRIES 05 "$mode"
  check_knob "i-$mode-lz" HEALTH_INTERVAL 05 "$mode"
  check_knob "i-$mode-00" HEALTH_INTERVAL 00 "$mode"
done
check_accepts() { # <var> <value>
  if env "$1=$2" bash -c ". '$here/lib/deploy-install.sh'; deploy_install_cmd containarium http://x" >/dev/null 2>&1; then
    ok "knob $1='$2': accepted"; else bad "knob $1='$2': accepted"; fi
}
check_accepts HEALTH_TRIES 9999
check_accepts HEALTH_INTERVAL 9999
check_accepts HEALTH_INTERVAL 0
check_accepts HEALTH_TRIES 1
out="$(env HEALTH_TRIES=10000 bash -c ". '$here/lib/deploy-install.sh'; deploy_install_cmd containarium http://x" 2>&1 >/dev/null)"
if printf '%s' "$out" | grep -q '9999'; then
  ok "over-limit message states the bound"; else bad "over-limit message states the bound"; fi

# The error text must not carry raw control characters (terminal escapes).
esc=$'\033[31mX\033[0m'
for var in HEALTH_TRIES HEALTH_INTERVAL; do
  out="$(env "$var=$esc" bash -c ". '$here/lib/deploy-install.sh'; deploy_install_cmd containarium http://x" 2>&1)"; rc=$?
  if [ $rc != 0 ] && ! printf '%s' "$out" | LC_ALL=C grep -q $'\033'; then
    ok "knob $var with an escape character: rejected, no raw control character echoed"
  else bad "knob $var with an escape character: rejected, no raw control character echoed (rc=$rc)"; fi
done
out="$(env HEALTH_TRIES=$'1\n2' bash -c ". '$here/lib/deploy-install.sh'; deploy_install_cmd containarium http://x" 2>&1 >/dev/null)"
[ "$(printf '%s\n' "$out" | wc -l)" = 1 ] && ok "newline in a knob value does not split the error line" || bad "newline in a knob value does not split the error line"

# deploy-binary.sh validates the knobs at the top: a bad value exits non-zero
# before any gcloud/scp/ssh call (and before the binary is even looked for).
mkdir -p "$work/db/bin" "$work/db/cwd/bin"
for t in gcloud scp ssh make; do
  printf '#!/usr/bin/env bash\necho "%s $*" >> "$FAKE_REMOTE_LOG"\nexit 0\n' "$t" > "$work/db/bin/$t"
done
chmod +x "$work/db/bin/"*
: > "$work/db/cwd/bin/containariumd-linux-amd64"
for kv in HEALTH_TRIES=0 HEALTH_TRIES=abc HEALTH_TRIES=10000 HEALTH_INTERVAL= HEALTH_INTERVAL=05 HEALTH_INTERVAL=10000 STARTING_TRIES=0 STARTING_TRIES=abc; do
  : > "$work/db/log"
  (cd "$work/db/cwd" && env "$kv" PATH="$work/db/bin:$PATH" FAKE_REMOTE_LOG="$work/db/log" ALLOW_MISSING_SENTINEL_SECRET=1 \
    bash "$here/deploy-binary.sh" --build >"$work/db/out" 2>&1); rc=$?
  if [ $rc != 0 ] && [ ! -s "$work/db/log" ] && ! grep -q '==>' "$work/db/out"; then
    ok "deploy-binary.sh $kv: exits non-zero before any remote call"; else bad "deploy-binary.sh $kv: exits non-zero before any remote call (rc=$rc)"; fi
done

# Non-ASCII digits must not pass under a UTF-8 locale (bracket ranges in `case`
# patterns are locale dependent). Needs a UTF-8 locale on the runner.
utf8=""
for l in en_US.UTF-8 en_US.utf8 C.UTF-8 C.utf8; do
  if LC_ALL=$l bash -c 'exit 0' 2>/dev/null && locale -a 2>/dev/null | grep -qix "${l/UTF-8/utf8}"; then utf8=$l; break; fi
done
if [ -z "$utf8" ]; then
  echo "  SKIP  non-ASCII digit knobs: no UTF-8 locale on this runner (locale -a)"
else
  for d in $'٣' $'५' $'１'; do
    for var in HEALTH_TRIES HEALTH_INTERVAL; do
      if env LC_ALL="$utf8" "$var=$d" bash -c ". '$here/lib/deploy-install.sh'; deploy_install_cmd containarium http://x" >/dev/null 2>&1; then
        bad "knob $var non-ASCII digit under $utf8: rejected"; else ok "knob $var non-ASCII digit under $utf8: rejected"; fi
    done
  done
fi

run_case first-install - new-good 0
[ ! -e "$CASE_DIR/bin/containariumd.old" ] && ok "first install: no .old invented" || bad "first install: no .old invented"

run_case first-unhealthy - new-bad 1
grep -qi 'no previous' "$CASE_DIR/out" && ok "first install unhealthy: reports nothing to restore" || bad "first install unhealthy: reports nothing to restore"

# The in-host WAF process executes the installed binary and is not stopped by a
# deploy (#4100), so the file must be replaced, never written in place ("Text
# file busy"). The same holds for a .old that a process still runs after an
# earlier upgrade renamed it there.
d="$work/busy"; mkdir -p "$d/bin"; : > "$d/log"
cp "$(command -v sleep)" "$d/bin/containariumd"; cp "$(command -v sleep)" "$d/bin/containariumd.old"
"$d/bin/containariumd" 60 & busy1=$!
"$d/bin/containariumd.old" 60 & busy2=$!
printf new-good > "$d/src"
cmd="$(BIN_DIR="$d/bin" SRC="$d/src" HEALTH_TRIES=2 HEALTH_INTERVAL=0 deploy_install_cmd containarium http://x)"
PATH="$work/fakebin:$PATH" FAKE_LOG="$d/log" FAKE_BIN="$d/bin/containariumd" bash -c "$cmd" >"$d/out" 2>&1; rc=$?
kill "$busy1" "$busy2" 2>/dev/null
[ $rc = 0 ] && [ "$(cat "$d/bin/containariumd")" = new-good ] && ok "running binary: replaced" || { bad "running binary: replaced (rc=$rc)"; sed 's/^/    /' "$d/out"; }

# A rollback also moves the in-host WAF process back off the binary that was
# just judged bad (#4100), before the daemon is started again. A release older
# than the WAF unit handling would not do it itself.
run_case waf-rollback old-good new-bad 1
restart_at=$(grep -n 'systemctl try-restart containarium-waf.service' "$CASE_DIR/log" | cut -d: -f1)
start_at=$(grep -n 'systemctl start' "$CASE_DIR/log" | tail -1 | cut -d: -f1)
[ -n "$restart_at" ] && [ "$restart_at" -lt "$start_at" ] && ok "rollback: WAF unit restarted before the daemon" || bad "rollback: WAF unit restarted before the daemon"
run_case waf-healthy old-good new-good 0
if grep -q 'containarium-waf' "$CASE_DIR/log"; then bad "healthy deploy: WAF unit left to the new daemon"; else ok "healthy deploy: WAF unit left to the new daemon"; fi

# A daemon that answers 200 while it is still starting is not healthy (#4812).
# HEALTH_TRIES is smaller than the starting wait, so a slow start that finishes
# is kept, and a start that fails after those answers puts .old back.
health_case() { # <name> <fake-health> <starting-polls> <want-rc> <starting-tries>
  local name="$1" d="$work/$1"
  mkdir -p "$d/bin" "$d/pins"; : > "$d/log"; : > "$d/pins/ingress-7"; echo 0 > "$d/curl-n"
  printf '%s' old-good > "$d/bin/containariumd"
  printf '%s' new-good > /tmp/containariumd.$$
  local cmd
  cmd="$(NETPOLICY_PIN_DIR="$d/pins" BIN_DIR="$d/bin" SRC="/tmp/containariumd.$$" \
    HEALTH_TRIES=2 HEALTH_INTERVAL=0 STARTING_TRIES="$5" \
    deploy_install_cmd containarium http://localhost:8080/health)"
  PATH="$work/fakebin:$PATH" FAKE_LOG="$d/log" FAKE_BIN="$d/bin/containariumd" \
    FAKE_HEALTH="$2" FAKE_STARTING_POLLS="$3" FAKE_CURL_N="$d/curl-n" \
    bash -c "$cmd" >"$d/out" 2>&1
  local rc=$?; rm -f /tmp/containariumd.$$
  CASE_DIR="$d"
  if { [ "$4" = 0 ] && [ $rc = 0 ]; } || { [ "$4" != 0 ] && [ $rc != 0 ]; }; then
    ok "$name: exit status ($rc)"
  else
    bad "$name: exit status $rc, want $4"
  fi
}

health_case starting-then-fail starting-then-fail 3 1 8
[ "$(cat "$CASE_DIR/bin/containariumd")" = old-good ] && ok "starting then fail: previous binary restored" || bad "starting then fail: previous binary restored"
grep -q 'rolled back' "$CASE_DIR/out" && ok "starting then fail: says it rolled back" || bad "starting then fail: says it rolled back"

health_case starting-then-ok starting-then-ok 3 0 8
[ "$(cat "$CASE_DIR/bin/containariumd")" = new-good ] && ok "slow start: new binary kept" || bad "slow start: new binary kept"

health_case starting-always starting-always 0 1 3
[ "$(cat "$CASE_DIR/bin/containariumd")" = old-good ] && ok "still starting at the limit: previous binary restored" || bad "still starting at the limit: previous binary restored"

health_case old-release old 0 0 3
[ "$(cat "$CASE_DIR/bin/containariumd")" = new-good ] && ok "older release without starting: new binary kept" || bad "older release without starting: new binary kept"

# A bad STARTING_TRIES is refused before the host is touched.
check_knob "starting-0" STARTING_TRIES 0 url
check_knob "starting-abc" STARTING_TRIES abc url
check_accepts STARTING_TRIES 300

echo "passed=$pass failed=$fail"
[ "$fail" = 0 ]
