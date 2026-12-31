#!/usr/bin/env bash
# The post-upgrade watchdog on a real systemd (#4756). Installs the real unit
# (`containariumd service install`), upgrades the running daemon through
# POST /v1/backends/upgrade against a stand-in sentinel, and checks that:
#   - an upgrade to a daemon that never answers /health is rolled back
#   - so is one that keeps crashing and leaves a child that is slow to die
#   - a daemon that is still starting is not taken for healthy: if its startup
#     fails it is rolled back, if it only takes minutes it is kept, also after
#     one failed attempt (#4796)
#   - a healthy upgrade keeps the previous binary as .prev and writes the log
#   - the old daemon answering /health while it is slow to stop is not taken for
#     the new one: a bad release is still rolled back, a good one is kept
#   - an upgrade started while an earlier watchdog still runs is judged on its own
#   - auto-update does not install a rolled-back release again (#4767)
#   - on another HTTP port a bad release is rolled back and a good one kept, a
#     bad one also when the release upgraded from passes port 8080 and another
#     program answers there (#4768)
#   - a good release is not rolled back because the restart moved it to another
#     port
#
# Usage: DISPOSABLE_HOST=1 upgrade-watchdog-systemd.sh <binary-under-test> <bad-dir> [released-binary]
# bad-dir holds the bad releases `hangs`, `crashes` and `early`, built from
# scripts/ci/testdata/upgrade-watchdog-bad (see the workflow).
# With released-binary the same upgrades also start from that release: its
# daemon launches the binary under test's watchdog, as on a first upgrade to it.
#
# Runs as root, writes to /usr/local/bin and /etc and restarts services, so it
# refuses to start without DISPOSABLE_HOST=1. CI runs it on the runner VM. To
# run it by hand, use a throwaway container with systemd as PID 1.
set -euo pipefail

[ "${DISPOSABLE_HOST:-}" = 1 ] || { echo "refusing: set DISPOSABLE_HOST=1 on a machine you can throw away" >&2; exit 2; }
[ "$(id -u)" = 0 ] && [ -d /run/systemd/system ] || { echo "needs root and systemd as PID 1" >&2; exit 2; }
NEW="$(realpath "$1")"
BAD="$(realpath "$2")"
RELEASED="${3:+$(realpath "$3")}"

BIN=/usr/local/bin/containariumd
LOG=/usr/local/bin/upgrade-watchdog.log
RECORD=/usr/local/bin/upgrade-record.json
SENTINEL_PORT=18888
PORT=8080
W="$(mktemp -d /var/lib/upgrade-watchdog-test.XXXXXX)"
chmod 0755 "$W"
SENTINEL_PID=""
OTHER_PID=""
FAILED=0

cleanup() {
  [ -z "$SENTINEL_PID" ] || kill "$SENTINEL_PID" 2>/dev/null || true
  [ -z "$OTHER_PID" ] || kill "$OTHER_PID" 2>/dev/null || true
  systemctl stop containarium 2>/dev/null || true
  rm -rf "$W" /run/upgrade-watchdog-test-good
}
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }
ok() { echo "  PASS  $1"; }
bad() { echo "  FAIL  $1"; FAILED=$((FAILED + 1)); }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
same() { cmp -s "$1" "$2"; }
healthy() { curl -fsS -m 3 -o /dev/null "http://127.0.0.1:$PORT/health" 2>/dev/null; }
# until_ok <seconds> <command...>
until_ok() { local end=$((SECONDS + $1)); shift; until "$@"; do [ $SECONDS -lt $end ] || return 1; sleep 0.5; done; }
logged() { grep -qF -- "$1" "$LOG" 2>/dev/null; }
# running <file>: the service's main process executes this content.
running() {
  local pid; pid="$(systemctl show -p MainPID --value containarium)"
  [ "$pid" != 0 ] && cmp -s "/proc/$pid/exe" "$1"
}
watchdog_cgroups() { for p in $(pgrep -f 'containariumd upgrade-watchdog' || true); do cat "/proc/$p/cgroup" 2>/dev/null || true; done; }
in_own_unit() { grep -q 'containarium-upgrade-watchdog' <<<"$(watchdog_cgroups)"; }

daemon_log() { journalctl -u containarium --no-pager -o cat | grep -v '^  ' | tail -40; }

# --- binaries -------------------------------------------------------------
# Trailing bytes after an ELF image are ignored, so these are the binary under
# test with another checksum: what the updater sees as a new version.
cp "$NEW" "$W/good"
cp "$NEW" "$W/good2" && printf 'second build' >>"$W/good2"
# Everything works (smoke test, watchdog) except that the daemon never serves.
cp "$BAD/hangs" "$BAD/crashes" "$BAD/early" "$W/"
ln -sfn "$W/good" /run/upgrade-watchdog-test-good
# The same as a script: its main process is not the installed binary.
cat >"$W/hangs-script" <<SH
#!/bin/sh
[ "\$1" = daemon ] && exec sleep infinity
exec $W/good "\$@"
SH
chmod 0755 "$W"/*

# --- stand-in sentinel ----------------------------------------------------
cat >"$W/sentinel.py" <<'PY'
import hashlib, http.server, shutil, sys
path = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/containarium/checksum":
            with open(path, "rb") as f:
                body = hashlib.file_digest(f, "sha256").hexdigest().encode()
            self.send_response(200); self.end_headers(); self.wfile.write(body)
        elif self.path == "/containarium":
            self.send_response(200); self.end_headers()
            with open(path, "rb") as f:
                shutil.copyfileobj(f, self.wfile)
        else:
            self.send_error(404)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
PY
python3 "$W/sentinel.py" "$W/served" "$SENTINEL_PORT" &
SENTINEL_PID=$!

# --- the real unit, with a drop-in like the ones the deploy scripts write --
# No Incus here: the k8s runtime starts and serves /health with a cluster that
# does not answer, and nothing in the upgrade path depends on the runtime.
mkdir -p /var/lib/incus /etc/systemd/system/containarium.service.d
cat >"$W/kubeconfig" <<'K'
apiVersion: v1
kind: Config
clusters: [{name: none, cluster: {server: "http://127.0.0.1:1"}}]
contexts: [{name: none, context: {cluster: none, user: none}}]
current-context: none
users: [{name: none, user: {}}]
K
dropin() {
  cat >/etc/systemd/system/containarium.service.d/override.conf <<UNIT
[Service]
Environment=KUBECONFIG=$W/kubeconfig CONTAINARIUM_K8S_GATEWAY_UPSTREAM_KEY_SECRET=unused
ExecStart=
ExecStart=$BIN daemon --rest --standalone --runtime k8s --http-port $PORT --jwt-secret-file /etc/containarium/jwt.secret --sentinel-url http://127.0.0.1:$SENTINEL_PORT
UNIT
  systemctl daemon-reload
}
install -m 0755 "$NEW" "$BIN"
dropin
"$BIN" service install >"$W/install.log" 2>&1 || { cat "$W/install.log"; exit 1; }
TOKEN="$("$BIN" token generate --username ci --roles admin --secret-file /etc/containarium/jwt.secret --raw)"

# start_from <binary>: a clean host whose daemon runs that binary.
start_from() {
  systemctl stop containarium
  # A watchdog of the previous scenario must not reach into this one.
  systemctl stop 'containarium-upgrade-watchdog-*' 2>/dev/null || true
  pkill -f 'containariumd upgrade-watchdog' || true
  normal_stop
  # The scenarios reuse the same bad release, which is skipped once rolled back.
  rm -f "$BIN.old" "$BIN.prev" "$BIN.new" "$LOG" "$RECORD"
  install -m 0755 "$1" "$BIN.tmp" && mv "$BIN.tmp" "$BIN"
  dropin
  systemctl reset-failed containarium 2>/dev/null || true
  systemctl start containarium
  until_ok 60 healthy || { echo "daemon did not come up"; daemon_log; exit 1; }
}
# post_upgrade <json>: ask the running daemon; the answer is in $W/answer. A
# daemon that is still starting answers /health, and 503 to the rest.
post_upgrade() {
  local code end=$((SECONDS + 20))
  while :; do
    code="$(curl -sS -m 10 -o "$W/answer" -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
      -H 'Content-Type: application/json' -d "$1" "http://127.0.0.1:$PORT/v1/backends/upgrade")" || true
    [ "$code" != 200 ] || return 0
    [ "$code" = 503 ] && [ $SECONDS -lt $end ] || break
    sleep 0.5
  done
  echo "upgrade request: status $code: $(cat "$W/answer" 2>/dev/null)"; daemon_log; exit 1
}
serve() { cp "$1" "$W/served.tmp" && mv "$W/served.tmp" "$W/served"; }
# upgrade_to <binary>: ask the running daemon, and wait for the swap.
upgrade_to() {
  serve "$1"
  post_upgrade '{}'
  until_ok 60 same "$BIN" "$1" || { echo "binary not swapped"; daemon_log; exit 1; }
}
show() {
  echo "  --- upgrade-watchdog.log"; sed 's/^/  | /' "$LOG" 2>/dev/null || true
  echo "  --- daemon"; journalctl -u containarium --since "-3min" --no-pager -o cat 2>/dev/null | grep -i watchdog | tail -5 | sed 's/^/  | /' || true
}
private() { [ "$(stat -c %a "$1")" = 600 ]; }
private_log() { private "$LOG"; }
no_file() { [ ! -e "$1" ]; }

case_healthy() { # <label> <from> <to>
  say "$1: healthy upgrade"
  start_from "$2"; upgrade_to "$3"
  check "watchdog runs in its own unit" until_ok 5 in_own_unit
  check ".prev appears" until_ok 60 test -e "$BIN.prev"
  check ".prev is the previous binary" same "$BIN.prev" "$2"
  check "service runs the new binary" running "$3"
  check "daemon answers /health" healthy
  check "log says the upgrade succeeded" logged "upgrade succeeded"
  check "log mode is 0600" private_log
  show
}
case_hangs() { # <label> <from>
  say "$1: the new daemon never answers /health"
  start_from "$2"; upgrade_to "$W/hangs"
  check "new daemon is down after the restart" until_ok 15 not_healthy
  check "old binary is restored" until_ok 130 same "$BIN" "$2"
  check "daemon answers /health again" until_ok 60 healthy
  check "service runs the old binary" running "$2"
  check "log gives the reason" logged "rolling back to .old"
  check "log mode is 0600" private_log
  show
}
not_healthy() { ! healthy; }
# slow_stop <seconds>: the running daemon goes on serving that long after
# systemd is asked to stop it, like one with a gRPC call in flight.
slow_stop() {
  printf '[Service]\nExecStop=/bin/sleep %s\nTimeoutStopSec=200\n' "$1" \
    >/etc/systemd/system/containarium.service.d/slow-stop.conf
  systemctl daemon-reload
}
normal_stop() { rm -f /etc/systemd/system/containarium.service.d/slow-stop.conf; systemctl daemon-reload; }
stopping() { [ "$(systemctl show -p ActiveState --value containarium)" = deactivating ]; }
case_slow_stop_hangs() { # <label> <from>
  say "$1: takes 25 s to stop, and the new daemon never answers /health"
  start_from "$2"; slow_stop 25; upgrade_to "$W/hangs"
  check "old daemon is being stopped" until_ok 15 stopping
  sleep 15
  check "it still answers /health" healthy
  check "that is not taken for success" no_file "$BIN.prev"
  check "new daemon is down after the restart" until_ok 30 not_healthy
  normal_stop
  check "old binary is restored" until_ok 130 same "$BIN" "$2"
  check "daemon answers /health again" until_ok 60 healthy
  check "service runs the old binary" running "$2"
  show
}
case_slow_stop_healthy() {
  # Longer than the 10 s + 90 s the watchdog gives a daemon.
  say "daemon under test: takes 110 s to stop, healthy upgrade"
  start_from "$W/good"; slow_stop 110; upgrade_to "$W/good2"
  check "old daemon is being stopped" until_ok 15 stopping
  check ".prev appears" until_ok 160 test -e "$BIN.prev"
  normal_stop
  check "service runs the new binary by then" running "$W/good2"
  check "daemon answers /health" healthy
  check "log says the upgrade succeeded" logged "upgrade succeeded"
  show
}
case_crashes() {
  say "daemon under test: the new daemon crashes, and each time a child holds the stop"
  start_from "$W/good"
  # No pause between two starts, so the watchdog's 5 s polls see little else
  # than a service that is stopping.
  printf '[Service]\nTimeoutStopSec=20\nRestartSec=100ms\nRestartSteps=0\n' \
    >/etc/systemd/system/containarium.service.d/slow-stop.conf
  systemctl daemon-reload
  upgrade_to "$W/crashes"
  check "new daemon is down after the restart" until_ok 15 not_healthy
  check "the service is being stopped" until_ok 15 stopping
  check "old binary is restored" until_ok 130 same "$BIN" "$W/good"
  check "daemon answers /health again" until_ok 60 healthy
  check "service runs the old binary" running "$W/good"
  check "log gives the reason" logged "rolling back to .old"
  show
}
case_startup_fails() {
  say "daemon under test: the new daemon answers /health, then its startup fails"
  start_from "$W/good"; upgrade_to "$W/early"
  check "new daemon runs and answers /health" until_ok 15 early_answers
  check "old binary is restored" until_ok 170 same "$BIN" "$W/good"
  check "daemon answers /health again" until_ok 60 healthy
  check "service runs the old binary" running "$W/good"
  check "log says it was starting" logged "is still starting"
  check "log gives the reason" logged "rolling back to .old"
  check "it was never taken for healthy" no_file "$BIN.prev"
  show
}
early_answers() { running "$W/early" && healthy; }
case_slow_start() {
  # The daemon waits 2 minutes for Postgres, then runs without it. That is
  # longer than the 10 s + 90 s a daemon has that does not say it is starting.
  say "daemon under test: first start fails, second takes 2 minutes and stays degraded"
  start_from "$W/good"
  printf '[Service]\nEnvironment=CONTAINARIUM_POSTGRES_URL=postgres://none:none@127.0.0.1:1/none\n' \
    >/etc/systemd/system/containarium.service.d/slow-stop.conf
  systemctl daemon-reload
  upgrade_to "$W/good2"
  check "new daemon is starting" until_ok 30 logged "is still starting"
  kill -KILL "$(systemctl show -p MainPID --value containarium)"
  check "systemd restarts it" until_ok 20 restarted_once
  sleep 110
  check "it is still not taken for healthy" no_file "$BIN.prev"
  check "nor rolled back" running "$W/good2"
  check ".prev appears once it has started" until_ok 90 test -e "$BIN.prev"
  check "service runs the new binary" running "$W/good2"
  check "/health is still degraded" degraded
  check "log says the upgrade succeeded" logged "upgrade succeeded"
  show
}
restarted_once() { [ "$(systemctl show -p NRestarts --value containarium)" = 1 ] && running "$W/good2"; }
degraded() { grep -q '"status":"degraded"' <<<"$(curl -fsS -m 3 "http://127.0.0.1:$PORT/health" 2>/dev/null)"; }
case_two_upgrades() {
  say "second upgrade inside the first one's watchdog window"
  start_from "$W/good"; upgrade_to "$W/good2"
  until_ok 30 running "$W/good2" && until_ok 30 healthy
  upgrade_to "$W/hangs-script"
  check "rolled back to the first upgrade" until_ok 130 same "$BIN" "$W/good2"
  check "daemon answers /health again" until_ok 60 healthy
  check "the first watchdog stood down" logged "replaced since this watchdog started"
  show
}
skips_logged() { journalctl -u containarium "_PID=$(systemctl show -p MainPID --value containarium)" --no-pager -o cat | grep -cF 'skipping the release the sentinel serves' || true; }
skipped_once() { [ "$(skips_logged)" = 1 ]; }
answered() { grep -qF -- "$1" "$W/answer"; }
case_auto_update() {
  say "auto-update: a release that is rolled back is not installed again"
  serve "$W/good"; start_from "$W/good"
  printf '[Service]\nEnvironment=CONTAINARIUM_AUTO_UPDATE_TEST_INTERVAL=3s\n' \
    >/etc/systemd/system/containarium.service.d/slow-stop.conf
  systemctl daemon-reload; systemctl restart containarium
  until_ok 60 healthy || { echo "daemon did not come up"; daemon_log; exit 1; }
  serve "$W/hangs"
  check "auto-update installs the served release" until_ok 60 same "$BIN" "$W/hangs"
  check "old binary is restored" until_ok 130 same "$BIN" "$W/good"
  check "daemon answers /health again" until_ok 60 healthy
  check "the release is skipped" until_ok 30 skipped_once
  sleep 20
  check "it is not installed again" same "$BIN" "$W/good"
  check "the skip is logged once" skipped_once
  check "record mode is 0600" private "$RECORD"
  systemctl restart containarium
  until_ok 60 healthy || true
  check "a restarted daemon skips it too" until_ok 30 skipped_once
  check "it is still not installed" same "$BIN" "$W/good"
  post_upgrade '{}'
  check "a manual upgrade answers noop" answered '"noop"'
  check "and says why" answered "rolled back"
  serve "$W/good2"
  check "another release is installed" until_ok 60 same "$BIN" "$W/good2"
  check ".prev appears" until_ok 60 test -e "$BIN.prev"
  check "service runs it" running "$W/good2"
  serve "$W/hangs"
  sleep 15
  check "the rolled-back release does not replace it" same "$BIN" "$W/good2"
  post_upgrade '{"force":true}'
  check "force installs it" until_ok 60 same "$BIN" "$W/hangs"
  show
  journalctl -u containarium --since "-6min" --no-pager -o cat | grep -E 'auto-update|\[upgrade\]' | tail -20 | sed 's/^/  | /' || true
}
# The unit gets another port after the daemon started, so the old daemon passes
# PORT and the new one serves the other.
case_port_moves() {
  say "the unit moves the daemon to another HTTP port with the restart"
  start_from "$W/good"
  PORT=8091; dropin
  PORT=8090; upgrade_to "$W/good2"
  PORT=8091
  check "log says the upgrade succeeded" until_ok 60 logged "upgrade succeeded"
  check "log names the port" logged "serves /health on port 8091"
  check "the healthy upgrade stays installed" same "$BIN" "$W/good2"
  check "daemon answers /health there" healthy
  show
}
# Another program holds 8080, and answers everything with 200.
other_on_8080() {
  python3 -c '
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("", 8080), H).serve_forever()' &
  OTHER_PID=$!
  until_ok 10 healthy || { echo "the other program did not come up"; exit 1; }
}
other_gone() { kill "$OTHER_PID"; wait "$OTHER_PID" 2>/dev/null || true; OTHER_PID=""; }

if [ -n "$RELEASED" ]; then
  cp "$RELEASED" "$W/released"
  case_healthy "released daemon ($("$RELEASED" version 2>/dev/null | head -1))" "$W/released" "$W/good"
  case_hangs "released daemon" "$W/released"
  case_slow_stop_hangs "released daemon" "$W/released"
  # It passes port 8080 whatever it serves (#4768).
  systemctl stop containarium; other_on_8080; PORT=8090
  case_hangs "released daemon on another HTTP port, 8080 taken" "$W/released"
  other_gone; PORT=8080
fi
if [ -z "${ONLY_RELEASED:-}" ]; then
  case_healthy "daemon under test" "$W/good" "$W/good2"
  case_hangs "daemon under test" "$W/good"
  case_slow_stop_hangs "daemon under test" "$W/good"
  case_slow_stop_healthy
  case_crashes
  case_startup_fails
  case_slow_start
  case_two_upgrades
  case_auto_update
  PORT=8090
  case_hangs "another HTTP port" "$W/good"
  case_port_moves
fi

echo
[ "$FAILED" = 0 ] || { echo "$FAILED check(s) failed"; exit 1; }
echo "all checks passed"
