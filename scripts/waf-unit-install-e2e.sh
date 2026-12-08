#!/usr/bin/env bash
#
# waf-unit-install-e2e.sh — #4100: on a real systemd, the installers and a
# binary-only upgrade leave containarium-waf.service installed, enabled and
# running the binary on disk, and leave a masked one alone.
#
# It installs and uninstalls system units, so run it only on a throwaway host
# (.github/workflows/waf-inhost-e2e.yml does). Needs sudo, systemd, python3,
# bpffs, and the daemon binary at /usr/local/bin/containariumd. Prints one PASS
# line per assertion and stops at the first failure.

set -euo pipefail

BIN=/usr/local/bin/containariumd
UNIT=containarium-waf.service
UNIT_FILE=/etc/systemd/system/$UNIT

step() { echo; echo "=== $* ==="; }
fail() {
  echo "FAIL: $*"
  systemctl status "$UNIT" containarium.service --no-pager 2>&1 | head -40 || true
  sudo journalctl -u "$UNIT" -u containarium.service -o cat --no-pager | tail -40 || true
  exit 1
}
pass() { echo "PASS: $*"; }

# service install and pool join also start the daemon, which sets the unit up by
# itself. Only the installer's own log line shows that it did.
said() { grep -qF "[waf] $UNIT $1" <<<"$2" || fail "the installer did not report: $UNIT $1"; }

main_pid() { systemctl show -p MainPID --value "$UNIT"; }
enablement() { systemctl is-enabled "$UNIT" 2>/dev/null || true; }
runs_current() {
  local pid
  pid=$(main_pid)
  [ "$pid" != 0 ] && [ "$(sudo stat -Lc %d:%i "/proc/$pid/exe")" = "$(stat -c %d:%i "$BIN")" ]
}
up() { [ "$(enablement)" = enabled ] && systemctl is-active --quiet "$UNIT" && runs_current; }
wait_up() {
  for _ in $(seq 1 60); do
    if up; then return 0; fi
    sleep 1
  done
  return 1
}
forget_unit() {
  sudo systemctl disable --now "$UNIT" 2>/dev/null || true
  sudo rm -f "$UNIT_FILE"
  sudo systemctl daemon-reload
}

step "fresh install"
forget_unit
out=$(sudo "$BIN" service install 2>&1) || fail "service install: $out"
echo "$out"
said "enabled and (re)started" "$out"
up || fail "service install did not leave $UNIT enabled and running"
cmp "$UNIT_FILE" scripts/containarium-waf.service || fail "installed unit differs from the shipped one"
pass "service install installs, enables and starts the unit"

step "binary-only upgrade of a host that runs it"
before=$(main_pid)
cp "$BIN" /tmp/containariumd.next
sudo install -m 0755 /tmp/containariumd.next "$BIN"
sudo systemctl restart containarium.service
for _ in $(seq 1 60); do
  [ "$(main_pid)" != "$before" ] && break
  sleep 1
done
wait_up || fail "the new daemon did not restart $UNIT onto the new binary"
[ "$(main_pid)" != "$before" ] || fail "$UNIT still runs the old process"
pass "a binary swap and daemon restart move the unit to the new binary"

step "daemon restart without an upgrade"
before=$(main_pid)
sudo systemctl restart containarium.service
sleep 10
[ "$(main_pid)" = "$before" ] || fail "a plain daemon restart restarted $UNIT"
pass "a plain daemon restart leaves the running unit alone"

step "binary-only upgrade of a host without the unit"
forget_unit
sudo systemctl restart containarium.service
wait_up || fail "the daemon did not install $UNIT"
pass "daemon start installs, enables and starts a missing unit"

step "masked unit"
forget_unit
sudo systemctl mask "$UNIT"
out=$(sudo "$BIN" service install 2>&1) || fail "service install over a mask: $out"
echo "$out"
said "is masked; left alone" "$out"
sudo systemctl restart containarium.service
sleep 10
[ "$(enablement)" = masked ] || fail "the mask was not kept: $(enablement)"
if systemctl is-active --quiet "$UNIT"; then fail "a masked unit is running"; fi
pass "service install and daemon start leave a masked unit alone"
sudo systemctl unmask "$UNIT"
sudo systemctl daemon-reload

step "a WAF process that cannot start"
sudo systemctl stop containarium.service
forget_unit
# SO_REUSEADDR: the process just stopped leaves connections in TIME_WAIT, which
# refuse a plain bind. A second listener is still refused while this one listens.
python3 -c 'import socket, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 15001))
s.listen()
time.sleep(120)' &
holder=$!
sleep 1
kill -0 "$holder" 2>/dev/null || fail "could not hold port 15001, so the step would prove nothing"
out=$(sudo "$BIN" service install 2>&1) || fail "service install failed because of the WAF: $out"
echo "$out"
kill "$holder" 2>/dev/null || true
grep -q 'WARNING: the in-host WAF process is not running' <<<"$out" || fail "no warning for a process that exits on start"
pass "service install succeeds and warns when the WAF process exits on start"

step "pool join"
sudo systemctl stop containarium.service
forget_unit
# The sentinel does not exist: only what pool join does on this host is checked.
out=$(sudo "$BIN" pool join --sentinel 127.0.0.1:1 --pool e2e --token e2e-not-a-credential \
  --sentinel-pin "sha256:$(printf 'a%.0s' $(seq 1 64))" 2>&1) || echo "pool join exited $? (no sentinel)"
echo "$out"
said "enabled and (re)started" "$out"
sudo systemctl disable --now containarium-tunnel.service 2>/dev/null || true
up || fail "pool join did not leave $UNIT enabled and running"
pass "pool join installs, enables and starts the unit"

step "uninstall"
sudo "$BIN" service uninstall
[ ! -e "$UNIT_FILE" ] || fail "uninstall left the unit file"
if systemctl is-active --quiet "$UNIT"; then fail "uninstall left the process running"; fi
pass "service uninstall removes the unit"
