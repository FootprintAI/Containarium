#!/usr/bin/env bash
# Prove scripts/setup-ssh-container-proxy.sh reloads the SSH daemon under the
# unit name the host really has (#4640): `ssh` on Debian/Ubuntu, `sshd` on
# RHEL/Rocky, and fails with a message (not silently) when neither exists.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/scripts/setup-ssh-container-proxy.sh"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
fail=0
ok()  { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fail=1; }

# The function under test, cut out of the installer between its markers.
sed -n '/^# BEGIN reload_ssh_service$/,/^# END reload_ssh_service$/p' "$SCRIPT" > "$TMP/fn.sh"
[ -s "$TMP/fn.sh" ] || { echo "FAIL - reload_ssh_service markers not found in $SCRIPT"; exit 1; }

# A fake systemctl: `cat <unit>.service` succeeds only for units named in
# $UNITS; `reload <unit>` is recorded in $TMP/calls.
mkdir "$TMP/bin"
cat > "$TMP/bin/systemctl" <<'FAKE'
#!/bin/bash
case "$1" in
  cat) for u in $UNITS; do [ "$2" = "$u.service" ] && exit 0; done; exit 1 ;;
  reload) echo "reload $2" >> "$CALLS"; exit 0 ;;
esac
exit 1
FAKE
chmod +x "$TMP/bin/systemctl"

run() { # run <units> -> sets OUT, RC; calls in $TMP/calls
  : > "$TMP/calls"
  OUT="$(PATH="$TMP/bin:$PATH" UNITS="$1" CALLS="$TMP/calls" bash -c ". '$TMP/fn.sh'; reload_ssh_service" 2>&1)"; RC=$?
}

run "ssh";      { [ $RC -eq 0 ] && [ "$(cat "$TMP/calls")" = "reload ssh" ];  } && ok "ssh.service only -> reload ssh"   || bad "ssh.service only (rc=$RC calls=$(cat "$TMP/calls"))"
run "sshd";     { [ $RC -eq 0 ] && [ "$(cat "$TMP/calls")" = "reload sshd" ]; } && ok "sshd.service only -> reload sshd" || bad "sshd.service only (rc=$RC calls=$(cat "$TMP/calls"))"
run "ssh sshd"; { [ $RC -eq 0 ] && [ "$(cat "$TMP/calls")" = "reload ssh" ];  } && ok "both units -> reload ssh once"      || bad "both units (rc=$RC calls=$(cat "$TMP/calls"))"
run "";         { [ $RC -ne 0 ] && [ ! -s "$TMP/calls" ] && echo "$OUT" | grep -q 'neither ssh.service nor sshd.service'; } && ok "no unit -> message, non-zero, no reload" || bad "no unit (rc=$RC out=$OUT)"

# The installer must not go back to the bare call that aborted it.
if grep -nE '^[[:space:]]*systemctl reload sshd([[:space:]]|$)' "$SCRIPT" >/dev/null; then bad "installer still runs a bare 'systemctl reload sshd'"; else ok "installer has no bare 'systemctl reload sshd'"; fi
# A failed reload must not stop the installer before the later steps.
if grep -q 'reload_ssh_service || echo' "$SCRIPT"; then ok "a failed reload warns and the installer carries on"; else bad "reload_ssh_service failure is not tolerated"; fi

exit $fail
