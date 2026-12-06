#!/usr/bin/env bash
# Unit test for scripts/containarium-restart-preflight.sh (#3045): fake incus,
# shellcheck disable=SC2015 # pass/fail helpers always return 0
# fake systemctl, no timeout wrapper.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
# shellcheck source=scripts/containarium-restart-preflight.sh
source scripts/containarium-restart-preflight.sh

fails=0
pass() { echo "ok:   $1"; }
fail() { echo "FAIL: $1"; fails=$((fails+1)); }

# FAKE_INFO_RC: exit code of `incus info`. FAKE_POOLS: space-separated names.
# FAKE_SPACE_<pool>: "used total" bytes, or "bad" for unparseable output.
fake_incus() {
  case "$1" in
    info) return "${FAKE_INFO_RC:-0}" ;;
    storage)
      # Like Incus 6.0: `storage list` takes --format only; there is no -c.
      [ "$*" = "storage list --format csv" ] || { echo "Error: unknown shorthand flag" >&2; return 1; }
      for p in ${FAKE_POOLS-default}; do echo "$p,zfs,,1,CREATED"; done ;;
    query)
      local pool="${2#/1.0/storage-pools/}" var v
      pool="${pool%/resources}"
      var="FAKE_SPACE_${pool}"
      v="${!var-}"
      if [ "$v" = "bad" ] || [ -z "$v" ]; then echo '{}'; return 0; fi
      read -r used total <<<"$v"
      # Keys come out sorted ("total" before "used"), and a zero "used" is omitted.
      local u=""
      [ "$used" = 0 ] || u=$(printf ',\n\t\t"used": %s' "$used")
      printf '{\n\t"inodes": {\n\t\t"total": 10,\n\t\t"used": 10\n\t},\n\t"space": {\n\t\t"total": %s%s\n\t}\n}\n' "$total" "$u"
      ;;
  esac
}
fake_timeout() { shift; "$@"; }
fake_systemctl() { echo "$*" >>"$CALLS"; }
export -f fake_incus fake_timeout fake_systemctl
export INCUS=fake_incus TIMEOUT_BIN=fake_timeout SYSTEMCTL=fake_systemctl

decide() { # name want-reason
  local got rc wantrc=0
  got="$(restart_preflight_decide 2>/dev/null)"; rc=$?
  [ "$2" = none ] || wantrc=1
  if [ "$got" = "$2" ] && [ "$rc" -eq "$wantrc" ]; then pass "$1"; else fail "$1 (got '$got' rc=$rc, want '$2')"; fi
}

export FAKE_SPACE_default="50 100"
decide "healthy" none
FAKE_SPACE_default="0 100" decide "empty pool (used omitted) passes" none
FAKE_INFO_RC=1 decide "incus unanswerable" incus_unresponsive
FAKE_SPACE_default="95 100" decide "pool below floor" pool_low
FAKE_SPACE_default="90 100" decide "exactly at floor passes" none
FAKE_SPACE_default=bad decide "unparseable pool" pool_unreadable
FAKE_SPACE_default="0 0" decide "zero-size pool" pool_unreadable
FAKE_POOLS="default fast" FAKE_SPACE_fast="99 100" decide "second pool low blocks" pool_low
MIN_FREE_PCT=60 decide "floor is configurable" pool_low

# main: healthy restarts, unhealthy skips with a loud line and a metric.
tmp="$(mktemp -d)"; export CALLS="$tmp/calls" TEXTFILE_DIR="$tmp"
: >"$CALLS"
restart_preflight_main >/dev/null 2>&1
grep -q '^restart containarium.service$' "$CALLS" && pass "healthy: restarts" || fail "healthy: did not restart"
grep -q 'containarium_restart_skipped{reason="none"} 0' "$tmp/containarium_restart.prom" && pass "healthy: metric 0" || fail "healthy: metric"

: >"$CALLS"
err="$(FAKE_INFO_RC=1 restart_preflight_main 2>&1 >/dev/null)"; rc=$?
[ "$rc" -eq 0 ] && pass "skip exits 0" || fail "skip rc=$rc"
[ ! -s "$CALLS" ] && pass "skip: no restart issued" || fail "skip: restarted anyway"
case "$err" in *"SKIPPING restart"*"incus_unresponsive"*) pass "skip: loud log line" ;; *) fail "skip: log line: $err" ;; esac
grep -q 'containarium_restart_skipped{reason="incus_unresponsive"} 1' "$tmp/containarium_restart.prom" && pass "skip: metric 1" || fail "skip: metric"
rm -rf "$tmp"

[ "$fails" -eq 0 ] || { echo "$fails failure(s)"; exit 1; }
echo "all ok"
