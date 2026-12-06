#!/usr/bin/env bash
# containarium-restart-preflight: restart the Containarium daemon only when the
# host can survive it (#3045).
#
# The periodic restart used to be unconditional. Restarting the daemon into an
# Incus that does not answer, or onto a storage pool with no headroom, turns a
# degraded host into a down one: the daemon comes up, cannot reconcile, and
# crash-loops. This runs two checks first and SKIPS the restart, with a loud
# log line and a metric, when either fails:
#
#   1. `incus info` must answer within INCUS_TIMEOUT seconds.
#   2. Every storage pool must have at least MIN_FREE_PCT percent free.
#
# When both pass it runs `systemctl restart $RESTART_UNIT` as before.
#
# A skip exits 0 on purpose: the timer unit is not "failed", the metric is the
# signal. Alert on containarium_restart_skipped == 1.
#
# Metric (node_exporter textfile collector format), written atomically to
# $TEXTFILE_DIR/containarium_restart.prom:
#   containarium_restart_skipped{reason="<none|incus_unresponsive|pool_low|pool_unreadable>"} 0|1
#   containarium_restart_last_run_timestamp_seconds <epoch>
#
# Everything external is overridable so the decision is testable without a
# host: INCUS, SYSTEMCTL, TEXTFILE_DIR, MIN_FREE_PCT, INCUS_TIMEOUT,
# RESTART_UNIT, TIMEOUT_BIN.

# restart_preflight_decide prints "<reason>" on stdout (and a human detail on
# stderr) and returns 0 when the restart may proceed (reason "none"), 1 when
# it must be skipped.
restart_preflight_decide() {
  local incus="${INCUS:-incus}" tmo="${INCUS_TIMEOUT:-20}"
  local floor="${MIN_FREE_PCT:-10}" timeout_bin="${TIMEOUT_BIN:-timeout}"

  # shellcheck disable=SC2086 # INCUS may be "sudo incus"
  if ! "$timeout_bin" "$tmo" $incus info >/dev/null 2>&1; then
    echo "incus_unresponsive"
    echo "incus info did not answer within ${tmo}s" >&2
    return 1
  fi

  local pools pool
  # shellcheck disable=SC2086
  pools="$("$timeout_bin" "$tmo" $incus storage list --format csv 2>/dev/null)" || {
    echo "pool_unreadable"
    echo "could not list storage pools" >&2
    return 1
  }
  # CSV rows start with the pool name; `storage list` has no column selector.
  pools="$(printf '%s\n' "$pools" | cut -d, -f1)"
  for pool in $pools; do
    local raw space used total free_pct
    # shellcheck disable=SC2086
    raw="$("$timeout_bin" "$tmo" $incus query "/1.0/storage-pools/${pool}/resources" 2>/dev/null | tr -d ' \n\t')"
    # Read the two keys from the "space" object only ("inodes" has the same
    # names), in either order. A zero "used" is omitted from the output.
    space="$(printf '%s' "$raw" | sed -n 's/.*"space":{\([^}]*\)}.*/\1/p')"
    used="$(printf '%s' "$space" | sed -n 's/.*"used":\([0-9]*\).*/\1/p')"
    total="$(printf '%s' "$space" | sed -n 's/.*"total":\([0-9]*\).*/\1/p')"
    [ -n "$total" ] && used="${used:-0}"
    if [ -z "$used" ] || [ -z "$total" ] || [ "$total" -eq 0 ]; then
      echo "pool_unreadable"
      echo "storage pool '${pool}' usage unreadable" >&2
      return 1
    fi
    free_pct=$(( (total - used) * 100 / total ))
    if [ "$free_pct" -lt "$floor" ]; then
      echo "pool_low"
      echo "storage pool '${pool}' has ${free_pct}% free, floor is ${floor}%" >&2
      return 1
    fi
  done
  echo "none"
  return 0
}

# restart_preflight_write_metric <reason>
restart_preflight_write_metric() {
  local reason="$1" dir="${TEXTFILE_DIR:-/var/lib/node_exporter/textfile_collector}"
  local skipped=1
  [ "$reason" = "none" ] && skipped=0
  [ -d "$dir" ] || return 0
  local tmp="$dir/.containarium_restart.prom.$$"
  {
    echo "# TYPE containarium_restart_skipped gauge"
    echo "containarium_restart_skipped{reason=\"${reason}\"} ${skipped}"
    echo "# TYPE containarium_restart_last_run_timestamp_seconds gauge"
    echo "containarium_restart_last_run_timestamp_seconds $(date +%s)"
  } >"$tmp" && mv "$tmp" "$dir/containarium_restart.prom"
}

restart_preflight_main() {
  local systemctl="${SYSTEMCTL:-systemctl}" unit="${RESTART_UNIT:-containarium.service}"
  local reason detail rc
  detail="$(mktemp)"
  reason="$(restart_preflight_decide 2>"$detail")"
  rc=$?
  restart_preflight_write_metric "$reason"
  if [ "$rc" -ne 0 ]; then
    echo "containarium-restart: SKIPPING restart of ${unit}: ${reason}: $(cat "$detail"). Daemon left running; fix the host and restart by hand." >&2
    rm -f "$detail"
    return 0
  fi
  rm -f "$detail"
  echo "containarium-restart: pre-flight healthy, restarting ${unit}"
  $systemctl restart "$unit"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  restart_preflight_main "$@"
fi
