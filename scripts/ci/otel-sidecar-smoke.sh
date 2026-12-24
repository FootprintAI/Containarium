#!/usr/bin/env bash
#
# otel-sidecar-smoke.sh <image>
#
# Runs the otel sidecar image and proves it works without root (#4593):
#
#   1. the image declares a numeric non-zero USER, so a runtime that enforces
#      "run as non-root" can verify it without reading /etc/passwd
#   2. `--entrypoint id` reports a non-zero uid
#   3. with no identity env vars the entrypoint still fails closed (exit 64)
#   4. with them, the collector starts, answers the 13133 healthcheck the way
#      the compose snippet probes it, and PID 1 is not uid 0
#
# DOCKER overrides the container CLI (e.g. DOCKER=podman).
set -euo pipefail

DOCKER=${DOCKER:-docker}
image=${1:?usage: otel-sidecar-smoke.sh <image>}
name="otel-sidecar-smoke-$$"

fail() { echo "otel-sidecar smoke: $*" >&2; exit 1; }

user=$("$DOCKER" image inspect -f '{{.Config.User}}' "$image")
[[ "$user" =~ ^[1-9][0-9]*(:[1-9][0-9]*)?$ ]] \
  || fail "image USER is '${user}', want a numeric non-root uid[:gid]"

uid=$("$DOCKER" run --rm --entrypoint id "$image" -u)
[[ "$uid" =~ ^[1-9][0-9]*$ ]] || fail "container runs as uid '${uid}', want non-root"

status=0
"$DOCKER" run --rm "$image" >/dev/null 2>&1 || status=$?
[ "$status" -eq 64 ] || fail "without identity env vars: exit ${status}, want 64 (fail closed)"

trap '"$DOCKER" rm -f "$name" >/dev/null 2>&1 || true' EXIT
# The export endpoint is never contacted: no telemetry is sent to the sidecar.
"$DOCKER" run -d --name "$name" \
  -e CONTAINARIUM_CONTAINER_ID=smoke-container \
  -e CONTAINARIUM_BACKEND_ID=smoke-backend \
  -e CONTAINARIUM_TENANT_ID=smoke-tenant \
  -e OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:9 \
  "$image" >/dev/null

healthy=
for _ in $(seq 1 30); do
  if "$DOCKER" exec "$name" wget -qO- http://localhost:13133/ >/dev/null 2>&1; then
    healthy=1
    break
  fi
  sleep 1
done
if [ -z "$healthy" ]; then
  "$DOCKER" logs "$name" >&2 || true
  fail "healthcheck on :13133 did not answer within 30s"
fi

# $2 is for awk, not the shell.
# shellcheck disable=SC2016
pid1_uid=$("$DOCKER" exec "$name" awk '/^Uid:/ {print $2}' /proc/1/status)
[[ "$pid1_uid" =~ ^[1-9][0-9]*$ ]] || fail "collector (PID 1) runs as uid '${pid1_uid}', want non-root"

echo "otel-sidecar smoke ok: USER ${user}, collector uid ${pid1_uid}, healthy"
