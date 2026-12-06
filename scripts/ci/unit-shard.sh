#!/usr/bin/env bash
# Prints the Go packages one shard of the "Unit + default e2e" gate tests
# (.github/workflows/proxyproto-e2e.yml), one import path per line.
#
#   scripts/ci/unit-shard.sh <shard>      packages of that shard
#   scripts/ci/unit-shard.sh --shards     the shard names, one per line
#   scripts/ci/unit-shard.sh --self-test  every package is in exactly one shard
#
# The gate runs the whole module's unit tests under -race. In one job that was
# ~5 minutes of `go test`, and internal/server alone is over 2 of them, so
# that package runs on one runner and everything else on a second.
#
# Every package belongs to exactly one shard because shard_of() is a total
# function ending in a catch-all: a new package lands in `rest` without anyone
# editing this file, so it cannot be left out of the gate. The one way to drop
# packages is to name a shard here that the workflow's matrix does not run.
# Keep SHARDS and that matrix identical.
#
# test/integration is excluded, as it always was in this gate: it needs live
# infrastructure the runner does not have, and fails closed without it.
set -euo pipefail

SHARDS=(server pkg rest)

module="$(go list -m)"

shard_of() {
  case "$1" in
    "$module/internal/server") echo server ;;
    "$module/pkg"|"$module/pkg/"*) echo pkg ;;
    *) echo rest ;;
  esac
}

# node_modules is excluded on purpose. `npm ci` in web-ui/ unpacks an npm
# dependency that ships Go files, so `go list ./...` grows a package the
# moment the Web UI guard installs its dependencies. That guard runs alongside
# this script in the required job, so the list differed from one call to the
# next and the self-test failed depending on timing; in the other shards'
# jobs, where npm never runs, the package does not exist at all. It is a
# third-party package under an install directory, not part of this module's
# code.
all_packages() {
  go list ./... | grep -v '/test/integration' | grep -v '/node_modules/'
}

packages_of() {
  local want="$1" pkg
  all_packages | while IFS= read -r pkg; do
    if [ "$(shard_of "$pkg")" = "$want" ]; then
      echo "$pkg"
    fi
  done
}

case "${1:-}" in
  --shards)
    printf '%s\n' "${SHARDS[@]}"
    ;;
  --self-test)
    all="$(all_packages | sort)"
    union="$(for s in "${SHARDS[@]}"; do packages_of "$s"; done | sort)"
    if [ "$all" != "$union" ]; then
      echo "unit-shard: the shards do not add up to the package list:" >&2
      diff <(echo "$all") <(echo "$union") >&2 || true
      exit 1
    fi
    for s in "${SHARDS[@]}"; do
      n="$(packages_of "$s" | wc -l)"
      [ "$n" -gt 0 ] || { echo "unit-shard: shard $s is empty" >&2; exit 1; }
      echo "$s: $n packages"
    done
    echo "ok: $(echo "$all" | wc -l) packages, each in exactly one shard"
    ;;
  "")
    echo "usage: $0 <shard>|--shards|--self-test" >&2
    exit 2
    ;;
  *)
    known=""
    for s in "${SHARDS[@]}"; do [ "$s" = "$1" ] && known=yes; done
    [ -n "$known" ] || { echo "unit-shard: unknown shard '$1' (have: ${SHARDS[*]})" >&2; exit 2; }
    out="$(packages_of "$1")"
    # An empty list would make `go test` fall back to the current directory
    # and report green having tested nothing.
    [ -n "$out" ] || { echo "unit-shard: shard $1 has no packages" >&2; exit 1; }
    echo "$out"
    ;;
esac
