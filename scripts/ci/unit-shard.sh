#!/usr/bin/env bash
# Prints the Go packages one shard of the "Unit + default e2e" gate tests
# (.github/workflows/proxyproto-e2e.yml), one import path per line.
#
#   scripts/ci/unit-shard.sh <shard>                packages of that shard
#   scripts/ci/unit-shard.sh --test-flags <shard>   extra `go test` flag, if any
#   scripts/ci/unit-shard.sh --shards               the shard names, one per line
#   scripts/ci/unit-shard.sh --self-test            the shards cover everything once
#
# The gate runs the whole module's unit tests under -race, and is as slow as
# its slowest shard. The split follows measured wall time on hosted runners:
#
#   server-1..3         internal/server, which alone is ~5.5 minutes in one
#                       job. Its test time is spread over ~3000 tests, so it
#                       is split by test name: server-1 runs Test[A-C],
#                       server-2 runs Test[D-R], and server-3 runs -skip= of
#                       Test[A-R], i.e. whatever the first two do not. A new
#                       test lands in exactly one of them whatever its name.
#   waf                 internal/waf/... and internal/waflog, 100-200s each,
#                       plus internal/boxlogs and internal/coderun
#   slow                internal/cmd and internal/sentinel, ~1 minute or more each
#   pkg                 ./pkg/..., plus internal/agentbox and internal/coderun/engine to even it out
#   rest                everything else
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

SHARDS=(server-1 server-2 server-3 waf slow pkg rest)

# The last letter of each -run shard of internal/server; the final server
# shard skips A through SERVER_2_TO. Balanced by measured test time
# (35% / 31% / 34%).
SERVER_1_TO=C
SERVER_2_FROM=D
SERVER_2_TO=R


module="$(go list -m)"

shard_of() {
  case "$1" in
    "$module/internal/server") echo server-1 ;;
    "$module/internal/waf"|"$module/internal/waf/"*|"$module/internal/waflog") echo waf ;;
    "$module/internal/boxlogs"|"$module/internal/coderun") echo waf ;;
    "$module/internal/cmd"|"$module/internal/sentinel") echo slow ;;
    "$module/pkg"|"$module/pkg/"*|"$module/internal/coderun/engine"|"$module/internal/agentbox") echo pkg ;;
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
  # server-2 and server-3 run other tests of server-1's package.
  case "$want" in server-2|server-3) want=server-1 ;; esac
  all_packages | while IFS= read -r pkg; do
    if [ "$(shard_of "$pkg")" = "$want" ]; then
      echo "$pkg"
    fi
  done
}

test_flags_of() {
  case "$1" in
    server-1) echo "-run=^Test[A-$SERVER_1_TO]" ;;
    server-2) echo "-run=^Test[$SERVER_2_FROM-$SERVER_2_TO]" ;;
    server-3) echo "-skip=^Test[A-$SERVER_2_TO]" ;;
  esac
}

case "${1:-}" in
  --shards)
    printf '%s\n' "${SHARDS[@]}"
    ;;
  --test-flags)
    known=""
    for s in "${SHARDS[@]}"; do [ "$s" = "${2:-}" ] && known=yes; done
    [ -n "$known" ] || { echo "unit-shard: unknown shard '${2:-}' (have: ${SHARDS[*]})" >&2; exit 2; }
    test_flags_of "$2"
    ;;
  --self-test)
    all="$(all_packages | sort)"
    # server-2 and server-3 are left out of the union because they repeat
    # server-1's package by design; that the three split its tests with no
    # gap is asserted below.
    union="$(for s in "${SHARDS[@]}"; do case "$s" in server-2|server-3) ;; *) packages_of "$s" ;; esac; done | sort)"
    for s in server-1 server-2 server-3; do
      if [ "$(packages_of "$s")" != "$module/internal/server" ]; then
        echo "unit-shard: $s must be exactly internal/server" >&2
        exit 1
      fi
    done
    # Every letter the last shard skips must be run by one of the first two.
    letters=ABCDEFGHIJKLMNOPQRSTUVWXYZ
    for ((i = 0; i < 26; i++)); do
      name="Test${letters:i:1}x" hits=0
      for s in server-1 server-2; do
        f="$(test_flags_of "$s")"
        [[ $name =~ ${f#-run=} ]] && hits=$((hits + 1))
      done
      f="$(test_flags_of server-3)"
      [[ $name =~ ${f#-skip=} ]] || hits=$((hits + 1))
      if [ "$hits" != 1 ]; then
        echo "unit-shard: $name would run in $hits internal/server shards, want 1" >&2
        exit 1
      fi
    done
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
