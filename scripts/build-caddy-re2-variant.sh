#!/usr/bin/env bash
# Build a measurement-only Caddy whose Coraza `@rx` operator runs on RE2
# (compiled to WebAssembly, github.com/corazawaf/coraza-wasilibs) instead of
# Go's regexp package (#4089). Same Caddy, coraza-caddy and replaced modules as
# `make build-caddy`, without caddy-l4 and the DNS providers, which are not on
# the request path being measured.
#
# Not a release artifact: .github/workflows/waf-caddy-e2e.yml builds it to
# compare inspection cost against the release asset. Nothing ships it.
#
# Usage: scripts/build-caddy-re2-variant.sh <output-binary>
set -euo pipefail
output="${1:?Usage: scripts/build-caddy-re2-variant.sh <output-binary>}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WASILIBS_VERSION=v0.3.0

var() {
  local v
  v="$(sed -n "s/^$1=//p" "$root/Makefile")"
  [[ -n "$v" ]] || { echo "$1 not found in Makefile" >&2; exit 1; }
  echo "$v"
}

xcaddy="$(go env GOPATH)/bin/xcaddy"
[[ -x "$xcaddy" ]] || "$root/scripts/install-xcaddy.sh" "$xcaddy"

shim="$(mktemp -d)"
trap 'rm -rf "$shim"' EXIT
cat > "$shim/go.mod" <<EOF
module containarium.local/wafre2

go 1.26.0

require github.com/corazawaf/coraza-wasilibs $WASILIBS_VERSION
EOF
cat > "$shim/register.go" <<'EOF'
// Package wafre2 replaces Coraza's @rx operator with the RE2 one.
package wafre2

import wasilibs "github.com/corazawaf/coraza-wasilibs"

func init() { wasilibs.RegisterRX() }
EOF
(cd "$shim" && go mod tidy)

"$xcaddy" build "$(var CADDY_VERSION)" \
  --replace "golang.org/x/net=golang.org/x/net@$(var CADDY_XNET_VERSION)" \
  --replace "github.com/go-jose/go-jose/v4=github.com/go-jose/go-jose/v4@$(var CADDY_JOSE_VERSION)" \
  --replace "github.com/klauspost/compress=github.com/klauspost/compress@$(var CADDY_COMPRESS_VERSION)" \
  --replace "google.golang.org/grpc=google.golang.org/grpc@$(var CADDY_GRPC_VERSION)" \
  --with "github.com/corazawaf/coraza-caddy/v2@$(var CORAZA_CADDY_VERSION)" \
  --with "containarium.local/wafre2=$shim" \
  --output "$output"
