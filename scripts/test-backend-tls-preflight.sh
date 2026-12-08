#!/usr/bin/env bash
# The deploy-binary.sh preflight for the primary's peer certificate (#4101).
# Runs the real remote command locally, with sudo stubbed out, so both the
# pattern and its quoting are exercised.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/backend-tls-preflight.sh
. "$here/lib/backend-tls-preflight.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
printf '#!/bin/sh\nexec "$@"\n' > "$tmp/bin/sudo"
chmod +x "$tmp/bin/sudo"

pass=0; fail=0
check() { # want line
    printf '%s\n' "$2" > "$tmp/conf"
    local got
    got="$(PATH="$tmp/bin:$PATH" sh -c "$(tls_check_cmd "$PRIMARY_PEER_CERT_PATTERN" "$tmp/conf")")"
    if [[ "$got" == "$1" ]]; then pass=$((pass+1)); else
        echo "  FAIL  want $1 got $got: $2"; fail=$((fail+1)); fi
}

check TLS_OK 'CONTAINARIUM_SENTINEL_URL=https://sentinel:8889'
check TLS_OK 'CONTAINARIUM_SENTINEL_URL="https://sentinel:8889"'
check TLS_OK "CONTAINARIUM_SENTINEL_URL='https://sentinel:8889'"
check TLS_OK 'Environment="CONTAINARIUM_SENTINEL_URL=https://sentinel:8889"'
check TLS_OK 'ExecStart=/usr/local/bin/containariumd daemon --sentinel-url https://sentinel:8889'
check TLS_OK '  --sentinel-url=https://sentinel:8889 \'
check TLS_OK 'CONTAINARIUM_SENTINEL_URL=http://127.0.0.1:8888'
check TLS_OK 'CONTAINARIUM_SENTINEL_URL=http://localhost'
check TLS_OK 'daemon --sentinel-url http://[::1]:8888 --pool a'
for v in 1 t T TRUE true True; do
    check TLS_OK "CONTAINARIUM_INSECURE_PEER_PKI_BOOTSTRAP=$v"
    check TLS_OK "daemon --insecure-peer-pki-bootstrap=$v"
done
check TLS_OK 'Environment="CONTAINARIUM_INSECURE_PEER_PKI_BOOTSTRAP=1"'
check TLS_OK 'daemon --insecure-peer-pki-bootstrap'
check TLS_OK 'daemon --insecure-peer-pki-bootstrap --pool a'

check TLS_MISSING 'CONTAINARIUM_SENTINEL_URL=http://sentinel:8888'
check TLS_MISSING 'daemon --sentinel-url http://sentinel:8888'
check TLS_MISSING 'CONTAINARIUM_SENTINEL_URL=http://127.0.0.1.example.com:8888'
check TLS_MISSING 'CONTAINARIUM_SENTINEL_URL=http://localhost.example.com'
check TLS_MISSING 'CONTAINARIUM_SENTINEL_URL=http://127.0.0.1:80@sentinel'
check TLS_MISSING '# CONTAINARIUM_SENTINEL_URL=https://sentinel:8889'
check TLS_MISSING '  ; --sentinel-url https://sentinel:8889'
check TLS_MISSING '#CONTAINARIUM_INSECURE_PEER_PKI_BOOTSTRAP=1'
check TLS_MISSING 'daemon --insecure-peer-pki-bootstrap=false'
check TLS_MISSING 'daemon --insecure-peer-pki-bootstrap=0'
check TLS_MISSING 'CONTAINARIUM_INSECURE_PEER_PKI_BOOTSTRAP=0'
check TLS_MISSING 'CONTAINARIUM_INSECURE_PEER_PKI_BOOTSTRAP=false'
check TLS_MISSING 'CONTAINARIUM_INSECURE_PEER_PKI_BOOTSTRAP=10'

echo "passed=$pass failed=$fail"
[[ "$fail" == 0 ]]
