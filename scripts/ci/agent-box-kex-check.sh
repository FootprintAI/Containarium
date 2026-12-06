#!/usr/bin/env bash
#
# Start a built agent-box image and check the key exchanges its SSH server
# actually offers on the wire (#3961). Fails if:
#   - no hybrid post-quantum exchange is offered, or
#   - any SHA-1 exchange is offered, or
#   - the offer could not be captured (never a silent pass).
#
# Usage: scripts/ci/agent-box-kex-check.sh <image>
# CONTAINER_ENGINE selects docker (default) or podman.
set -euo pipefail

image="${1:?usage: $0 <image>}"
engine="${CONTAINER_ENGINE:-docker}"

name="agent-box-kex-check-$$"
log="$(mktemp)"
cleanup() {
  "$engine" rm -f "$name" >/dev/null 2>&1 || true
  rm -f "$log"
}
trap cleanup EXIT

"$engine" run -d --name "$name" -p 127.0.0.1::2222 "$image" >/dev/null
port="$("$engine" port "$name" 2222/tcp | head -n1)"
port="${port##*:}"

# The server's KEXINIT is the "KEX algorithms" line that follows
# "peer server KEXINIT proposal" in ssh -vv output. Authentication is
# expected to fail; the key exchange happens before it.
offered=""
for _ in $(seq 1 30); do
  ssh -vv -F /dev/null -p "$port" \
    -o BatchMode=yes -o ConnectTimeout=5 \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    agent@127.0.0.1 true </dev/null >"$log" 2>&1 || true
  offered="$(tr -d '\r' <"$log" \
    | awk '/peer server KEXINIT proposal/ {peer=1}
           peer && /KEX algorithms:/ && !done {sub(/.*KEX algorithms: */, ""); print; done=1}')"
  [ -n "$offered" ] && break
  sleep 1
done

if [ -z "$offered" ]; then
  echo "FAIL: could not capture the server's KEX offer" >&2
  cat "$log" >&2
  "$engine" logs "$name" >&2 || true
  exit 1
fi

negotiated="$(tr -d '\r' <"$log" | sed -n 's/^debug1: kex: algorithm: //p')"
echo "offered:    $offered"
echo "negotiated: ${negotiated:-<none>} (client: $(ssh -V 2>&1))"

algs="$(tr ',' '\n' <<<"$offered")"
status=0
if ! grep -Eq '^(mlkem768x25519-sha256|mlkem768nistp256-sha256|mlkem1024nistp384-sha384|sntrup761x25519-sha512(@openssh\.com)?)$' <<<"$algs"; then
  echo "FAIL: no hybrid post-quantum key exchange offered" >&2
  status=1
fi
if grep -q 'sha1' <<<"$algs"; then
  echo "FAIL: SHA-1 key exchange offered: $(grep 'sha1' <<<"$algs" | tr '\n' ' ')" >&2
  status=1
fi
if [ "$status" -eq 0 ]; then
  echo "OK: hybrid KEX offered, no SHA-1 exchange"
fi
exit "$status"
