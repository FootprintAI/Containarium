#!/usr/bin/env bash
# Unit test for scripts/incus-dhcp-preflight.sh (#3811): stubs incus and pgrep.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
# shellcheck source=scripts/incus-dhcp-preflight.sh
source scripts/incus-dhcp-preflight.sh

fails=0
check() { # name want-rc
  local name="$1" want="$2"
  incus_dhcp_preflight >/dev/null 2>&1
  local got=$?
  if [ "$got" -ne "$want" ]; then echo "FAIL: $name (rc=$got, want $want)"; fails=$((fails+1)); else echo "ok:   $name"; fi
}

# A fake incus: INCUS_BRIDGE is the default profile's network, DHCP/ADDR are its config.
fake_incus() {
  case "$*" in
    "profile device get default eth0 network") echo "${INCUS_BRIDGE-}" ;;
    "network get "*" ipv4.dhcp") echo "${INCUS_DHCP-true}" ;;
    "network get "*" ipv4.address") echo "${INCUS_ADDR-10.0.0.1/24}" ;;
  esac
}
export -f fake_incus
export INCUS="fake_incus"

fake_pgrep_alive() { return 0; }
fake_pgrep_dead() { return 1; }
export -f fake_pgrep_alive fake_pgrep_dead

INCUS_BRIDGE=incusbr0 PGREP=fake_pgrep_alive check "dnsmasq running" 0
INCUS_BRIDGE=incusbr0 PGREP=fake_pgrep_dead check "dnsmasq dead" 1
INCUS_BRIDGE=incusbr0 INCUS_DHCP=false PGREP=fake_pgrep_dead check "dhcp off: nothing to check" 0
INCUS_BRIDGE=incusbr0 INCUS_ADDR=none PGREP=fake_pgrep_dead check "no ipv4: nothing to check" 0
INCUS_BRIDGE=incusbr0 INCUS_ADDR='' PGREP=fake_pgrep_dead check "unmanaged/unknown network: nothing to check" 0
INCUS_BRIDGE='' PGREP=fake_pgrep_dead check "profile names no network: falls back to incusbr0, dead" 1

# The pgrep pattern must be per-bridge: a dnsmasq for another bridge must not satisfy it.
pgrep_args=""
fake_pgrep_record() { pgrep_args="$*"; return 0; }
INCUS_BRIDGE=br-lab PGREP=fake_pgrep_record incus_dhcp_preflight >/dev/null 2>&1
case "$pgrep_args" in *"--interface=br-lab"*) echo "ok:   pattern names the bridge" ;; *) echo "FAIL: pattern does not name the bridge: $pgrep_args"; fails=$((fails+1)) ;; esac

[ "$fails" -eq 0 ] || { echo "$fails failure(s)"; exit 1; }
echo "all ok"
