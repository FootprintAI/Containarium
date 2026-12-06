#!/usr/bin/env bash
# incus_dhcp_preflight: fail fast when the Incus bridge that new instances
# attach to has no DHCP server running (#3811).
#
# Incus starts one dnsmasq per managed bridge when it starts the network and
# does not supervise it afterwards. If that process is killed (a package
# upgrade, a stray cleanup) every new VM boots, sends DHCP and gets no answer;
# the lane then waits out "timeout waiting for container network" with nothing
# to say why. This turns that into a one-line failure naming the cause and the
# fix, before anything is created.
#
# Sourced by scripts/cluster-e2e.sh; the commands are overridable so the check
# can be tested without a host: INCUS (default "sudo incus"), PGREP.

incus_dhcp_preflight() {
  local incus="${INCUS:-sudo incus}" pgrep_bin="${PGREP:-pgrep}"
  # The network the default profile's NIC is attached to is the one new
  # instances land on.
  local net
  net="$($incus profile device get default eth0 network 2>/dev/null || true)"
  [ -n "$net" ] || net="incusbr0"
  # A bridge with DHCP switched off, or not Incus-managed, has no dnsmasq to
  # check: leave it alone.
  local dhcp
  dhcp="$($incus network get "$net" ipv4.dhcp 2>/dev/null || true)"
  [ "$dhcp" = "false" ] && return 0
  [ -n "$($incus network get "$net" ipv4.address 2>/dev/null || true)" ] || return 0
  [ "$($incus network get "$net" ipv4.address 2>/dev/null)" = "none" ] && return 0
  if ! "$pgrep_bin" -f -- "dnsmasq.*--interface=${net}( |\$)" >/dev/null 2>&1; then
    echo "FATAL: no dnsmasq is serving DHCP on Incus bridge '$net'. New VMs would boot and never get an address ('timeout waiting for container network', #3811)." >&2
    echo "       Incus does not restart dnsmasq by itself: restart the network on the runner (sudo systemctl restart incus; instances keep running) and re-run." >&2
    return 1
  fi
  return 0
}
