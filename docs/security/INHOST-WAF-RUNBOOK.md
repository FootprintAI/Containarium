# Runbook: in-host WAF (box to box)

Operating the in-host half of the per-tenant WAF (#662): inspection of
cleartext HTTP between two boxes of one tenant. What it is and how it behaves:
[`VIRTUAL-PATCHING-TIER3.md`](./VIRTUAL-PATCHING-TIER3.md). What it costs:
[`INHOST-WAF-OVERHEAD.md`](./INHOST-WAF-OVERHEAD.md). The ingress half has its
own [runbook](./INGRESS-WAF-RUNBOOK.md).

## Before enabling

1. Read the [known limits](./VIRTUAL-PATCHING-TIER3.md#known-limits). Two decide
   whether this is usable for a tenant at all: **a box that starts or reboots
   while the daemon is stopped is not inspected or refused until the daemon is
   back, also for `closed` tenants**, and a blocking tenant has packets with IP
   options and fragments dropped toward every port of its other boxes (#4090).
2. The host has:
   - the network-policy enforcer running
     (`CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT`, see
     [`NETWORK-ISOLATION-DESIGN.md`](./NETWORK-ISOLATION-DESIGN.md));
   - the LXC backend, with the tenant's boxes on a Linux bridge;
   - `nft`, `ip` and `bridge`, and bpffs mounted at `/sys/fs/bpf`;
   - no default-drop inbound firewall rule on that bridge (it would drop the
     steered connections);
   - nothing else using TCP port 15001, the mark bit `0x20000000`, routing table
     662 or rule priority 662.
3. The listed ports carry **HTTP/1.x in cleartext**. TLS and other protocols are
   not inspected, and under `closed` + `block` a non-HTTP connection is closed.
4. The tenant's boxes do not rely on NIC ACLs between each other: the WAF
   connects to the destination from the host, so such an ACL does not apply to a
   steered connection.
5. For a tenant that will block: every box has a static `ipv4.address` on its
   NIC, or a DHCP lease the host can confirm. A box whose address the host does
   not know cannot reach the listed ports of its siblings, whatever the failure
   mode.
6. The host has CPU for it. A flagged request costs several times the CPU of a
   direct one, and an inspected body about 6-8 ms per KiB, in one process that
   every opted-in tenant on the host shares
   ([numbers](./INHOST-WAF-OVERHEAD.md)). `detect` costs the same as `block`.

## The service

[`containarium-waf.service`](../../scripts/containarium-waf.service) runs
`/usr/local/bin/containariumd waf serve`. Nothing needs to be done by hand:

- `containariumd service install` and `containarium pool join` install, enable
  and start it;
- the daemon does the same every time it starts as a systemd service from
  `/usr/local/bin/containariumd`, so every upgrade reaches it, including ones
  that only swap the binary (`backends upgrade`, sentinel auto-update,
  `deploy-binary.sh`, `redeploy-workhorse.sh`). A daemon run any other way, and
  the k8s box backend, leave it alone.

It is (re)started only when the unit changed or it is not running the binary on
disk, so a plain daemon restart does not touch it. **A restart resets every
connection it is inspecting, for every tenant on the host**; until it beats
again new ones go direct (`open`) or are refused (`closed`). Expect that on each
upgrade.

```sh
systemctl is-enabled containarium-waf.service
systemctl is-active containarium-waf.service
```

If it is not running afterwards, the installer or daemon logs
`[waf] WARNING: the in-host WAF process is not running` and carries on: the WAF
never fails an install or an upgrade. A later crash is not reported there; use
the commands above or `waf status`.

Until a tenant lists a port it has nothing to inspect, refuses every connection
and sends no heartbeat. It listens on TCP port 15001 on every such host.

The unit file is rewritten when it differs, so change it with a drop-in. To keep
the process off a host, mask it (see [Turn it off](#turn-it-off)). Before the
first install, that is just:

```sh
sudo systemctl mask containarium-waf.service
```

**Upgrading a host that already stored `intra_tenant_ports`:** they were ignored
before and take effect on upgrade. On an armed host a `block` + `closed`
tenant's ports are refused until the service is up.

**Replacing the binary yourself:** rename the new file into place (`install` or
`mv`). Writing over it with `cp` fails with `Text file busy` while the service
runs.

## Enable a tenant

1. Start in `detect`. It never refuses anything:
   ```sh
   containarium waf set <tenant> --mode detect --intra-port 8080
   containarium waf status <tenant>
   ```
   Wait for `intra-tenant: applied`. It takes a few reconcile passes (10 s each).
   If the tenant also uses the ingress WAF, add `--ingress` and every other
   setting: `waf set` replaces the whole policy.
2. Open a **new** connection between two of the tenant's boxes. Connections that
   were open before stay direct until they close.
3. Soak, and review what would have been blocked:
   ```sh
   journalctl -u containarium-waf.service -o cat | grep network_policy.waf_
   ```
   Each line has the tenant, destination and rule ids. These events are **not**
   in the daemon's audit log.
4. To block, set `--mode block` **and** arm the host with
   `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1`.

   **That switch is not specific to the WAF.** It also arms the packet drops of
   network policies on the host. Check what is configured there first.
5. Only then consider `--failure-mode closed`: while the WAF cannot inspect, new
   connections to the listed ports are refused. That holds across a daemon
   stop or restart, except the first restart onto a release that pins its
   programs (#4099).

## Check it is working

```sh
containarium waf status <tenant>
journalctl -u containarium-waf.service -o cat | grep waf_stats   # counters, once a minute when they change
containarium audit query --action network_policy.waf_degraded
sudo nft list table ip containarium_waf                           # rule counters
```

| `intra-tenant` reads | Meaning and what to do |
|---|---|
| `off` | No `--intra-port`, or the mode is off. |
| `not applied` | The daemon has not reconciled the current policy yet. Wait; if it stays, check the daemon log for `[waf] in-host:`. |
| `applied` | Steering and the process's heartbeat are in place. |
| `degraded` | The reason is in the daemon log and the `waf_degraded` audit row; see below. New connections follow the failure mode. |
| `unavailable` | The enforcer is not running, or its BPF object predates steering. Rebuild or use the embedded object. |

| Degraded reason | What to do |
|---|---|
| `no heartbeat from the WAF process` | `systemctl status containarium-waf.service` and its journal. |
| `the program cannot see the WAF process` | The daemon could not open the pinned map under `/sys/fs/bpf/containarium/`. Check bpffs is mounted, then restart the daemon. |
| `host plumbing: ...` | `nft`, `ip` or the daemon's privileges. The daemon under its own systemd unit with this feature is untested (#4090). |
| `steering withdrawn, the enforcer cannot list the boxes: ...` | The daemon could not list instances; check Incus. Meanwhile `open` tenants go direct, `closed` tenants are refused, and held connections get 403. |
| `steer set: ...` | The daemon cannot write `/var/lib/containarium/waf/`. |
| `refused addresses: ...` | The daemon cannot write `refused.json` beside the steer set. A restart would then forget the addresses it refuses for `closed` tenants without knowing their box. |
| `not every program could be pinned (...)`, at a stop | The stop detached those programs: their veths are without network policy and steering until the daemon is back. |
| `cannot steer <box>: ...` | That box has no known address, host veth or configured MAC, is not on a Linux bridge, or shares its MAC with another box. |

## A legitimate request is blocked

1. Take the rule ids from the journal line. Ids 949110 and 949111 only say the
   score reached the threshold: exclude the rules that scored, not those two.
2. To stop the blocking at once, set the policy to `--mode detect`.
3. Add `--exclude-rule <id>` and go back to `--mode block`.

## Restarting

- **The WAF process:** connections inside it are reset. New ones go direct
  (`open`) or are refused (`closed`) until it beats again.
- **The daemon,** while any tenant lists ports: its programs stay attached
  (`ls /sys/fs/bpf/containarium/netpolicy` shows `ingress-<n>` files). Steered
  connections go on, new ones are inspected, and with the WAF process down they
  follow the failure mode, as with the daemon running. Nothing else moves until
  the daemon is back: policy changes, new boxes, and also network policies,
  egress allow-lists and virtual patches on this host stay as they were. After
  the start the log has `took over <n> veth(s)`.
- **The first restart onto a release that pins** (#4099) is the old kind: the
  programs detach, steered connections are reset and new ones go **direct**
  until the new daemon has reconciled, whatever the failure mode.

| After a daemon start, the log says | What to do |
|---|---|
| `veth(s) stay on the programs an earlier daemon attached ... not in place yet`, every minute | The new daemon cannot flag what fails closed, usually because it cannot read the WAF policies. Until it can, every box's traffic is decided by the state of the earlier daemon. Fix the policy store. |
| `... belong to no box this pass could describe` | Those boxes could not be inspected; check Incus. Their veths stay on the earlier programs meanwhile. |
| `cannot pin the programs` / `cannot pin a program` | bpffs is not mounted or not writable for the daemon. A stop then detaches, and `closed` ports open. |
| `network-policy enforcer failed to start` and `are still attached and go on deciding` | The earlier programs decide by a frozen state and nothing updates them. Fix the start, or detach them as below. |

## Downgrading, and detaching pinned programs

A release from before #4099 does not know the pinned programs. It attaches its
own behind them, and the pinned ones keep the verdict by their frozen state.
`scripts/deploy-binary.sh` removes them when it rolls back on a failed health
check. For any other downgrade, and to detach them for any other reason (#4149
tracks a command for this):

```sh
sudo systemctl stop containarium
sudo rm -r /sys/fs/bpf/containarium/netpolicy
sudo systemctl start containarium
```

Traffic is unfiltered and uninspected from the `rm` until the daemon has
reconciled, also for `closed` tenants. A reboot clears the pins too.

## Turn it off

One tenant: remove the ports from its policy (`waf set` without `--intra-port`,
keeping the other settings), or `containarium waf delete <tenant>` to remove the
whole policy. New connections go direct on the next reconcile; established ones
stay in the WAF until they close, so **leave the service running until they
have**.

The whole host: turn off every tenant first, wait for the connections to drain,
then:

```sh
sudo systemctl disable --now containarium-waf.service
sudo rm /etc/systemd/system/containarium-waf.service
sudo systemctl mask containarium-waf.service
```

Disabling alone does not last: the next daemon start, `service install` or `pool
join` enables it again. All of them leave a masked unit alone. Use a persistent
mask; `mask --runtime` has no effect while the unit file exists. To bring it
back, `sudo systemctl unmask containarium-waf.service` and restart the daemon.

`service uninstall` removes the unit (a mask stays) and any network programs the
daemon left pinned, so nothing goes on steering to a process that is gone.

Stopping the service while a `closed` tenant still lists ports refuses new
connections to them.
