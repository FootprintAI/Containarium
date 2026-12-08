# Runbook: in-host WAF (box to box)

Operating the in-host half of the per-tenant WAF (#662): inspection of
cleartext HTTP between two boxes of one tenant. What it is and how it behaves:
[`VIRTUAL-PATCHING-TIER3.md`](./VIRTUAL-PATCHING-TIER3.md). What it costs:
[`INHOST-WAF-OVERHEAD.md`](./INHOST-WAF-OVERHEAD.md). The ingress half has its
own [runbook](./INGRESS-WAF-RUNBOOK.md).

## Before enabling

1. Read the [known limits](./VIRTUAL-PATCHING-TIER3.md#known-limits). Two decide
   whether this is usable for a tenant at all: **a daemon stop or restart lets
   traffic go direct, also for `closed` tenants**, and a blocking tenant has
   packets with IP options and fragments dropped toward every port of its other
   boxes (both #4090).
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

`containariumd service install` and `containarium pool join` install, enable and
(re)start `containarium-waf.service`
([the unit](../../scripts/containarium-waf.service)), so a host set up by an
installer has it. Check it:

```sh
systemctl is-enabled containarium-waf.service
systemctl status containarium-waf.service
```

It runs `/usr/local/bin/containariumd waf serve`. Until a tenant lists a port it
has nothing to inspect, refuses every connection and sends no heartbeat. It
listens on TCP port 15001 on every such host.

If starting it fails, the installer logs `WARNING: in-host WAF not started` and
carries on with the daemon.

**A binary-only upgrade does not install or restart it** (`backends upgrade`,
sentinel auto-update, `deploy-binary.sh`, `redeploy-workhorse.sh`). It is a
separate process and otherwise keeps running the old binary. After such an
upgrade, run on the host:

```sh
sudo containariumd service install
```

It also rewrites `containarium.service`: drop-ins are kept, edits to the file
itself are not. On a host whose daemon runs under another unit name, do not run
it; copy the WAF unit there by hand and `systemctl daemon-reload`, `enable` and
`restart` it.

**Upgrading a host that already stored `intra_tenant_ports`:** they were ignored
before and take effect on upgrade. Run `service install` right after a
binary-only upgrade, or a `block` + `closed` tenant on an armed host has those
ports refused.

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
   connections to the listed ports are refused. It does not cover a daemon
   restart.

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
| `cannot steer <box>: ...` | That box has no known address, host veth or configured MAC, is not on a Linux bridge, or shares its MAC with another box. |

## A legitimate request is blocked

1. Take the rule ids from the journal line. Ids 949110 and 949111 only say the
   score reached the threshold: exclude the rules that scored, not those two.
2. To stop the blocking at once, set the policy to `--mode detect`.
3. Add `--exclude-rule <id>` and go back to `--mode block`.

## Restarting

- **The WAF process:** connections inside it are reset. New ones go direct
  (`open`) or are refused (`closed`) until it beats again.
- **The daemon:** its programs detach. Steered connections are reset and new ones
  go **direct** until it has reconciled again, whatever the failure mode.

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

Disabling alone does not last: the next `service install` or `pool join` enables
it again. Those leave a masked unit alone and log the warning above. To bring it
back, `sudo systemctl unmask containarium-waf.service` and run `service install`.

Stopping the service while a `closed` tenant still lists ports refuses new
connections to them.
