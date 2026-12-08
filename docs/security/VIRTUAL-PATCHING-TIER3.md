# eBPF Virtual Patching — Tier 3 (a WAF for tenant traffic)

> Status: **Implemented, with known limits** ([below](#known-limits)). Off by
> default, opted into per tenant. Both halves are built: the ingress WAF
> (`internal/app`, `internal/server/waf_ingress.go`) and the in-host WAF
> (`internal/waf`, `internal/server/waf_steer*.go`,
> `experimental/ebpf-phaseA/netpolicy.bpf.c`). The design it was built from is
> on [#662](https://github.com/FootprintAI/Containarium/issues/662#issuecomment-7468783774);
> this page describes what was built, and
> [where the two differ](#where-this-differs-from-the-accepted-design). Part of
> the virtual-patching epic (#659). Builds on Tiers 1–2
> ([`VIRTUAL-PATCHING-DESIGN.md`](./VIRTUAL-PATCHING-DESIGN.md),
> [`VIRTUAL-PATCHING-TIER2.md`](./VIRTUAL-PATCHING-TIER2.md)).

## Why a third tier

Tiers 1–2 are in the kernel and therefore limited: Tier 1 blocks at L3/L4, Tier
2 matches cleartext signatures within a single packet. Neither can read TLS,
reassemble a signature split across segments, or run a rule set such as the
OWASP Core Rule Set (CRS), which needs an HTTP parser and state. Tier 3 puts a
userspace WAF (Coraza with the CRS) in front of the traffic that opted in.

## The two halves

| | Ingress (north-south) | In-host (box to box) |
|---|---|---|
| Traffic | HTTP routes of the tenant at the edge Caddy | new TCP connections between two boxes of the tenant on listed ports, same host and bridge |
| TLS | terminated by Caddy, so inspected | not read: cleartext HTTP only |
| Where the WAF runs | in Caddy (`coraza-caddy`) | `containarium waf serve`, its own process and unit |
| Selected by | `--ingress` | `--intra-port N` |
| Guide | [`...-TIER3-INGRESS-WAF.md`](./VIRTUAL-PATCHING-TIER3-INGRESS-WAF.md) | this page |
| Runbook | [`INGRESS-WAF-RUNBOOK.md`](./INGRESS-WAF-RUNBOOK.md) | [`INHOST-WAF-RUNBOOK.md`](./INHOST-WAF-RUNBOOK.md) |
| Overhead | [`INGRESS-WAF-OVERHEAD.md`](./INGRESS-WAF-OVERHEAD.md) | [`INHOST-WAF-OVERHEAD.md`](./INHOST-WAF-OVERHEAD.md) |

Traffic that did not opt in is not sent to either WAF. It is not free of side
effects: both WAFs share their machine's CPU with everything else, and once any
tenant on a host uses in-host steering, the sender's TC program takes some tens
of nanoseconds longer per TCP packet for every box
([numbers](./INHOST-WAF-OVERHEAD.md#per-packet-sender-hook)).

## Policy and switches

One policy per tenant (`TenantWafPolicy`, admin only), separate from
`NetworkPolicy` so that opting in never changes a tenant's egress posture:

```sh
containarium waf set <tenant> --mode off|detect|block [--failure-mode open|closed] \
    [--ingress] [--intra-port N]... [--paranoia 1..4] [--exclude-rule ID]... [--exempt-host H]...
containarium waf get|status|delete <tenant>
containarium waf list
```

`set` replaces the whole policy.

| Host setting | Needed for |
|---|---|
| `CONTAINARIUM_WAF_INGRESS=1` | the ingress half to be available |
| `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT` | the in-host half (the enforcer does the steering) |
| `containarium-waf.service` running | the in-host half to inspect |
| `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1` | `block` to block; without it a `block` policy only detects |

The ingress half does not need the BPF object. The enforce switch is shared with
network policies and Tiers 1–2.

## In-host process: `containarium waf serve`

The in-host half is its own process (unit
[`scripts/containarium-waf.service`](../../scripts/containarium-waf.service)),
with Coraza and the OWASP CRS. The daemon steers to it (below); no installer
enables the unit.

**Input.** A protojson `WafSteerSet` file (`--steer-set`, default
`/var/lib/containarium/waf/steer-set.json`), which the daemon writes by rename
and the process rereads when it changes, including before it refuses a
connection. A
connection is accepted only if its original destination is a flagged port of a
listed box and its source is a box of the same tenant. Until the first valid
file, everything is refused. A request on an open connection is refused (403)
once its destination is another tenant's address, or is no longer listed while
the tenant still is.

**Liveness.** While it has a steer set and its accept loop answers, the process
writes `CLOCK_MONOTONIC` nanoseconds into key 0 of a one-entry array map pinned
at `/sys/fs/bpf/containarium/waf_heartbeat`, once a second, and 0 when it stops.

**What each kind of traffic gets.** "Fail closed" applies only to a tenant whose
effective mode is block; detect never refuses anything.

| Traffic | Inspected | Not inspected |
|---|---|---|
| HTTP/1.x | every request on the connection; bodies up to 128 KiB | body beyond 128 KiB passes (fail closed: 413); responses |
| HTTP/2 with prior knowledge, including cleartext gRPC | nothing | the whole connection passes, **also when failing closed** |
| HTTP/1.x with a gRPC content type (gRPC-Web) | request line and headers | the body, **also when failing closed** |
| Upgrade (WebSocket) | the upgrade request | the tunnelled bytes (an upgrade to HTTP/2 is not forwarded) |
| Other protocols, server speaks first | nothing | passes (fail closed: closed) |

HTTP/2 and gRPC bodies are skipped because reading a request body before
forwarding it stalls a stream. That leaves two ways around the rules, both visible
only in the counters: a server that accepts HTTP/2 on a flagged port can be
reached by speaking HTTP/2 to it, and any client can keep a request body from the
rules by giving it a gRPC content type.

The allowed methods and content types are the ingress ones (`internal/waf/crs`).
The one difference: a gRPC content type is not held against a request (rule
920420), because there is no route declaration here to say which traffic is gRPC.

The server box sees the host's bridge address as the client; the real one is in
`X-Forwarded-For`.

**Output.** One JSON line per blocked or detected request
(`network_policy.waf_block` / `waf_detect`: tenant, destination, rule ids;
nothing from the request) and counters once a minute, on stdout. They do not
reach the daemon's audit log.

## In-host steering

What turns it on: the host runs the network-policy enforcer
(`CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT`), `containarium-waf.service` is
running, and a tenant's WAF policy lists intra-tenant ports. Blocking also needs
`CONTAINARIUM_NETWORK_POLICY_ENFORCE=1`. The host needs `nft`, `ip` and `bridge`.

**What is steered.** A TCP connection a box opens, from its own address, to a
listed port of another box of the same tenant on the same Linux bridge, if the
network policy lets it through.

**How.** In the sender's TC program, `netpolicy_ingress`, after its verdict:

1. set mark bit `0x20000000` on the frame;
2. rewrite its destination MAC to the bridge's;
3. `bpf_redirect` it to the bridge device's ingress.

There one static nft rule TPROXYs marked TCP to port 15001. Only a connection
whose SYN was steered stays steered, so switching the WAF on or off resets
nothing.

**Cross-tenant traffic is never steered.** The process connects onwards from the
host, which tenant isolation admits, so steering it would walk it past that
isolation.

**What the daemon keeps in step**, on every enforcer reconcile (10 s):

- the steer-set file;
- the nft table `ip containarium_waf`, the `fwmark 0x20000000` rule and the
  local route in table 662 (none of them names a tenant);
- a static bridge FDB entry for each steered box. A redirected frame never
  enters the bridge port, so the bridge would forget the box's MAC and flood the
  replies to every port;
- the kernel maps. A destination is unflagged before it leaves the steer set. A
  destination that fails open is flagged only once the process has had time to
  read the set. A box is in the set before its veth is steered.

**When it cannot inspect** (no fresh heartbeat for 5 s, missing plumbing, a
sending box whose MAC or bridge the host does not know): failure mode `open`
lets new connections go direct; `closed`, which applies only while the effective
mode is block, drops them. `waf status` reads `degraded` and an audit row
`network_policy.waf_degraded` is written.

**A box dodging the WAF** (another source address or MAC, IP options or
fragments that hide the port) is dropped by a blocking tenant whatever its
failure mode, and passes under detect. Options and fragments hide the port, so
for them this applies toward every port of the tenant's other boxes.

**A box whose address the host does not know** (no `ipv4.address` on the NIC,
and no DHCP lease agreeing with the address the box reports). Root in a box can
bring this about, so:

- as a sender it counts as dodging: a blocking tenant drops its connections to
  listed ports whatever the failure mode. This also holds for a box that is only
  briefly unknown, such as one still getting its lease, until a reconcile has
  seen the address;
- as a destination it is not inspected. A `closed` tenant goes on refusing
  connections to the last address the daemon knew for it, while the box runs and
  no other box has that address. An `open` tenant's connections go direct,
  whatever its mode. Another box on the bridge may be able to cause this by
  releasing the lease in the destination's name. Use `closed`, or give the box a
  static `ipv4.address`, where that matters.

**A failed enforcer pass.** If the boxes cannot be listed, steering is
withdrawn until a pass succeeds: the steer set lists no address and no box is
steered, so `open` tenants go direct, `closed` tenants are refused, and the next
request on a held connection gets 403. If only the network policies cannot be
read, the WAF steering is reconciled as usual from the box list, after any box
whose address that list no longer bears out has stopped being validated.

**A daemon stop or restart.** While any destination is flagged, the daemon
keeps its programs pinned under `/sys/fs/bpf/containarium/netpolicy`. When it
stops then, or is killed or crashes, the programs stay attached, and the steer
set, the nft table, the fwmark rule and the route stay in place. Until it is
back, the programs decide by the state it left:

| | WAF process running | WAF process down |
|---|---|---|
| `closed` tenant, new connection to a listed port | inspected | refused |
| `open` tenant, new connection to a listed port | inspected | direct |
| Established connection | stays as it was: steered or direct | a steered one ends with the process; a direct one stays |

Nothing changes while the daemon is away. A new or changed WAF policy, and a
box that starts, stops or changes address, are not acted on until it is back.
The program that steers is the network-policy program, so the tenant's network
policy, egress allow-list and virtual patches are also enforced as they were at
the stop. Addresses behind allow-listed domain names are not refreshed, and an
address that changes hands is still treated as its earlier tenant's.

A host on which nothing is flagged pins nothing: its programs go with the
daemon however it ends, and a stop removes the plumbing, as before.

On start, the daemon loads its own programs and maps, fills the maps in its
first reconcile, and then replaces the program on each veth in one step. A veth
that had a program keeps one for as long as it exists. Details:

- It does not read the earlier daemon's maps, so an upgrade that changes a map,
  and tenant ids that differ after a restart, make no difference. The one
  exception is the table of steered connections. It is reused when its layout is
  unchanged, and steered connections then survive the restart. When an upgrade
  changes that layout, they are reset at the replacement (not left uninspected).
- The replacement waits while the new maps do not yet flag every `closed`
  destination, for example because the WAF policies cannot be read. Until then
  the earlier programs go on deciding on every veth, with everything as the
  earlier daemon left it, although the daemon is up: network-policy changes, new
  virtual patches and address changes do not reach those veths. The wait has no
  time limit. The daemon log repeats `veth(s) stay on the programs an earlier
  daemon attached` every minute, and `waf status` reads `not applied`.
- Every address the earlier daemon's steer set listed for a `closed` tenant
  counts as such a destination, and so does every address it was refusing
  without listing it, because the host had stopped knowing which box held it.
  The daemon keeps those in `refused.json` beside the steer set; the process
  does not read that file. One that no box holds in the new daemon's view,
  because the box or its address is not known yet, goes on being refused until a
  box holds it or the tenant stops failing closed.
- The replacement does not wait for such a tenant while the new daemon sees no
  box of hers at all: nothing of hers is then on the new programs, and a box of
  hers it cannot inspect stays on the earlier program (next point). Her
  addresses are refused from the first reconcile that sees one of her boxes.
- If the earlier steer set or `refused.json` cannot be read or parsed, what it
  held is not carried: the replacement waits only until the new daemon's own
  `closed` destinations are flagged.
- A veth the new daemon cannot match to a box (the box could not be inspected)
  stays on the earlier program until a reconcile knows the box or the veth is
  gone. The same log line counts these.
- An `open` destination is flagged at once if the steer set is the one the
  earlier daemon wrote. If the set changed while the daemon was away, an `open`
  tenant's new connections go direct until the process has had time to read it
  (one reconcile). A `closed` tenant's are refused meanwhile.

Getting rid of pinned programs. A start with the enforcer switched off removes
them, and a reboot clears them. By hand: stop the daemon,
`sudo rm -r /sys/fs/bpf/containarium/netpolicy`, start it. That detaches every
program the earlier daemon left, so traffic is unfiltered until the daemon has
reconciled. It is needed in two cases:

- **Going back to a release that does not pin.** Such a daemon attaches its own
  programs behind the pinned ones, which keep the verdict by their frozen state
  while the daemon reports its own as applied. `scripts/deploy-binary.sh` removes
  the directory when it rolls back automatically. For any other downgrade, remove
  it after stopping the daemon.
- **The enforcer fails to start** (the log has `network-policy enforcer failed
  to start` and then `are still attached and go on deciding`). Fix the start, or
  remove the directory.

Without a mounted bpffs nothing can be pinned: the daemon logs `cannot pin the
programs` at start, and a stop detaches them. A pin that fails later is logged
as `cannot pin a program`; that veth loses its program at a stop.

**Lost plumbing.** If the fwmark rule or table 662 is removed while the nft
table is there, diverted packets are dropped, not forwarded: the TPROXY
statement gives them a socket, and the kernel forwards no such packet. The next
reconcile restores the route.

## Known limits

In-host, tracked in #4090:

- **The first restart after upgrading from a release that did not pin fails
  open.** That daemon detaches its programs when it stops: steered connections
  are reset and new ones go direct until the new daemon has reconciled, **also
  for tenants failing closed**. Later restarts do not.
- **A box that starts while the daemon is stopped is not steered, or refused,
  until the daemon is back**, also for tenants failing closed: its new veth has
  no program. A box that reboots itself gets a new veth, so root in a box can
  bring this about (#4148).
- **No command detaches pinned programs.** Going back to a release that does not
  pin, and an enforcer that fails to start, need the directory removed by hand,
  as described under "A daemon stop or restart" (#4149).
- **A daemon killed in the moment between flagging its first destination and
  pinning** (the same reconcile) leaves nothing attached.
- **The drop for dodging packets is wider than the listed ports.** For a blocking
  tenant, packets with IP options and fragments are dropped even under `open`,
  toward every port of the tenant's other boxes.
- **No installer enables `containarium-waf.service`.** A `block` + `closed`
  tenant that already lists ports, on an armed host, has them refused after an
  upgrade until an operator starts it.
- In-host `waf_block` / `waf_detect` events are on the process's stdout, not in
  the audit log.
- IPv6 is not covered.
- The process connects from the host, so a NIC ACL that limits which boxes of a
  tenant may reach each other, and the sender's bridge-level egress filtering, do
  not apply to a steered connection.
- The daemon under its own systemd unit, with this feature, is untested.

In-host, from the review in #4093:

- A box that has just started or restarted is not steered, or refused, until a
  reconcile has attached its veth, also for tenants failing closed.
- A destination whose address the host does not know is reached directly under
  `open`. Under `closed` it is refused, also across a daemon restart; one the
  host stopped knowing while no daemon with this feature was running is not.
- The table of steered connections is one LRU of 65536 entries for the whole
  host. A box that opens enough connections can push out other tenants' entries;
  their connections are then reset (not left uninspected).
- Removing the whole nft table lets diverted packets reach the box directly until
  the next reconcile.

In-host, other:

- Connections already open when the WAF is switched on stay direct.
- A host firewall that drops inbound traffic on the bridge by default also drops
  steered connections.
- Not covered: outbound, cross-tenant, boxes on different hosts, the k8s box
  backend.
- HTTP/2 and gRPC-Web bodies, as in the table above.
- One process inspects for every opted-in tenant on the host; what one tenant's
  large bodies do to another's inspected requests is not measured.

Ingress:

- **Inspecting large bodies on one tenant's routes slows every route on the same
  proxy** (#4089).
  [Numbers](./INGRESS-WAF-OVERHEAD.md#one-tenants-uploads-and-everyone-else).
- Not covered: TLS-passthrough routes, port forwards, routes with no resolvable
  container, exempt hosts, gRPC routes (refused when blocking). See the
  [ingress guide](./VIRTUAL-PATCHING-TIER3-INGRESS-WAF.md#not-covered).

## Where this differs from the accepted design

| Design | Built | Why |
|---|---|---|
| Section 4.3: rewrite the destination MAC and set the packet type to host, so the bridge passes the frame up the host stack; fallback, nft `bridge` rules | mark, MAC rewrite and `bpf_redirect` to the bridge's ingress | Tested on a real bridge (#4062): neither design mechanism delivered the frame with bridge netfilter on, which is usual with Docker |
| (follows from the above) | steering lives inside `netpolicy_ingress`; the daemon adds static FDB entries | a redirect ends the TCX chain, and the frame skips the bridge port |
| Steer set under `/run` | under `/var/lib/containarium/waf/` | the daemon unit leaves `/run` read-only |
| Failure mode covers a WAF that is down | also: a box dodging the WAF, including a sender whose address the host does not know, is dropped by a blocking tenant even under `open` | failure modes are for the WAF failing, not for a client avoiding it |
| Non-HTTP on a flagged port is closed under `closed` | HTTP/2 with prior knowledge passes, also under `closed` | inspecting it would stall streams |
| `waf_block` / `waf_detect` audit rows for both halves | audit rows for ingress only | not built for in-host |
| Overhead recorded in this page, throughput with iperf3 | two overhead pages; a Go load generator | |

## Validation

Each blocking test has a control in which the attack reaches the server.

| Where | What |
|---|---|
| `waf-caddy-e2e.yml` | `TestWAFRealCaddy*`: the release Caddy over TLS, a Log4Shell header split across two writes, per tenant, detect and block, audit rows; `TestWAFOverheadRealCaddy` records the cost |
| `ebpf-load.yml` | `TestWAFSteer_*` (the mechanism, bridge netfilter on and off); `TestWAFDatapath_*` (the real enforcer, programs, proxy and heartbeat: two tenants, unflagged traffic not steered, process down or hung, host not armed, boxes dodging or losing their address, failed enforcer passes, lost policy routing, bridge MAC ageing, a daemon stop and restart with the WAF process up and down), on two kernel lines; `TestPin_*` (programs outliving their loader, and the takeover); `TestWAFOverheadPerPacket` and `TestWAFOverheadInHost` record the cost |
| `waf-inhost-e2e.yml` | `scripts/waf-inhost-e2e.sh`: a real daemon, Incus and the systemd unit, two tenants |

Not validated on a deployed host: either half. No test asserts that Tier 2 itself
misses the split payload; over TLS it only sees ciphertext.

## Not built

TLS termination in the in-host process, custom SecLang rules, a scanner finding
that emits a WAF rule, response-body inspection, and the items under
[known limits](#known-limits).
