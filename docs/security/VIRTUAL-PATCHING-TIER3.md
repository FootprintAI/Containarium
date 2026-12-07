# eBPF Virtual Patching — Tier 3 (userspace WAF behind flow steering)

> Status: **Accepted design, partly built.** The design that is being delivered
> is the one on
> [#662](https://github.com/FootprintAI/Containarium/issues/662#issuecomment-7468783774);
> where the text below this section disagrees with it, #662 is current. Part of
> the virtual-patching epic (#659). Builds on Tiers 1–2
> ([`VIRTUAL-PATCHING-DESIGN.md`](./VIRTUAL-PATCHING-DESIGN.md),
> [`VIRTUAL-PATCHING-TIER2.md`](./VIRTUAL-PATCHING-TIER2.md)).

## In-host process: `containarium waf serve`

The east-west half is its own process (unit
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

**Output.** One JSON line per blocked or detected request
(`network_policy.waf_block` / `waf_detect`: tenant, destination, rule ids;
nothing from the request) and counters once a minute, on stdout. They do not
reach the daemon's audit log yet.

## In-host steering

What turns it on: the host runs the network-policy enforcer
(`CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT`), `containarium-waf.service` is
running, and a tenant's WAF policy lists intra-tenant ports
(`containarium waf set <tenant> --mode detect --intra-port 8080`). Blocking also
needs `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1`. The host needs `nft`, `ip` and
`bridge`.

**What is steered.** A TCP connection a box opens, from its own address, to a
listed port of another box of the same tenant on the same Linux bridge, if the
network policy lets it through. `netpolicy_ingress` marks the frame, rewrites
its destination MAC to the bridge's and redirects it to the bridge's ingress,
where one nft rule TPROXYs it to port 15001. Only a connection whose SYN was
steered stays steered, so switching the WAF on or off resets nothing.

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

**Lost plumbing.** If the fwmark rule or table 662 is removed while the nft
table is there, diverted packets are dropped, not forwarded: the TPROXY
statement gives them a socket, and the kernel forwards no such packet. The next
reconcile restores the route.

**Not covered:** cross-tenant, outbound, IPv6, the k8s box backend. Also:

- connections already open when the WAF is switched on stay direct;
- a box that has just started or restarted is not steered, or refused, until a
  reconcile has attached its veth, also for tenants failing closed;
- a destination whose address the host had already stopped knowing when the
  daemon started is not refused for a `closed` tenant;
- the table of steered connections is one LRU of 65536 entries for the whole
  host. A box that opens enough connections can push out other tenants'
  entries; their connections are then reset (not left uninspected);
- all of the nft table being removed lets diverted packets reach the box
  directly until the next reconcile;
- a daemon stop or restart detaches the programs: steered connections are reset
  and new ones go direct until the next reconcile, **also for tenants failing
  closed**;
- the proxy connects from the host, so a NIC ACL that limits which boxes of a
  tenant may reach each other, and the sender's bridge-level egress filtering,
  do not apply to a steered connection;
- a host firewall that drops inbound traffic on the bridge by default also drops
  steered connections;
- in-host `waf_block` / `waf_detect` events are on the process's stdout, not in
  the audit log.

## Why a third tier

Tiers 1–2 are in-kernel and therefore structurally limited: Tier 1 blocks at
L3/L4 (CIDR/port), Tier 2 matches cleartext signatures in a single packet's
first window. Neither can handle the cases a real WAF is for:

- **TLS** — encrypted payloads are opaque to eBPF; Tier 2 sees nothing.
- **Multi-segment** — a signature split across TCP segments evades Tier 2 (no
  reassembly in the kernel).
- **Vendor rule sets** — the OWASP Core Rule Set and CVE-specific virtual-patch
  rules need a real HTTP parser and state, not a byte-substring scan.

Tier 3 closes these by steering *flagged* flows into a userspace WAF that does
reassembly, TLS termination, and full rule evaluation, then forwards or blocks.
eBPF's role shrinks to a fast classifier; the fast path (everything not flagged)
stays in-kernel and untouched.

## Architecture decision

### WAF engine: **Coraza, embedded in the daemon** (recommended)

[Coraza](https://github.com/corazawaf/coraza) is a Go-native, ModSecurity-
compatible WAF library that runs the OWASP CRS. Embedding it in the daemon (which
is Go) beats an external ModSecurity/Envoy process for this codebase:

| | Coraza embedded | External (ModSecurity/Envoy) |
|---|---|---|
| Process model | in the daemon — nothing else to deploy | a second per-host process to supervise |
| Cert/TLS | reuses the daemon's existing Caddy-managed certs | its own cert ritual |
| Config lifecycle | rules shipped + reconciled by the daemon | separate config + reload story |
| CLI-first fit | the daemon already owns the policy surface | an agent-only side-channel |
| Cost | a Go dependency (+ the CRS rule files) | a container/binary + IPC |

The cost of Coraza is a sizeable Go dependency and the embedded CRS rule files;
the saving is the entire operational surface of a separate proxy. For a single
Go daemon that already terminates TLS via Caddy and owns the network-policy
surface, embedded Coraza is the clear fit. ModSecurity/Envoy stays the escape
hatch if a customer needs a rule feature Coraza lacks.

### Steering: **TPROXY redirect + eBPF classification** (recommended)

Backend capability probe (kernel 6.8, the validation host) — **both** candidate
mechanisms are available:

- `nft_tproxy` loads; the daemon runs with `CAP_NET_ADMIN` (can bind
  `IP_TRANSPARENT` sockets and program nft). → **TPROXY path works.**
- `bpf_sk_assign` is present. → the pure-eBPF alternative is also possible.

Recommended split:

1. **eBPF classifies.** The existing per-veth TC program decides whether a flow
   is *steer-worthy* (per-tenant, per-port policy — e.g. "tenant T's container
   port 8080 is HTTP-facing and opted into WAF") and marks it (a socket/packet
   mark), OR simply the daemon derives the nft match from policy. eBPF's role
   stays small, as #662 wants.
2. **TPROXY redirects.** An nft `tproxy` rule (generated per-tenant/per-port from
   policy) steers matching inbound connections to a local port where the daemon
   listens with `IP_TRANSPARENT`. The listener recovers the original destination
   (`IP_RECVORIGDSTADDR`) so it can forward upstream after the WAF passes.
3. **Coraza evaluates.** The daemon's transparent proxy reads the connection,
   (optionally) terminates TLS, runs Coraza+CRS over the reassembled HTTP, and
   either forwards to the original container:port or returns a block (403) +
   emits `network_policy.waf_block` to the audit.

**Why TPROXY over a pure-eBPF `bpf_sk_assign` redirect:** TPROXY is a mature,
well-understood transparent-proxy mechanism; the redirect is not where the risk
or the value is (the WAF integration is). `bpf_sk_assign` keeps the redirect
"eBPF-native" but adds verifier/socket-lookup complexity for no functional gain
here. The design keeps `bpf_sk_assign` as a documented future swap if we want to
drop the nft dependency.

### TLS termination

Reuse the daemon's existing Caddy-managed cert store (the BYOD custom-domains
plumbing, cloud #228): where the daemon already holds a cert/key for the
container's hostname, the WAF proxy terminates TLS, inspects, and re-originates
(or passes through to a cleartext upstream). Where no cert is available, the WAF
sees only the TLS handshake and **must fail open** (forward without inspection) —
inspecting encrypted bytes is impossible. This limitation is documented and
surfaced in the audit (a "waf: passthrough, no cert" note), so an operator never
believes a TLS flow was inspected when it wasn't.

## Policy & control plane

- **Opt-in per tenant/port.** A new field on `NetworkPolicy` (or a sibling
  `waf_ports`) marks which of a tenant's container ports are WAF-steered. Off by
  default — only flagged flows pay the userspace round-trip; everything else
  keeps the in-kernel fast path. This is the "keeps the fast path fast"
  acceptance criterion.
- **Rule sources.** (a) the bundled OWASP CRS, (b) CVE-specific virtual-patch
  rules an operator adds (the natural evolution of Tier 2's signature CRUD into
  full ModSecurity rules), (c) the scanner→virtual-patch hook (a CVE finding
  emits a CRS rule with an expiry, mirroring Tier 1's deny-rule auto-expiry).
- **Audit.** `network_policy.waf_block` / `network_policy.waf_pass` with the
  matched rule id, naming the CRS/virtual-patch rule — consistent with Tier
  1/2's `virtual_patch` / `signature_match` actions.

## Phased PR breakdown (proposed)

1. **PR-1 — transparent proxy skeleton (replaced).** The in-daemon proxy and its
   environment variables are gone; see "In-host process" above.
2. **PR-2 — inspection seam + reference inspector (replaced).** The substring
   scan of the first request head is gone, replaced by Coraza on every request.
3. **PR-3 — policy-driven nft generation.** Per-tenant/per-port `waf_ports`
   reconciled into nft rules by the enforcer (no manual nft); eBPF classification
   wired.
4. **PR-4 — TLS termination** via the Caddy cert store; fail-open + audit when no
   cert.
5. **PR-5 — rule lifecycle**: operator virtual-patch rules + the scanner hook +
   expiry.

Each phase is independently shippable and off-by-default; only PR-3+ touches the
hot path's policy. PR-1 is the de-risk (analogous to Tier 2's verifier
prototype): if transparent steering + original-dst recovery doesn't work cleanly
on the target kernels, the whole tier's approach is revisited before any WAF
work.

## Open questions (for sign-off)

- **Dependency weight.** Coraza + the embedded CRS materially grow the binary and
  the dependency surface. Acceptable for OSS, or should Tier 3 be a build-tagged
  / Cloud-only feature? (Leaning: build-tag `waf` so OSS binaries don't carry it
  unless built in.)
- **Per-host proxy resource model.** One shared proxy listener for all steered
  tenants vs. per-tenant — shared is simpler and fine if Coraza transactions are
  per-connection; revisit if tenant rule isolation needs separate engines.
- **Failure mode.** If the WAF proxy is down, do steered flows fail **open**
  (reach the service unprotected) or **closed** (blocked)? Default open (avail-
  ability over a best-effort protection layer), operator-overridable.
- **Overlap with Caddy.** The daemon already fronts HTTP via Caddy for ingress;
  is the WAF better as a Caddy plugin (coraza-caddy) than a standalone TPROXY
  listener? **Evaluated** in
  [`TIER3-WAF-ENGINE-DECISION.md`](./TIER3-WAF-ENGINE-DECISION.md): they're
  complementary by traffic topology — recommendation is **coraza-caddy first**
  for north-south ingress (TLS + HTTP parsing free, zero daemon dependency), the
  standalone proxy (PR-1/PR-2) for east-west. Awaiting a go/no-go on the custom
  Caddy build + whether east-west coverage is in scope now.

## Acceptance (from #662)

- [ ] A flagged flow is transparently routed through the WAF; a CRS rule blocks a
      known exploit (multi-segment / TLS Log4Shell) that Tier 2 cannot.
- [ ] Non-flagged flows keep the in-kernel fast path (measured overhead).
- [ ] Off by default; opt-in per tenant.

## Recommendation

Build Tier 3 **only if** a concrete need lands that Tiers 1–2 can't meet (a TLS
or multi-segment exploit, or a compliance requirement for CRS-grade rules). It is
the highest-cost tier by far. When that need arrives, start with **PR-1** (the
steering de-risk) behind a `waf` build tag, and re-evaluate the Caddy-plugin
option before committing to the standalone TPROXY proxy.
