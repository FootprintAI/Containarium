# Multi-Pool Architecture

Multi-pool lets a single sentinel front several independent Containarium clusters. Each cluster ("pool") has its own primary VM, its own peers, its own postgres/Grafana/Caddy core stack, and its own subdomain. The sentinel routes inbound HTTPS by SNI to the right pool, transparently.

This is layered on top of the existing single-pool architecture in [MULTI-BACKEND-PEERS.md](MULTI-BACKEND-PEERS.md). It does not replace it: a sentinel with no registered primaries behaves exactly as before.

## When to use multi-pool

- Two teams want hard isolation (separate users, separate dashboards, separate audit logs) but want to share GLB / DNS / sentinel infrastructure.
- Workloads with different blast-radius (production vs lab/dev) shouldn't share a postgres/Grafana.
- You're splitting a single big VM into multiple smaller ones for cost, and want each piece to be a self-contained tenant rather than a shared cluster.

If a single team needs visibility across all containers, **don't use multi-pool** — keep one pool with multiple peers, which is the existing single-pool model.

## High-level architecture

```
                       <prod-pool>.example.com  <lab-pool>.example.com
                                       │                       │
                                       └──────────┬────────────┘
                                                  │ HTTPS
                                                  ▼
                                  ┌────────────────────────────────┐
                                  │          GLB → Sentinel          │
                                  │                                  │
                                  │  port 443 dispatcher:            │
                                  │   1. peek TLS ClientHello SNI    │
                                  │   2. m.primaries.LookupByHostname│
                                  │   3. forward TCP (passthrough)   │
                                  │      to that primary's IP:port   │
                                  │                                  │
                                  │  /sentinel/peers      (peers)    │
                                  │  /sentinel/primaries  (primaries)│
                                  │  yamux tunnels (peers)           │
                                  └──────────┬───────────────────────┘
                                             │
                            ┌────────────────┼────────────────┐
                            │ TCP passthrough │                │
                            ▼                 ▼                ▼
                   ┌─────────────────┐  ┌─────────────────┐
                   │ Primary (prod)  │  │ Primary (lab)   │
                   │ pool=prod       │  │ pool=lab        │
                   │ daemon + Caddy  │  │ daemon + Caddy  │
                   │ + postgres      │  │ + postgres      │
                   │ + Grafana       │  │ + Grafana       │
                   └────────┬────────┘  └────────┬────────┘
                            │                    │
              ┌─────────────┼──────┐    ┌────────┼───────┐
              ▼             ▼      ▼    ▼        ▼       ▼
          peer-prod-1  peer-prod-2 ...  peer-lab-1  peer-lab-2
          pool=prod    pool=prod        pool=lab    pool=lab
```

## Component responsibilities

| Component | Role | Pool-aware? |
|---|---|---|
| **Sentinel** | TCP/SNI routing, tunnel termination, peer/primary registry | Yes — but stateless about pool semantics; just routes by tag |
| **Primary daemon** (per pool) | Owns a pool's local containers, aggregates pool peers, serves WebUI/API for the pool | Yes — `--pool` flag scopes peer discovery |
| **Peer daemon** (per host) | Hosts containers under one pool, exposes API via reverse tunnel | Yes — `--pool` flag picks pool at registration |
| **GLB** | TLS-passthrough load balancer in front of sentinel | No — same single-host config as before |
| **DNS** | Subdomain per pool, all CNAME'd to the GLB | Operator-managed |

## The four pieces of plumbing

| Slice | What it added | Code |
|---|---|---|
| 1 | Pool tag on tunnel handshake → `TunnelSpot` → `Backend`; `/sentinel/peers?pool=X` filter; `--pool` on `containarium tunnel` and `setup-peer.sh` | `internal/sentinel/tunnel_*.go`, `cmd/tunnel.go`, `scripts/setup-peer.sh` |
| 2 | `--pool` flag on the daemon; `PeerPool` appends `?pool=` to discovery so primaries see only their own peers | `internal/cmd/daemon.go`, `internal/server/peer.go` |
| 3 | Primary self-registration with sentinel: `POST /sentinel/primaries`, heartbeat, deregister; `--public-hostname` / `--public-port` flags | `internal/sentinel/primary_registry.go`, `internal/server/primary_register.go` |
| 4 | SNI peeking + routing in the sentinel HTTPS dispatcher; falls back to the legacy single-backend behavior on miss | `internal/sentinel/sni.go`, `internal/sentinel/manager.go` |
| 5 | Hostname aliases on `Primary` so app domains (e.g. `api.example.com`) route to the right pool's primary; `--public-aliases` flag | `internal/sentinel/primary_registry.go`, `internal/server/primary_register.go` |
| 6 | Primary registration via tunnel handshake — a primary behind NAT/Tailscale tunnels into the sentinel and gets auto-promoted into the primary registry pointing at its loopback alias | `internal/sentinel/tunnel_auth.go`, `tunnel_registry.go`, `manager.go`, `internal/cmd/tunnel.go`, `scripts/setup-peer.sh` |
| 7 | Token-bound pool authorization — `--tunnel-token-policy token=pool1,pool2` per-pool tokens; sentinel rejects handshakes whose `pool` field isn't in the token's allow-list. Adds `type Pool string` so pool routing uses a distinct type instead of bare strings. | `internal/sentinel/pool.go`, `tunnel_auth.go`, `internal/cmd/sentinel.go` |
| 8 | SNI router uses yamux for tunneled primaries — `TunnelRegistry.DialTunnel()` opens a yamux stream directly to the primary's local port, avoiding the loopback-listener-on-:443 conflict with the sentinel's own ConnMux. | `internal/sentinel/tunnel_registry.go`, `manager.go`, `tunnel_server.go` |

## Flows

### Peer registration

```
peer host                    sentinel
  │                              │
  │  containarium tunnel \       │
  │    --pool prod \             │
  │    --spot-id host-a \        │
  │    --token …                 │
  │                              │
  │  ───── handshake ─────────▶  │  TunnelHandshake{spot_id, pool=prod, …}
  │                              │  → TunnelRegistry.Register(…, pool="prod")
  │                              │  → BackendPool.Add(Backend{Pool: "prod"})
  │  ◀──── handshake ok ──────   │
  │                              │
  │  ═══════ yamux session ═══   │
```

### Primary discovery

```
primary daemon (pool=prod)         sentinel
       │                              │
       │  GET /sentinel/peers?pool=prod
       │  ─────────────────────────▶  │
       │                              │  PeersHandler:
       │                              │    filter b.Pool == "prod"
       │  ◀──── { peers: […prod] }    │
       │                              │
       │  store in PeerPool, fan out  │
       │  /v1/containers, etc.        │
```

### Primary registration + heartbeat

```
primary daemon                        sentinel
       │                                 │
       │  POST /sentinel/primaries       │
       │  { pool: "prod",                │
       │    hostname: "containarium-     │
       │      <prod-pool>.example.com",         │
       │    port: 443 }                  │
       │  ────────────────────────────▶  │  PrimaryRegistry.Register
       │                                 │  IP filled from RemoteAddr
       │  ◀── 201 Created                │
       │                                 │
       │  every 30s:                     │
       │  PUT /sentinel/primaries/prod   │
       │  ────────────────────────────▶  │  Heartbeat refreshes LastHeartbeat
       │                                 │  (entries older than 90s are evicted)
       │                                 │
       │  on shutdown:                   │
       │  DELETE /sentinel/primaries/prod│
       │  ────────────────────────────▶  │
```

### Inbound HTTPS routing (SNI)

```
client (browser)                sentinel                          primary (prod)
    │                              │                                   │
    │  TCP connect :443            │                                   │
    │  ─────────────────────────▶  │                                   │
    │                              │  startHTTPSProxy handler:         │
    │  TLS ClientHello             │   1. bufio.Peek the record        │
    │   SNI=containarium-          │   2. extractSNI(buf) → "…-prod…"  │
    │   <prod-pool>.example.com           │   3. primaries.LookupByHostname() │
    │  ─────────────────────────▶  │   4. dial primary.IP:primary.Port │
    │                              │   5. replay peeked bytes,         │
    │                              │      then io.Copy both directions │
    │                              │  ─────────────────────────────▶   │
    │                              │                                   │  Caddy terminates TLS,
    │                              │                                   │  routes by Host to /webui or
    │  ◀════════════════════════════════════════════════════════════   │  /v1/* on the daemon
```

If SNI is missing, malformed, or doesn't match any registered primary, the dispatcher falls back to the existing single-backend forwarding — **fully back-compat for unpooled deployments.**

### App domain routing via aliases

A primary registers its main hostname plus any *additional* hostnames its Caddy serves (`api.example.com`, `voice.example.com`, etc.). The SNI lookup matches against both, so app-domain traffic lands on the same primary that owns the pool's apps:

```
client (browser)                sentinel                          primary (prod)
    │                              │                                   │
    │  TLS ClientHello              │                                   │
    │   SNI=api.example.com         │                                   │
    │  ─────────────────────────▶   │                                   │
    │                              │  primaries.LookupByHostname        │
    │                              │   matches Aliases of pool=prod     │
    │                              │   → forward to prod primary:443    │
    │                              │  ─────────────────────────────▶    │
    │                              │                                   │  Caddy:
    │                              │                                   │   Host=api.example.com
    │                              │                                   │   → api-container:8080
    │  ◀════════════════════════════════════════════════════════════    │
```

Without aliases, app-domain SNI would miss the registry and fall through to the legacy single-backend forwarder — losing pool isolation. **In a multi-pool deployment, every app hostname served by a pool's Caddy must appear in that primary's `--public-aliases`.**

### Primary behind NAT/Tailscale (slice 6)

A primary doesn't need to be in the same network as the sentinel. If it can only reach the sentinel via the existing yamux tunnel (Tailscale, behind NAT, etc.), the *tunnel handshake itself* carries the primary registration:

```
peer/primary host                           sentinel
       │                                       │
       │  containarium tunnel \                │
       │    --pool lab \                       │
       │    --spot-id lab-primary-1 \          │
       │    --ports 22,8080,443 \              │
       │    --public-hostname containarium-    │
       │      lab.example.com \                │
       │    --public-aliases lab-api.kafeido.  │
       │      app \                            │
       │    --public-port 443                  │
       │                                       │
       │  ─── handshake (JSON) ─────────────▶  │  TunnelRegistry.Register
       │                                       │  → assigns 127.0.0.X loopback
       │                                       │  → OnTunnelConnect:
       │                                       │     primaries.Register(
       │                                       │       Pool=lab,
       │                                       │       Hostname=containarium-lab…,
       │                                       │       IP=127.0.0.X, Port=443,
       │                                       │       BackendID=tunnel-lab-primary-1)
       │  ◀── handshake_ok                     │
       │                                       │
       │  ═══════ yamux session ═════════════  │
       │   sentinel binds 127.0.0.X:443        │
       │   (loopback proxy → yamux)            │
```

When inbound TLS arrives with `SNI=<lab-pool>.example.com`, the SNI router's `LookupByHostname` returns the tunnel-promoted entry. Sentinel dials `127.0.0.X:443` (its own loopback alias), bytes stream through yamux back to the primary's local `:443` (where Caddy terminates TLS).

On tunnel disconnect, the primary entry is removed automatically (`UnregisterByBackendID`).

**Limitation**: a tunneled primary's daemon can't reach `/sentinel/peers` for peer discovery (the binary server isn't publicly exposed). Acceptable for a single-node lab pool; future work if you want peers under a tunneled primary.

## Operator workflow: adding a new pool

1. **Pick a name and subdomain.** E.g. `pool=lab`, hostname `<lab-pool>.example.com`.
2. **Provision a primary VM.** Same Terraform module as your existing primary (`terraform/modules/containarium/`). The new VM runs its own postgres/Grafana/Caddy core stack.
3. **Configure the primary daemon** with the registration flags. Use the
   sentinel's `https://` URL and set `CONTAINARIUM_SENTINEL_CA_FILE` to its CA
   certificate. With an `http://` URL on another host the daemon gets no peer
   certificate (#4101, [threat model](security/PEER-BOOTSTRAP-THREAT-MODEL.md)).
   ```
   containariumd daemon \
     --sentinel-url https://<sentinel-internal-ip>:8889 \
     --pool lab \
     --public-hostname <lab-pool>.example.com \
     --public-aliases lab-api.example.com,lab-grafana.example.com \
     --public-port 443 \
     --proxy-protocol --proxy-protocol-trusted=127.0.0.0/8 \
     ...other flags...
   ```
   `--public-aliases` lists every hostname the primary's Caddy serves *besides* the primary's own subdomain (app domains, custom hostnames). The sentinel routes any of these to this primary by SNI.

   `--proxy-protocol --proxy-protocol-trusted=127.0.0.0/8` is required when the sentinel itself runs with `--proxy-protocol` (the prod sentinel does). The sentinel's SNI router writes a PROXY v2 frame before the TLS bytes; without the matching flag on the primary, the primary's Caddy mis-parses the frame and the first TLS handshake fails silently with no log on either end. See [`PROXY-PROTOCOL.md` → Troubleshooting](PROXY-PROTOCOL.md#tls-handshake-fails-silently-for-a-tunnel-promoted-pool-primary). Trusted is `127.0.0.0/8` because the tunnel client forwards bytes from local loopback.
4. **Register peers** with the matching pool tag:
   ```
   sudo bash setup-peer.sh --spot-id host-a --pool lab ...
   ```
5. **Add DNS:** `<lab-pool>.example.com` CNAME → the GLB.
6. **TLS:** wildcard cert on the GLB (`*.example.com`) already covers it. If using per-subdomain certs, add a managed cert.
7. **Verify:**
   ```
   # `pool` and `?pool=` only take effect on a request signed with the daemon
   # secret (same scheme as /sentinel/primaries); an unsigned or v1-only
   # request lists peers without `pool`. v2 is required by default (#4567) and
   # signs the raw query, so `pool=lab` goes on the query line:
   #   v1: HMAC over "GET\n/sentinel/peers\n<ts>"
   #   v2: HMAC over "v2\nGET\n/sentinel/peers\npool=lab\n<ts>\n<sha256 of empty body>"
   SECRET="$CONTAINARIUM_SENTINEL_AUTH_SECRET"
   TS=$(date +%s)
   SIG=$(printf 'GET\n/sentinel/peers\n%s' "$TS" | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $2}')
   SIG2=$(printf 'v2\nGET\n/sentinel/peers\npool=lab\n%s\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' "$TS" | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $2}')
   curl -s "https://<cluster>.example.com/sentinel/peers?pool=lab" \
     -H "X-Containarium-Sentinel-Ts: $TS" -H "X-Containarium-Sentinel-Sig: $SIG" \
     -H "X-Containarium-Sentinel-Sig-V2: $SIG2" | jq
   # → confirms peers are tagged correctly
   curl -sI https://<lab-pool>.example.com/      # → 200 from lab primary
   ```
   `/sentinel/primaries` now requires a signed request (see the note below);
   the sentinel's own log line `[sentinel] primary registered: pool="lab"
   ...` is the quickest way to confirm the lab primary registered without
   needing to sign a request by hand.

No sentinel config edits, no Caddy admin API edits, no daemon restart on the existing pool.

## Taking a backend out of rotation (cordon)

A backend can be healthy and reachable yet must receive no new containers:
for example a dedicated host that was handed back and is waiting to be wiped.
A *cordon* is a flag on the sentinel's record of the backend that says exactly
that. It is separate from `healthy`, so "down" and "deliberately out of
rotation" stay distinguishable.

```
POST   /sentinel/backends/cordon   {"backend_id": "<id>", "reason": "<short text, optional>"}
DELETE /sentinel/backends/cordon   {"backend_id": "<id>"}
```

Both are signed with the sentinel **admin** secret, the same one that gates
`/sentinel/tunnel-tokens`, not the cluster-wide daemon secret: a compromised
daemon must not be able to cordon its neighbours. `POST` on an id the sentinel
does not know is `404` (a typo must not look like a success); the reason is at
most 200 bytes. The response reports whether the cordon was persisted.

What it does and does not do:

- `/sentinel/peers` carries `cordoned` and `cordon_reason` to **signed** daemons
  only. The discovery loop copies them onto the peer, and both pool pickers
  (`HealthyPeersInPool`, `PickLeastCommittedInPool`) skip a cordoned peer, so an
  unpinned create into a pool whose only healthy peer is cordoned fails with "no
  healthy backend found in pool" instead of landing there.
- A **pinned** create (`backend_id` set) is still accepted: the wipe flow may
  need to place its own scrubber on the host. The cordon is about unpinned
  placement.
- Propagation takes up to one discovery tick (30 s) plus any create already past
  placement. Set the cordon before telling the previous tenant the release is
  complete, not after.
- The cordon set is persisted next to the tunnel-token store
  (`/etc/containarium/backend-cordons.json`, `0600`) and re-applied when a
  sentinel restarts, so a restart does not reopen the window. It is applied to a
  backend when its tunnel registers.
- Only tunnel backends can be cordoned (`/sentinel/peers` lists those alone); a
  cordon on another backend type is refused with `400`.
- A signed `/sentinel/peers` response carries `cordon_supported`. A daemon that
  receives a response without it (a sentinel that predates the cordon, a rolled
  back one, or an unsigned reply) keeps the last cordon it learned rather than
  treating every peer as uncordoned, and logs when a cordon is lifted.
- A static `--peers` entry on the primary is never rewritten by discovery, so it
  cannot be cordoned this way; remove the entry instead.
- Not included yet: `ListBackends` and `containarium backends` do not show the
  flag.

## Who holds a spot id and a public name

A tunnel spot id and a public name (hostname, alias, base domain) belong to the
first **owner** that claims them. The sentinel writes the binding to
`/etc/containarium/tunnel-claims.json` before it accepts the claim, and keeps it
across disconnects and restarts.

- The owner of a tunnel session is its token's host id: tokens shaped
  `<host-id>.<secret>` (the secret is the part after the last dot) share the
  owner `host:<host-id>`, so a reissued token keeps the host's bindings. A token
  without a dot is its own owner, `token:<id>`: hosts that share one such token
  share its bindings, and replacing that token needs a `bind` or `release`.
- A primary that registers with `POST /sentinel/primaries` is owned by its pool,
  `pool:<pool>`. **Known limit:** every caller of that endpoint signs with the
  same cluster secret, and the sentinel takes the pool named in the request as
  given. The callers are one trust domain: a daemon that holds the secret and
  names another pool acts as that pool. The bindings protect HTTP-registered
  names from tunnel token holders and from other pools' honest daemons, not
  from a holder of the cluster secret. Give that secret only to hosts you
  would trust with every HTTP-registered pool; a host that should hold only
  its own names registers through a tunnel token.
- A pool's primary is heartbeated and removed (`PUT` and `DELETE
  /sentinel/primaries/{pool}`) only by the owner that registered it. A daemon
  that names a pool whose primary a tunnel session holds gets `409`.
- The pool a handshake declares decides nothing here: a token valid for any
  pool cannot take a name by naming its holder's pool.

A claim is refused when another owner holds the same spot id, the same name or
the same base domain, when the name is under another owner's base domain, when
the base domain is over a name another owner holds or over or under one of
their base domains, or when it would replace a pool's live primary registered
by another owner. A base domain *under* another owner's exact hostname is
accepted: an exact name routes only itself. A tunnel handshake is rejected
with the reason; `POST /sentinel/primaries` answers `409`.

- A name must be a plain DNS name of two labels or more. A single label, a
  `*.` wildcard or a name with a port is refused (`400` over HTTP).
- A tunnel session binds its public names only when it becomes a primary (it
  declares a public hostname and port). Its spot id is bound either way.
- One refused name refuses the whole registration or session, and a refused
  registration or session binds nothing.
- The owner of a per-host token (`host:<host-id>`) can claim at most 64 spot
  ids and 1024 names, counting everything it has ever bound. At the name limit
  it keeps its session and the names it holds; further names are left out and
  logged. A shared token (`token:<id>`), a pool registered over HTTP and
  `bind` are not limited.
- Pools that register over HTTP are checked against each other for one thing
  only: the same hostname or alias. They can hold the same base domain
  together (`list` shows one line per holder), and one pool's names can lie
  under another pool's base domain, as before this feature: an exact name is
  routed before a base domain. Two daemons started without
  `--public-base-domain` both advertise their `--base-domain` and both
  register. Every rule above still applies between a pool and a tunnel owner.

Bindings do not expire, and they are kept in every sentinel mode. The file is
on the sentinel's own disk: a replacement sentinel instance without it starts
first-come again. Operators manage bindings with the admin secret:

```bash
containarium sentinel tunnel-claims list    --url http://<sentinel>:8888
containarium sentinel tunnel-claims release --url http://<sentinel>:8888 --spot-id <id>
containarium sentinel tunnel-claims release --url http://<sentinel>:8888 --name app.example.com
containarium sentinel tunnel-claims release --url http://<sentinel>:8888 --owner host:<host-id>
containarium sentinel tunnel-claims bind    --url http://<sentinel>:8888 --owner host:<host-id> --name app.example.com
```

- **Moving a name or a spot id to another host**: release it, or `bind` it to
  the new owner. `bind` skips the overlap rule, so it is also how to allow one
  host's hostname under another host's base domain.
- **Decommissioning a host**: `sentinel deregister-token --token-prefix
  <host-id>. --release-claims` revokes its tokens, closes its sessions and frees
  its bindings. Without `--release-claims` the bindings stay, and the same
  machine joining again under a new host id is refused on its spot id. The
  sentinel confirms the release with the response header
  `X-Containarium-Tunnel-Claims-Released`; the command fails if a sentinel
  that predates the option answers without it.
- **Releasing does not disconnect anyone.** Revoke the holder's token first if
  it must not simply claim the name again.
- **`CONTAINARIUM_TUNNEL_CLAIMS_MODE=learn`** makes the sentinel record
  overlapping claims and not refuse them. Use it for one start when adopting an
  existing layout, then unset it.
- **An unreadable file** makes the store read-only: owners keep what the backup
  (`tunnel-claims.json.bak`) says they hold, nothing new is bound, and `list`
  shows `read-only: true` with the error. Repair or remove the file and restart.

## Trade-offs

- **One sentinel = single point of failure for both pools.** A sentinel outage takes both pools' inbound traffic down. We accept this for simplicity; if SLA matters, run a regional GLB with multiple sentinels.
- **Each pool runs its own postgres/Grafana/Caddy.** That's ~4–6 GB extra RAM per pool. The trade-off is clean isolation: a postgres outage in one pool can't take down the other.
- **Pool tag is set-once per peer.** Moving a peer between pools requires re-running `setup-peer.sh --pool=...` and a tunnel restart.
- **`/sentinel/primaries` is HMAC-gated**, same as `/sentinel/certs` and `/sentinel/keys/resync` — a request must carry a valid `X-Containarium-Sentinel-*` signature (see `internal/auth/sentinel_hmac.go`) using the cluster's `CONTAINARIUM_SENTINEL_AUTH_SECRET`. A daemon that registers a primary directly (not via a tunnel) needs that secret configured, same as it already does for key resync.
- **Pools are tags, not first-class entities.** A pool exists the moment a peer or primary registers with the name. There is no "create pool" command — by design.

## What's still ahead

- Cross-pool aggregator UI (out of scope today; would be a separate service that queries each primary's `/v1/backends`).
- Heartbeat-based primary failover (today: sentinel falls back to legacy single-backend on SNI miss; not yet a "primary failed → use a hot spare" path).
- **Pool-namespaced SSH usernames (correctness — high priority).** Today the sentinel's keysync iterates every backend's `/authorized-keys` and writes one global sshpiper YAML mapping. If two pools both expose a user named `test01`, last-write-wins silently routes `ssh test01` to whichever backend got iterated last. Fix: keysync should emit `<user>-<pool>` (e.g. `test01-lab`, `test01-node-a`) and sshpiper YAML maps that namespaced form to the correct upstream. Requires changes to the sshpiper YAML generator on the sentinel and a one-time SSH config migration on operator side.
- **sshpiper routing updates no longer go through a restart (#301, resolved).** keysync used to `systemctl restart sshpiper` after every YAML change, which dropped all live SSH sessions and — observed during multi-pool bring-up — didn't even reliably refresh the routing table (only `systemctl kill` + `start` did). Root cause: the `sshpiperd` `yaml` plugin re-reads `config.yaml` from disk on **every** incoming connection (`listPipe` → `loadConfig`), so a restart was never the mechanism for picking up new routes — writing the file is enough, and new connections see new routes immediately while in-flight sessions stay live. keysync now just rewrites the file; no restart. If a stale-routing symptom ever recurs it's a config-write/flush bug, not a restart-timing one.
- **Daemon `/authorized-keys` should skip nologin host users when the wrapper isn't installed.** Defensive: if `/usr/local/bin/containarium-shell` doesn't exist on a peer, the daemon still advertises every "Containarium user - *" host account, but those accounts have a nologin shell and just confuse keysync + give "account not available" when SSH'd. Filter: if `getUserShell()` would return nologin, omit the user from `/authorized-keys`.
