# Tier 3 — per-tenant ingress WAF (coraza-caddy)

> Status: **Implemented** (`internal/app`, `internal/server/waf_ingress.go`).
>
> Part of the virtual-patching epic (#659); #662. Engine choice:
> [`TIER3-WAF-ENGINE-DECISION.md`](./TIER3-WAF-ENGINE-DECISION.md). This is the
> north-south half: HTTP that already flows through Caddy, where TLS is
> terminated and the request is parsed.

The OWASP CRS runs in the edge Caddy, through the coraza-caddy plugin, on the
routes of the tenants that opted in. Coraza lives in the Caddy build, not in the
daemon's `go.mod`.

Operating it: [`INGRESS-WAF-RUNBOOK.md`](./INGRESS-WAF-RUNBOOK.md). What it
costs, including the effect of large uploads on every route of the ingress:
[`INGRESS-WAF-OVERHEAD.md`](./INGRESS-WAF-OVERHEAD.md).

## Turning it on

Three things decide what happens to a route:

| Setting | Who | Meaning |
|---|---|---|
| `CONTAINARIUM_WAF_INGRESS=1` | host operator | the ingress WAF is **available** on this host. It protects no route by itself. |
| the tenant's WAF policy with `--ingress` and a mode of `detect` or `block` | admin | that tenant's HTTP routes get the WAF |
| `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1` | host operator | `block` really blocks; without it a `block` policy only detects |

1. **Check the edge Caddy has the module:**
   ```sh
   caddy list-modules | grep http.handlers.waf
   ```
   A host provisioned from a release that predates #4053 does not, and the
   daemon does not reinstall it. Replace `/usr/bin/caddy` in the ingress
   container with the release's `caddy-linux-amd64` asset (verify its checksum)
   and restart Caddy.
2. **Start the daemon with the opt-ins:**
   ```sh
   CONTAINARIUM_WAF_INGRESS=1
   # CONTAINARIUM_NETWORK_POLICY_ENFORCE=1   # add to BLOCK; omit to soak
   ```
3. **Opt a tenant in** (admin):
   ```sh
   containarium waf set <tenant> --mode detect --ingress
   containarium waf status <tenant>
   ```

A policy change reaches existing routes on the next route sync. Routes are
replaced in place. A tenant's routes are those whose box belongs to the tenant,
resolved the same way as for network policies.

## Failure modes

A route can be impossible to inspect: the host does not offer the WAF, the edge
Caddy has no module (or did not answer when asked), or Caddy rejected the
config. The tenant's `--failure-mode` decides (gRPC routes are the exception,
[below](#grpc-routes-and-exemptions)):

| Failure mode | A route that cannot be inspected |
|---|---|
| `open` (default) | is served **without inspection** |
| `closed` | answers **503** |

- `closed` refuses only when the effective mode is `block`. A tenant that is
  detecting, or a `block` policy on a host that is not armed, never has traffic
  refused.
- A route that is already inspected is left as it is when a new config cannot be
  put on it, so a rejected change does not remove protection. This applies only
  while it still points at the same upstream.
- A config Caddy rejected is offered again after a minute.
- Until the daemon has read the policies once after a start, a host that offers
  the WAF does not add or change routes.

## gRPC routes and exemptions

A route declared gRPC cannot be inspected: the handler reads a request body to
its end before forwarding it, which leaves a bidirectional stream unanswered,
and the CRS reads a protobuf body as form data and rejects it.

Declaring a route gRPC covers every request sent to its hostname, including
ordinary HTTP/1.1. It therefore does **not** by itself exempt the route: while
the effective mode is `block`, the route answers 503 whatever the failure mode.
A tenant that is only detecting is served uninspected, and the route is reported
as uncovered.

Whether a route goes without the WAF is the admin's decision, recorded in the
policy per hostname:

```sh
containarium waf set <tenant> --mode block --ingress --failure-mode closed \
  --exempt-host rpc.example.com
```

`waf set` replaces the whole policy, so give every setting each time.

## Request bodies

The first 128 KiB of a request body are inspected. Response bodies are not
inspected.

| | Body over 128 KiB |
|---|---|
| `block` with `closed` | rejected with **413** |
| otherwise | passed on |

When a larger body is passed on:

- form (`application/x-www-form-urlencoded`) and multipart bodies are inspected
  up to 128 KiB;
- **JSON and XML bodies are not inspected at all**: cut at the limit they do not
  parse. The headers and request line still are.

Anything past the limit is never inspected, and is not counted. Use `closed` on
routes where that matters, if they never need larger requests.

## Tuning

`--paranoia` (1 to 4) and `--exclude-rule` (CRS rule ids) are per tenant.
Tenants with the same settings share one engine in Caddy; each distinct
combination is another engine, and another copy of the rules in memory.
`waf-caddy-e2e` logs what that costs.

## What the CRS is told to allow

| CRS setup rule | Value | Added to the CRS default |
|---|---|---|
| 900200 `tx.allowed_methods` | `GET HEAD POST OPTIONS PUT PATCH DELETE` | `PUT`, `PATCH`, `DELETE` |

Coraza's recommended rule 200002 (reject a body that does not parse) is limited
to bodies that were not cut at the limit, where the failure mode is not
`closed`. No other rule is removed or edited unless a policy excludes it.

Request content types stay at the CRS default, so **an inspected route rejects
gRPC and gRPC-Web when blocking**. A service that needs gRPC-Web must be
declared gRPC, with the consequence above.

## Before blocking

REST traffic that is rejected when blocking:

- request types other than the CRS defaults, for example
  `application/merge-patch+json`, `application/json-patch+json`,
  `application/vnd.api+json`, `application/cloudevents+json`,
  `application/csp-report`, `application/x-ndjson`, `application/graphql`,
  `text/plain`, `application/octet-stream`, `application/x-protobuf`,
  `application/connect+proto`, `application/grpc-web`, `image/png`, git smart
  HTTP (rule 920420);
- paths ending in a restricted extension such as `.conf` (920440);
- `X-HTTP-Method-Override` and `Content-Encoding` request headers (920450).

Soak with `--mode detect` first.

## Seeing what is covered

- `containarium waf status <tenant>`: the ingress state (`off`, `applied`,
  `degraded`, `unavailable`, `not applied` until a sync has run), each route
  with its state and reason, and the paths that are not covered.
- `containarium route list` has a `WAF` column; the route API and the
  `list_routes` MCP tool return `ingress_waf`.
- A route that stops being inspected as its policy says is logged and, where the
  daemon has an audit store, recorded as `network_policy.waf_degraded` with the
  tenant, hostname, state and reason. No request data is recorded.

### Rule matches in the audit log

A request the rules rejected is recorded as `network_policy.waf_block`, and one
they would have rejected as `network_policy.waf_detect`:

```sh
containarium audit query --action network_policy.waf_block
```

The entry's resource is the tenant. Its detail is the hostname, the rule ids and
`requests`, how many requests with that hostname and those rules were read in one
pass. No URI, header, body or client address is stored.

A request a [virtual patch](INGRESS-WAF-RUNBOOK.md#block-one-cve-on-one-host-for-a-while-virtual-patch)
matched is recorded the same way as an event of its own: action
`virtual_patch.blocked` or `virtual_patch.detected`, resource type
`virtual_patch_match` (a tenant WAF match has `waf_policy`). The resource is the
tenant that owns the hostname, whether or not it has a WAF policy. A request
that both a detecting patch and the tenant's WAF match gives one entry of each.

The daemon reads these from the ingress Caddy's systemd journal every 15
seconds. What that means:

- It needs the daemon's audit store, and the ingress Caddy to be the container
  the daemon manages. With a Caddy elsewhere nothing is recorded, and the daemon
  logs a warning saying so.
- One pass itemizes at most 100 entries. What does not fit is one more entry per
  action and hostname, with `overflow` set: it keeps the tenant and hostname and
  counts the requests, without rule ids.
- The journal is the only buffer. Matches it has rotated away, or dropped under
  its own rate limit during a flood, are not recorded.
- The read position survives a daemon restart where the daemon has its config
  store. A restart can record the matches of the last pass twice.
- A request whose last log line never comes is given up after a pass. Beyond
  4096 of them at once the oldest are given up first, and the daemon warns.
- Caddy writes the URI in full into every WAF log line, and journald cuts a
  line over 48 KiB into pieces. The daemon reads a line over 9 KiB (of its JSON
  text as journalctl prints it) as its first 8 KiB and 1 KiB from the end of
  the URI on, leaving the URI out. That is all of the line before the URI and
  the request's unique id after it; the further matches of a rule that matched
  several parameters follow the id and are not read, but the rule's id is. A
  line costs a read at most about 9 KiB, 12 KiB at worst, however long the URI
  is, against about 1 KiB for a line with a short URI. At the daemon's settings
  (4 MiB a read, 10 reads a pass every 15 seconds) that is at least about 340
  lines a read, or some 225 lines a second, before the daemon falls behind and
  matches are lost to journal rotation. A line read this way in which the
  fields around the URI cannot be found is not recorded, and the daemon warns
  with a count.
- A line of an exact multiple of 48 KiB that is the last in the journal is read
  only once another line follows it: until then it cannot be told from a line
  still being written.
- The tenant is the one that owns the hostname when the entry is read, not when
  the request was handled. They differ only if a hostname moved between tenants
  in between.
- On a hostname whose tenant has no WAF policy, a virtual patch hit read after
  the patch ended (normally within the last 15 seconds of its life) is recorded
  without the tenant; the hostname and rule ids are still there.
- With no tenant opted in, a sync that cannot list the boxes or the routes keeps
  the patches on their routes and files hits under the owners of the last good
  listing. With no good listing to go by (none since the daemon started, or
  since the first patch was added on a host that had none), hits are recorded
  without the tenant until a listing succeeds. A hit on a hostname or box
  newer than the last good listing can lack it too.
- Caddy's own log in the ingress container does carry request data (the URI,
  the client address and the matched fragment). Treat that journal accordingly.

The in-host path does not write these entries yet.

## Not covered

- gRPC routes and exempt hosts.
- TLS-passthrough routes and TCP/UDP port forwards: Caddy does not terminate
  them. `waf status` lists them when the tenant has any.
- Traffic between boxes. It never passes through Caddy; the policy's intra-tenant
  port selection is applied by the in-host steering
  ([`VIRTUAL-PATCHING-TIER3.md`](./VIRTUAL-PATCHING-TIER3.md)).
- A route whose box cannot be resolved to a tenant gets no policy.

## Validation

`.github/workflows/waf-caddy-e2e.yml` runs the release asset over TLS: a
Log4Shell header split across two writes gets a 403 for a tenant that opted in
with `block`, reaches the server without a policy and for another tenant, and
passes with a rule 944150 log line in detect mode. It also covers the gRPC
failure modes and exemption, the body limits, and a Caddy without the module.

Still to check on a deployed host: the same probe against a tenant app's public
URL, through the real certificate and ingress path.
