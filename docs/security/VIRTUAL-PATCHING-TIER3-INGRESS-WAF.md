# Tier 3 PR-3 — coraza-caddy ingress WAF

> Part of the virtual-patching epic (#659); #662. Implements the **coraza-caddy
> first** path from
> [`TIER3-WAF-ENGINE-DECISION.md`](./TIER3-WAF-ENGINE-DECISION.md): WAF the
> north-south ingress that already flows through Caddy, where TLS is terminated
> and HTTP is parsed for free. The standalone TPROXY proxy (#667, PR-1/PR-2)
> remains the east-west complement.

## What this PR ships

The plumbing to run the OWASP CRS on ingress HTTP via the coraza-caddy plugin —
**off by default**, and with the daemon's own dependency surface untouched (Coraza
lives in the Caddy build, not the daemon's `go.mod`):

- **Build** (`internal/hosting/caddy.go`): `xcaddyBuildArgs` adds
  `--with github.com/corazawaf/coraza-caddy/v2` to the existing custom Caddy build
  (already `--with caddy-l4`) **only when `CaddyConfig.WAF` is set**. The
  build-verification check then also requires `http.handlers.waf` in
  `list-modules`.
- **Handler** (`internal/app/caddy_types.go`): `CaddyWAFHandler` (Caddy module
  `waf`) + `DefaultWAFDirectives(enforce)` (loads `@coraza.conf-recommended`,
  `@crs-setup.conf.example`, `@owasp_crs/*.conf`, and `SecRuleEngine
  On|DetectionOnly`) + `PrependWAF`, which inserts the WAF handler **before**
  `reverse_proxy` in a route's handler chain.
- **Route programming** (`internal/app/proxy.go`): `caddyRouteJSON.Handle` became
  `[]CaddyHandler` so the chain can carry the WAF handler; `ProxyManager.WithWAF`
  enables it. **When WAF is off the programmed route JSON is byte-identical to
  before** (a `reverse_proxy` handler marshals the same through the interface) —
  guarded by a test.
- **Opt-in** (`dual_server.go`): `CONTAINARIUM_WAF_INGRESS=1` turns it on;
  `SecRuleEngine` is `DetectionOnly` (observe + log) unless
  `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1` arms blocking — the same observe-then-arm
  gate as the kernel tiers.

## Since #4052 and #4053

- The Caddy release asset (`make build-caddy`) and the daemon's source-build
  fallback carry a pinned `coraza-caddy/v2`. The handler sets `load_owasp_crs`,
  without which Caddy rejects the config.
- Before emitting the handler the daemon asks the edge Caddy whether it has the
  module. If it does not, routes are programmed **without** the WAF and the
  daemon logs a warning.
- Turning the WAF on or off, or changing the engine mode, reaches existing
  routes on the next route sync. Routes are replaced in place.

## Not covered

- **gRPC routes** (see the next section).
- Per-tenant selection (the toggle is every HTTP route), failure modes, the
  per-tenant WAF status, and audit-log events for ingress hits.
- TLS-passthrough routes (no termination, so nothing to inspect).
- A Caddy already installed without the module is **not** reinstalled by the
  daemon; see step 1.

## gRPC routes are not protected

A route declared gRPC gets **no WAF handler**, in DetectionOnly or blocking.
The handler reads a request body to its end before forwarding it, which leaves a
bidirectional stream unanswered, and the CRS reads a protobuf body as form data
and rejects it. A sync removes the handler from a route that becomes gRPC, and
puts it back when the route becomes HTTP.

**Nothing sent to that hostname is inspected**, including ordinary HTTP/1.1
requests: the edge forwards them to the same upstream over cleartext HTTP/2.
Declaring a route gRPC is therefore a way to switch the WAF off for it.

A route is gRPC when:

- `protocol` is `ROUTE_PROTOCOL_GRPC` on the `AddRoute` or `UpdateRoute` API
  (admin role and `routes:write`; the web console's add-route form offers it).
  `containarium route add` and `expose-port` only create HTTP routes.
- a control plane driving this host through cloud actuation sends the protocol
  `grpc` for a container's route. The daemon copies it. **Whoever the control
  plane lets choose that value can turn the WAF off for their own route**; the
  daemon does not restrict it.

Where it shows:

- the daemon logs a warning once per gRPC route;
- `containarium route list` has a `WAF` column (`NONE (gRPC)`), and the route
  API and the `list_routes` MCP tool return `ingress_waf`
  (`INGRESS_WAF_STATUS_UNPROTECTED_GRPC`). The web console does not show it.

## What the CRS is told to allow

The ingress WAF widens one CRS setup value. Nothing else is tuned and no rule is
removed or edited.

| CRS setup rule | Value | Added to the CRS default |
|---|---|---|
| 900200 `tx.allowed_methods` | `GET HEAD POST OPTIONS PUT PATCH DELETE` | `PUT`, `PATCH`, `DELETE` |

Every CRS rule still applies at paranoia level 1. Rule 911100 still rejects
other methods, and the attack rules still inspect the request line, headers,
arguments and bodies of the newly allowed requests.

Request content types stay at the CRS default, so **an HTTP route rejects gRPC
and gRPC-Web when armed**. Native gRPC cannot use an HTTP route anyway, a binary
gRPC-Web body is rejected by the body rules whether or not its type is listed,
and a `grpc-web-text` body is base64 that the rules cannot read. A service that
needs gRPC-Web must be declared gRPC (its server has to accept cleartext
HTTP/2), with the consequence above.

## Before arming blocking

REST traffic that is rejected when armed:

- request types other than the CRS defaults, for example
  `application/merge-patch+json`, `application/json-patch+json`,
  `application/vnd.api+json`, `application/cloudevents+json`,
  `application/csp-report`, `application/x-ndjson`, `application/graphql`,
  `text/plain`, `application/octet-stream`, `application/x-protobuf`,
  `application/connect+proto`, `application/grpc-web`, `image/png`, git smart
  HTTP (rule 920420);
- paths ending in a restricted extension such as `.conf` (920440);
- `X-HTTP-Method-Override` and `Content-Encoding` request headers (920450).

Soak in DetectionOnly first; there is no per-tenant tuning yet.

## Enabling it (operator runbook)

1. **Check the edge Caddy has the module:**
   ```sh
   caddy list-modules | grep http.handlers.waf
   ```
   A host provisioned from a release that predates #4053 does not. Replace
   `/usr/bin/caddy` in the ingress container with the release's
   `caddy-linux-amd64` asset (verify its checksum) and restart Caddy.
2. **Start the daemon with the opt-ins:**
   ```sh
   CONTAINARIUM_WAF_INGRESS=1          # put the WAF handler on HTTP ingress routes
   # CONTAINARIUM_NETWORK_POLICY_ENFORCE=1   # add this to BLOCK; omit to soak (DetectionOnly)
   ```

## Validation

`.github/workflows/waf-caddy-e2e.yml` runs the release asset: a Log4Shell header
split across two writes over TLS gets a 403 when armed, reaches the server with
the WAF off, and passes with a rule 944150 log line in DetectionOnly. With
blocking on, unary, server-streaming and bidirectional calls succeed on a gRPC
route of the same Caddy.

Still to check on a deployed host: the same probe against a tenant app's public
URL, through the real certificate and ingress path.

## Honest scope

This covers **north-south ingress only** — east-west (container→container) never
hits Caddy and is the standalone TPROXY proxy's job (#667). Don't let "ingress WAF
on" imply full coverage. gRPC routes are not inspected, and TLS-passthrough
routes are also out of scope (Caddy doesn't terminate them, so there's nothing
to inspect).
