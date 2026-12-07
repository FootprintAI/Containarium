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

- Per-tenant selection (the toggle is all HTTP and gRPC routes), failure modes,
  status, and audit-log events for ingress hits.
- TLS-passthrough routes (no termination, so nothing to inspect).
- A Caddy already installed without the module is **not** reinstalled by the
  daemon; see step 1.

## What the CRS is told to allow

The ingress WAF widens two CRS setup values. Nothing else is tuned and no rule
is removed or edited.

| CRS setup rule | Value | Added to the CRS default |
|---|---|---|
| 900200 `tx.allowed_methods` | `GET HEAD POST OPTIONS PUT PATCH DELETE` | `PUT`, `PATCH`, `DELETE` |
| 900220 `tx.allowed_request_content_type` | CRS default plus `application/grpc`, `+proto`, `+json`, `application/grpc-web`, `+proto`, `+json`, `application/grpc-web-text`, `+proto` | the gRPC and gRPC-Web types |

Every CRS rule still applies at paranoia level 1. Rule 911100 still rejects
other methods, rule 920420 other content types, and the attack rules still
inspect the request line, headers, arguments and bodies of the newly allowed
requests.

## Before arming blocking

**Do not put the WAF on gRPC routes yet.** Checked against the release asset:

- **Binary gRPC and gRPC-Web messages are rejected (403) when armed.** The type
  is allowed, but the CRS inspects the body of any type it has no parser for,
  as form data, and the NUL and newline bytes of a protobuf frame match rules
  920270 and 921150. No CRS setup value changes that. `grpc-web-text` (base64)
  and empty bodies pass.
- **Bidirectional streams are never answered**, in DetectionOnly too: Coraza
  reads the whole request body before forwarding it. Client streaming is
  held back the same way (not separately tested). Unary and server-streaming
  calls work in DetectionOnly.

The toggle is all HTTP and gRPC routes, so a host serving gRPC should leave
`CONTAINARIUM_WAF_INGRESS` unset.

REST traffic that is still rejected when armed:

- request types other than the CRS defaults, for example
  `application/merge-patch+json`, `application/json-patch+json`,
  `application/vnd.api+json`, `application/cloudevents+json`,
  `application/csp-report`, `application/x-ndjson`, `application/graphql`,
  `text/plain`, `application/octet-stream`, `application/x-protobuf`,
  `application/connect+proto`, `image/png`, git smart HTTP (rule 920420);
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
   CONTAINARIUM_WAF_INGRESS=1          # put the WAF handler on ingress routes
   # CONTAINARIUM_NETWORK_POLICY_ENFORCE=1   # add this to BLOCK; omit to soak (DetectionOnly)
   ```

## Validation

`.github/workflows/waf-caddy-e2e.yml` runs the release asset: a Log4Shell header
split across two writes over TLS gets a 403 when armed, reaches the server with
the WAF off, and passes with a rule 944150 log line in DetectionOnly.

Still to check on a deployed host: the same probe against a tenant app's public
URL, through the real certificate and ingress path.

## Honest scope

This covers **north-south ingress only** — east-west (container→container) never
hits Caddy and is the standalone TPROXY proxy's job (#667). Don't let "ingress WAF
on" imply full coverage. TLS-passthrough routes are also out of scope (Caddy
doesn't terminate them, so there's nothing to inspect).
