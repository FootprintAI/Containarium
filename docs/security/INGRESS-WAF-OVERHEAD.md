# Ingress WAF overhead

> Part of #662 (design slice S6). Measured, not estimated. This covers the
> ingress WAF only; the in-host path is measured in
> [`INHOST-WAF-OVERHEAD.md`](./INHOST-WAF-OVERHEAD.md).

## Summary

- **Routes that did not opt in cost no more than on a stock Caddy** while flagged
  traffic is light: p50 latency, throughput and CPU are as good as two identical
  stock instances, or slightly better.
- **That stops holding when flagged routes receive large bodies.** All routes
  share one Caddy. With 4 concurrent 128 KiB uploads to a blocking route on a
  4 vCPU runner, an unflagged `GET` on the same Caddy went from about 0.4 ms to
  about 50 ms (p50); with 16, to 150-180 ms.
- A flagged request without a body pays about 0.5 ms and 3 times the CPU.
- **A request body costs roughly 6-8 ms of CPU per KiB inspected.** A 128 KiB
  body takes 0.7-1.0 s on one core, and about 2-3 of them a second saturated the
  4 vCPU runner.
- `detect` costs the same as `block`.

## Method

`TestWAFOverheadRealCaddy` in `internal/app`, run by
`.github/workflows/waf-caddy-e2e.yml`, which also puts the full report in the job
summary. Nothing here gates on timing: shared runners are too noisy for that.

- Four Caddy processes, over TLS on loopback, kept-alive HTTP/1.1: two identical
  **stock** builds (the control for noise), the **release asset** with no tenant
  opted in, and the release asset with one `detect` and one `block` route beside
  an unflagged one. CRS paranoia level 1.
- Latency: one request at a time, rotating between the targets in rounds.
- Throughput: 32 concurrent connections, three 5 s runs.
- The upstream, the load generator and Caddy **share the machine**.
- The run fails if a flagged route turns out not to carry the WAF, or if any
  measured request does not return 200.

## Runners

GitHub-hosted `ubuntu-latest`, 4 vCPU, kernel 7.0.0-1020-azure, image
`ubuntu26 20261129.15.1`, 2026-12-07. Two runs of the same commit, which landed
on different CPUs:

- **Run 1:** AMD EPYC 7763
- **Run 2:** AMD EPYC 9V74

Compare columns within a run; the two machines differ in speed by about 30%.

## Routes that did not opt in

p50 / p99, milliseconds.

| request | route | run 1 | run 2 |
|---|---|---|---|
| `GET` | stock A | 0.37 / 0.58 | 0.25 / 0.48 |
| `GET` | stock B | 0.38 / 0.58 | 0.25 / 0.43 |
| `GET` | asset, nobody opted in | 0.37 / 0.58 | 0.25 / 0.45 |
| `GET` | asset, beside flagged routes | 0.38 / 0.49 | 0.25 / 0.35 |
| `POST` JSON 1 KiB | stock A | 0.40 / 0.60 | 0.27 / 0.47 |
| `POST` JSON 1 KiB | asset, beside flagged routes | 0.40 / 0.50 | 0.27 / 0.38 |
| `POST` JSON 128 KiB | stock A | 0.63 / 1.11 | 0.44 / 0.92 |
| `POST` JSON 128 KiB | asset, beside flagged routes | 0.64 / 1.82 | 0.43 / 0.58 |

n = 3000 per row, 200 for the 128 KiB rows (where p99 is two samples).

`GET` throughput, requests per second, three runs each:

| route | run 1 | run 2 |
|---|---|---|
| stock A | 12810, 13008, 13026 | 19118, 19753, 19989 |
| stock B | 12750, 12934, 13063 | 19380, 19964, 20173 |
| asset, nobody opted in | 12816, 12487, 13186 | 19788, 19398, 20497 |
| asset, beside flagged routes | 13231, 13642, 13768 | 20512, 21290, 21521 |
| flagged, `detect` | 2952, 2972, 3010 | 4015, 4189, 4139 |
| flagged, `block` | 3003, 3002, 2954 | 4014, 4153, 4153 |

The unflagged route beside flagged ones came out 4-7% *faster* than stock in
both runs. Its Caddy holds more memory, so it likely collects garbage less often.
That was not investigated.

## Flagged routes

`block`, p50 milliseconds, one request at a time. `detect` was within noise of it
in every row.

| request | stock | run 1 | run 2 |
|---|---|---|---|
| `GET` | 0.25-0.38 | 0.96 | 0.70 |
| `POST` JSON 1 KiB | 0.27-0.41 | 8.3 | 6.5 |
| `POST` JSON 16 KiB, words | 0.3-0.5 | 121 | 92 |
| `POST` JSON 64 KiB, words | 0.4-0.5 | 481 | 371 |
| `POST` JSON 128 KiB, words | 0.5-0.7 | 959 | 725 |
| `POST` JSON 128 KiB, about 500 fields | 0.5-0.7 | 958 | 755 |
| `POST` JSON 128 KiB, base64 data | 0.5-0.7 | 1005 | 813 |
| `POST` form 128 KiB, one value | 0.5-0.7 | 987 | 779 |
| `POST` JSON 1 MiB (past the limit) | 1.7-2.2 | 3.3 | 2.7 |

CPU time per request tracked latency: the cost is computation, not waiting. n =
1000 for the first two rows, 24 for the others, so no tail figure is given for
them.

The 1 MiB row is cheap because it is **not inspected**: a JSON body cut at the
128 KiB limit does not parse, and is passed on (see
[request bodies](./VIRTUAL-PATCHING-TIER3-INGRESS-WAF.md#request-bodies)). A form
body past the limit is inspected up to it, and was not measured.

## One tenant's uploads and everyone else

Unflagged `GET` latency while the same Caddy inspects 128 KiB JSON bodies on a
blocking route, milliseconds p50 / p99 (uploads completed per second):

| concurrent uploads | run 1 | run 2 |
|---|---|---|
| 0 | 0.45 / 0.62 | 0.37 / 0.56 |
| 1 | 0.45 / 0.72 (1.0/s) | 0.34 / 0.50 (1.3/s) |
| 4 | 49 / 79 (1.9/s) | 52 / 79 (2.7/s) |
| 16 | 179 / 343 (2.1/s) | 151 / 288 (2.6/s) |

The load generator shares the machine, so some of this is contention it would not
cause from outside. It does not change the conclusion: **a client of one opted-in
tenant can slow every route on the ingress with a few concurrent large
uploads**. The WAF reads and inspects the body before the application sees the
request, so the application's own authentication does not prevent it.

Nothing in the current design limits this. Options, none implemented or
measured: a lower inspection limit, per-tenant or per-source request rate limits
on flagged routes, more CPU or a second ingress for flagged tenants, or a faster
regular-expression backend for Coraza.

## Memory

| | resident |
|---|---|
| stock Caddy, after the load above | 56-57 MiB |
| release asset, nobody opted in | 67 MiB |
| release asset, `detect` and `block` routes | 185-197 MiB |

These are readings after the load, so they include buffers not yet returned. For
the cost of engines alone, the same workflow's `TestWAFRealCaddy_EngineMemory`
showed 55 MiB idle, 102 MiB with 10 routes sharing one setting, and about 3 MiB
for each further distinct engine.

## Not measured

- A deployed ingress: real certificates, a network between client and Caddy,
  HTTP/2 or HTTP/3 clients.
- Paranoia levels above 1, multipart uploads, form bodies with very many fields,
  or form bodies past the limit.
- The marker rule the audit log collection adds (one condition per request).
- The in-host path.
