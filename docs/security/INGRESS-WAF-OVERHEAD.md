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

Nothing in the current design limits this. The options are measured, none
implemented, under [Mitigations](#mitigations-4089).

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

## Mitigations (#4089)

Measured, not implemented: no product behaviour changed. Each option is set up
in the test as the condition it would produce, and measured through the release
asset over TLS as above.

`TestWAFInspectionMitigations` in `internal/app`, the same workflow's
"Measure the inspection mitigations" step, one run, 2026-12-08: 4 vCPU,
AMD EPYC 9V74 (the CPU of run 2 above), kernel 7.0.0-1020-azure, image
`ubuntu26 20261129.15.1`. The baseline rows of this run reproduce run 2: a
128 KiB body took 713-737 ms, and the unflagged `GET` went to 53 ms p50 with 4
uploads in flight and 151 ms with 16.

"Uploads/s" is how many 128 KiB uploads completed per second while the unflagged
`GET` was sampled (every 10 ms for 10 s).

### Summary

| option | what was measured | result |
|---|---|---|
| Faster regex backend | a build of the asset whose `@rx` runs on RE2 (`coraza-wasilibs`) | **About 10x less CPU** for a 128 KiB body (68-80 ms instead of 717-779 ms), 4x for one with 500 fields; inspection capacity 31 uploads/s instead of 3 |
| Concurrency cap | exactly K inspections in flight | **With K ≤ 3 on 4 vCPU, the unflagged route's p50 was unchanged** (0.34-0.36 ms), p99 up to 3 ms; at K = 4 the p50 went to 53 ms |
| Rate limit | uploads sent at a fixed rate | Up to 2/s, not affected; at 4/s, more than the runner can inspect, p50 113 ms |
| Separate ingress | a second Caddy process for inspected routes | Sharing the same 3 vCPU: **p50 1.7-1.9 ms instead of 34-115 ms** (3 and 12 in flight). On its own vCPU: no effect at all (0.42 ms) |
| More CPU | one Caddy on 1, 2 and 3 vCPU | p50 with 12 in flight: 473, 235, 115 ms, 2.0x lower at 2 vCPU and 4.1x at 3; none isolates |
| Lower inspection limit | the limit set to 8-64 KiB in Caddy's live config | Cost per body in proportion to the limit (46 ms at 8 KiB, 365 ms at 64 KiB); with 16 in flight the unflagged route was still at 58-174 ms p50 |

### Concurrency cap and rate limit

No cap or rate limit was implemented: the clients held themselves to the bound,
which is the load such a cap would let through. What a real cap costs, and what
happens to the uploads it queues or rejects, was not measured.

Unflagged `GET` on the same Caddy, milliseconds:

| 128 KiB uploads in flight | GET p50 / p99 | uploads/s |
|---|---|---|
| 0 | 0.36 / 0.50 | 0 |
| 1 | 0.36 / 0.71 | 1.4 |
| 2 | 0.35 / 1.08 | 2.6 |
| 3 | 0.34 / 2.97 | 2.9 |
| 4 | 53 / 80 | 2.8 |
| 8 | 50 / 135 | 3.2 |
| 16 | 151 / 334 | 3.2 |

| uploads sent per second | GET p50 / p99 | uploads/s |
|---|---|---|
| 0.5 | 0.45 / 0.60 | 0.5 |
| 1 | 0.41 / 0.59 | 1.0 |
| 2 | 0.34 / 0.52 | 2.0 |
| 4 | 113 / 404 | 1.9 |

The load generator was not pinned here, so it shared the 4 vCPU. With up to 3
inspections in flight the unflagged route's p50 was unchanged and its p99 rose
from 0.50 to at most 2.97 ms. That is one configuration on one machine; that
a cap must stay below the vCPU count in general is an inference from it (the
pinned layouts below agree: 3 in flight on 3 vCPU cost 34 ms). Three inspections
already used almost all the inspection capacity the runner had (2.9 of 3.2
uploads/s). A rate limit works only while the total stays below that capacity,
which depends on the machine and on the body; a per-source or per-tenant limit
does not bound the total.

### Inspection limit

The limit was set by rewriting only the two body-limit directives of a blocking
route in Caddy's live config. A form with a script tag 100 KiB in passed (200)
at every limit below 128 KiB and was blocked (403) at 128 KiB, so each limit
was in force. p50 milliseconds, one request at a time (the run also records
Caddy CPU per request, in the job summary):

| limit | JSON at the limit | 128 KiB JSON | 128 KiB form | 16 × 128 KiB form in flight: GET p50 / p99, uploads/s |
|---|---|---|---|---|
| 8 KiB | 46 | 1.1 | 48 | 58 / 196, 43 |
| 16 KiB | 91 | 1.1 | 94 | 115 / 320, 22 |
| 32 KiB | 181 | 1.1 | 186 | 163 / 313, 11 |
| 64 KiB | 365 | 1.1 | 369 | 174 / 315, 6.4 |
| 128 KiB | 713 | 729 | 737 | 165 / 353, 3.1 |

The cost of a body is about 5.7 ms of CPU per KiB inspected at every limit. A
lower limit lowers the cost of one request, not what a few concurrent clients
can do: at 8 KiB they only need to send more requests. A JSON body past the
limit does not parse and is passed on uninspected (1.1 ms), and a form body is
inspected only up to it, so a lower limit leaves more of every body unchecked.

### Regex backend

Where the CPU goes while the asset inspects 4 concurrent 128 KiB bodies (CPU
profile, 10 s): **97% of all samples are in Go's `regexp` package**, under
Coraza's `@rx` operator. Rule evaluation is 99.8% of the total.

The RE2 variant (`scripts/build-caddy-re2-variant.sh`) is the asset's Caddy,
`coraza-caddy` and replaced modules, without caddy-l4 and the DNS providers,
with `github.com/corazawaf/coraza-wasilibs` v0.3.0 registering its RE2 `@rx`
(RE2 compiled to WebAssembly, run by wazero, no cgo). Only `@rx` was replaced.
Its profile shows 78% in compiled WebAssembly. A Log4Shell probe was blocked
(403) by both builds before measuring. Blocking route, one request at a time,
the two builds alternating, p50 milliseconds (Caddy CPU per request):

| request | release asset | RE2 variant |
|---|---|---|
| `GET` | 0.72 (0.84) | 0.79 (0.92) |
| `POST` JSON 1 KiB | 6.4 (6.6) | 1.7 (1.9) |
| `POST` JSON 16 KiB, words | 92 (93) | 9.6 (11) |
| `POST` JSON 64 KiB, words | 376 (379) | 35 (37) |
| `POST` JSON 128 KiB, words | 717 (728) | 68 (70) |
| `POST` JSON 128 KiB, about 500 fields | 741 (756) | 184 (207) |
| `POST` JSON 128 KiB, base64 data | 779 (779) | 80 (84) |
| `POST` form 128 KiB, one value | 732 (742) | 72 (76) |

n = 250 for the first two rows, 9 for the others.

Unflagged `GET` on the same Caddy, milliseconds:

| uploads in flight | release asset: p50 / p99, uploads/s | RE2 variant: p50 / p99, uploads/s |
|---|---|---|
| 4 | 45 / 80, 2.8 | 20 / 48, 31 |
| 16 | 151 / 302, 3.2 | 97 / 185, 31 |

Resident memory after the load: 162 MiB and 163 MiB.

RE2 does not remove the effect: clients that keep 4 or more uploads in flight
still fill the CPU. It means they need about 10 times as many requests to do it.

### More CPU and a separate ingress

The load generator and the upstream were pinned to one vCPU, and each Caddy
started with `taskset` on the vCPUs listed (the Go runtime sizes itself to
them). Unflagged `GET`, milliseconds:

| layout | in flight | GET p50 / p99 | uploads/s |
|---|---|---|---|
| one ingress, 1 vCPU | 0 | 0.30 / 0.46 | 0 |
| | 3 | 111 / 131 | 1.5 |
| | 12 | 473 / 494 | 1.2 |
| one ingress, 2 vCPU | 0 | 0.35 / 0.53 | 0 |
| | 3 | 65 / 120 | 1.5 |
| | 12 | 235 / 502 | 1.2 |
| one ingress, 3 vCPU | 0 | 0.36 / 0.70 | 0 |
| | 3 | 34 / 62 | 2.8 |
| | 12 | 115 / 286 | 2.5 |
| two ingresses, both on the same 3 vCPU | 0 | 0.40 / 0.54 | 0 |
| | 3 | 1.85 / 2.18 | 2.8 |
| | 12 | 1.66 / 2.86 | 2.4 |
| inspecting ingress on 2 vCPU, the other on 1 | 0 | 0.42 / 0.58 | 0 |
| | 3 | 0.42 / 0.61 | 1.5 |
| | 12 | 0.42 / 0.79 | 1.2 |

- **A second Caddy process for inspected routes isolated the others almost
  entirely, even on the same vCPU.** The likely explanation, not traced: inside
  one Caddy the unflagged request waits in the Go scheduler behind the
  inspecting goroutines, while a separate, mostly idle process is run by the
  kernel as soon as it wakes. The neighbour here was light (one `GET` every
  10 ms). On a vCPU of its own it was not affected at all.
- More vCPU lowered the unflagged route's latency, 2.0x at 2 vCPU and 4.1x at
  3 (12 in flight: 473, 235, 115 ms), while inspection throughput did not move
  from 1 to 2 vCPU. It did not isolate the route: 115 ms at 3 vCPU.
- The 2 vCPU layout inspected no faster than 1 vCPU (1.5 uploads/s each), while
  3 vCPU reached 2.8. That fits vCPU 0 and 1 being two threads of one physical
  core; the runner's topology was not recorded.

### Recommendation

1. **A faster regex backend first: RE2 for `@rx` through `coraza-wasilibs`.**
   It cut the cost of an inspected body by about 10x (4x for many small
   fields), with the same limit and the same rules, and the memory unchanged.
   It is a build change of the Caddy asset, not a design change. Before it
   ships it needs what this run did not do: the CRS regression tests run
   against the RE2 build (only one attack and benign bodies were checked here),
   and a dependency review of `coraza-wasilibs` and wazero, which compiles
   WebAssembly to machine code inside the ingress.
2. **Then, if one tenant must never be able to slow the others: inspected
   routes in their own Caddy process**, on the same machine. That was the only
   option that isolated the other routes at every load measured (1.7-1.9 ms p50
   instead of 34-115 ms on the same vCPU, no effect on a vCPU of its own). It is a design change to the
   ingress (how traffic reaches the second process, its config and lifecycle),
   so it belongs to `/architect-design` before anyone implements it.
3. A cap on concurrent inspections, below the vCPU count, is the cheaper
   alternative to 2. Below the cap, the other routes' p50 was unchanged here
   (p99 up to 3 ms), from one configuration on one machine. It works only if
   it applies to all inspected routes on the ingress together. As far as we
   know neither Caddy nor `coraza-caddy` provides one (not checked in the run),
   so it would be new code; how it queues or rejects was not measured.
4. Not recommended on these numbers: a lower inspection limit (it lowers the
   cost per request in proportion but not what concurrent clients can do, and
   inspects less of every body); per-source or per-tenant rate limits (they do
   not bound the total); more CPU on its own (2.0x and 4.1x lower latency at 2
   and 3 vCPU, and no isolation).

### What this did not measure

- A real concurrency cap or rate limiter: its own overhead, queueing,
  rejections, and fairness between tenants. Only the load it would let through
  was measured.
- A separate ingress on another machine or reached over a network, and how
  traffic would be routed to a second Caddy process. Only two processes on one
  4 vCPU machine were measured, with a light neighbour (one `GET` every
  10 ms); a busy neighbour process sharing the vCPU was not measured, nor why
  a second process isolates (no scheduler trace).
- More than 4 vCPU, a bigger machine, or the vCPU topology of the runner.
- Whether every CRS rule matches the same under RE2 as under Go's `regexp`,
  RE2 at paranoia levels above 1, the other `coraza-wasilibs` operators
  (`@pm`, libinjection), cgo RE2, and RE2's memory with many engines.
- One run on one CPU model. The ingress-wide items under
  [Not measured](#not-measured) apply here as well.

## Not measured

- A deployed ingress: real certificates, a network between client and Caddy,
  HTTP/2 or HTTP/3 clients.
- Paranoia levels above 1, multipart uploads, form bodies with very many fields,
  or form bodies past the limit.
- The marker rule the audit log collection adds (one condition per request).
- The in-host path.
