# In-host WAF overhead

> Part of #662 (design slice S10). Measured, not estimated, on shared CI
> runners. This covers the in-host (box to box) path; the ingress is in
> [`INGRESS-WAF-OVERHEAD.md`](./INGRESS-WAF-OVERHEAD.md).

## Summary

- **Unflagged box-to-box traffic: no end-to-end difference beyond run-to-run
  noise** when steering is on for another tenant or another port. Latency, new
  connections per second, bulk throughput and CPU all came out as far from "off"
  as two runs of "off" did from each other, or close to it.
- **It is not free per packet.** Once any tenant on the host uses in-host
  steering, the sender's TC program takes about 26-38 ns longer for an
  established TCP packet and 68-89 ns longer for a SYN, on a program that takes
  210-250 ns. On a host where nobody ever enabled it, the difference is 1-6 ns.
- **Unflagged traffic stays in the kernel**: the steering counters stay at zero
  for it (the run fails otherwise).
- **A flagged connection costs real latency, throughput and CPU.** A small `GET`
  goes from 0.11-0.16 ms to 0.65-0.87 ms, new connections per second drop to
  about a quarter, a bulk download to under half, and the host spends about 5
  times the CPU per request.
- **An inspected body costs about 6-8 ms of CPU per KiB**: 128 KiB takes
  0.7-1.0 s on one core, as at the ingress.
- `detect` costs the same as `block`.

## Method

`.github/workflows/ebpf-load.yml`, job `waf-inhost-overhead`, which puts the full
report in the job summary. Nothing here gates on timing: shared runners are too
noisy for that. The job fails if unflagged traffic is steered, flagged traffic
is not, or a measured request does not return 200.

**Per packet** (`TestWAFOverheadPerPacket`): `BPF_PROG_TEST_RUN` on
`netpolicy_ingress`, against the object built from the source before steering
existed. Median of 25 batches of 200,000 runs, variants taken in turn. That
object is loaded twice as the noise control.

**Box to box** (`TestWAFOverheadInHost`): network namespaces as boxes on one
Linux bridge with bridge netfilter on, the real enforcer and programs, and the
real `containarium waf serve` process.

- Three states, 5 rounds, in rotating order: **off A**, **off B** (the same state
  again: the noise control) and **on**. Each starts a fresh enforcer, so "off"
  has no steering map, nft table or route.
- "On" flags one port of one tenant, in `block`, failure mode `open`. CRS
  paranoia level 1.
- Latency is one request at a time over cleartext HTTP/1.1. Connection rate is 8
  at once, a new connection each. Throughput is one 1 GiB download per round.
- Load generator, servers, WAF and kernel **share the machine**. "Machine CPU"
  includes the load generator and the servers.

## Runners

GitHub-hosted `ubuntu-latest`, 4 vCPU, kernel 7.0.0-1020-azure, image
`ubuntu26 20261129.15.1`, 2026-12-07. Two runs of the same commit, which landed
on different CPUs. The commit predates the fail-open fixes of #4093, whose
changes to the program are on the path for flagged destinations only.

- **Run 1:** AMD EPYC 9V74
- **Run 2:** AMD EPYC 7763

Compare columns within a run; the two machines differ in speed by 20-50%.

## Per packet, sender hook

Median ns per packet.

| unflagged packet | program | run 1 | run 2 |
|---|---|---|---|
| established (ACK) | before steering existed (A) | 210 | 250 |
| established (ACK) | before steering existed (B, noise) | 210 | 249 |
| established (ACK) | current, never enabled | 211 | 254 |
| established (ACK) | current, enabled, nothing flagged | 236 | 281 |
| established (ACK) | current, enabled, 1000 other destinations | 236 | 288 |
| new connection (SYN) | before steering existed (A) | 183 | 218 |
| new connection (SYN) | before steering existed (B, noise) | 184 | 217 |
| new connection (SYN) | current, never enabled | 185 | 224 |
| new connection (SYN) | current, enabled, nothing flagged | 251 | 300 |
| new connection (SYN) | current, enabled, 1000 other destinations | 253 | 307 |

| flagged packet (program only) | run 1 | run 2 |
|---|---|---|
| new connection (SYN), steered | 543 | 716 |
| established (ACK), steered | 272 | 353 |

The cost once enabled is the lookup in the flow map for every TCP packet a box
sends, and for a SYN also a delete from it and a lookup in the destination map.
It applies to all of a tenant box's TCP traffic, wherever it goes.

## Unflagged traffic, box to box

Median of 5 rounds. "noise" is off B against off A; "on" is steering enabled for
the other tenant or port, against off A.

| connection | metric | run 1: off A / on | noise / on | run 2: off A / on | noise / on |
|---|---|---|---|---|---|
| tenant not opted in | `GET` p50 ms | 0.108 / 0.109 | +0.4% / +0.9% | 0.163 / 0.164 | +0.2% / +0.3% |
| tenant not opted in | `GET` p99 ms | 0.146 / 0.146 | +0.7% / +0.0% | 0.214 / 0.213 | -0.2% / -0.4% |
| tenant not opted in | new connection p50 ms | 0.262 / 0.269 | +1.3% / +2.8% | 0.374 / 0.365 | -0.1% / -2.5% |
| tenant not opted in | new connection p99 ms | 0.329 / 0.343 | -0.8% / +4.1% | 0.473 / 0.484 | -2.0% / +2.3% |
| tenant not opted in | new connections/s | 12673 / 12852 | +2.2% / +1.4% | 8480 / 8459 | -1.6% / -0.2% |
| tenant not opted in | download, Gbit/s | 22.2 / 21.2 | -0.4% / -4.8% | 16.4 / 16.9 | -0.4% / +3.1% |
| tenant not opted in | machine CPU us/request | 178 / 180 | +4.2% / +1.4% | 262 / 268 | +1.9% / +1.9% |
| other port, opted-in tenant | `GET` p50 ms | 0.108 / 0.109 | -0.1% / +0.8% | 0.163 / 0.165 | +0.7% / +0.9% |
| other port, opted-in tenant | `GET` p99 ms | 0.146 / 0.149 | +1.2% / +2.1% | 0.215 / 0.213 | -0.5% / -0.6% |
| other port, opted-in tenant | new connection p50 ms | 0.265 / 0.264 | +0.7% / -0.3% | 0.366 / 0.364 | -0.6% / -0.7% |
| other port, opted-in tenant | new connection p99 ms | 0.324 / 0.396 | +2.6% / +22.1% | 0.473 / 0.466 | +7.6% / -1.4% |
| other port, opted-in tenant | new connections/s | 12895 / 12667 | +1.9% / -1.8% | 8322 / 8354 | -0.8% / +0.4% |
| other port, opted-in tenant | download, Gbit/s | 21.8 / 22.4 | -3.8% / +2.6% | 17.9 / 16.7 | -9.0% / -6.8% |
| other port, opted-in tenant | machine CPU us/request | 180 / 185 | +0.0% / +2.8% | 268 / 268 | +0.9% / +0.0% |

Most differences change sign between the runs. Those that did not are small:
kept-alive p50 up 0.3-0.9% (about 0.001 ms), new-connection p99 for the tenant
that did not opt in up 2-4% (about 0.01 ms), and CPU per request up 0-3%. The
largest single figure, +22% on a p99 in run 1, is 0.07 ms, inside that row's
spread over the rounds (0.31-0.90 ms off), and did not repeat. These runners
cannot show a difference of a few percent reliably.

The nft table sits on the host's IP prerouting hook, which bridged frames cross
when bridge netfilter is on, so it is part of "on" here.

## Flagged traffic

The same connection, direct (off A) and through the WAF (`block`). `detect`, one
round, was within a few percent of `block` apart from some p99 figures.

| metric | run 1: direct / WAF | run 2: direct / WAF |
|---|---|---|
| `GET` p50 ms | 0.108 / 0.647 | 0.164 / 0.869 |
| `GET` p99 ms | 0.148 / 0.864 | 0.213 / 1.277 |
| new connection p50 ms | 0.266 / 0.824 | 0.366 / 1.112 |
| new connection p99 ms | 0.324 / 1.025 | 0.471 / 2.334 |
| new connections/s, 8 at once | 12908 / 3300 | 8551 / 2305 |
| download, Gbit/s | 21.4 / 10.0 | 16.6 / 6.9 |
| `GET` machine CPU us/request | 180 / 932 | 265 / 1265 |
| `GET` WAF process CPU ms/request | - / 0.74 | - / 1.02 |
| `POST` JSON 1 KiB p50 ms | 0.114 / 6.1 | 0.169 / 8.8 |
| `POST` JSON 16 KiB p50 ms | 0.138 / 92 | 0.199 / 122 |
| `POST` JSON 128 KiB p50 ms | 0.212 / 720 | 0.282 / 963 |

Responses are not inspected, so the download figure is the price of copying
through a userspace process.

The WAF process held 216-221 MiB resident at the end of a run, with two rule
engines loaded (block and detect).

## Another tenant while bodies are inspected

A tenant that did not opt in sends a paced `GET` (at most 100 a second) while the
flagged connection uploads 128 KiB JSON bodies. Milliseconds p50 / p99.

| concurrent uploads | run 1: WAF off | run 1: WAF on | run 2: WAF off | run 2: WAF on |
|---|---|---|---|---|
| 0 | 0.17 / 0.23 | 0.18 / 0.23 | 0.21 / 0.33 | 0.23 / 0.36 |
| 4 | 0.16 / 0.84 | 0.15 / 2.0 | 0.29 / 1.6 | 0.18 / 1.9 |
| 16 | 0.16 / 2.3 | 0.17 / 1.8 | 0.28 / 2.9 | 0.19 / 1.9 |

Its p50 did not move; its p99 reached about 2 ms, which plain uploads also cause.
The two columns are not the same load: direct uploads complete thousands of times
a second, inspected ones 2.0-2.8 a second.

This differs from the [ingress](./INGRESS-WAF-OVERHEAD.md#one-tenants-uploads-and-everyone-else),
where unflagged requests go through the same process as inspected ones. Here they
never enter the WAF process. **Every opted-in tenant on a host does share it**,
and what one tenant's uploads do to another's inspected requests was not
measured.

## Not measured

- A deployed host: Incus boxes, a real application, other load.
- Many concurrent flagged connections, paranoia levels above 1, form or multipart
  bodies, bodies past the 128 KiB limit.
- UDP and other non-TCP packets (the added code returns after one lookup).
- One tenant's inspected traffic against another's.
