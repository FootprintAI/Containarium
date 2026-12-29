# Design: a virtual patch from a scan finding, with an expiry

**Date:** 2026-12-07
**Status:** accepted 2026-12-07, defaults V1–V7 (issue #4105; split from #659, deferred by #662 D11); amended 2026-12-08: a deleted route no longer ends a patch (#4113)
**Stack:** Go, protobuf/gRPC with grpc-gateway. No new language or dependency.

## Problem

A scan can report that a box runs software with a known, remotely
exploitable CVE. Until someone upgrades the package, the platform offers no
way to block that exploit for just that box and have the block go away
again. The enforcement pieces exist (deny rules, kernel signatures, the
ingress WAF); nothing connects a finding to them with a lifetime.

## Decisions

| # | Decision | Why |
| --- | --- | --- |
| V1 | A virtual patch is an **ingress WAF rule on one route hostname**. | The exploit arrives on the route. A network-policy deny rule filters the box's *egress* by destination and cannot block an inbound request (`docs/security/AUTO-QUARANTINE.md` reached the same conclusion for package CVEs). |
| V2 | Rules come from a **catalog reviewed in this repository**, keyed by CVE id. Nothing is generated from finding text. | Finding titles, URLs and evidence can be influenced by the scanned box or a remote party. Building SecLang from them is rule injection. A CVE with no catalog entry gets an explicit "no virtual patch available". |
| V3 | An **admin creates** each patch, naming the finding and the host. No automatic creation. | A wrong rule breaks a live route. Automatic creation can be added once the catalog has a track record. |
| V4 | Every patch has a **mandatory expiry**: default 14 days, maximum 90. | "Temporary" is part of the contract, whatever the scanner does. |
| V5 | A patch is **its own handler**, independent of the tenant's WAF policy. It blocks even when that policy is `OFF` or `DETECT`. | The policy tunes the general rule set. A patch is a separate, explicit decision about one CVE. The host's enforce switch still applies. |
| V6 | **A web scan through the ingress never releases a patch.** | The patch blocks the scanner's probe too. The finding disappears, the patch is removed, the box is exposed again. |
| V7 | Early release needs **positive evidence from inside the box**: two consecutive package scans of that container that are known to have succeeded and do not report the CVE. | Absence from a scan run is not evidence today; see below. |

### What V7 depends on

In `internal/pentest`:

- `Manager.scanTarget` logs a module error and continues, so the job is
  recorded as completed although that module did not run.
- `TrivyModule` returns no findings and no error when `trivy` exits non-zero
  with empty output.
- `Store.MarkResolved` works per run: if any target produced a finding,
  open findings of targets that produced none, including failed ones, can be
  marked `resolved`.

So `status = resolved` must not release anything, and these are defects in
their own right (slice 0).

### What counts as a package scan (slice 5, #4115)

Narrowed when slice 5 was built, because a clean result from a scanner that
could never have seen the vulnerable component is not evidence:

- **Only trivy counts.** It reads the box's packages from its root filesystem
  (`trivy rootfs`, CRITICAL and HIGH). OpenVAS and Nuclei look at the box over
  the network, where a service that is down or moved looks fixed; they are
  not "from inside the box".
- **Only a CVE trivy itself reported on that container.** The patch's finding
  must be a trivy finding whose `scan_target` is the patch's container and
  which names the CVE. A patch made from any other finding runs to expiry.
- **The two newest jobs** of the container (`scan_target`), in two runs, must
  each be `completed` with `retry_count = 0`, no error, trivy in
  `succeeded_modules` and not in `unscanned_modules`, started after the patch
  and after the newest trivy report of the CVE on the container (any path,
  any CVE list), and in a run that is not the last run of such a report. A
  failed, queued, running, retried or skipped job among them starts the count
  over. Missing history (finding, run or jobs pruned) keeps the patch.
- **Consecutive means one after the other, alone.** The older job completed
  before the newer started, and no other job of the container overlapped
  either: concurrent jobs of one box share a device name and mount path
  (#4133).
- **The scans ran on the box's daemon.** Jobs record which backend enqueued
  and which claimed them (`enqueued_by`, `claimed_by`). The reporting job and
  both clean jobs must be enqueued and claimed by the releasing daemon, and no
  job for the container name since the report may have another origin: any
  daemon sharing the database can claim a job, and trivy resolves the box by
  name on the claiming host (#4133). Rows without an origin count as foreign.
- **The hostname still leads to the scanned box.** The route must be active,
  name the patch's container and target the address the clean jobs scanned,
  which must be the address of the job that reported the CVE. A route
  repointed elsewhere, or a box recreated at a new address, keeps the patch.

Not covered, so release cannot rule them out: a vulnerable copy outside the
root filesystem (an attached volume), a component trivy does not recognise, a
trivy run that exits non-zero with output (parsed as a scan), a box recreated
at the same address, and a CVE rescored below HIGH in trivy's database.
`--keep-until-expiry` is the answer where these matter.

## Design

```mermaid
flowchart LR
  F[pentest finding with CVE id] -->|admin: waf patch add| S[VirtualPatchService]
  C[rule catalog] --> S
  S --> DB[(virtual_patches)]
  DB --> R[RouteSyncJob, every 5s]
  R --> X[ingress Caddy: patch handler, then tenant WAF, then upstream]
  P[package scan job results] --> L[lifecycle sweeper]
  DB --> L
  L -->|expired or fix confirmed| DB
```

| Component | Responsibility |
| --- | --- |
| `internal/waf/vpatch` (new) | The catalog: CVE id to SecLang, with an id range reserved for it. Pure, no I/O. |
| `VirtualPatchStore` (`internal/server`) | Persist patches (Postgres and in-memory). Rows are never deleted; they change state. |
| `VirtualPatchService` (`internal/server`) | Admin RPCs and the checks below. |
| Route planning (`internal/app`) | `planRoute` prepends one `waf` handler holding the rules of the host's active patches. It does not load the CRS. |
| Lifecycle sweeper (`internal/server`) | Marks patches expired or released, writes audit entries, sets metrics. |

### Create refuses rather than pretends

`FailedPrecondition`, with the reason, when:

- the host does not run the ingress WAF (`CONTAINARIUM_WAF_INGRESS`), or
  the edge Caddy has no WAF module;
- the route is TLS passthrough, so there is nothing to inspect;
- the host is in the tenant's `ingress_exempt_hosts`;
- the finding has no CVE id with a catalog entry;
- the host does not route to the container the finding names, when the
  finding names one.

If the enforce switch is not armed, creation succeeds and every read reports
the patch as `DETECTING`, never as blocking.

### What a patch does not cover

Only HTTP requests that arrive through the ingress proxy. Not traffic between
boxes, not TCP or passthrough routes, not other hostnames of the same box, and
not request bodies beyond the inspected limit (128 KiB). `get` and `list`
print this scope; the feature is a stopgap, not a fix.

### Data flow and failure paths

- The route sync reads active patches once per pass, next to the WAF
  policies. Expiry is applied at planning time, so a stopped sweeper cannot
  keep a patch alive past `expires_at`.
- A failed read reuses the last good snapshot, as tenant policies do.
- If Caddy rejects the patch config, the route keeps serving without the
  patch, the patch reports `NOT_APPLIED` with the reason, and an audit entry
  is written. A bad catalog rule must not take a route down. A tenant WAF
  policy on the same route keeps its own failure handling.
- A patch is bound to the hostname, not to the route. A box recreated, a
  route repointed, or a route deleted and added again keeps the patch. While
  the hostname has no route nothing is inspected, the patch reads
  `NOT_APPLIED` with that reason, and it is applied again when the hostname
  is routed again. Deleting the route does not end the patch; it ends at its
  expiry or by `rm`. (Decided 2026-12-08 on #4113, replacing "deleting the
  route removes the patch": deleting a box deletes its routes, so a box move
  or recreate would otherwise leave it unpatched. `ROUTE_REMOVED` is kept in
  the enum, unused.)

### Expiry is visible

A patch that expires while the CVE is still present reopens the exposure, so:
audit entries `virtual_patch.created`, `.expiring` (72 hours before),
`.expired`, `.released`, `.removed`, `.not_applied`; and a gauge of seconds to
expiry per active patch for a metrics alert.

### Hits are visible

A request a patch matched is audited as `virtual_patch.blocked` or
`virtual_patch.detected`, resource type `virtual_patch_match`, with the host and
rule ids, under the tenant that owns the host. A hit whose owner a current
listing does not confirm is stored without a tenant, never under one that may be
wrong. (Both decided 2026-12-26 on #4159.)

## Contracts

`proto/containarium/v1/virtual_patch.proto` (new), admin-only:

```proto
enum VirtualPatchState {
  VIRTUAL_PATCH_STATE_UNSPECIFIED = 0;
  VIRTUAL_PATCH_STATE_BLOCKING = 1;
  VIRTUAL_PATCH_STATE_DETECTING = 2;
  VIRTUAL_PATCH_STATE_NOT_APPLIED = 3;
  VIRTUAL_PATCH_STATE_EXPIRED = 4;
  VIRTUAL_PATCH_STATE_RELEASED = 5;      // fix confirmed by scans
  VIRTUAL_PATCH_STATE_REMOVED = 6;       // by an admin
  VIRTUAL_PATCH_STATE_ROUTE_REMOVED = 7; // unused since 2026-12-08: a patch outlives its route
}

message VirtualPatch {
  string id = 1;
  string tenant = 2;
  string host = 3;
  string cve_id = 4;
  int64 finding_id = 5;      // pentest_findings.id
  string container_name = 6;
  VirtualPatchState state = 7;
  string state_reason = 8;
  google.protobuf.Timestamp created_at = 9;
  google.protobuf.Timestamp expires_at = 10;
  string created_by = 11;
  bool release_on_fix = 12;
}

service VirtualPatchService {
  rpc CreateVirtualPatch(...)   // POST   /v1/virtual-patches
  rpc ListVirtualPatches(...)   // GET    /v1/virtual-patches
  rpc GetVirtualPatch(...)      // GET    /v1/virtual-patches/{id}
  rpc DeleteVirtualPatch(...)   // DELETE /v1/virtual-patches/{id}
}
```

There is no update or extend call: to extend, create a new patch for the same
host and CVE, which replaces the old one and is audited as such.

CLI first, MCP wraps it:

```
containarium waf patch add --finding <id> --host <host> [--expires 14d] [--keep-until-expiry]
containarium waf patch list [--tenant <t>] [--all]
containarium waf patch get <id>
containarium waf patch rm <id>
```

`--keep-until-expiry` sets `release_on_fix` to false.

## Test strategy

| Component | Tests |
| --- | --- |
| Catalog | Table-driven per CVE: the engine blocks the exploit request and passes a benign one, run against a real Coraza engine; rule ids unique and in the reserved range; unknown CVE returns not found. |
| Store | State transitions, replace-on-same-host-and-CVE, no hard delete. Real Postgres in the store integration lane. |
| Service | Table of every refusal above; non-admin refused; unarmed host reports `DETECTING`. Contract test through the generated client. |
| Route planning | No patch: route config byte-identical to today. Patch only on its host. Order is patch, tenant WAF, upstream. Expired patch not planned (injected clock). Caddy rejection leaves the route serving. |
| Scan results (slice 0) | A failed module marks the job not-successful; a failed target's findings stay open when another target reports findings. |
| Release | One clean scan: no release. Two: released. A failed scan between them resets the count. A web scan never counts. `release_on_fix = false` never releases. Each condition under "What counts as a package scan" has a keep case. |
| End to end | In the existing ingress WAF CI lane: create a patch, see the exploit request get 403 and a normal request pass, let it expire, see the request pass. |

Type gate: `go build`, `go vet`, golangci-lint, and the `proto` check.

## Delivery slices

0. **Scan results are trustworthy** (bug fix, independent). A job whose module
   failed is not recorded as successful; resolution is limited to targets
   scanned successfully.
1. **Contract.** The proto, generated code and clients, handlers returning
   `Unimplemented`.
2. **Walking skeleton.** Store, create/list/get/delete, catalog with one CVE
   (CVE-2021-44228), route planning, expiry at planning time, CLI, end-to-end
   test.
3. **Lifecycle visibility.** Sweeper, audit entries, gauge.
4. **MCP tools** wrapping the CLI's client functions.
5. **Release on confirmed fix** (V7).
6. **More catalog entries** (CVE-2014-6271, CVE-2022-22965).

Chain: `1 → 2 → 5`. Slice 2 needs the generated types; slice 5 needs patches to
exist and slice 0's per-target results. Slices 3, 4 and 6 run in parallel
after 2; slice 0 can start at once.

## Not in this design

Automatic creation; operator-written SecLang; patches for findings without a
CVE id (ZAP alerts); egress deny rules or kernel signatures as patch types;
in-host (box-to-box) enforcement.

## Rejected alternatives

- **Add rules to `TenantWafPolicy`.** It is per tenant, has no expiry, and is
  replaced wholesale on every write, so a patch would widen to every route and
  could be erased by an unrelated edit.
- **Emit a deny rule per CVE finding** (the wording in
  `VIRTUAL-PATCHING-DESIGN.md`). Egress filtering does not stop an inbound
  exploit and can cut a working box off from its dependencies.
- **Release when the finding turns `resolved`.** See V6 and "What V7 depends
  on".

## Limits to state to users

The catalog starts with very few CVEs. Most findings will have no virtual
patch, and the command says so. At many more patched hosts, one engine per
distinct rule set costs ingress memory; grouping hosts by rule set (as tenant
policies already do) keeps it to one engine per combination.
