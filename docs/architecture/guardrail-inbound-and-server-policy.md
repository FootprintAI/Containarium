# Design: inbound guardrail scan at the model gateway, and a server-side guardrail policy

**Date:** 2026-10-07
**Status:** implemented — the inbound scan at the model gateway (#2367, `internal/modelgateway`), the server-side policy service and CLI/MCP (#2368, `internal/guardrailpolicy`) and the non-skippable deploy gate (#2368, `DeployRecipe`) have landed. Kernel-level enforcement (Q1) remains out of scope (#2374). Where this document and the code differ, the code is authoritative.
**Stack:** protobuf/gRPC (grpc-gateway) + Docker; Go only (no new language)
**Issues:** #2367 (inbound scan), #2368 (server-side, non-skippable policy). Sprint umbrella #2373, decisions Q10 and Q11.
**Builds on:** [`guardrail.md`](guardrail.md) (the local scan → redact → gate → attest flow).

## Problem

Today's guardrail is a local CLI flow for data going **out**: scan, redact,
gate, attest, verify. Two gaps remain.

1. **Nothing scans what comes back.** Text a model returns, and the tool
   calls a coding CLI executes from it, enter a box unchecked. The issue
   asked for the scan "in `internal/coderun`". That cannot work:
   `coderun` starts the coding CLI inside the box over ssh and tails its
   log. The CLI receives the model response and applies its own edits;
   no step hands the platform a diff to apply. The only platform component
   that handles model responses on their way into a box is the model
   gateway (`internal/modelgateway`).
2. **The policy is a local flag and the gate is optional.** `apply` takes
   `--policy` from whoever runs it, and `verify` runs only when a recipe
   author remembers to put it in `post_start`. Nothing on the server
   decides which policy counts, or refuses a deploy that skipped the check.

## Decisions taken (from the sprint's open questions)

| # | Decision |
| --- | --- |
| Q3 | On an inbound hit: **block** and write an audit entry. |
| Q6 | The server-side policy is writable by the existing **admin role only**. |
| Q10 | Enforce the inbound scan in the **model gateway**, failing **closed** for the new kinds. Split into two PRs (kinds and rules; enforcement and audit). `code run` reports whether a run's traffic is scanned. |
| Q11 | Admin-only policy service with Get/Set and a CLI. `verify` requires the attestation's policy hash to equal the server policy's. A typed `Recipe.guardrail_gate` is verified server-side by a synchronous `DeployRecipe` before `post_start`; async is refused. |
| Q1 | Kernel-level enforcement is out of scope (#2374). |

This doc adds five design points those decisions leave open. Each is
marked **(new)** where it appears: trusted signers, the tool-call
buffering rule, blocking unscannable bodies, the dataset input to the gate,
and the typed scan status.

## Trust-model change

Before: the **data owner** chooses the policy and holds the signing key; the
consumer trusts whatever public key it is handed.

After:

- The **platform admin** owns the policy. A data owner can still run
  `apply` locally, but only an attestation made under the server's policy
  hash is accepted by a gated deploy.
- **(new)** The verifier trusts **keys an admin registered**, never a key
  the deploy request carries. If the request supplied its own public key,
  anyone could sign their own input and pass. The server policy therefore
  holds a list of trusted signers (`key_id` + public key).
- The model gateway becomes an **enforcement point** with an availability
  cost: for tenants under a policy, an unreachable engine blocks model
  calls. That is the price of failing closed on a shared path.

This does **not** make the guardrail kernel-enforced. A box that holds its
own provider key can call the provider directly and skip the gateway; that
residual gap is #2374 and #2370 (see *Known gaps*).

## Design

```mermaid
flowchart LR
  subgraph Admin
    CLI1[containarium guardrail policy set]
  end
  CLI1 -->|admin only| PS[GuardrailPolicyService]
  PS --> DB[(policy store, Postgres)]

  subgraph Inbound - #2367
    PROV[model provider] --> GW[model gateway]
    GW -->|response text + tool-call args| ENG[GuardrailEngineService.Scan]
    GW -.reads.-> DB
    GW -->|block + audit| AUD[(audit log)]
    GW -->|clean| BOX[box: coding CLI]
  end

  subgraph Deploy gate - #2368
    DR[DeployRecipe sync] -->|read policy + signers| DB
    DR -->|verify bytes + attestation| V[guardrail verify, in process]
    V -->|PASS: copy verified bytes| BOX2[new box]
    V -->|FAIL / missing input| DENY[FAILED_PRECONDITION]
    BOX2 --> PSH[post_start]
  end
```

### Components

| Component | Responsibility | Language |
| --- | --- | --- |
| `proto/containarium/v1/guardrail.proto` | New kinds; policy messages; `GuardrailPolicyService` | protobuf |
| `internal/guardrail` | Typed block decision (the reference rules for the new kinds were removed in #3952); hash and verify against a server policy | Go |
| `internal/guardrailpolicy` (new) | Policy store (get/set, revision) and the `PolicyProvider` interface the gateway and deploy path read | Go |
| `internal/server` (`guardrail_policy_server.go`) | gRPC + REST handlers, admin check | Go |
| `internal/modelgateway` | Inbound enforcement; audit sink | Go |
| `internal/server/recipe_server.go` | Gate step in `deploy`, before `post_start` | Go |
| `internal/cmd/guardrail.go`, `internal/cmd/code.go` | `guardrail policy get/set`; scan status in `code run` output | Go |
| `internal/mcp/tools.go` | Thin wrappers over the same client functions (no new transport) | Go |

## Part 1 — inbound scan (#2367)

### New finding kinds (PR A)

Add to `GuardrailKind`:

```proto
GUARDRAIL_KIND_UNSAFE_CODE = 3;       // e.g. download-and-execute, destructive shell, credential exfiltration shapes
GUARDRAIL_KIND_PROMPT_INJECTION = 4;  // instruction-override signatures embedded in returned content
```

The existing `Scan` RPC is reused unchanged: only the kinds are new. (The
reference engine's signature rules for them were removed with the rest of
the built-in rules in #3952; detection is an external engine's.) An engine that cannot scan a requested kind already answers
`FAILED_PRECONDITION`; that behaviour is what makes the gateway fail closed.

A typed block decision in `internal/guardrail`:

```go
type InboundDecision struct {
    Blocked       bool
    Kinds         []pb.GuardrailKind // kinds with at least one finding, sorted
    Findings      int
    Gaps          int
    EngineID      string // the engine's own id and version (#3951);
    EngineVersion string // empty when no engine answered, or the source (the baseline scan) has none
    Reason        InboundReason // typed enum below
}

type InboundReason int
const (
    InboundReasonClean InboundReason = iota
    InboundReasonFinding            // a BLOCK-action kind matched
    InboundReasonCoverageGap        // engine could not scan a unit
    InboundReasonEngineError        // unreachable, timeout, or unsupported kind
    InboundReasonOverLimit          // held message exceeded the byte limit
    InboundReasonPolicyUnavailable  // policy store could not be read
)
```

`Findings`/`Gaps` are counts, never text. The decision never carries the
flagged span.

### Enforcement in the gateway (PR B)

A response is **scanned** when the server policy has at least one rule with
action BLOCK for an inbound kind. No such rule means the gateway behaves
exactly as today (this keeps existing deployments unchanged until an admin
opts in).

What gets scanned. **(new)** A coding CLI writes into a box through **tool
calls** (edit, write, shell), not through assistant prose. The scan units
are therefore:

- assistant text content, and
- every tool call's name and **argument string**, after the arguments are
  reassembled across streamed chunks.

Buffering rule. **(new)** A blocked response must never have been partially
delivered, so in scanned mode the gateway holds back:

- **Non-streaming JSON:** the whole body is already read in
  `ModifyResponse`; scan before restoring it.
- **Streaming (SSE):** the simplest correct first cut, and the one this
  design specifies, is to hold the whole assistant message until
  `finish_reason`, scan it once, then flush or block. It costs time to
  first token for scanned tenants only; a windowed refinement is a later
  optimisation, not part of the contract.

  **Where the hold happens.** The hold must complete *inside*
  `ModifyResponse`, before it returns: once the reverse proxy has committed
  the response (status and headers written), the gateway can no longer turn
  it into an error. So in scanned mode the gateway reads the upstream stream
  to its end there, scans, and then either sets an error status or returns a
  body that replays the held events unchanged. (Today's streaming path
  returns immediately with a pipe, `internal/modelgateway/gateway.go`; the
  scanned path deliberately does not.)

  **Hard limit.** The held message is bounded by a configured byte limit.
  When the limit is reached before `finish_reason`, everything buffered is
  discarded and the response is blocked (`EngineError`-class reason
  `OverLimit`), releasing none of it. An unbounded hold would let one long
  or hostile response pin memory per request.

  **Known hazard: strict streaming clients.** The existing filter documents
  that tool-call chunks "must not be dropped or held back" because doing so
  hangs the agent, and that some clients abort on altered streams
  (`internal/modelgateway/sse.go`, the tool-call pass-through comment; the
  compressed-stream note in `gateway.go`). Holding the message is exactly
  that change, so it is gated: the replay must be byte-for-byte what the
  provider sent (a held event is released unmodified, with the existing
  `finish_reason` normalisation applied once as today), the client must see
  no bytes until the scan completes, and the gateway sends nothing
  speculative (no keep-alive comment lines) because some clients treat any
  early byte as the start of the response. A client that times out while the
  message is held is a **known cost of scanned mode**, stated to the admin
  in the policy's description, not hidden. PR B2 must pass the strict-client
  test below before scanned mode can be enabled.

On a block the gateway:

1. delivers **no** model output for that response (a typed error body with
   an HTTP 502-class status for both non-streaming and streaming requests;
   because the hold completes inside `ModifyResponse`, the status can still
   be set, and a stream is never half-opened),
2. writes an audit entry (below),
3. increments a counter labelled by kind,
4. meters the usage the provider reported in the held bytes (the tokens were
   billed): it counts toward the tenant's quota window and the usage sink,
   and `blocked_calls` on the usage rollup shows the blocked share. A hold
   that exceeded its limit is truncated, so nothing is recorded for it.

Fail-closed scope, stated precisely:

| Condition | Result |
| --- | --- |
| Policy store reports **not configured** (the explicit, stored "no policy" state), or has no inbound BLOCK rule | Passes through, unchanged |
| Policy store **cannot be read** (database error, timeout) | Treated as an error, **not** as "no policy": blocked for a tenant that last had an active inbound rule (the gateway keeps the last known policy revision for this decision), and logged and counted. A transient outage never turns an active policy off |
| **Cold start**: a policy provider is wired but the **first read has not succeeded** (no cached revision, so the gateway cannot know whether any tenant has an active rule) | The gateway does not guess in either direction. It is **not ready** (its health check fails) and answers model calls with a typed `PolicyUnavailable` 503 until the first read returns a policy or `ErrNotConfigured`. This applies only when a provider is wired; the no-provider case is the standalone row below. The wait is bounded by the daemon's own startup, not by a timeout that falls back to passing traffic |
| Gateway runs **standalone** (`cmd/model-gateway`, no database of its own) with no policy provider wired | No policy source exists, so scanning is unavailable and the gateway says so in its startup log. `code run` asks the daemon, not this binary, so it cannot see this state; the startup log is the signal. This is a visible state, not a silent one |
| Finding of a BLOCK kind | Blocked |
| Held message exceeds the byte limit | Blocked (`OverLimit`); nothing released |
| Engine reports a coverage gap | Blocked (`CoverageGap`) |
| Engine unreachable / times out / does not support a requested kind | Blocked (`EngineError`) |
| **(new)** 2xx response is compressed or an unrecognised content type | **Blocked** in scanned mode. Today these pass through unmetered; an unscannable body cannot be allowed through a gate that claims to scan |
| **(new)** Non-2xx response with an unrecognised content type (a rate limit, a load-balancer page) | **Passed through unchanged**, status and headers included. It is an upstream or intermediary error, not model output. Counted as `upstream_errors` in `/__gateway/status`, never as a block, never audited. A non-2xx `application/json` body is still scanned |
| Existing prompt-leak output filter | Unchanged: still fail-open. The new scan does not touch it |

There is no "fail open" switch. The break-glass for an engine outage is an
admin clearing the inbound rules, which is itself an audited `Set`.

### Policy read cache and hold latency (#2454)

**Policy reads.** The gateway reuses a successful policy read for
`InboundPolicyTTL` (default 5 s; negative reads on every call), and callers
that arrive during a refresh share its result, so N concurrent calls cost one
read per TTL. A read error is never cached: the last known policy is kept and
the next call tries again, with the same refuse-only-if-it-scanned rule as
before. `Gateway.InvalidateInboundPolicy()` makes the next call re-read, for
the moment an admin changes the policy; without it a new rule waits at most
one TTL. `policy_reads` on `/__gateway/status` shows the cache working.

**Hold latency.** Scanned mode holds the whole generation, which is what lets
a block be a real 502. The client therefore receives nothing until the model
has finished, and any hop with an idle or write timeout shorter than a long
generation will cut the call first. The effective ceiling is the smallest of:

| Hop | Limit |
| --- | --- |
| Standalone `model-gateway` server | 120 s `WriteTimeout` (from end of request read to end of response write) |
| Sentinel SNI passthrough proxy | 120 s idle (`sniProxyIdleTimeout`), reset by any read, so a held response is idle for its whole duration |
| Engine scan | `InboundScanTimeout`, 15 s, after the hold |
| Client or reverse proxy in front | its own read/idle timeout; not controlled here |

A gateway mounted inside another server inherits that server's write timeout
instead; check it before enabling a BLOCK rule. A keepalive is not an option:
it would have to commit a 200, which defeats the clean 502.

`/__gateway/status` exports `hold_seconds` and `hold_bytes` histograms
(cumulative `le` buckets, plus `count`, `sum` and `max`) over every held
response. Read them against the table before turning a BLOCK rule on: if
`hold_seconds` has mass near 120 or `hold_bytes` near the 8 MiB
`InboundHoldLimit`, raise the timeouts or the limit first, or those calls
will fail as cut connections or `OverLimit` blocks.

### Daemon wiring

The daemon's gateway reads the server policy from the same store the
`GuardrailPolicyService` writes. It has no inbound engine configured (#3952:
there is no built-in one), so an inbound BLOCK rule blocks every response
with `engine_error` and the gateway logs "guardrails not configured" at
start. It writes each block to the audit log as a
`model_gateway.inbound_block` entry (tenant, provider, model, reason, kinds,
counts, engine id and version, policy revision; no text). `SetGuardrailPolicy` invalidates
the gateway's cached policy read, so a new rule applies on the next call.
Queued audit entries are flushed on shutdown, before the audit store closes.
Because a wired gateway refuses model calls until its first policy read
succeeds, a daemon whose configured policy store is unreachable at start
refuses model calls until it recovers; a daemon with no database uses the
in-memory store and starts ready. The standalone `model-gateway` binary has no
policy source and stays unscanned. `code run` asks the daemon, which reports `BASELINE` when no policy is stored, and `UNSCANNED_NO_POLICY` now means a policy is configured with no inbound BLOCK rule; for the standalone binary the startup log is the signal (see the caveat under `guardrail status`).

### Audit entry

Written through a new, optional gateway interface so the gateway keeps no
dependency on `internal/audit`:

```go
type InboundAuditSink interface {
    RecordInboundBlock(ctx context.Context, b InboundBlock) error
}

type InboundBlock struct {
    Tenant, SkillID, Provider, Model string
    Reason   guardrail.InboundReason
    Kinds    []pb.GuardrailKind
    Findings int
    EngineID string
    PolicyRevision int64
}
```

The daemon adapts it onto `audit.Store.Log` with action
`guardrail.inbound.block`, resource type `model-gateway-response`, and a
`Detail` of kind names and counts. **No flagged text, no response body.** If
the audit write fails, the response is still blocked and the failure is
logged and counted: blocking must not depend on the audit store being up.

The write is also **off the request path** (#2451). A block hands its entry to
a bounded queue (256 by default) drained by one worker, each write under a
short timeout (3 s by default), so a wedged or down audit store cannot delay a
block or a policy-unavailable refusal; that outage is the likeliest reason for
the latter. A full queue drops the newest entry and counts it. `/__gateway/status`
reports `audit_queued`, `audit_dropped` and `audit_failed`, and
`Gateway.FlushInboundAudit` drains the queue before a clean shutdown. Audit
delivery is therefore best-effort and the counters are how to tell it
degraded; the block itself never is.

### Scanned or not, made visible **(new)**

Runs on the tenant's own provider key bypass the gateway, so they cannot be
scanned. `code run` (and its status) reports this as a typed field rather
than letting "no alert" read as "clean":

```proto
enum CodeModelTrafficScanning {
  CODE_MODEL_TRAFFIC_SCANNING_UNSPECIFIED = 0;
  CODE_MODEL_TRAFFIC_SCANNING_SCANNED = 1;              // gateway credential, inbound policy active
  CODE_MODEL_TRAFFIC_SCANNING_UNSCANNED_NO_POLICY = 2;  // gateway credential, no inbound rule
  CODE_MODEL_TRAFFIC_SCANNING_UNSCANNED_TENANT_KEY = 3; // tenant's own key, traffic does not cross the gateway
  CODE_MODEL_TRAFFIC_SCANNING_BASELINE = 4;             // gateway credential, no policy ever set: built-in baseline scan (#2851)
}
```

The value is derived from the credential source `coderun` already knows
plus the current server policy; it is computed once at run start and printed
on stderr by `containarium code run` (and shown by the `code_run` MCP tool,
which only runs the tenant-key path). If the policy cannot be read the value
is `UNSPECIFIED` and the line says the status is unknown; the run is never
blocked by that read. For a gateway run the value follows the daemon's
effective policy (the one `containarium guardrail status` reports, #2737): no
policy set is `BASELINE`, a policy with an inbound BLOCK rule is `SCANNED`, and
a policy with no inbound BLOCK rule stays `UNSCANNED_NO_POLICY` (#2851).
`guardrail.InboundBlockKinds` is the one definition of
"an inbound BLOCK rule is in force", shared with the gateway.

### Scanned by default: the baseline, and how to read the effective policy (#2575)

**What is scanned by default.** Containarium carries no detection rules of
its own (#3952). A daemon on which no admin has ever set a guardrail policy
scans model responses through the **configured inbound engine** under one
fixed policy, `guardrail.BaselinePolicy`: a `SECRET` finding is the thing to
flag (log mode) or hold (block mode). That policy names a kind and an action
and contains no pattern; what counts as a secret is the engine's call, and
each record names the engine that said so (#3951). It is code-defined, not
stored, and an admin policy replaces it entirely.

**With no engine configured, nothing is scanned, and it says so.** There is
no fallback to a built-in detector (#3951): `containarium guardrail status`
reports "Model responses are NOT scanned: there is no admin policy and no
engine is configured" (`baseline_engine_configured` is false in the
response), the gateway counts every response under `baseline_unscanned` on
`/__gateway/status`, and no detection is ever written. This is a change from
#2575, where the baseline was on by default with its own patterns.

**In which mode.** The default is **log-only**. The response goes to the
client byte for byte as it arrives, streamed or not, and nothing is held
back. A copy of up to the hold limit is scanned once the last byte has been
written, in the background, so an engine round trip never delays the client
(at most 8 such scans run at once; beyond that a response is counted as
unscanned). Each kind of finding the engine reports writes one
`model_gateway.inbound_detection` audit entry with the engine's id and
version, the kind, action `log` and finding count, plus an `INBOUND-BASELINE`
log line. The matched text is never recorded. A response over the limit, one
with a content encoding, one the engine could not scan (an error, a coverage
gap, a unit that is not valid UTF-8) or one that arrived with no engine is
counted as `baseline_unscanned` and is never blocked. That is the default,
**LOG** mode.

**Block mode (#2738).** An admin can switch the baseline to **BLOCK** with
`containarium guardrail baseline set --mode block`
(`GuardrailPolicyService.SetGuardrailBaselineMode`, `PUT /v1/guardrail/baseline`,
a `GuardrailBaselineMode` enum) and back with `--mode log`. The mode is one
setting per daemon, stored next to the policy but not in it (Postgres table
`guardrail_baseline`, or memory on a daemon without a database), so setting it
never marks a policy as configured. Every switch increments the setting's
revision. Non-admins are refused.

Auditing depends on whether the guardrail server was given an audit store
at startup:
- **With an audit store**, the switch writes a
  `guardrail.baseline.set` audit entry naming the caller, with the previous
  and new mode and revision. The entry is part of the change: it is written
  while the store holds the new setting uncommitted, and if the write fails,
  the change is rolled back and the call fails, so the mode never changes
  without its entry. In the rare case that the commit fails after the entry
  was written, the entry names a revision the store never reached, and
  `guardrail status` shows the lower revision. This differs from
  `guardrail.policy.set`, whose audit write is best-effort.
- **With no audit store**, the switch succeeds and **no audit entry is
  written**. There are three ways to get here, and the last two can happen
  on a daemon that does have Postgres:
  1. the daemon has no Postgres;
  2. REST is disabled, because the audit store is wired to the guardrail
     server only when REST is enabled;
  3. the audit store failed to start, for example because Postgres was down
     at startup. The audit store is not retried later, even when the policy
     store is installed afterwards by its own retry.

  Whether the switch should be refused in these cases is an open question.

The switch invalidates the gateway's cached policy read. A read that was
already in flight when the switch committed does not refresh the cache, so
the switch applies on the next call after it returns. This assumes the store
can be read on that call. If a read was in flight during a LOG to BLOCK
switch and the next read fails, the gateway keeps the stale LOG it last read
until the store can be read again.

In BLOCK mode the baseline uses the admin policy's hold-and-block path
("Enforcement in the gateway" above), scanning through the engine under the
baseline policy:

- A response, streamed or not, is held to its end, scanned, then replayed
  unchanged or blocked with the typed 502. A held stream adds the hold latency
  in the table below to every response on a default install, which is why LOG
  is the default.
- A finding writes one `model_gateway.inbound_detection` entry per kind with
  action `block`, plus one `model_gateway.inbound_block` entry (reason
  `finding`, kind `SECRET`, the engine's own id and version).
- With **no engine configured**, BLOCK fails closed: every response is
  refused with reason `engine_error`, exactly as an admin BLOCK rule does.
  BLOCK is an explicit admin choice, so it never quietly becomes "scan
  nothing"; switch to LOG, or configure an engine.
- The fail-closed rows of the scope table apply: a 2xx response that is over
  the hold limit, compressed, or neither JSON nor an event stream is blocked
  rather than counted as `baseline_unscanned`. This applies to every tenant
  on the daemon.
- A non-2xx response that is neither JSON nor an event stream (an upstream
  error) still passes through unchanged, as in the scope table. It is teed
  and scanned as in LOG mode, so a match records a detection with action
  `log`. BLOCK never records less than LOG.
- A failed read of the mode is handled like a failed policy read: the last
  known mode decides, so an outage never turns BLOCK into LOG, and a gateway
  that has never read it refuses model calls (`PolicyUnavailable`).

`/__gateway/status` reports the last known mode as `baseline_mode`. Under a
configured admin policy the stored mode is kept but unused.

**What turns it off.** Any configured admin policy turns the baseline off,
including an empty policy or one with outbound rules only. From then on the
admin policy alone decides whether responses are scanned, which happens only
when it has an inbound BLOCK rule. No command unsets a policy, so once a
daemon has had a policy it does not go back to the baseline.

**Reading the effective policy.** Run `containarium guardrail status`. It
calls `GuardrailPolicyService.GetGuardrailStatus` (`GET /v1/guardrail/status`),
which any authenticated caller may use. The daemon derives the value from the
same policy store the model gateway reads:

| `guardrail status` | `GuardrailEffectivePolicy` | Store state | What happens to responses |
| --- | --- | --- | --- |
| `baseline` | `BASELINE` | no policy was ever set | scanned through the configured engine under the baseline policy, log-only or blocking per the baseline mode; with no engine (`baseline_engine_configured` false) **not scanned** |
| `admin` | `ADMIN` | a policy with at least one inbound BLOCK rule | scanned for, and blocked on, the kinds in `inbound_block_kinds` |
| `none` | `NONE` | a policy with no inbound BLOCK rule | not scanned |

The response also names the engine that last answered a model-response scan
(#3951): `engine_id`, `engine_version` and `engine_seen_at`, printed as an
`Engine:` line. The model gateway keeps the last answer in memory, so the
fields are empty until an engine has answered since the daemon started, and
the value can be stale; the time says how stale. An answer that names no
engine is not recorded, a failed scan is not an answer, and the gateway's own
baseline scan is not an engine and is never reported. Under `admin` the line
always appears (`none has answered a scan since the gateway started` when
empty); under `baseline` and `none` it appears only if an engine was seen.

The response also carries `baseline` (#2738): the stored mode, its revision
and who set it, printed as a `Baseline mode:` line (`log (default, never
set)` until an admin sets it). It is reported under every value, and under
`admin` or `none` it is marked as not in effect. If the policy or the mode
cannot be read, the call fails with an error and never reports `none`,
`baseline` or a default mode. `--json` prints the response as protojson. The command
reports the policy. It does not report whether this daemon serves a model
gateway at all: a daemon without one, or the standalone gateway binary, scans
nothing whatever the status says.

## Part 2 — server-side policy and the deploy gate (#2368)

### Policy service

New in `guardrail.proto`:

```proto
message GuardrailTrustedSigner {
  string key_id = 1;        // SHA-256 of the public key, hex (matches GuardrailAttestation.key_id)
  bytes  public_key = 2;    // ed25519
  string label = 3;         // reviewer-readable, no personal data
}

message ServerGuardrailPolicy {
  GuardrailPolicy policy = 1;                       // the rules; THIS is what policy_hash covers
  repeated GuardrailTrustedSigner trusted_signers = 2;
  int64 revision = 3;                               // server-assigned, monotonic
  google.protobuf.Timestamp updated_at = 4;
  string updated_by = 5;                            // authenticated subject
}

service GuardrailPolicyService {
  rpc GetGuardrailPolicy(GetGuardrailPolicyRequest) returns (GetGuardrailPolicyResponse) {
    option (google.api.http) = { get: "/v1/guardrail/policy" };
  }
  rpc SetGuardrailPolicy(SetGuardrailPolicyRequest) returns (SetGuardrailPolicyResponse) {
    option (google.api.http) = { put: "/v1/guardrail/policy" body: "*" };
  }
}
```

`policy_hash` stays the hash of the inner `GuardrailPolicy` only, so
rotating a trusted signer does not invalidate every attestation ever made.

Authorization: `Get` needs any authenticated caller (a data owner needs the
policy to run `apply` against it); `Set` needs `auth.RoleAdmin`, checked the
same way the other admin-only servers check it, and answers
`PERMISSION_DENIED` otherwise. Every `Set` writes an audit entry
(`guardrail.policy.set`, old and new revision and hash, not the key bytes).

`Set` validates before storing: every rule has a kind and an action that are
not `UNSPECIFIED`; no duplicate kind; `max_residual >= 0`; every signer's
`key_id` equals the hash of its `public_key`. An invalid policy is
`INVALID_ARGUMENT` and the stored policy is untouched.

Storage: one row (a singleton with a monotonic revision) in Postgres,
following the existing per-package `store.go` pattern. **"Not configured"
is an explicit stored state, not an absence**: `PolicyProvider.Get` returns a
typed `ErrNotConfigured` when no policy was ever set, and any other error
(database down, timeout) is a different error. Consumers treat only
`ErrNotConfigured` as "no policy" (inbound scan off, ungated deploys
unaffected), which is today's behaviour. A read error is never read as "no
policy": the gateway blocks for a tenant that last had an active inbound rule
and a gated deploy is refused. A daemon with no database at all has no
provider wired and behaves as "not configured", visibly (see the
fail-closed table). The ungated fallback applies **only** to ungated
deploys: a gated recipe with no policy is refused, as the gate procedure
below states.

### Signer rotation and revocation (#2729)

Decisions Q3 to Q6 on #2729. Rotation and revocation happen in the stored
server policy, next to `trusted_signers` and outside `policy`, so neither
changes `policy_hash`.

```proto
message GuardrailRevokedKey {
  string key_id = 1;                          // SHA-256 of the public key, hex
  google.protobuf.Timestamp revoked_at = 2;   // stamped by the server on the Set that adds it
  string reason = 3;                          // required; named by every refused verify
}
message GuardrailTrustBundle {                // the offline verifier's input (protojson)
  repeated GuardrailTrustedSigner signers = 1;
  repeated GuardrailRevokedKey revoked = 2;
}
// ServerGuardrailPolicy.revoked_signers = 6
// SetGuardrailPolicyRequest.revoked_signers = 3, optional expected_revision = 4
```

- **Rotation** adds the new signer and keeps the old one. Attestations
  made with either key verify. Removing the old signer from
  `trusted_signers` without revoking it makes every attestation it signed
  fail as `ErrUntrustedSigner`. That is how to retire a key that was not
  compromised.
- **Revocation** moves a key from `trusted_signers` to `revoked_signers`.
  Every attestation the key signed then fails with `ErrRevokedSigner`, and
  the error names the key id, `revoked_at` and the reason. That includes
  attestations whose `attested_at` is earlier than the revocation, because
  the signer sets that timestamp and a stolen key could backdate it. The
  data owner re-attests the data they still need with the new key. A "valid
  if signed before X" cutoff has to wait for a trusted timestamp, which is
  the RFC 3161 work on the anchor sinks. The revocation check runs before the
  trusted-signer lookup, so a revoked key is reported as revoked even when
  no trusted signer is left.
- **Revocation is permanent and admin-only.** It goes through the existing
  `SetGuardrailPolicy`: admin role, validated, revision incremented, and
  audited, with `revoked_signer_key_ids` in the `guardrail.policy.set`
  detail. `INVALID_ARGUMENT` is returned for a revoked key without a reason,
  a malformed key id, a duplicate, or a key that is both trusted and revoked.
  A Set that drops a stored revocation or changes its reason gets
  `FAILED_PRECONDITION`. Nothing can be un-revoked, and a revoked key can
  never be trusted again.
- **Read-edit-write is race-free.** `expected_revision` on the request is
  compared with the stored revision under the store's lock (the row lock in
  Postgres). A mismatch is `ABORTED` and nothing changes. When the field is
  absent, the Set applies as before.
- **CLI**: `containarium guardrail signer rotate --add <pub>` and
  `signer revoke <key-id> --reason ...` do the read-edit-write with
  `expected_revision` (admin only); `signer bundle [--out f]` exports the
  server's `GuardrailTrustBundle` as protojson; `guardrail verify
  --trust-bundle <file>` checks an attestation offline against it (a revoked
  key fails naming key, time and reason; mutually exclusive with
  `--public-key`; ignored when a server policy is in force). No MCP tool
  writes the policy, so there is nothing to wrap.

What rotation and revocation do **not** protect against:

- **Key custody is out of scope (Q6).** The signing key stays a file on the
  data owner's machine. A key stolen and used before anyone notices produces
  attestations that verify until an admin revokes the key.
- **The data owner cannot revoke their own key.** Only an admin can. If the
  owner is the one who notices the compromise, they have to reach an admin,
  and attestations keep verifying until then.
- **Offline verifiers learn of a revocation only from a fresh bundle.** An
  offline check against an old `GuardrailTrustBundle`, or with
  `--public-key` alone, does not see later revocations.
- **Sealed Proof Packs and audit anchors are not affected either way.** They
  hold digests and chain hashes, not signatures or keys
  (`internal/proofpack/signer_independence_test.go`). A pack sealed before
  a rotation or a revocation still verifies afterwards.

### CLI

```
containarium guardrail policy get [--json]
containarium guardrail policy set --file policy.json
containarium guardrail status [--json]     # effective response policy (#2737)
containarium guardrail baseline set --mode log|block   # admin, audited (#2738)
containarium guardrail signer rotate --add new.pub [--label l]  # admin; keeps old keys (#2729)
containarium guardrail signer revoke <key-id> --reason r     # admin; permanent (#2729)
containarium guardrail signer bundle [--out bundle.json]     # trusted + revoked keys (#2729)
```

The CLI is the canonical interface and the MCP tools are thin wrappers over
the same client functions. `guardrail apply` fetches the server's policy
when it can reach the daemon. `--policy` is **refused unless it hashes to
the server's policy**: a local policy can no longer weaken the gate
silently. With no reachable daemon the existing local behaviour is kept and
the CLI says on stderr that the result is not server-attested.

**This is a deliberate change to a stated property.** Today every
`guardrail` verb is local and none talks to the daemon
(`internal/cmd/guardrail.go`, and `guardrail.md`'s framing of the engine and
CLI as the data owner's side). Fetching the server policy makes `apply` and
`verify` contact the platform, which the owner may not want for a dataset
that must not be described to anyone. The contact carries no dataset
content: `apply` sends nothing but a read of the policy, and `verify` sends
nothing at all (it checks the attestation against a policy and signers it
already fetched). Where an owner must stay fully offline, the local mode
remains and its results are marked not server-attested, so a gated deploy
will refuse them. The "raw data never leaves the owner's side" argument is
unchanged; what changes is that the *policy* now originates on the platform.

`verify` gains the server check: it requires the attestation's
`policy_hash` to equal the server policy's hash and the signer's `key_id` to
be in `trusted_signers`. Offline `verify` keeps working with an explicit
`--public-key`, and prints that the result is not server-trusted.

### Rate limits (#2404)

There is no limit on how much data a gated deploy copies; what is bounded is
how often a caller may ask for that work. Each guardrail API has a
token bucket **per authenticated subject** (`internal/guardrailrate`, on
`golang.org/x/time/rate`), so one caller being throttled never throttles
another.

| API | Default | Flag (env) |
|---|---|---|
| Gated `DeployRecipe` | 6/min, burst 3 | `--guardrail-deploy-rate-per-minute` (`CONTAINARIUM_GUARDRAIL_DEPLOY_RATE_PER_MINUTE`), `--guardrail-deploy-burst` (`CONTAINARIUM_GUARDRAIL_DEPLOY_BURST`) |
| `GuardrailPolicyService.Set` | 10/min, burst 10 | `--guardrail-policy-set-rate-per-minute` (`CONTAINARIUM_GUARDRAIL_POLICY_SET_RATE_PER_MINUTE`), `--guardrail-policy-set-burst` (`CONTAINARIUM_GUARDRAIL_POLICY_SET_BURST`) |
| `GuardrailPolicyService.Get` | 120/min, burst 120 | `--guardrail-policy-get-rate-per-minute` (`CONTAINARIUM_GUARDRAIL_POLICY_GET_RATE_PER_MINUTE`), `--guardrail-policy-get-burst` (`CONTAINARIUM_GUARDRAIL_POLICY_GET_BURST`) |

- A rate of `0` disables that limit. A burst of `0` means "the per-minute
  rate" (the `internal/sandbox/ratelimit` convention). An unparseable env
  value leaves the default in force. The flag wins over the env.
- Over the limit the call is `RESOURCE_EXHAUSTED` (HTTP 429 through
  grpc-gateway) with a `google.rpc.RetryInfo` detail and "retry in Ns" in
  the message. A refused call consumes no token.
- The gated-deploy check is the gate's first step, after authorisation and
  before the policy read, the staging root and any snapshot: a throttled
  deploy reads nothing and creates nothing. Ungated recipes are not
  limited. Set is checked after the admin-role check, and admins are not
  exempt. `guardrail apply`/`verify`'s policy read is a Get and is covered
  by the Get limit; it has none of its own.
- Throttling is logged at most once per caller per limit per minute
  (`[guardrail-rate] ...`), with a count of the refusals not logged.
- A caller's bucket is dropped once it has been idle long enough to refill
  completely, so memory is bounded by recently active callers.

### The gate **(new: dataset input)**

`DeployRecipeRequest` has no way to supply a dataset, and a freshly created
box is empty, so a gate cannot verify "a dataset in the box". The design:

```proto
message GuardrailGate {
  // Where the verified bytes are placed in the new box before post_start.
  string dataset_path = 1;
  // Kinds the attestation must have covered, in addition to the server
  // policy's own. Enum, not strings.
  repeated GuardrailKind require_kinds = 2;
}
// on Recipe:
GuardrailGate guardrail_gate = N;          // when set, the deploy is gated

// on DeployRecipeRequest:
GuardrailGateInput guardrail_input = M;    // the dataset to check
message GuardrailGateInput {
  string staging_ref = 1;                  // a directory on the daemon host's staging area
  GuardrailAttestation attestation = 2;
}
```

Order inside `deploy`, for a recipe with `guardrail_gate` set:

1. **Refuse async** with `FAILED_PRECONDITION` before anything is created.
2. **Refuse if there is no server policy or no trusted signer**
   (`FAILED_PRECONDITION`, message names which). A gate with nothing to
   check against must not pass.
3. **Refuse if `guardrail_input` is absent.** Leaving the field out does not
   bypass the gate: the recipe, not the caller, decides whether a gate
   applies.
4. Verify **before creating the container**, in process: signature against a
   trusted signer, `policy_hash` equal to the server's, verdict PASS,
   `kinds_scanned` covering the policy's and `require_kinds`, and the digest
   recomputed over the staged bytes. Any failure is `FAILED_PRECONDITION`
   and **no box is created**, so a refused deploy leaves nothing behind.
5. Copy exactly the bytes that were hashed into the new box at
   `dataset_path` (read-only is a recipe concern, see *Known gaps*), from a
   single snapshot taken during verification, so the verified bytes and the
   delivered bytes cannot differ.
6. Run `post_start`.

Verifying before creation, rather than after, is deliberate: the existing
failure mode for a gated `post_start` is a box that exists with a workload
that never started.

**Staging scope (#2414).** `staging_ref` resolves to
`<staging root>/<authenticated subject>/<staging_ref>`: the subject of the
caller's token, **never** the deploy `name`. An attestation proves data is
clean, not that the caller may have it, so the scope must come from who the
caller is. Admin callers are **not** exempt: an admin may deploy a box under
any `name`, but its `staging_ref` still reads only the admin subject's own
staging directory. For a non-admin nothing changes, because `DeployRecipe`
already requires `name` to equal the subject (`PERMISSION_DENIED` otherwise).
Consequence for a control plane that proxies deploys with an admin token
and forwards a user-chosen `name`: the user can no longer reach another
tenant's staged data by choosing `name`; the proxy's datasets must be staged
under the proxy's own subject (or the deploy made with the user's own
token). A subject that is not a single path component is refused.

## Contracts

| Boundary | Source of truth | Generated |
| --- | --- | --- |
| Engine plug point | `GuardrailEngineService.Scan` (unchanged; two new enum values) | Go client/server stubs |
| Policy API | `GuardrailPolicyService` in `guardrail.proto` with `google.api.http` | Go stubs, grpc-gateway shim, OpenAPI, typed client in `internal/client/{grpc.go,http.go}` |
| Recipe gate | `Recipe.guardrail_gate`, `DeployRecipeRequest.guardrail_input` in `recipe.proto` | as above |
| Scan status | `CodeModelTrafficScanning` in the code-run proto | as above |
| Gateway audit | `InboundAuditSink` (Go interface, in-process) | none; a wire type is not needed |

All through `make proto`; nothing generated is edited by hand. The block
reason and the scan status are enums, not strings.

## Delivery plan

Each is one reviewable PR; the order is the dependency order.

| PR | Scope | Issue | Needs |
| --- | --- | --- | --- |
| A | New kinds, reference rules, `InboundDecision` | #2367 | nothing |
| B1 | `GuardrailPolicyService`, store, admin check, CLI `policy get/set`, MCP wrapper | #2368 | nothing |
| B2 | Gateway enforcement, buffering, audit sink, scan-status field | #2367 | A, B1 (`PolicyProvider`) |
| C | `apply`/`verify` server-policy checks, `GuardrailGate`, deploy gate | #2368 | B1 |

A and B1 can run in parallel.

## Language choices

| Component | Language | Why this one | Type gate in CI |
| --- | --- | --- | --- |
| Every component above | Go | The repo's services, CLI and gateway are Go; nothing here needs another ecosystem | `go vet`, `go build`, existing lint |

## Test strategy

Tests are named before implementation; table-driven in Go.

**`internal/guardrail` (PR A)**
- `TestReferenceEngine_NewKinds`: each new signature rule matches its
  positive fixtures and not its hard negatives (ordinary shell, a README that
  discusses injection).
- `TestScan_UnsupportedKind_FailedPrecondition`: an engine without a kind
  rejects the request rather than scanning the rest.
- `TestInboundDecision`: findings, gaps, engine error and clean map to the
  right `InboundReason`; the decision type has no field that can hold text
  (checked by reflection so a future field fails the test).

**`internal/guardrailpolicy` and the server (PR B1)**
- `TestSetPolicy_AdminOnly`: admin succeeds; a non-admin gets
  `PERMISSION_DENIED`; an unauthenticated caller is rejected.
- `TestSetPolicy_Validation`: table of invalid policies (unspecified kind,
  duplicate kind, negative residual, signer whose `key_id` does not match its
  key) each give `INVALID_ARGUMENT` and leave the stored revision unchanged.
- `TestSetPolicy_RevisionMonotonic` and an audit-entry test that asserts the
  entry carries hashes and revisions and no key bytes.
- Integration (real Postgres in a container): set/get round trip, restart
  keeps the revision.
- Contract test: REST `PUT/GET /v1/guardrail/policy` through the generated
  gateway agrees with the gRPC result.

**Gateway (PR B2)**, extending the existing `gateway_test.go` harness with a
fake engine
- Table: for **non-streaming** and **streaming**, and for **text** and
  **tool-call arguments**, a hit is blocked and **zero bytes of model output
  reach the client**. The streaming rows assert nothing was written before
  the block.
- Tool-call arguments split across several chunks are reassembled before the
  scan (a signature straddling a chunk boundary is still caught).
- Fail-closed rows: engine error, timeout, unsupported kind, coverage gap,
  and a compressed body each block when a BLOCK rule is active, and each
  pass through unchanged when no rule is active.
- The existing prompt-leak filter tests pass unchanged (still fail-open).
- A failing audit sink still blocks.
- **Strict-client replay (gates enabling scanned mode):** a harness client
  that, like the strict clients the existing filter protects, aborts on any
  byte before the response completes and on any altered event. Assert that a
  clean held message is replayed byte-for-byte, that no byte precedes the
  scan's completion, and that a blocked stream yields a real error status
  (not a half-open 200).
- Hard-limit rows: a message over the byte limit is discarded and blocked
  with nothing released, in streaming and non-streaming.
- Cold-start row: with a provider wired and no successful read yet, the
  gateway reports not-ready and returns `PolicyUnavailable` for every model
  call; after the first read returns `ErrNotConfigured` it passes through,
  and after it returns a policy it enforces. No timeout path passes traffic.
- Policy-read rows: `ErrNotConfigured` passes through; a store error blocks
  for a tenant with an active rule and does not turn the policy off; a
  standalone gateway with no provider logs that it is unscanned at startup
  (`code run` cannot see that binary).
- Audit assertion: the recorded `InboundBlock` has kinds and counts and the
  fixture's flagged string appears nowhere in it or in logs.
- `code run` scan-status: four states (`SCANNED`, `BASELINE`, `UNSCANNED_NO_POLICY`, `UNSCANNED_TENANT_KEY`) plus unknown (`UNSPECIFIED`), each pinned by a row; a failed dial or read reports unknown and never blocks the run.

**Gate (PR C)**
- `TestDeployGate`: async refused; no server policy refused; no signer
  refused; missing `guardrail_input` refused; wrong `policy_hash`, untrusted
  signer, FAIL verdict, uncovered kind, and a tampered byte (digest
  mismatch) each refused. In every refusal case **no container is created**
  (assert on the fake container backend).
- A passing case: the bytes in the box equal the verified bytes, and
  `post_start` runs after.
- A property test: mutating a staged file between verification and copy
  cannot change what is delivered (the copy is from the verification
  snapshot).
- `apply --policy` refused when its hash differs from the server's; accepted
  when equal.

**Real vs mocked:** real Postgres for the store; a fake engine and a fake
provider for the gateway (the response shapes are the real provider shapes
from the existing fixtures); a fake container backend for the gate.

## Known gaps

| Gap | Why it stays | What closes it |
| --- | --- | --- |
| **Tenant-key runs are unscanned** | Their model traffic goes straight to the provider; nothing on the platform sees it. `code run` now says so instead of staying silent | #2370 / #2374 forcing the traffic through the gateway; a TLS-intercepting proxy was rejected (below) |
| **A box can skip the gateway** with a key of its own | The gateway is an enforcement point, not a kernel boundary | #2374 (kernel-level enforcement) and #2370 |
| **Datasets delivered by `containarium push` / `sync` after deploy** get past the gate | Those are client-side ssh copies; the gate verifies what the deploy request stages, before the box exists | The `ship` verb as the only sanctioned delivery path, and the recipe convention below |
| **A standalone gateway has no policy source** | `cmd/model-gateway` has no database of its own; scanning needs a wired provider | Wire the daemon's provider into the standalone binary, or run the gateway in the daemon |
| **Datasets `post_start` downloads itself** get past the gate | The gate checks what the deploy request stages, not what the workload later fetches | The `ship` verb and a recipe convention that forbids fetching data after the gate (an open item in `guardrail.md`) |
| **No platform path to stage a dataset on the daemon host** | `staging_ref` assumes an operator or `ship` put it there; a remote control plane cannot yet | The `ship` verb |
| **Dataset read-only in the box** | Recipes have no read-only mount field | A typed recipe field, separate change |
| **The verification snapshot is unbounded in size and file count** | By decision: there are no byte or file-count limits on a staged dataset. Capacity is the daemon's provisioned storage (point `--guardrail-snapshot-dir` at it; a full disk refuses the deploy with `RESOURCE_EXHAUSTED` and creates no box). Delivery into the box streams each file, so a large file costs disk, not daemon memory | Usage is controlled by rate limiting the guardrail APIs (#2404), not by a size cap |
| **No inbound engine is configured in the daemon** | Since #3952 the repository carries no inbound detector (the no-policy baseline is the one rule list left, tracked in #3955), and the daemon has no setting yet that names an external engine for the gateway: an inbound BLOCK rule blocks every response with `engine_error` | A daemon setting for an external engine behind the same `Scan` contract. It must land before the release that carries #3952, or that release leaves inbound BLOCK rules unusable |
| **Gateway availability for scanned tenants** | Fail-closed is the decision (Q10) | Engine redundancy; the audited break-glass is clearing the inbound rules |

## What would change at 10x

- Holding the whole assistant message until `finish_reason` becomes the
  latency cost. Move to the windowed hold-back for text and per-tool-call
  release, behind the same decision type, once the signature set is stable
  enough to bound the window.
- One singleton policy becomes per-tenant policy with a cluster default
  (the schema leaves room: add a tenant key to the row and a field to the
  Get request). Not built now; no requirement for it.
- Scan latency per response is bounded by one engine round trip; at volume,
  batch or cache by response hash.

## Deviations from the default stack

None.

## Rejected alternatives

1. **Scan in `internal/coderun`** (the issue's original wording). `coderun`
   never holds the model output: the coding CLI inside the box receives it
   and applies edits itself. There is no step at which `coderun` could scan
   "before it is written into the box". Making it possible means the
   platform would own the edit-apply loop, a change to how every coding
   engine runs, which is far larger than the gap it closes.
2. **TLS-intercepting proxy to scan tenant-key traffic.** It would reach the
   runs the gateway cannot, but it requires a platform CA trusted inside
   every box, breaks certificate pinning in provider SDKs, and turns the
   platform into a reader of traffic that carries the tenant's own provider
   key. The cost to tenant trust is higher than the coverage it buys; the
   typed `UNSCANNED_TENANT_KEY` status is the honest alternative.
3. **Take the verification key from the deploy request.** Simpler, and
   useless: the caller could sign their own input. Hence admin-registered
   trusted signers.
4. **Run `guardrail verify` inside `post_start`** (today's mechanism). It
   leaves a box behind on failure, only logs on async deploys, and depends
   on the recipe author remembering the line. The typed field, checked
   before creation, removes all three.
