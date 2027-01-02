# Guardrails: scan, redact, gate and attest a dataset before it leaves your side

**Status:** shipped — contract, CLI, attestation, hooks. Detection is not in
this repository: a detection engine is a separate deliverable that plugs in
behind the contract (see *What is in-tree and what is not*). The built-in
reference rules engine was removed in #3952 (a breaking change; see *No
engine configured*).

## Problem

A tenant wants to train a model, or let a coding agent loose, on data that
contains PII or secrets. The raw data must never reach the training
environment; the environment must be able to refuse data that was not
stripped and checked; and the agent must only ever see stripped data.

Two deployments were considered:

| | Where stripping happens | Raw data crosses the boundary? |
| --- | --- | --- |
| **A. Strip locally, ship stripped** | the data owner's side | No |
| B. Ship raw, strip in the cloud | cloud side | Yes — the cloud becomes a PII store |

This design is **A**. The guardrail runs where the data already is; what
crosses the boundary is the stripped copy plus a signed record of what
judged it.

## Flow

```
DATA OWNER'S SIDE (deny-all egress except the ship target)        CONSUMER (GPU sandbox, CI job)
raw ─► scan ─► redact ─► re-scan (gate) ─► attest ──► ship ──► verify ─► use
          │                                   │
          └─ engine (separate process)        └─ vault + keys stay here
```

1. **Scan.** Every regular file becomes a text unit, whose id is the file's
   relative path. The prefixes `ref:` and `manifest:` are reserved for
   context-only units, which an engine skips, so they are never caller data:
   a file whose path opens with one is sent as `./ref:x` or `./manifest:x`,
   is scanned, and keeps its own name in `--out`. An *engine* reports
   findings as `(unit, start, end, kind, type, confidence)` with offsets in
   Unicode code points. The run asks for **exactly the kinds its policy
   covers** — never an empty list, which by contract means "whatever the
   engine has enabled". An engine that cannot scan one of them answers
   `FAILED_PRECONDITION` and the run stops before writing anything: a
   policy that says REDACT SECRET against a PII-only detector fails, it does
   not attest a PASS that never looked (#2362).
2. **Redact.** Each finding is replaced by a stable placeholder,
   `[[EMAIL:1a2b3c4d5e6f]]`: the engine's type name and 12 hex characters of
   an HMAC over (kind, type, value) under a key that stays local. Same value,
   same token, so joins across documents survive while the token says
   nothing about the value. PII tokens are recorded in a vault (token →
   original); secrets are redacted but never vaulted. Parameters (below) are
   vaulted like PII.
3. **Gate.** The redacted output is scanned again. PASS requires no coverage
   gap (a file the engine could not scan, an undecodable file), no finding of
   a kind the policy marks BLOCK, and residual findings within each rule's
   `max_residual` (default 0). A finding that lies inside a placeholder token
   is ignored: in measurement, the only residuals left after a good redaction
   were the detector reading the placeholder itself, and a gate that can
   never reach PASS is not a gate.
4. **Attest.** The run writes a `GuardrailAttestation`: subject digest,
   engine id + version, policy hash, **the kinds scanned**, per-kind counts
   before and after, gaps, verdict, timestamp — signed with the data owner's
   ed25519 key.
5. **Verify.** The consumer checks the signature with the owner's public key,
   recomputes the digest over the bytes it actually received, requires PASS,
   and states what it needs covered (`--require-kind pii,secret`): an
   attestation whose `kinds_scanned` lacks a required kind is refused by
   name. Only then is the data used.

## Parameters (opt-in)

A **parameter** is a number that carries the customer's own logic: a threshold,
a rate, a limit or a table entry in source code (`score > 0.73`,
`new BigDecimal("0.25")`). It is neither personal data nor a credential, so it
has its own kind, `PARAMETER`.

- **Opt-in.** The default policy does not scan for it, so an existing `apply`
  is unchanged. Name it in a policy: `{"kind": "GUARDRAIL_KIND_PARAMETER",
  "action": "GUARDRAIL_ACTION_REDACT"}`. `scan --kind parameter` and
  `verify --require-kind parameter` take it as well. The `guardrail redact` and
  box drop-in commands, which strip live text, reject it. (The daemon-side
  `Redact` RPC accepts any defined kind, as it already does for the inbound
  kinds, so an engine that reports `PARAMETER` would be asked for it there;
  nothing in the product asks.)
- **The engine decides what counts.** The contract only carries the kind. An
  engine that cannot find parameters answers `FAILED_PRECONDITION`, like any
  kind it cannot cover, and the run stops before writing anything.
- **Vaulted, so restorable.** A redacted parameter becomes a placeholder named
  by the engine's type, and its value goes in the vault like PII. The code
  cannot run correctly with placeholders in place of its numbers: this is for a
  consumer that reads the code, not one that executes or ports it. A consumer
  that must run it needs the originals restored first.
- **Same limits as any kind.** Detection is not guaranteed, and PASS means the
  engine found nothing left.

## Contract (proto first)

`proto/containarium/v1/guardrail.proto`:

- `GuardrailEngineService.Scan(units, kinds) → findings, gaps, engine_id,
  engine_version` — implemented by an **engine**, not by the daemon. Stateless.
  No REST mapping: it is a plug point between two processes on the same side
  of a trust boundary, not a product endpoint.
- `GuardrailKind` (`PII`, `SECRET`, and the opt-in `PARAMETER`), `GuardrailAction` (`ALLOW` / `REDACT` /
  `BLOCK`), `GuardrailVerdict` (`PASS` / `FAIL`) — enums, per the repo's
  strong-typing rule. The engine's finer-grained `type` is free text:
  Containarium reports it and never branches on it.
- `GuardrailPolicy` — one `GuardrailRule` per kind. Its deterministic encoding
  is hashed into the attestation, so a verifier knows which policy a PASS was
  measured against.
- `GuardrailAttestation` — the signed record. The signature covers the
  message's deterministic proto encoding with the signature field cleared.
- `GuardrailRedactService.Redact(text, redact_kinds, block_kinds) → text,
  counts, engine_id, engine_version, kinds_scanned` — implemented by
  **Containarium**, once, on top of whichever engine's `Scan` is configured
  (see *Text redaction*). An engine implements only `Scan`. No REST mapping
  of its own: a caller outside the box uses
  `GuardrailHookService.RedactBoxText` (*Redaction through the daemon*).

Offsets are code points by contract so an engine written on a runtime with
a different string model (UTF-16 units, bytes) converts at its adapter and
Containarium slices one way.

### Shared engines

`GuardrailScanRequest.tenant_id` (#3764) names the tenant a scan is for.
Containarium treats it as opaque and never parses it. Who sets it:

| Caller | `tenant_id` |
| --- | --- |
| the in-box hook (`guardrail hook`) | empty: the engine serves one box |
| `guardrail scan`, `guardrail apply` | empty: the data owner runs their own engine |
| the model gateway (scanned mode and the baseline) | the tenant the gateway token was minted for |

Empty means single-tenant. An engine on a local socket inside one box needs
no credentials and may ignore the field; the mock engine accepts it and
ignores it.

`tenant_id` is a claim, not a credential, and the contract carries no
credential field. An engine shared by several tenants must therefore get the
caller's identity from the transport:

- identify the caller by a **mutual TLS client certificate**, and refuse a
  connection that presents none;
- refuse a scan whose `tenant_id` the authenticated caller may not use;
- key any state it keeps while serving (a cache, a rate limit, a model
  session) by `tenant_id`, so one tenant's request never uses another's.

Nothing in the tree serves a shared engine **across hosts** yet: `guardrail
engine serve` listens on a unix socket only, and no engine caches. The test
that an unauthenticated caller on a shared listener is refused lands with the
first shared listener, and the cross-tenant cache test with the first engine
that caches.

#### One engine per tenant per host (#4065)

An engine inside every box costs a process per box. A detection engine that
runs on a JVM measured, on a developer workstation, about **125 MB resident
idle and 175 MB after a few calls**, and capping the heap barely changes it
(most of it is the JVM); its jar was 257 MB on disk. Per box that is roughly
170 MB of memory for every running box (a host with a few dozen running boxes:
several GB), plus an install, a licence and a unit to keep running in each. For an engine that is stateless
(it keeps nothing between requests), the daemon can instead run it **once per
tenant on the host** (about the same 170 MB per tenant per host) and give each
of the tenant's boxes its own socket to it. Nothing about the hook changes: it
still opens a unix socket inside its own box.

```bash
containarium daemon ... --guardrail-hook-engine-host-socket '/run/containarium-engines/{tenant}.sock'
```

- The operator runs one engine per tenant, listening on that tenant's socket.
- **Who names the tenant (a decision, recorded here).** `{tenant}` is the
  value of the box's `user.containarium.tenant` label, read raw. That key is
  written from outside the box only: a box cannot set its own config, and the
  create API refuses it as a generic label. But it has several writers in one
  namespace (an administrator's network tenant, the cloud control plane's
  organisation id, the sandbox server's authenticated subject), so **an
  operator who uses this mode owns the namespace**: a subject that equals
  another tenant's name would select that tenant's engine. The daemon does
  not fall back to `incus.ResolveTenant` (the cloud org label or the name
  convention): a box with no explicit label is not covered, never guessed.
  The allowed names are narrower than `incus.ValidateNetworkTenant`: 1 to 64
  letters, digits, `.`, `-`, `_`, not starting with a dot. A tenant like
  `account:<user>`, or one with a colon or more than 64 bytes, cannot be
  covered in this mode; that fails closed.
- **The host socket path is a trust boundary.** Incus dials the socket by path
  for every connection, so whoever can write a directory on that path can swap
  the engine a tenant's boxes talk to. The daemon therefore requires, every
  pass: every directory from `/` down is a real directory (not a link), owned
  by root and **not writable by its group or others** (so `/tmp` and any
  sticky world-writable directory are refused; `/run/containarium-engines`
  is the natural place); the socket itself is a socket (not a link) owned by
  root, which means the engine, or a socket unit that creates the socket for
  it, runs as root; and a **connection to it succeeds**. A socket file alone
  proves nothing about a process: an engine that is killed leaves its file, so
  the box would read as covered with nothing listening. A platform that cannot
  say who owns a file fails closed.
- For every box whose hook is on, each check pass attaches an Incus **proxy
  device** (`guardrail-engine`) that listens at
  `/usr/local/lib/containarium-guardrail-engine/engine.sock` inside the box
  and forwards to the tenant's host socket, and the drop-in's `--engine` is
  that box path. The socket is on the box's disk, not under `/run`, which
  the box's init mounts over at boot. The proxy dials the host socket for
  every connection, so an engine restart needs no re-attach; a box restart
  recreates the socket by itself; the device is re-asserted every pass and
  is not re-plugged when nothing changed.
- **What names the caller is the box.** The daemon, from outside, chooses
  the host socket from the box's tenant label, so a box can reach its own
  tenant's engine and no other: the other tenants' sockets are not in its
  filesystem. `tenant_id` stays empty on in-box scans.
- **The hook is installed whether or not the engine is up.** With no engine
  reachable the hook denies every call (#3952), which is the safe state; a
  box with no hook at all would run unguarded. The attach decides only the
  engine step of the result: the box reports `NOT_COVERED_ENGINE_NOT_RUNNING`
  with the reason when the box has no usable tenant label, the tenant's host
  socket fails the checks above, or the device could not be attached. A box
  whose hook is missing or tampered with keeps that finding.
- **A box is detached when it must not reach the old target, and only then.**
  When the label changes, is removed or becomes invalid, or the socket path
  cannot be trusted (a link, a directory or socket someone else could swap, an
  unknown owner), the daemon removes the device and the box socket before it
  reports, so a box never keeps reaching an engine it should not. If the
  removal itself fails, the result says so. A tenant's engine that is merely
  **missing or not answering** is different: the box keeps its device, which
  forwards to that tenant's own socket, and is reported not covered with the
  reason. The hook fails closed meanwhile, and when the engine is back (a
  restart, a crash and a supervisor's retry) the box is served on the next
  connection and covered on the next pass, with no re-attach.
- Switching the hook off removes the device and the socket file in the box,
  also when the daemon runs without the flag (a device an earlier run left),
  and also for a box whose hook is already off. One case remains: with the
  flag removed while a box's hook stays on, the device stays until that hook
  is switched off, since no pass looks for it.
- The box socket is mode 0666 and root-owned: it exposes one detection
  service to that box alone, and the box user and the agent's run user both
  open it.
- Not combined with `--guardrail-hook-engine-unit` or `--guardrail-hook-engine`:
  the daemon **refuses to start** with a message naming the conflict. Empty (the
  default) keeps an engine inside each box.

An engine shared by several tenants must still hold no state keyed by anything
but the request (the bullets above); this mode puts one process per tenant, so
a tenant's requests never reach another tenant's process.

## CLI

```
containarium guardrail keygen --out ./tenant
containarium guardrail scan   ./export --engine <local socket or loopback> [--kind pii,secret,parameter] [--json]
containarium guardrail apply  ./export --out ./export-clean --engine <local socket or loopback> --sign-key ./tenant.key [--policy policy.json]
containarium guardrail verify ./export-clean --attestation ./export-clean.attestation.json --public-key ./tenant.pub [--require-kind pii,secret,parameter]
containarium guardrail verify ./export-clean --attestation ./export-clean.attestation.json --trust-bundle ./bundle.json [--require-kind pii,secret,parameter]
containarium guardrail redact [file] --engine <local socket or loopback> [--kind pii,secret] [--block secret] [--json]
containarium guardrail dropin redact <box> [file] [--kind pii,secret] [--block secret] [--json]   # through the daemon
```

`apply` writes the vault, the redaction key and the attestation **beside**
`--out`, never inside it — they would otherwise be hashed into the subject,
and the vault is the one thing that must not ship. `scan --json` prints
offsets and types, never the flagged text, so it is safe to log. `apply`
exits non-zero on FAIL but still writes the attestation, so a FAIL is on
record. `verify --trust-bundle` takes the file from `guardrail signer
bundle` in place of a single `--public-key`, so a rotated key still
verifies and a revoked one fails naming the revocation; see "Signer
rotation and revocation" in `guardrail-inbound-and-server-policy.md`.

### Fixed-format source in `apply`

A placeholder is rarely as long as the value it replaces, and in fixed-format
source the columns carry meaning. In the copy `apply` writes, code stays within
column 72 and columns 73-80 stay where they were. The rule is to refuse a file
rather than guess: a file that cannot be laid out safely is **not written**,
`apply` names it, counts it as a coverage gap and fails.

What is rewritten:

- a line that still fits is plain substitution, as in every other file;
- a longer line is broken between words onto new area-B lines;
- a literal too long for a line is split into literals joined by `&`, only if
  it is a plain alphanumeric literal (no `N`, `Z`, `X` or `B` prefix) that is
  the operand of `VALUE [IS]`, `MOVE` or `DISPLAY`. **The compiler must accept
  `&` concatenation.** This was checked with one open-source compiler only, and some
  compilers may not accept it. A literal continued with `-` in the source is
  rewritten this way too;
- comments are wrapped onto more comment lines, and `*>` comments keep `*>`;
- room is left for the original value, so that putting the values back from
  the vault by text replacement still compiles. The added line breaks stay.

A file is not written when, among others:

- a finding is in the sequence or indicator area (on a continuation line,
  one that begins or ends there too), or runs across statements or across
  column 72;
- the placeholder's type name holds anything but letters, digits, `_`, `-`,
  `.` or `:`, or the engine supplies replacement text;
- a literal would have to be split anywhere else (`ALL`, `CALL`, ...), or a
  word, literal or placeholder cannot fit;
- a line to be rewritten is inside `EXEC ... END-EXEC`, has a `*>` directly
  after code, continues a word or a comment onto the next line, has a tab in
  a literal, is a directive, or has anything past column 72 that is not an
  identification field (up to 8 letters and digits, at least 3 digits, from
  column 73, in a file that has them on most lines).

A file is treated as fixed format only if its name ends in `.cbl`, `.cob` or
`.cpy` (or an extension listed in `CONTAINARIUM_GUARDRAIL_FIXED_FORMAT_EXTENSIONS`,
comma-separated with the dots, for example `.src,.inc`), no directive selects
free format, and every line that is not blank, a comment or a directive has a
valid indicator in column 7 (a `D` followed directly by a word is not one), a
sequence area that is blank or holds a digit, at most 80 columns, and no code
running on past column 72. Anything else, free-format source and other
languages included, is written by plain substitution.

Known limit: restoring into a line with an identification area moves that
area left or right by the difference in length, so a shorter value can pull
it into the code columns. Restore from the vault with the identification
area removed, or re-align it.

If `--out` already holds a file at the name of one that is refused (an earlier
run's copy, or the source when `--out` is the input), `apply` stops before
changing anything, so that copy stays restorable from the vault beside it. Use
a new `--out`.

Only the written copy is laid out. The hook never adds a line break to what
it shows a model, so an edit built from that view still matches the file.

`--engine` is required for `scan` and `apply`. There is no built-in engine:
without one they stop with "guardrails not configured" before reading the
directory, reading a server policy or writing anything. `verify` and
`keygen` need no engine.

Every command that takes a detection engine address (`scan`, `apply`,
`redact`, `hook`) accepts only an engine on the same machine: a unix socket
path, `unix://<path>`, or a loopback `host:port`. Anything else is refused
before the engine is dialled, because the connection is not encrypted or
authenticated and carries the text being scanned. An engine on another host
needs transport authentication first (see *Shared engines*).

### No engine configured

**Operator impact first:** with no external engine configured, the hooks in
a box with the guardrail hook switched on deny every tool call and refuse
every prompt once they run, so agent work there is **blocked** until an
engine is named. A box whose client is below the minimum, or whose hooks
are not firing, may instead be running **unguarded**; coverage tells which.
Such a box reports `NOT_COVERED_CLIENT_TOO_OLD` or
`NOT_COVERED_HOOKS_NOT_FIRING` (both are checked first); otherwise it reports
`NOT_COVERED_ENGINE_NOT_CONFIGURED`. Every box also carries
`engine_not_configured`. A box upgraded from the
built-in engine is in that state, and so is a box switched on with
`guardrail dropin enable` while no engine is configured (enable warns).
Recovery: configure an engine on the daemon (`--guardrail-hook-engine-unit`,
`--guardrail-hook-engine`), or, as the break-glass, switch the hook off for
the box with `containarium guardrail dropin disable <box>`.

The CLI and the hook carry no detection rules (#3952). Up to that change an
in-tree reference rules engine (a handful of regular expressions) ran
whenever no engine was named; it was removed, and nothing replaces it. One
rule list is left in the tree: the gateway's no-policy baseline was a second
one (four secret patterns), and it is now a fixed policy over the engine
(`internal/guardrail/baseline.go`, #3955). This is a **breaking change** for anyone who relied on the reference engine:
name an engine that implements `GuardrailEngineService`. With none
configured, each path says so or fails closed, and none falls back to a
weaker scan:

| Path | No engine configured |
| --- | --- |
| `guardrail scan`, `guardrail apply` | exit non-zero with `guardrails not configured`; nothing is read or written, no attestation |
| `guardrail verify` | unaffected: it checks a signature and a digest and scans nothing |
| `guardrail hook` | `PreToolUse` denies every call ("guardrails are not configured"); `UserPromptSubmit` exits 2, which blocks the prompt; a tool result that reaches the hooks all the same is stopped: `PostToolUse` requests a replacement where the result's shape is known (`NOT_SCANNED_PENDING`) and `PostToolBatch` confirms it, or stops the turn if it cannot (`NOT_SCANNED_TURN_STOPPED`; see *When the engine cannot scan a tool result*); `InstructionsLoaded` cannot change or stop what the model sees, and records `NOT_SCANNED_DELIVERED` |
| daemon-managed drop-in | installed as before, naming no engine, so the hook in the box fails closed as above; coverage is `NOT_COVERED_ENGINE_NOT_CONFIGURED`, never `COVERED`, and the periodic check does not reinstall |
| gateway inbound | the daemon wires no inbound engine, so an inbound BLOCK rule blocks every response with `engine_error`, and the gateway logs "guardrails not configured" at start; with no inbound BLOCK rule nothing is scanned, as before |
| `guardrail engine serve` | refuses to start unless `--mock` is passed |

`containarium guardrail engine serve --mock --listen unix://<absolute path>`
serves the **mock engine** behind `GuardrailEngineService`, on a unix socket
of mode 0660 and nothing else, for checking the contract end to end against
a running process. The mock detects nothing: it reports one finding of type
`MOCK_MARKER` for each occurrence of `CONTAINARIUM-GUARDRAIL-MOCK-<KIND>`
(for example `CONTAINARIUM-GUARDRAIL-MOCK-SECRET`) of a requested kind, and
its engine id is `containarium-mock`. Without `--mock` the command refuses
to start. Tests use a scripted engine instead
(`internal/guardrail/guardrailtest`), which reports exactly the findings,
gaps, errors and version a test sets. A test in `internal/guardrail` fails
if a detector comes back: a `GuardrailFinding` built outside those two, an
engine `Scan` method elsewhere, or a regular expression in a guardrail
package that is not on its short list of structural ones.

The same socket also serves `GuardrailRedactService` over the engine it serves
for Scan (*Text redaction*).

## Text redaction

`containarium guardrail redact` (#3948) is the text-in, text-out primitive
for a caller that assembles text itself, for example an orchestrator
building a prompt from third-party text. `apply` takes a directory and the
hook takes agent events. The `UserPromptSubmit` hook can only block a
prompt. `redact` returns the text with every finding replaced, so a caller
can strip the text and continue.

- **One redactor.** `guardrail.RedactText` is the only implementation. The
  CLI runs it in-process, against the engine named by `--engine` (a unix
  socket or loopback address, the same rule as the hook). `--engine` is
  required: there is no default engine. `guardrail engine serve` serves it
  as `GuardrailRedactService.Redact` on the engine's socket, over the same
  engine as `Scan`. An engine implements only `Scan`, so a second engine
  never brings its own redaction rules. The same engine also gives the same
  detector and rules version as the hook. A test redacts through an engine
  socket and runs the hook on the output against the same socket: the hook
  finds nothing to block or rewrite, including in input that wraps a value
  in placeholder-shaped brackets.
- **Placeholders are one-way.** This is a third marker form, used only
  here: `[PHONE_US#1]`, the engine's type name (folded to `[A-Z0-9_]`) and a
  number. A number is per type within one call, one per distinct value: the
  smallest numbers no `[TYPE#n]` of that type in the text already uses, so
  a number never repeats one and stays small whatever the input holds.
  Nothing maps a number back to its value: there is no key and no vault,
  unlike the `[[TYPE:hmac]]` markers of `apply` and the hook.
- **No text is trusted for its shape.** The input is third-party text, and
  anything can be written between brackets. Every finding is acted on
  wherever it lies, inside placeholder-shaped text included. Redacting
  redacted text changes nothing because a placeholder holds nothing an
  engine flags; if an engine does flag one, the span is replaced again or
  the call fails. Text with no findings comes back byte for byte.
- **Kind policy is the caller's.** `redact_kinds` (`--kind`, default PII
  and SECRET) are replaced. `block_kinds` (`--block`) refuse the whole text.
  The RPC answers `PERMISSION_DENIED` with a `GuardrailRedactBlocked` detail
  holding the counts. The CLI exits 3 and writes nothing to stdout; with
  `--json` its stderr is that `GuardrailRedactBlocked` as one line of JSON.
  Counts
  are typed `{GuardrailKind kind, string type, int64 count}`. The kind is
  the enum a caller decides by, and the type is the engine's own name,
  reported and never branched on. A finding of a kind the caller did not
  ask for is ignored, in the scan and in the re-scan alike.
- **Fails closed.** No text is returned, and the CLI exits 1, when any of
  these happens: there is no engine; the engine returns an error; its
  answer is empty or does not name the engine and its version; it reports a
  coverage gap; a finding is outside the text or has no kind; the engine
  answers the re-scan as a different engine or version; or it still finds
  something when the redacted text is scanned again. The input is never
  passed through unchanged. No result, error or log line holds a flagged
  value. Errors name kinds, types and counts only, and an engine's error is
  reported by its code alone, since its message can quote the text.

The redacted text goes to whoever called. Without `--session`, `redact`
writes no state, and because there is no restore map it cannot restore
anything.

### Session-scoped markers

Without a session a number means something only within one call, so across
a resumed conversation `[EMAIL#1]` can name different values in different
turns. `redact --session <id>` (#4180, design #4177) keeps the numbering
for one session: the same personal-data value gets the same marker in every
call, and a new value gets the next number of its type, still skipping any
number a `[TYPE#n]` in the text already uses, or that one used in an
earlier text of the session (so a literal `[EMAIL#1]` quoted in turn 1 is
not later given to a value). A different session id numbers from 1 again. `guardrail.RedactTextInSession` is the code; the RPC
and `RedactBoxText` stay stateless and take no session.

- **Bounds (#4208).** A marker quoted in a session is never given to a
  later value: where the session cannot be sure of that, it refuses the
  call (`RESOURCE_EXHAUSTED`, exit 1, nothing returned, the state left as
  it was) instead of numbering. Two bounds keep what a text can make the
  session remember finite, and both are where it refuses:
  - **Numbers: 1,000,000,000.** A literal `[TYPE#n]` with `n` above
    1,000,000,000 is not remembered, so a session never issues a number
    above it: a new value whose next number would pass it is refused. The
    number 1,000,000,000 itself can be issued, if no text of the session
    quoted it. Values the session already numbered keep their markers,
    and other types number as before.
  - **Types: 4,096.** Literals of at most 4,096 distinct types are
    remembered per session. Once a returned text quotes a literal of a
    further type, the session stops giving a new number to a value of any
    type whose literals it does not remember (one it has not seen quoted
    before that point), whether or not that type was quoted. Values
    already numbered keep their markers, and the remembered types number
    as before.

  Both need crafted input: no ordinary conversation reaches either.
  Starting a new session id numbers again.

- **Personal data only.** In a session `pii` is the only redact kind
  (`--kind secret` is a usage error) and `secret` is always a block kind,
  whatever `--block` says. A text with a secret is refused (exit 3) before
  the session's state is opened, so no secret, or digest of one, is ever
  written.
- **State.** Per session, under `--state-dir` (default: the hook's state
  directory) in `redact-sessions/<digest of the id>/`: a random 32-byte key
  and a table of `HMAC-SHA256(key, type, value) → number`, never a value,
  plus, per type, the highest `[TYPE#n]` number seen literally in a
  returned text, keyed by `HMAC-SHA256(key, type)` so a type name taken
  from the text is not stored in the clear. Files are 0600 in 0700
  directories, and a state directory open to other users is refused.
- **This loosens "nothing maps a number back".** The digest table sits
  beside its key, so a low-entropy value (a short name, a phone number) can
  be recovered by trying candidates. That is limited to personal data, in
  the user's own directory, for the life of the session.
- **Lifetime.** `guardrail.EndRedactSession` removes a session's state at
  once (the wrapper calls it on a clean exit). State not used for 24 hours
  (`RedactSessionIdle`) is removed by the next session call, and is treated
  as gone until then. Removal renames the session's directory aside under
  its lock first, so a call opening the session at that moment starts a new
  one instead of racing the removal.
- **Concurrency.** Every call on a session takes an advisory lock on it for
  the whole numbering, re-scan included, so two processes on one session id
  never give one number to two values or lose one. A new number is written
  only once the text it was given in is returned.
- **Readers.** `guardrail.IssuedMarkers(stateDir, sessionID)` is the set of
  markers a session issued (`[EMAIL#1]`, never a value or digest): a
  session with no live state (never started, ended, or idle) has issued
  none, an empty set and no error, and a table that cannot be read is an
  error, so "none issued" and "cannot say" stay apart. A marker that only
  appeared literally in a text was not issued and is not in it.
  `guardrail.RedactSessionMarkers` is the same as a list, with no live state
  reported as `fs.ErrNotExist`.
- **Markers in file writes.** The hook's `PreToolUse` (#4186) reads that
  list for the event's `session_id`, in the hook's state directory, and
  denies an `Edit` / `Write` / `NotebookEdit` whose new content holds a
  marker the session issued: the file would get the marker, not the value.
  It matches only issued markers, never the `[TYPE#n]` shape, which ordinary
  text such as `[PR#12]` has too. No session state means nothing was issued.
  A table that cannot be read denies only a file write whose content holds a
  marker-shaped token, and the denial says why. `Bash` and MCP tools are not
  checked, so this lowers the chance of a literal marker in a file and does
  not rule it out.
- **Platforms.** Sessions use `flock`; on Windows a session call is
  refused.

### Redaction through the daemon

`guardrail redact` and `GuardrailRedactService` are reachable only from
inside a box, where the engine's socket is. A caller outside it, for
example a control plane that assembles an agent's prompt and must strip it
before it stores or submits it, uses the daemon route (#3969):

```
POST /v1/containers/{username}/guardrail-redact      GuardrailHookService.RedactBoxText
containarium guardrail dropin redact <box> [file] [--kind pii,secret] [--block secret] [--json]
```

- **The box's own engine decides.** The daemon does not scan anything. It
  runs the pinned hook binary's `guardrail redact --json` inside the box,
  through its root exec path, against the engine address every hook of that
  box is given (`--guardrail-hook-engine`). So the redaction is done by
  `guardrail.RedactText`, the same code as the local command, over the same
  engine and rules version as the hook that later runs on the same text.
  The call is synchronous: the answer is the redacted text.
- **The text travels on stdin.** It is not in the command line, where a
  process listing in the box would show it, and it is not written to a file.
  `redact_kinds` and `block_kinds` take PII and SECRET, the kinds the
  command has flags for.
- **Same credentials as the hook coverage route.** The box's tenant or an
  admin; a scoped token needs `security:read`. There is no anonymous form.
- **Two answers, both typed.** `RedactBoxTextResponse` holds either
  `redacted` (a `GuardrailRedactResponse`: the text, the counts per kind and
  type, the engine id and version) or `refused` (a `GuardrailRedactBlocked`:
  the counts of block-kind findings). A refusal is an answer with HTTP 200,
  not `PERMISSION_DENIED`, so a caller cannot mistake it for a rejected
  token. It holds no text, stripped or not. The CLI exits 3 and writes
  nothing to stdout, as the local command does.
- **Fails closed.** Anything else is an error status with a fixed message
  and no response:

  | Status | When |
  | --- | --- |
  | `FAILED_PRECONDITION` | The daemon names no engine address, which is the default (*No engine configured*); the box's guardrail hook is switched off, so the box has no pinned binary; the box is not running; the pinned binary is missing from the box. |
  | `UNAVAILABLE` | The engine cannot be reached, returns an error, cannot fully scan the text, or still finds something after redaction (every exit 1 of the in-box command), or the exec itself fails. Also a daemon with no root path into a box. |
  | `DEADLINE_EXCEEDED` | No answer within `--guardrail-hook-exec-timeout`, or the caller stopped waiting. |
  | `INTERNAL` | The in-box command's answer does not decode, names no engine or version, or is a refusal with no counts or for a kind that was not blocked. |
  | `INVALID_ARGUMENT` | Text that is not UTF-8, a kind in both lists, a kind other than PII or SECRET. Nothing is sent to the box. |

  The input is never returned because of a failure. A box whose pinned
  binary is older than this route answers `UNAVAILABLE` or `INTERNAL` until
  the coverage check has replaced the binary. The cause of a failure is not
  relayed: the in-box command's stderr and stdout are dropped, since
  either could quote the text.
- **The daemon keeps nothing of the text.** It does not log or store it, in
  or out. One log line per call names the caller, the box, the counts and
  the engine id and version, and the API audit trail records the call as it
  does any other: caller, method, path and status, never a body. A type name or engine id that is not a
  plain identifier is logged as `(unprintable)`, because those strings are
  written inside the box.

What this does not give: the box is the tenant's, so the answer is as
trustworthy as the box's engine and pinned binary, which is the same trust
the hook has (*Managed hook drop-in*: tamper-evident, not tamper-proof).
The daemon checks the answer's shape, not its content: it has no engine of
its own to scan the result with. An answer from the mock engine
(`containarium-mock`) is returned like any other, as the local command
returns it: the engine id in the response is what tells a caller. The route has no rate limit of its own.
Each call is one exec in the box, bounded by the exec timeout, and the
request size is bounded by the server's message limit.

## Coding-agent hooks

`containarium guardrail hook <event>` (#3761) applies the same engine
contract and the same markers to a different subject: what a coding agent
gives the model while it works. It is a Claude Code
[hook](https://code.claude.com/docs/en/hooks) handler. The agent runs it for
each event with the event as JSON on stdin, and the handler answers on
stdout. It covers the agent that talks to its model provider directly, which
gateway-side redaction cannot see. Detection, the marker key and the marker
map all stay on the machine the agent runs on; no credential is read.

| Event | What the handler does |
| --- | --- |
| `SessionStart` | Adds context for the model: what a marker is, that an edit with a secret marker is refused, and that a marker cannot be used as the text an edit replaces. |
| `PreToolUse` | The gate. Denies the call when the engine does not answer within `--engine-wait` (3 s). Denies `WebFetch`. Denies a file tool or a command that names the handler's own state directory (best effort for commands). Denies `Edit` / `Write` / `NotebookEdit` on a designated file (*Designated source write denial*). Restores **personal-data** markers in local file-path arguments and in the new content of `Edit` / `Write` / `NotebookEdit`, and returns the changed input with no permission decision, so the user's own permission rules decide. A **secret** marker, or one this machine did not issue, denies the call: a marker is never written literally into a file. A session-scoped marker (`[EMAIL#1]`, from `guardrail redact --session`) that the current session issued, in that new content, also denies the call (see *Session-scoped markers*). No other tool input is ever restored. Prefixes a `Bash` command with an `EXIT` trap that prints `[exit status N]` when the status is not 0 and then exits 0 (`--wrap-failed-commands`, **off by default**, opt-in; #3765; in the managed drop-in, `--guardrail-hook-wrap-failed-commands` on the daemon, "Managed hook drop-in" below), so a failed command's output takes the `PostToolUse` path below; what a failed command produces otherwise depends on the agent and its settings. **Only where Claude Code will run the wrapped command**: its permission check does not approve `trap` under any rule narrower than all of Bash, so a wrapped call under `Bash(git status *)` is refused outright. The hook wraps only when the session's `permission_mode` is `bypassPermissions`, or it is `default`, `acceptEdits` or `dontAsk` and the managed, user or project settings allow `Bash` or `Bash(*)`; and no settings file has a `Bash` ask rule (an ask rule that matches turns the wrapped call into a refusal) or fails to parse. In `plan` and `auto` mode, and in any mode the hook does not know, a wrapped command is not run, so it is not wrapped. When managed settings set `allowManagedPermissionRulesOnly`, only a managed allow counts. Deny rules still deny a wrapped command. Rules given with `--allowedTools` or `--settings` are not visible to a hook: outside `bypassPermissions`, an allow there does not make the session wrapped, and in any mode an ask rule there can turn a prompt for a wrapped command into a refusal. Not for a background command (`run_in_background`; its output is read later through another tool call), not for `PowerShell`, and not twice. The permission prompt and a denial message show the wrapped command. |
| `PostToolUse` | Replaces the tool's result with a redacted copy of the same shape. Every string is content, for every tool including ones the handler has never seen; only a short per-tool list of enum-like fields is skipped, and never a path. An array of strings is scanned joined, so a key held as lines is seen whole, and keeps its length. Redaction never changes a JSON type, because the agent rejects a replacement of the wrong shape whole: in the result's own structure a number with a finding becomes `0`. An object key with a finding is renamed to its marker. If the agent does not use the replacement and the batch scan finds the value in what is sent, `PostToolBatch` stops the turn. Only a marker this environment issued is exempt from a finding; other text in the shape of one is scanned like any text. That includes markers written by another state directory or machine (a dataset redacted elsewhere, say) and markers that have expired: if the engine flags one, it is redacted again, or the prompt is blocked. A result that is one JSON string (how MCP results arrive) is decoded first, and inside it numbers and keys are rewritten too. An image or a PDF is passed and counted (*What is scanned as text*). |
| `PostToolUseFailure` | Runs for a call that failed, and can change nothing. With the hooks in the managed settings `PostToolUse` runs for that call too (Claude Code 2.1.358), and gets the text after a prefix `Error: `; with the hooks in the user settings it does not. It scans a text that holds NUL characters without them, because the agent sends a space for each, and leaves a note that stops the turn at `PostToolBatch` when the engine finds a value in it or cannot scan it. Any other text is left to `PostToolBatch`. |
| `PostToolBatch` | The guarantee for tool results. It is the last hook before a batch of results is sent, the only one that is given what will actually be sent, and the only one whose block stops it. It rescans every result, whatever its size. A result the engine cannot scan stops the turn and holds the session, unless it is the handler's own replacement. So does a finding in a result `PostToolUse` did not scan, and one in the output of a failed command in which `PostToolUse` replaced nothing. Any other finding still unredacted is recorded, and stops the turn only with `--block-on-batch-finding`. See *When the engine cannot scan a tool result*. |
| `UserPromptSubmit` | Blocks a prompt that has a finding, naming the type and never the value. A prompt cannot be rewritten, so a typed prompt with any finding is always blocked, personal data included; the reason says so and points to the prompt wrapper (`containarium guardrail chat`, #4177), which redacts personal data before the prompt reaches the agent and refuses secrets. Background events (`<task-notification>`) arrive here too and are dropped whole. |
| `InstructionsLoaded` | Scans the instruction file and records; this event cannot change anything. |

Markers are the dataset flow's, `[[EMAIL:1a2b3c4d5e6f]]`, under a per-user key
created on first use. The state directory
(`$XDG_STATE_HOME/containarium-guardrail`, default
`~/.local/state/containarium-guardrail`, mode 0700 with 0600 files) holds:

- `marker.key`, the HMAC key;
- `markers.jsonl`, the marker map. A personal-data marker is stored with its
  value. A secret marker is stored with no value, only so it can be told
  apart from an unknown one. Secrets are never stored and never restored. A
  marker not issued or restored for 30 days is dropped, value included, and
  is then an unknown marker. A use is noted by appending the row again with
  the day's date, at most once per marker per day; the file is rewritten
  only to drop expired or superseded rows;
- `findings.jsonl`, a bounded spool of `GuardrailHookRecord` rows (protojson,
  `proto/containarium/v1/guardrail_hook.proto`): event, tool, source,
  outcome, type, a short excerpt of the already-redacted text, the
  `tool_use_id` of the call a tool-result row is about, and the
  `engine_id` and `engine_version` the answering engine named itself with
  (#3951). A row from a scan no engine answered (none configured,
  unreachable, timed out) carries neither: a missing label is never filled in.
  An answer that is refused (a coverage gap, the test mock) still names the
  engine that gave it. A full spool drops rows and never blocks the agent.
  The prompt wrapper writes its own rows here too, through the same size
  bound: event `GUARDRAIL_HOOK_EVENT_WRAPPER`, source `PROMPT`, outcome
  `REDACTED` or `BLOCKED`, the finding's kind and type, and no text;
- `findings.sending`, only while a flush runs or after a failed one, and
  `flush.lock`, the file a flush holds an advisory lock on (flock, or
  LockFileEx on Windows) while it runs, so only one flush runs at a time and
  a flusher that dies releases it with its process (#4302). The findings
  sink (#4260) is `containarium guardrail flush`: it renames the spool
  aside, posts it in batches to the server's report endpoint with the token the box already holds (`CONTAINARIUM_JWT_TOKEN_FILE`, else
  `~/.config/containarium/box-token`; the organisation is the token's own
  `org_id` claim; the server is `CONTAINARIUM_SERVER_URL` or `--server`, https only except a loopback address, never a login's default server, so the box token goes only where the box is configured to report), and keeps only the rows not yet sent. `guardrail chat` runs
  one when it ends, and the hook starts one detached flush at most once a
  minute when the spool holds rows, so reporting never delays the agent. A
  daemon-started run with a run token also runs one when its command exits,
  in the run's own shell and with its token, before that token file is
  removed (#4310): it ignores the once-a-minute stamp and, with `--wait 20s`,
  waits for a flush already running, so a finding recorded in the run's last
  seconds is sent under that run. It is best effort: its output is discarded,
  the run's exit status is unchanged, and a box without the guardrail binary
  skips it. Its limit: a row that this flush cannot send (the network or a
  5xx, a flush still running after the wait, a run that is killed and never
  reaches its exit path) stays in `findings.sending` or the spool, and the
  next flush from the same state directory sends it with whatever token that
  flush holds, which may be a later run's or the box's. The server attributes
  a report to the presenting token, so such rows are credited to that later
  principal, which can be a different person; the row's session id stays
  correct. Rows carry no run of their own, and with no later flush they are
  never sent. A
  user who cannot read a token sends nothing and the spool is left as it is. A
  server that says the organisation does not enforce Guardrails gets its rows
  discarded rather than held back; one that says it has no findings key keeps them. Only findings with a kind are sent;
  coverage rows and a tool's input have no server type and are counted and
  dropped, and a blocked prompt is sent without its excerpt. No row is kept
  for good (#4299): a row that fails validation in the box (a kind the proto
  does not define, or a type, tool name, session or agent id over 256
  characters) is never sent, and a batch the server refuses for a reason a
  retry cannot change (a 4xx other than 408, 425 or 429, and other than the
  FailedPrecondition answers above) is not kept; both go to
  `findings.rejected`, bounded like the spool, and the later batches are
  still sent. When that file is full, a refused batch stays in
  `findings.sending` and the flush fails; a row that failed validation can
  never be sent, so it is dropped and counted rather than block the rows
  behind it, and the flush fails. A write cut short there never swallows
  the next row: each append starts on a fresh line, and a torn line read
  back is not a record and is dropped. To send quarantined rows again
  (after a box token is renewed, say), append the file to the spool and
  remove it: `cat findings.rejected >> findings.jsonl && rm findings.rejected`
  in the state directory; invalid rows go back to the quarantine. Only a
  failure that may pass (the network, a 5xx, 408, 425, 429) keeps the rows.
  A failed flush writes its time, its error and how many rows it sent,
  moved, kept and dropped to `flush.error`, under the flush lock (a flush
  that cannot take the lock for another reason than a running flush writes
  that error there too), since the hook discards a background flush's
  output; a clean flush removes it. A
  flush needs no
  new credential and reads only the calling user's own spool, so a
  collaborator without the box token reports nothing (a known limit);
- `stamps/<pid>`, touched on every invocation and named after the agent
  process, so an operator can tell whether hooks are firing;
- `calls/<hash>`, a note per tool call from its earlier hooks to
  `PostToolBatch`: that `PreToolUse` denied it, or whether `PostToolUse`
  scanned its result and, if not, why, what of its replacement must show, and
  that the text of a failed call may not go on.
  Never text of the call. Written whole or not at all. Its markers are taken
  out once `PostToolBatch` has decided; the rest is removed after a day, at the
  next session start;
- `blocked-sessions/<hash>`, an empty file per held session (see *When the
  engine cannot scan a tool result*). The hold is per session id and is
  removed after 30 days unused; `/clear` starts a new one.

An existing state directory must belong to the user and have mode 0700, and
must not be a symbolic link. Otherwise every event fails (exit 2) until it is
fixed, because the key and the map would be readable by others.

**Engine and size limit.** `--engine` names a `GuardrailEngineService` on a
unix socket or a loopback address; anything else is refused. With no
`--engine` guardrails are not configured (see *No engine configured*). There
is no in-process fallback (#3952): text is scanned by the engine or it is not
scanned, and that is said. A tool result (`PostToolUse`) and a prompt go to
the engine whatever their size, at `PostToolUse` and again at
`PostToolBatch`. A prompt the engine cannot scan is refused (exit 2).
`InstructionsLoaded`, which can only record, sends a file of up to
`--full-scan-max-bytes` (16 KiB); a larger one, and any it cannot scan, is
recorded as `NOT_SCANNED_DELIVERED`.

### When the engine cannot scan a tool result

The tool has already run. `PostToolUse` requests a replacement;
`PostToolBatch` confirms what is about to be sent and is the guarantee. If
confirmation is not possible, the turn is stopped; content the scanner does not scan (see *What the hooks do not cover*) is outside this guarantee.

**Why `PostToolUse` cannot be the guarantee.** `PostToolUse` asks for a
replacement (`updatedToolOutput`); `PostToolBatch` confirms what is sent.
`PostToolUse` has no way to stop a result either. So a row written at `PostToolUse` cannot say a result was withheld.

**What `PostToolUse` does** when the engine cannot scan (not configured,
down, timed out, a coverage gap, the request over its size limit, or the
mock engine): it asks for a replacement in which every string is the notice
`[guardrail: this text was not scanned, so it was withheld; ref <12 hex>]`,
and records `NOT_SCANNED_PENDING` with the cause (a class such as "not
reachable", "size limit" or "scan timeout", never the engine's message,
which may echo the text) and what it asked for. The row says what was
requested, not what the model received.

- The replacement keeps the result's JSON shape: object keys, numbers,
  booleans and nulls stay, and so does the value of a `type`, `mimeType` or
  `mode` field when it is a type token of at most 20 bytes: a lowercase word
  (letters, `_` and `-`, no digits, such as `text` or `files_with_matches`)
  or a lowercase MIME type (such as `text/plain`). Every other string is
  replaced, those fields included when they hold anything else. A value in
  one of those fields that has the token shape is kept whatever it names, a
  short relative path such as `docs/readme` included. A string holding an
  embedded JSON document is replaced as one string. The row counts the
  numbers, keys and type tokens kept.
- It also keeps the fixed words the agent itself puts in a result: `notText` in
  the `file` of a `Read`, and `kind` and `action` in the entries of a `Bash`
  result's `gitOperation`, each when it is a lowercase word of at most 20 bytes
  (letters, digits, `_` and `-`). The agent checks a replacement against the
  shape of the result; with another value there it would drop the replacement
  and send the original. No marker is written there either.
- A replacement is requested for the tools in the allowlist. For any other
  result, `PostToolBatch` decides as for any result that is not the
  handler's replacement (below). A result is never replaced by a bare
  notice: the replacement always has the JSON type of the result.
- The notice carries a verifiable reference.

**What `PostToolBatch` does.** It is given, for every call of the batch, the
content about to be sent to the model. It scans each one with the engine, whatever its size, and:

| What is about to be sent for the call | Result | Row |
| --- | --- | --- |
| the engine scans it, nothing found; content the scanner does not scan (see *What the hooks do not cover*) is outside this guarantee | sent | none |
| `PostToolUse` could not scan the result, and the notice that was to replace it is not there, whatever the engine finds now (*A replacement the agent did not use*) | **turn stopped, session held** | `NOT_SCANNED_TURN_STOPPED` |
| it carries this call's notice, and the engine scans it and finds nothing | sent | `NOT_SCANNED_WITHHELD` |
| it carries this call's notice, the engine cannot scan it, and it is only the notice | sent | `NOT_SCANNED_WITHHELD` |
| it carries this call's notice, the engine cannot scan it as a whole, and there is more (numbers and type tokens the replacement kept, the agent's own framing such as a line number or "has been updated") that the engine then scans on its own and finds nothing in | sent | `NOT_SCANNED_PARTLY_WITHHELD` |
| it carries this call's notice and more that the engine cannot scan, or finds a value in | **turn stopped, session held** | `NOT_SCANNED_TURN_STOPPED` |
| the engine cannot scan it and it does not carry this call's notice: a result no replacement was requested for, a result `PostToolUse` never saw, an error result, another call's notice, or anything else | **turn stopped, session held** | `NOT_SCANNED_TURN_STOPPED` |
| the engine scans it and finds a value, and `PostToolUse` did not scan this result (it could not, it did not run, or its note for the call is missing, cannot be read or says neither) | **turn stopped, session held**, with a healthy engine too | `UNREDACTED_AT_BATCH`, detail says stopped; `NOT_SCANNED_TURN_STOPPED` too if what is sent carries this call's notice or `PostToolUse` recorded that it could not scan the result. A result `PostToolUse` never ran on gets the `UNREDACTED_AT_BATCH` row only |
| `PostToolUseFailure` found a value in the text of the failed call without its NUL characters, or could not scan it, whatever the engine finds now | **turn stopped, session held** | `NOT_SCANNED_TURN_STOPPED` |
| `PostToolUse` returned a replacement adding markers, none of them is in what is about to be sent, and the engine finds a value, or `PostToolUse` noted that it would find none in this form (*A replacement the agent did not use*): the agent did not use the replacement | **turn stopped, session held**, with no flag | `UNREDACTED_AT_BATCH`, detail says stopped |
| it is the output of a failed command, the engine scans it and finds a value, and `PostToolUse` scanned the text it got and replaced nothing: that text is not quite the one that is sent | **turn stopped, session held**, with no flag | `UNREDACTED_AT_BATCH`, detail says stopped |
| the engine scans it and finds a value in any other result `PostToolUse` scanned | sent; with `--block-on-batch-finding`, **turn stopped, session held** | `UNREDACTED_AT_BATCH`; when the flag stopped the turn, its detail says so |

**A replacement the agent did not use.** The agent says nothing when it drops a
replacement, and what it then sends can differ from what `PostToolUse` was
given: a space for each NUL character, a number before each line. The engine may
find nothing in that form. So `PostToolUse` leaves a note for the batch:

- For a result it could not scan: that the notice must be there. Not when the
  notice replaced only text the agent does not send (the path of a `Read` of an
  empty file, what an exit status means), and not when no replacement was asked
  for, unless the result holds a NUL character. Then the scan at the batch
  decides.
- For a redacted result: the markers. When all are missing and the engine finds a
  value, the turn is stopped. When a value was found only without its NUL
  characters or in decoded text, a flag says so, and the turn is stopped without
  a finding too. The flag counts only for a `Read` and for a command, because the
  agent sends all of their text, unless it saved the command's output to a file
  and sends the start of it: the result says so, or, with a raised
  `BASH_MAX_OUTPUT_LENGTH`, only what is sent (`<persisted-output>`). After an
  `Edit`, or with long output it cuts, a missing marker means nothing, and only
  the engine's finding counts.

The note holds no value and nothing computed from one but the markers, which are
taken out once the batch is decided. The rest stays for a day, for a second
`PostToolBatch` where the hook is installed twice on one state directory.

When the turn is stopped, for any call of the batch or by
`--block-on-batch-finding`, nothing of the batch is sent: a call whose
replacement would have gone out is recorded `NOT_SCANNED_TURN_STOPPED` too,
never `NOT_SCANNED_WITHHELD`. Rows that say the turn was stopped are written
only once the session is held. If it cannot be, the hook exits with an error
(exit 2) and the session may not be held; only the finding rows
(`UNREDACTED_AT_BATCH`) are written, and their detail says the session could
not be held. If the hook fails before the batch is decided, the findings of
the calls already scanned are still recorded.

A call the handler itself denied at `PreToolUse` never ran; the batch
carries the agent's wording of the denial for it, which is skipped.

The `PostToolUse` and `PostToolBatch` rows of one call share its
`tool_use_id`. A `NOT_SCANNED_PENDING` row is never the outcome: the batch
row for the same call is. A `NOT_SCANNED_PENDING` row with no later row
means the batch hook did not run, or scanned the result and found nothing
to record.

**A stopped turn.** The block ends the turn before the request is made, in
the main thread and in a subagent, with the hook in managed or in user
settings. It does not remove
the result from the agent's memory, so the session is held: every later
prompt and every later tool call in it is refused until `/clear` or a new
session. This needs no flag.

**What this costs. An engine outage now stops work in progress.** While the
engine is down `PreToolUse` already denies every new call. What is new is
the call that was already allowed: if the engine fails between `PreToolUse`
and the end of the batch, or cannot take one particular result (too large,
too slow), the turn may stop and the session must be cleared. An engine
failure at the batch alone can stop the turn, whatever happened at
`PostToolUse`. The alternative is to send text nothing scanned, which is
what #3952 set out to end.

With the engine down at both hooks, results the hook cannot confirm,
including those of the tools listed above, stop the turn and hold the
session. The table above is the full list of cases.

**With a healthy engine**, one case changes too: a value the engine finds at
`PostToolBatch` in a result `PostToolUse` did not scan stops the turn and
holds the session, without `--block-on-batch-finding`. A failed command's
output can be such a result (below).

**This reverses a decision of #3952**, that `PostToolBatch` only records
because it "cannot change what the model sees". It cannot change a result,
but it can stop one, and nothing else can: the decision rested on
`PostToolUse` being able to withhold on its own. A replacement is a request,
so the guarantee has to sit where the result can be stopped.

**Time limits.** Three limits nest inside the hook's own `timeout`:

| Limit | Default | Applies to | When it runs out |
| --- | --- | --- | --- |
| `--engine-wait` | 3 s | `PreToolUse`, once, waiting for an engine that is still starting | the call is denied |
| `--scan-timeout` | 2 s | each engine scan: one per `PostToolUse`, `PostToolUseFailure` with a NUL character, `UserPromptSubmit` and `InstructionsLoaded`, and one per tool call of a `PostToolBatch` | a tool result is not scanned (see *When the engine cannot scan a tool result*); a prompt exits 2, which blocks it; an instruction file is recorded `NOT_SCANNED_DELIVERED` |
| `--batch-budget` | 10 s | all the engine scans of one `PostToolBatch`, which makes one per tool call | the remaining calls are not scanned, so the turn is stopped unless what each carries is its own notice alone; each one is recorded |

Keep the hook `timeout` above the largest of these with room to spare: 15 s
with the defaults.

**Failure.** A denial or a block is an answer and exits 0. Every internal
error exits **2** with nothing on stdout, never 0: `onFailure: "block"` does
not catch a hook that exits 0 with unusable output. Configure every hook in
exec form with `onFailure: "block"` and a short `timeout`:

```json
{ "type": "command", "command": "containarium", "args": ["guardrail", "hook", "PreToolUse"], "onFailure": "block", "timeout": 15 }
```

Installing the hooks is a separate change (#3762). Behaviour was checked
against Claude Code 2.1.326 to 2.1.337; `onFailure` needs 2.1.295 or later.

### Trace records (#4383)

With `--trace` (off by default) the hook also appends one row per prompt and
per tool call to `trace.jsonl` in its state directory: the session, prompt and
tool-call ids, the tool name, the file path and the masked command. A prompt's
text is never written. A refused call is recorded too. The rows name no box or
tenant, and their ids come from inside the box, so a user with `sudo` can forge
or remove them. The file is bounded like the findings spool; a row that does
not fit leaves `trace.dropped` behind.

A daemon with a database collects these rows every 30 seconds from each
running box whose guardrail hook is on. It reads the file through its own
exec into the box, so the box needs no route to the daemon and no credential.
It looks in the default state directory (`~/.local/state/containarium-guardrail`)
of the box user and of the run user; a hook started with another
`XDG_STATE_HOME` or `--state-dir` is not collected. Nothing in the managed
drop-in passes `--trace` yet, so a box records rows only if its own settings
add the flag.

The file is written by the box's users, so the daemon trusts none of it:

- It reads as the user who owns the state directory, never as root. The
  directory and the file must belong to that user, and a spool that is a link
  or not a regular file is removed, not followed.
- The box name and the tenant come from the daemon's record of the box. Every
  row is stored as identity `BOX_REPORTED` and source `HOOK`, except a prompt
  row that says it is the prompt wrapper's, stored as source `WRAPPER` (below).
  Only the ids, the tool, the path, the command, the time, that source and the
  wrapper's refused mark are taken from the row, and only a prompt or a tool
  call is accepted.
- One read is at most 4 MiB and one row at most 64 KiB. A row that is
  malformed or too long is skipped and the rest are stored.

The daemon renames the spool aside under the hook's spool lock and removes it
only after the store took its rows. A round that fails reads the same rows
again, and the store keeps one copy of each event id. A repeated row changes the
stored event in one case only: the prompt wrapper's refused mark (below).

A trace is known to be incomplete when the hook left `trace.dropped`, when the
spool was not a file the daemon may read, or when it was larger than one read.
The daemon records each such loss as a box gap (`HOOK_ROWS_LOST`, source
agent) in the trace's coverage (#4385), dated from the start of the box's last
fresh read (a round with no error that read the rows written since the round
before; the first round after the daemon started counts only if the read
script reported that it did not reuse a leftover `trace.collecting`, which may
date from before the restart), or from an unknown time when there was none. A read sets `trace.dropped` aside under the spool lock and removes it
only after the gap was recorded, so each drop is reported once.

### Prompt wrapper trace records (#4392)

`containarium guardrail chat --trace` (off by default, and on while the box's
trace switch is) writes one row per prompt it is given to the same
`trace.jsonl`: the session id, a prompt id the wrapper makes, and the time,
never the prompt's text before or after redaction. A prompt the wrapper refuses
never reaches Claude Code, so no hook can record it; the wrapper records it
before the scan, so a refused prompt and one that could not be scanned have a
row too. The daemon collects these rows with the hook's and stores them as
source `WRAPPER`, still `BOX_REPORTED`: a box user can write such a row
without the wrapper. A row that names the wrapper for anything but a prompt is
skipped.

When the wrapper records, the claude it starts gets
`CONTAINARIUM_GUARDRAIL_CHAT_SESSION=<session id>` in its environment, and a
hook that sees its own session id there records no prompt row: the wrapper's
row is the prompt, recorded once. Its other rows are unchanged. A wrapper that
starts a new session id for the same prompt because claude said the first
was already in use records the prompt under each id, with one prompt id.

A session claude refused that way did not receive the prompt, and its row says
so (#4420): the event has `session_refused` set, and `containarium audit trace`
flags it `session-refused`. The row is still written before claude starts, as
every wrapper row is: the daemon ties the processes claude starts to the rows
it has collected, so a row written only once claude has answered could come too
late for them. When claude refuses the session, the wrapper appends the same
row again, with the same event id and the mark. The store then puts the mark on
the event it has, whether or not the first row was already collected, and the
trace shows one event. The mark is taken only from a wrapper's prompt row. If
it cannot be written, the wrapper warns and leaves `trace.dropped`. A wrapper
killed before it writes the mark leaves the row unmarked. A daemon older than
the mark ignores it and shows the prompt without it.

### Exec events in the trace (#4383)

For a box in one-session mode (`guardrail dropin trace <box> --one-session`,
below) the daemon also files every program start the exec telemetry sees in
that box as a `PROCESS_EXEC` trace event, source `EBPF`. It needs exec
telemetry running and a database. A box not in that mode is not recorded.

A kernel record names a process, never a session or a prompt. The daemon ties
the two from the process tree and the hook rows:

- The agent's client is the parent of each start of the managed hook binary.
  A process started by the client, and everything descended from it, is
  `PROCESS_LINEAGE` and carries the prompt whose hook row was the latest when
  the client started the top of its chain. A background process therefore
  stays with the prompt that started it, however long it runs.
- A process whose ancestry leads to the box's init, or out of the box,
  without meeting the client (an SSH user's shell, a service, the daemon's
  own commands in the box) is `UNATTRIBUTED`. It carries the session id only so that it shows beside the
  session, and no prompt.
- A process whose ancestry cannot be followed is `BOX_INFERRED`: it carries
  the session only because the box runs one. A short-lived process often
  qualifies, since its parents may have exited before the daemon followed it.
- A process started by an exec session from the host is `UNATTRIBUTED`, even
  when its parents have exited (#4418). This covers the daemon's own commands
  in the box, such as the trace collector's rounds, and an operator's
  `incus exec`. The kernel records this when the program starts: the exec
  telemetry walks up the process's ancestors to the one whose parent is in
  the host's pid namespace. For a process the box started, that ancestor is
  the box's init. For a process an exec session started, it is that
  session's top process, whose host pid the record carries. A box process
  cannot produce such a record, because an orphan goes to a reaper inside
  the box and never to a host process. The command line plays no part, so
  a box process that runs the same commands is filed as before.
  Exceptions: a session in which the agent's client was seen (an agent
  started with `incus exec`) stays `BOX_INFERRED`, whether the client was
  seen before or after the process started, and so does a process that
  inherits from it. A process inherits this negative from a parent only
  when both name the same session, or when the child names none and the
  parent is still running and known to be its own: a child of a reused pid
  does not inherit another session's negative. A chain more than 32
  processes deep, or a daemon outside the host's initial pid namespace,
  is not recognised.

No kernel event is `DIRECT`, and none is given a prompt on timing alone. The
ids come from hook rows, so the identity source is `BOX_REPORTED`: a box user
with `sudo` can forge them, and can start the hook binary to pose as the
client. The box name and the tenant are the daemon's own. Arguments are
masked by the store like every trace event's.

Hook rows reach the daemon up to a collection round later than the kernel
record, so an exec event is filed only once the box's rows up to its time were
collected: normally within a minute. What cannot be told is not guessed:

- An event that waited three minutes for its rows, or whose time has rows
  known to be missing (above), is filed with no prompt, as `BOX_INFERRED` where
  it would have been `PROCESS_LINEAGE`, and `incomplete`. A loss stays pending for
  the box until a round has vouched for rows up to or past the time the loss was
  read; every report to the correlation until then marks rows as missing, so the
  rows written between the read and that round, and a loss read in a round that
  followed a failed one, are covered too.
- A box files at most 600 events tied to the agent and 300 others a minute,
  and has at most 4096 waiting. An exec over a bound is still followed, so
  later processes keep their lineage, but it is not filed: it is counted and
  logged, and the next event filed for the box is `incomplete`. The same
  happens, for every one-session box, when the kernel ring or the daemon's
  queue dropped records.

**File opens.** Where such a box also has the workspace watch on
(`containarium security workspace-watch`), each `FILE_OPEN` record gets the
session ID when it closes (a minute after its first open). It also gets a
prompt ID if the opening process's lineage identifies a prompt. Without
one-session mode a file-open record carries no session and no query returns
it.

Claude Code's built-in Read, Edit and Write tools open files inside the
long-lived client process. An open attributed directly to the client carries
the session ID and `PROCESS_LINEAGE`. Even during an active prompt, the
prompt ID is empty and `incomplete=false` under normal collection. An open
from a worker thread gets `BOX_INFERRED` with no prompt ID because the kernel
reports the thread's start time instead of the process's start time.

The opening process's lineage is taken when it opens the file, so a
process that is reparented and starts another program before the record
closes, or exits, keeps the lineage it had then. A box that stops or leaves
one-session mode is still answered for during a grace period (the merge window
plus three flushes), so its records pending at that moment keep their
session. Limits: a record is not held for late hook rows, so one that closes
before they were collected gets no prompt and is `incomplete`; past 8192
processes with opens per box, an open's process is looked up only when its
record closes; an open by a thread other than the process's first (the
kernel record carries that thread's start time, not the process's) is
`BOX_INFERRED`; and so is an open whose lineage, taken or looked up, is
anchored at a program start after the open (a child forked during one prompt
that opens a file and first starts a program during a later one, where that
start was followed before the open was seen): that later prompt is not the
open's, so none is named.

Those counts are in the daemon's memory and its log only, and are not listed
as gaps yet; the next event filed for the box is `incomplete`. A reparented process that starts another program after its parent
exited is `UNATTRIBUTED`, not the agent's: its tie to the client can no longer
be followed.

### Reading a trace (#4384)

```
containarium audit trace <box> --session <id> [--prompt <id>] [--max N] [--json]
```

lists one session's events on one box, oldest first, through
`QueryTraceEvents` (`GET /v1/traces/{box}/sessions/{session}/events`). It needs
`audit:read` and access to the box. Each line shows the event's source, its
attribution and its identity source. A `PROCESS_LINEAGE` exec that carries a
prompt with no `Bash` tool call at or before it in that prompt is flagged
`no-tool-call`; starts of the hook binary itself are not. The agent's client
also starts programs of its own, for a search or a `git status`, and those are
flagged too: the flag shows execs no Bash call asked for, not misbehaviour.

A coverage section is always printed: how many events are `incomplete`, how
many were shortened in the response (`truncated`), how many are not tied to the
agent, and what the trace cannot contain:

- Only records filed under the session are returned. A record with no session,
  such as a workspace file open in a box not in one-session mode, is not part
  of any session's trace.
- Network flows are not recorded as trace events yet (#4378).
- Execs over the daemon's per-box bounds, and records dropped while the trace
  store was failing, mark the next event `incomplete` but are not listed as
  gaps yet.

The daemon's coverage (*Trace coverage and gaps* below) is printed first: the
trace status, each source, and the gaps that overlap the trace, at most 20 of
them (`--json` carries every one returned, as `trace_coverage`). A daemon that
predates it returns no coverage, and the command says so.

The daemon keeps one response under 2 MiB and one event under 16 KiB (long
path and arguments are cut first, and the event is marked `truncated`); the
command follows `next_after` until it has every event or `--max` (default
10000). `next_after` is a cursor on (`occurred_at`, `event_id`), the order
events are returned in, so events filed or removed between two pages do not
make a page repeat or skip one (#4424). An event filed later behind the point
already read (a late record such as a file open) is not returned by a later
page; the coverage section counts it from `total_count`. A daemon that
predates `next_after` is paged by `next_offset`, and one that predates
`next_offset` by plain offsets (#4426). `offset` stays in the API for older
clients. Arguments, paths and process names are masked when stored and masked
again on output. The platform MCP tool `audit_trace` wraps the same functions and
returns the `--json` form.

The `agent-trace-e2e` lane (`scripts/agent-trace-e2e.sh`) runs the whole path
on a real box: the real daemon with its exec telemetry and Postgres, the hook
binary it pins, and a scripted client (`test/e2e/agenttrace/scriptedagent`)
that starts the hook the drop-in names for each event and runs Bash calls as
its own children, with no model and no API key. The hook scans through the
fixture engine, which flags only its fixture literals. Over two prompts, with
a background process that outlives the first and a shell of the same user
that is not the agent's, `audit trace` must show each exec under the prompt
that started its chain, the other shell unattributed, no kernel event
`DIRECT`, no prompt text or secret (nor in the database), and the coverage
section. A live Claude Code session is not part of it.

### Trace coverage and gaps (#4385)

A trace says when it is incomplete. Every `QueryTraceEvents` response carries
the whole trace's `coverage`, judged over every event that matches (not only
the page):

- One entry per source: `AGENT` (prompts and tool calls), `PROCESS`, `FILE`
  and `NETWORK`, with its event count, how many are `incomplete`, and a status.
  `COMPLETE` means the trace holds events of the source and nothing says some
  are missing; `INCOMPLETE` means an event is marked `incomplete` or a gap
  overlaps the period; `NOT_OBSERVED` means the trace holds no event of the
  source, so it cannot tell whether the source was being recorded (a box
  without the workspace watch has no file opens); `NOT_RECORDED` means the
  source is not recorded on this release (network flows, #4378).
- For `FILE`, how many records have a file identity that is not covered
  (the file policy's identity check failed for their mount: an overlay
  across file systems, a btrfs subvolume) and how many were not checked
  (including records stored before the check existed). Those records name
  the file by its path only. This does not change the status: no event is
  missing (#4377).
- A trace status: `COMPLETE` only when agent, process and file are all
  `COMPLETE`, otherwise `INCOMPLETE`. A trace with no events has no status.
- The gaps that overlap its period and apply to its box. The period runs from
  the first event to three minutes after the last, since records of that
  moment can still be on their way. At most 200 gaps are listed, with the
  total; a request whose coverage cannot be read fails rather than return
  events that could pass for a whole trace.
- `observed_through`: the daemon's last heartbeat, the time up to which it
  has read its loss counters and stored the gaps they showed. While the period
  ends later, process and file are `INCOMPLETE`: a loss in the rest of the
  period is not known yet, and a trace must not read `COMPLETE` and later turn
  `INCOMPLETE` with no change to its events. With no daemon run recorded for
  the host it is unset, and process and file are `INCOMPLETE` too. A trace
  can therefore read `COMPLETE` only once the first reading after its period
  ends is stored: three to three and a half minutes after its last event.

A gap is a recorded period in which events may be missing, with its sources,
its reason and, where the loss was counted, how many records were lost. A loss
is reported at the scope it is measured, never divided among boxes or prompts:

- **Host gaps.** The kernel's exec and workspace rings, and the workspace
  object's count of opens whose path could not be resolved, are host-wide. The
  daemon reads them every 30 seconds and records each increase as a host gap
  over the time since its last reading, with the count; consecutive lossy
  readings extend one gap. A counter that cannot be read is a gap with no
  count. A host gap applies to every box on the host. Daemons that share one
  database apply each other's host gaps too, which over-reports rather than
  hides.
- **Daemon outages.** Each daemon run leaves a heartbeat every 30 seconds and
  a clean stop on shutdown. A heartbeat is written only after every gap read
  so far is stored, and a stop with gaps still unstored is not recorded as
  clean, so a crash gap from the last heartbeat covers them. The next run records the time from the last
  heartbeat, or from the clean stop, to its own start as a host gap,
  `DAEMON_CRASHED` or `DAEMON_STOPPED`. It covers process and file events
  only: hook rows wait in the box's spool and are collected after the restart.
  A crash gap can start up to 30 seconds before the crash. The outage gap is
  stored in the same transaction that replaces the previous run's record, so
  that record is never lost before its gap is stored.
- **Box gaps.** Hook and prompt wrapper rows lost in a box (*Trace records*
  above) are a gap in that box's agent records, with no count.
- **Daemon drops of a box's records.** Records the daemon itself drops for a
  known box are box gaps with the count, over the times of the records
  dropped: an exec over the box's per-minute bound (`RECORDER_OVER_RATE`), an
  exec over the box's waiting bound or dropped by the recorder's full intake
  queue (`RECORDER_OVERFLOW`), and exec events or workspace file records a
  retry buffer dropped while the trace store kept failing (`STORE_FAILING`).
  This is in addition to the `incomplete` mark on the next event filed for
  the box. Each drop is noted as it happens and stored on the monitor's next
  reading, with the heartbeat held until it is. When more than 1024 boxes
  have a loss waiting, a further box's loss is kept at host scope for its
  reason, merged, never dropped. A drop is dated at the dropped record's own
  time, which can be minutes old (an exec waits for hook rows; a record waits
  in a retry buffer while the store fails), so the heartbeat never passes the
  oldest record a recorder still holds: a crash is then dated no later than
  any loss still to be noted. One gap remains: workspace records still in the
  kernel ring, or between the ring and the merge window, are not seen, so
  the ring consumer's lag is not held back. At shutdown the monitor stops
  after the exec recorder and the file-open watcher have filed what they
  held; the stopped watchers keep their last kernel drop counts, so the
  monitor's last reading still sees every drop since its last periodic one.
  A stop with records still held is not recorded as clean. A drop noted
  after the monitor has stopped is only logged.
- **Bounded, merged, never dropped.** At most 256 gaps wait to be stored
  while the store fails. Past that, the oldest two are merged into one gap,
  `MERGED`, covering both periods and every source: at box scope when both
  are of one box, otherwise at host scope, with a count only when both had
  one. A merged gap gets a new id. A counter gap already stored once and
  extended since adds only its extension to a merge, so no loss is counted
  twice.

A host gap is listed to every reader of a trace it overlaps, but only a caller
with host-level access (the admin role) gets its detail. A tenant reading its
own box with `audit:read` gets the gap's period, reason and sources, and two
things are withheld: its `gap_id`, which names the daemon's host and run, is
replaced by an opaque id (a keyed hash of the stored id, derived from the
daemon's signing key, so the same gap keeps the same id on every read and
across restarts), and its host-wide `lost_count` is left unset, as for a loss
that was not counted. A box gap is the box's own and reaches its tenant
unchanged.

Gaps are kept in `trace_gaps` and age out with the trace (retention class
`TASK_TRACE`, by `ended_at`).

### File mentions in the prompt wrapper (#4394)

`guardrail chat` runs `claude` with `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1`,
whatever the caller's environment says. An `@`-mentioned file is otherwise
inlined with no tool call: the wrapper redacts only the prompt's text, so the
file would reach the model unredacted.

### Designated source context and its limits

If the session has no record of designated paths, it has learned no paths and
scans proceed normally. If the record exists but cannot be read, the hook
cannot tell which files need protection. Even text that names no path can
contain designated source fragments. The hook therefore refuses prompts and
requests that eligible tool results be withheld, including pathless results.
Neither scan reaches the engine.

When the record is readable, only scans that need an unavailable reference
file are stopped. For each remaining scan, the hook sends the engine a
`manifest:paths` unit (the learned paths, no contents) and a `ref:<path>` unit
with the text of each available file so the engine can judge a fragment
(a grep line, a diff hunk, a compiler error). Together they are limited to 2 MiB
per request (1 MiB per file).

The units of a `Read` result are `<index>:<path>`. Both forms carry the path
absolute with symlinks resolved, however the tool named the file, so an engine
can join a fragment to the file's reference unit by path.

A learned file that cannot be read, is over the per-file limit, or does not fit
the 2 MiB limit (the manifest counts too, so two files of 1 MiB never both fit)
is left out of the context of that scan and tried again on the next one. A file
that is readable again, or that fits again (it got smaller, or the files before
it in sort order did), is used again on the next scan; it is not left out for
the rest of the session. What does not change within a session is the list of
learned paths: none is removed, so each keeps counting against the limit. A new
session starts with an empty list, but a file over the per-file limit is learned
again at its first read and is left out again, so only making that file
smaller helps. Only the scans that need a file left out are withheld, with
no engine request: a read of that path, and a call whose input (the command or a
path argument) names the file, or a result or prompt whose text names it. A name
counts when it holds the file's base name, or when it is a symlink that resolves
to the file (the learned path is the resolved one, so a link's own name is not
the base name). Other prompts and results are scanned as usual.

Known limit. While a learned file is unavailable, a fragment of it that names the
file nowhere cannot be matched and is not caught: the call's input does not name
it and neither does the text (for example `grep -h` output of a search over a
directory, or `cat` of a file through a pipe from a script that hides the name).
The manifest still goes along for the engine, but the hook does not withhold
such a fragment. Symlink names are looked up for the first 512 distinct words of
a scan, and in a result only for words that hold a "." or a "/"; a link named
only past that, or a name built by the shell (a glob, a variable), is not
resolved. If the file could not be read, restoring it closes the gap; if it was
left out by a size limit, it is used again once it fits (see above).

At the end of a batch, a withheld `Read` of an unavailable designated file is
confirmed when what is about to be sent is only the call's notice, numbers, keys
and type tokens (what the hook's own replacement keeps), and the turn is
stopped when anything else sits beside the notice, whether or not that text
names a file. Text that the batch finds to hold only those is sent without the
file's reference unit.

Open question (not measured). When the hook scans such a remainder, its units
are labelled with the path of the file the call read (`<index>:<path>`) while
that file's `ref:<path>` unit is absent. What a real engine does with units
labelled with a path whose reference unit is missing (finds nothing, or fails
the request) is not known: only the fake engine runs in the tests. Measure it
against a real engine before relying on either outcome.

### What is scanned as text

Every string of a tool result, and every prompt, goes to the engine. The
characters a string is made of do not matter: a settings file or a list of
keys that happens to use only the base64 alphabet is text, and so is a string
with a NUL byte. Other forms are scanned beside the text itself:

- **Without its NUL characters**, when it has any, so that a value they split is
  found (UTF-16 text read as UTF-8 has one beside each character). The marker
  goes in the place the value had.
- **Decoded**, when the whole string, of at least 16 characters, is base64 (either
  alphabet, line ends allowed) or a base64 data URI, and decodes to UTF-8 text. A
  finding replaces the whole encoded string by one marker; for personal data the
  marker stands for the encoded string, which is what an edit puts back. Decoded
  text with NUL characters is scanned with them and without them: a NUL may
  separate two values (a process environment) or split one.
- **Decoded line by line**, in the output of a failed command: text that starts
  with the agent's line `Exit code N` or ends with the wrapper's
  `[exit status N]`. Whole lines of base64 of the same length, with a shorter one
  at the end, are decoded together, from any place in the encoded data, because
  the agent cuts the middle out of long output. A word beside them can look like
  one of the lines and a cut one is shorter, so they are also tried without the
  first or last line and joined to the line before; a line of only 32 or more
  hexadecimal digits is taken for a hash. The decoded text is one more text to
  scan (two when it has NUL characters), of at most about twice the length of the
  output. A finding covers the lines it was decoded from.

**Passed without a scan**, and counted as `SKIPPED_BINARY`: an image (PNG, JPEG,
GIF, WebP) or a PDF, only where the agent puts one, and only when the field holds
nothing but base64 data that opens as that format:

| Result | Field |
| --- | --- |
| a `Read` of type `image` or `pdf` | `file.base64` |
| a `Read` of a notebook | `file.cells[].outputs[].image.image_data`, an image only |
| a content block of type `image` or `document` with a `base64` source | `source.data` |
| a `Bash` result with `isImage` | `stdout`, a data URI |

In a notebook and a content block the `media_type` beside the data must be one of
the five types, or absent. The text of a notebook (sources, text outputs) is
scanned like any other.

A marker or the notice is never written into the image of a notebook or of a
content block, because the agent would send it as a broken image. A finding there
takes the whole image out and leaves its marker in the output's text, or in a
text block. When a result with an image cannot be scanned, no replacement is
requested and `PostToolBatch` decides (*When the engine cannot scan a tool
result*).

The same data anywhere else is scanned as text. Long runs of base64 take an
engine longer than prose of the same size, so a large encoded result can run
into `--scan-timeout` and is then withheld or stops the turn like any other
(*When the engine cannot scan a tool result*).

### Designated source write denial

`PreToolUse` denies `Edit`, `Write` and `NotebookEdit` on a designated file.
Two checks, in this order:

1. **The path was learned in this session.** Any `Read` whose result holds a
   designated finding teaches the path, a partial one included, and so does
   the check below.
2. **The file is designated now.** For a target that exists and is a regular
   file, the hook reads it and sends it to the engine as one unit,
   `0:<resolved path>`. A designated finding denies the call, however the
   session saw the file (a shell command, a search, a partial read) or whether
   it saw it at all. A target that cannot be checked is denied: it cannot be
   read, it is over 2 MiB, or the engine fails or reports a gap. This adds one
   engine scan (`--scan-timeout`) to each edit or write of an existing file,
   after the readiness wait, so `PreToolUse` can then wait on the engine for
   `--engine-wait` plus `--scan-timeout` (5 s by default); a hook timeout
   under that blocks the call.

The check judges the file on its own: unlike other scans, it carries no
`manifest:paths` or `ref:<path>` units, so a file that holds only a fragment of
a learned file has less context here than when it is read. It also sends the
resolved path, while a `Read` sends the path as the tool named it, so an engine
that decides by path can answer differently for a symlink.

**Large files.** No detection engine's scan time for a unit near the 2 MiB
limit has been measured; the tests use a scripted engine. An engine that does
not answer within `--scan-timeout` (2 s) has every edit and write of that file
refused. A hand-configured hook can raise it (`--scan-timeout` on the
`PreToolUse` command, with the agent's hook timeout above it). The managed
drop-in has no setting for it: `--guardrail-hook-timeout` sets the agent's
limit, not the scan's.

The path is keyed by its fully resolved name (symlinks followed, the file's
own included), so the real name and a symlink to it match each other. The deny
reason the agent sees for a designated file says only that the path is
designated and to use the redacted view.

Known limit (tracked in #4441). The denial is a check on three file tools, not
a filesystem restriction. It does not cover:

- **Shell writes**: `sed -i`, redirects, `tee` and the like.
- **Hard links**: a hard link to a designated file has its own path, which the
  session has not learned. The check still reads the content, but an engine
  that decides by path may answer differently under that name.
- **A dangling final symlink**: a symlink whose target does not exist cannot be
  resolved, so it is keyed by its resolved directory plus its own name, and
  there is no file to check. A write through it to a learned target is not
  matched.
- **Changes made outside the agent's tools**: an editor, a build step, version
  control.
- **A file that no longer holds what the engine recognizes**, after one of the
  changes above, and whose path was not learned.
- **A change between the check and the write**: the check reads the file before
  the tool runs, and nothing locks it.

Do not rely on the hook as the only control for such files; use filesystem
permissions or a mount that is read-only to the agent.

### Read size check

`PreToolUse` refuses a `Read` whose requested part is larger than a limit, so
a large file is read in parts (#4733).

| File | Limit |
|---|---|
| `.json`, `.jsonl`, `.jsonc`, `.ipynb` | 12,000 bytes |
| other text | 24,000 bytes |
| `.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.pdf` | not checked: not returned as text |

- **What is measured**: the bytes on disk of the lines the call asks for, from
  `offset` for `limit` lines, or to the end of the file without a `limit`. No
  other option of the tool changes the limit.
- **A notebook** (`.ipynb`) is the exception: it is measured whole, whatever
  `offset` and `limit` say, because they do not select lines of the file. The
  client returns every cell despite them, and on a very large notebook it
  counts cells with them.
- **Where the numbers come from**: with Claude Code 2.1.358, a part of a file
  is treated as large from 25,000 characters (12,500 for JSON) under the
  default read output budget, and never below that in the sizes measured. A
  byte is at least one character, so an allowed part stays under it. A lower
  `CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS` lowers both limits in proportion;
  a higher one does not raise them. Measure again after a client upgrade.
- **Cannot be divided**: a line longer than the limit, and a notebook over it,
  cannot be read with `Read`; the refusal points to a shell command.
- **A UTF-16 file** is measured whole.
- **Not covered**: a file the client takes in without a `Read` call (an
  `@`-mention, for example), and a read budget the client changes without the
  environment variable.

### What the hooks do not cover

The hooks protect against **accidental disclosure by a cooperative agent**.
They do not stop an agent that deliberately transforms a value, or the user,
who owns the machine.

- **A typed prompt** can be blocked, not redacted, and its text stays in the
  agent's local transcript.
- **A session-scoped marker** (`[EMAIL#1]`) is refused only in the new
  content of `Edit` / `Write` / `NotebookEdit`. A shell command or an MCP
  tool can still write one into a file.
- **After the tool has run**, a handler that crashes or times out in
  `PostToolUse` cannot stop the original result. `PostToolBatch` scans it
  again and stops the turn if the engine cannot scan it or finds a value in
  it.
- **A `PostToolBatch` block stops the turn but does not remove the result**
  from the agent's memory. The session is held instead: later prompts and
  tool calls in it are refused until `/clear` or a new session. The hold is
  per session id and is removed after 30 days unused; `/clear` starts a new one.
- **A value the engine finds at `PostToolBatch`** in a result `PostToolUse`
  scanned is recorded; `--block-on-batch-finding` (off by default) stops the
  turn. One in a result whose replacement the agent did not use, in the output
  of a failed command in which `PostToolUse` replaced nothing, or in a result
  that `PostToolUse` did not scan or never saw, stops the turn without the flag.
- **What a withholding replacement keeps** (numbers, object keys, type
  tokens) and what the agent writes around it reach the model. They are
  scanned at `PostToolBatch`; if the engine cannot scan them, the turn is
  stopped.
- **A failing command's output**: what a failed command produces depends
  on the agent and its settings; the hook records what it sees. Output that
  reaches `PostToolBatch` without having been through `PostToolUse` (one
  case: `docs/verification/2026-W48-guardrail-hook.md`, step 3) is not
  redacted. A `PostToolUseFailure` hook sees the raw output but cannot replace it
  (Claude Code 2.1.332 and 2.1.358: `updatedToolOutput` is ignored there, and a
  block adds its reason beside the result); the handler uses it to leave a note
  for `PostToolBatch`. Without that event in the hook settings, or when the hook
  fails there, a value split by a NUL character in a failed command's output is
  sent, because `PostToolBatch` sees a space in its place. The `Bash`
  wrapper above turns a failure into a normal result, so it is redacted, but
  only where it is applied, and it is **off unless `--wrap-failed-commands` is passed**.
  Output that reaches `PostToolBatch` without having been through
  `PostToolUse` is sent if the engine finds nothing in it;
  if it finds a value, the turn is stopped and the session is held, so the
  user has to run `/clear` (or start a new session) to go on. With
  `--wrap-failed-commands`, where the wrapper is applied, the output is
  redacted at `PostToolUse` instead and the turn goes on. The output is
  handled as by default (sent if nothing is found, the turn stopped if a
  value is) wherever the wrapper is not applied:
  - every session, outside `bypassPermissions`, whose rules are narrower
    than all of Bash or are given only with `--allowedTools`; every session
    with a `Bash` ask rule in a settings file; and every session in `plan`
    or `auto` mode: the wrapper is not applied there, because Claude Code
    would refuse the wrapped command or not run it;
  - a command that sets its own `EXIT` trap (its trap replaces the
    wrapper's and still runs), `exec` of another program, and a shell
    killed by a signal (`kill -TERM $$`): the trap never runs;
  - a background command, `PowerShell`, and every session that does not pass `--wrap-failed-commands`, which is the default. A box whose hook comes from the managed drop-in passes it only when the daemon runs with `--guardrail-hook-wrap-failed-commands`, and even then the drop-in grants no `Bash` allow (see "Managed hook drop-in").

  What happens to a failing command's output in each permission mode, with
  settings that allow all of Bash (the most favourable rules), and
  `--wrap-failed-commands` on. "Rewritten" means the wrapper ran, the command
  exited 0 with the status line, and `PostToolUse` replaced the value; "held"
  means the output reached the model's batch unredacted by `PostToolUse`, so
  a value in it stops the turn and holds the session. "Not wrapped" is a
  background command: `PreToolUse` leaves it alone and its output is read
  later through another tool call, which `PostToolUse` sees on its own; the
  test pins only that it is not wrapped, and does not claim what happens to
  a value in that later read. The table is
  `TestFailingCommandOutput_PermissionModeMatrix`
  (`internal/guardrailhook/wrap_modes_test.go`), which fails when a cell
  changes (#4435).

  | permission mode | foreground command | background command | command with its own `EXIT` trap |
  |---|---|---|---|
  | `bypassPermissions` | rewritten | not wrapped | held |
  | `default` | rewritten | not wrapped | held |
  | `acceptEdits` | rewritten | not wrapped | held |
  | `dontAsk` | rewritten | not wrapped | held |
  | `plan` | held | not wrapped | held |
  | `auto` | held | not wrapped | held |
  | absent or unknown | held | not wrapped | held |

  The modes and cases that are not supported, then, are `plan`, `auto`, any
  mode the hook does not know, every background command, and every command
  that replaces the `EXIT` trap. Narrower rules than all of Bash, a `Bash`
  ask rule, and `--allowedTools` allows move a `default`, `acceptEdits` or
  `dontAsk` session to the held column too (the rows above assume the best
  case). The wrapper is also a per-hook flag, so a daemon-wide setting
  applies to every box alike: it cannot be turned on for one mode.

  The status line goes to the command's stdout, so a command that redirects
  its own stdout away (`exec >/dev/null`) hides it and the failure looks
  like a success. The prefix is POSIX shell; it was checked with `bash`,
  `dash` and, through Claude Code 2.1.332, `zsh` 5.9.
- **An edit that must match a redacted value** is not possible: the agent
  checks the text to replace against the file before any hook runs.
- **Another hook's input rewrite can replace this one**, so a marker can end
  up written literally. `PostToolUse` records a marker still present in the
  input (`MARKER_IN_TOOL_INPUT`).
- **Context the agent loads by itself**: instruction and memory files are
  recorded, never rewritten; file names in the version-control status the
  agent adds at session start pass no hook; `@`-mentioned files are inlined
  with no tool call unless the agent is run with
  `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1`.
- **Changed files the client reports by itself**: Claude Code tracks some files
  a session has worked on (a file written or edited, or shown by a shell
  command) and, when one changes on disk, adds the changed lines to its next
  request. No hook event carries that text, so it is not redacted, whoever made
  the change. A deny rule on tools cannot close this, because the change need
  not come from a tool. `CLAUDE_CODE_DISABLE_ATTACHMENTS=1` stops the client
  adding it (`--guardrail-hook-disable-attachments` on the daemon, "Managed
  hook drop-in"). It also stops the client's other attachments: with Claude Code
  2.1.358, plan mode instructions, the skill and deferred tool listings and
  nested `CLAUDE.md` files were no longer sent, while hook context, the root
  `CLAUDE.md` and the agent's tools were unchanged. Other attachments were not
  measured. That cost is why it is off by default.
- **A skill's body**: text a skill loads into the conversation is not passed through these hooks.
- **`WebFetch`** hands the page to the model inside the tool, so it is denied
  rather than redacted. A fetch through a shell command is covered.
- **A number with a finding in a tool's structured result** is replaced by `0`,
  including when the finding is wrong (a process id that looks like a phone
  number, for example).
- **A file that documents markers** cannot be written with file tools: an
  example marker is one this machine did not issue, so the write is denied.
- **Images and PDFs** are passed as they are: text in them is not scanned
  (*What is scanned as text*).
- **Encoded text** is decoded only when it is base64 and makes up the whole
  string, or whole lines of the output of a failed command. Base64 inside other
  text (a field of a YAML file, indented lines, a file with line numbers in
  front, two encoded parts in one string), base64 inside base64, and base64 of
  text that is not UTF-8 are scanned as they are written, and so is any other
  encoding (hex) or compressed data. In the output of a failed command, a value
  that runs over two lines of base64 can be missed when two or more other lines
  of exactly the same length and characters stand before them.
  Base64 in the text of a failed MCP call is not decoded when the agent adds
  words of its own to it. With `--wrap-failed-commands`, output long enough that
  the agent saves it to a file is sent as a preview without the status line, and
  base64 lines in that preview are not decoded, as for a command that succeeded.
- **Detection is only as good as the engine.** This repository ships none;
  the mock engine detects nothing.
- **A tool result the engine cannot scan is withheld or stops the turn**,
  including when it is only large and the engine is slow: there is no
  weaker pass to give it instead (#3952). Content the scanner does not scan
  (above) is outside this guarantee.
- **The mock engine's answer is refused** everywhere a real scan is needed:
  the hook treats it as a failed scan, `guardrail apply` writes nothing,
  and `guardrail verify` rejects an attestation that names
  `containarium-mock`.

## What is in-tree and what is not

| In this repository | Behind the contract (separate deliverable) |
| --- | --- |
| the proto contract | a real detection engine: rules packs, NER models, checksum-verified identifiers, per-language recognizers |
| the CLI: scan / apply / verify / keygen / hook / redact | the engine's own vault semantics if it keeps one (this flow's vault is a local JSON file) |
| redaction, token-aware gate, attestation, verification | distribution and licensing of the engine |
| a mock engine for contract checks, a scripted one for tests, and a fixture engine for the e2e lane (`test/e2e/guardrail/fixtureengine`, never shipped; it flags only its own literal markers, see `scripts/guardrail-data-e2e.sh`) | curated recipes/skills that run the flow unattended |

This mirrors how the rest of the platform is built: the OSS repository
carries the mechanism and the contract; detection, and other opinionated or
licensed components, plug in at runtime. Since #3952 the CLI and the hook
carry no detection rules, and neither does the gateway: its no-policy
baseline scans through the configured engine (#3955).
`TestNoBuiltInDetectionRules` is a tripwire against a detector
coming back, not a proof that none exists: it reads syntax, and review is
what keeps detectors out. `internal/audit/redact.go`, which masks
credentials in audit log lines, is outside the guardrail detection path and
out of its scope.

## Enforcement on the consumer side

Verified against what the recipe mechanism gives us today
(`proto/containarium/v1/recipe.proto`, `internal/server/recipe_server.go`):

| Control | Mechanism | Limit |
| --- | --- | --- |
| No use without a valid attestation | `containarium guardrail verify` as the first line of the recipe's `post_start` (runs under `set -euo pipefail`; a failing **synchronous** deploy returns `Internal`) | an **async** deploy only logs the failure — gated recipes must deploy synchronously; the box still exists, only the workload never starts |
| Gate holds per dataset | one fresh consumer box per attested dataset | `post_start` runs once at deploy, not on restart |
| Dataset read-only to the workload | `podman run -v …:ro` inside `post_start` | recipes have no read-only-mount field |
| Consumer reaches nothing else | the skill's `allowed_peers: []` / operator egress allow-list | not "nothing": with `allowed_peers: []` and no gateway, a skill box's policy still allows the model-provider domains (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`, or `CONTAINARIUM_AGENT_EGRESS_DOMAINS` when set) and any `CONTAINARIUM_AGENT_EGRESS_CIDRS`; with the gateway on, the gateway instead of the providers. Kernel drops only when the operator arms them, IPv4 only. The gate neither installs nor checks a policy (below) |

The gate is code in the recipe, never a system-prompt instruction.

### Kernel-level enforcement: not shipped for guardrail checks (#2374)

No guardrail check is enforced below user space. The gate, the
attestation check, the in-box hook and the gateway scan all run as
ordinary processes, and no kernel program refers to any of them. The repo
does ship generic kernel mechanisms; this is what each one covers for a
guardrail flow:

| Mechanism | What it enforces | Tied to a guardrail check? | When it runs, as the code shows |
| --- | --- | --- | --- |
| Network-policy program (TCX on each box's host-side interface; `experimental/ebpf-phaseA/netpolicy.bpf.c`, `internal/netbpf/loader.go`) | a per-box IPv4 egress allow-list and deny rules. Domains are resolved to addresses in user space. Non-IPv4 frames pass untouched | No. It is the only kernel layer that can back "consumer reaches nothing else", but only when someone sets an enforce policy for the box | loaded only when `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT` is set (or implied by `CONTAINARIUM_THREAT_SENTRY` on a binary that embeds the objects). Drops only when `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1` **and** the box's policy says enforce for that check: a miss on the external allow-list follows the policy's `egress_mode` when set, every other denial follows `mode`. So `--mode enforce --egress-mode log_only` logs and passes an allow-list miss, and `--mode log_only --egress-mode enforce` drops it. An object without `egress_mode` support applies `mode` to every check. Otherwise it observes and audits |
| Agent-skill box policy compiled from `allowed_peers` (`internal/server/agent_server.go`, `applyAllowedPeersPolicy`) | a skill box's peers, plus its model-provider domains (default `api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`, or `CONTAINARIUM_AGENT_EGRESS_DOMAINS`) and any `CONTAINARIUM_AGENT_EGRESS_CIDRS`; with the model gateway on, the gateway replaces the provider domains | Partly: gateway pinning is what would stop a box from going around the gateway scan | stored `LOG_ONLY` unless `CONTAINARIUM_AGENT_NETWORK_POLICY_ENFORCE=1`, and dropped in the kernel only when the daemon-wide switch above is armed too |
| Guardrail-gated recipe box (`DeployRecipe`, `internal/server/recipe_guardrail_gate.go`) | nothing in the kernel: the gate installs no network policy and does not check that one is in force | — | the box gets the default egress posture, which is `log_only` and never drops (`configureDefaultEgress`), unless an operator sets an enforce policy for it with `containarium network-policy set` |
| File policy (fmod_ret or BPF-LSM; `experimental/ebpf-fmodret/fmodret.bpf.c`, `internal/netbpf/filepolicy.go`) | refuses an open or exec of files listed for the box. In exec allow-list mode it also refuses executing, or mapping executable, a file that is not admitted, and opening an admitted file for writing. Mapping is never refused under a deny list alone | No. Nothing lists the guardrail drop-in, its binary or a dataset | needs the network-policy enforcer loaded, `CONTAINARIUM_THREAT_SENTRY` on and the audit store (Postgres) up; refuses only when the box's policy is `ENFORCE` **and** `CONTAINARIUM_FILE_POLICY_ENFORCE=1`; fails open on any error |
| Exec and file-open watchers (`execwatch.bpf.c`, `openwatch.bpf.c`) | nothing: telemetry for the threat sentry | No | start with the network-policy enforcer when `CONTAINARIUM_THREAT_SENTRY` is on and the audit store is up; no enforce switch is involved |
| Cgroup egress program for the coding CLI (#2370, [`coding-cli-egress-allowlist.md`](coding-cli-egress-allowlist.md)) | — | — | not shipped: only the host prerequisite checks exist (`internal/hostcheck/egress_prereq.go`) |

What this leaves open:

- **The managed hook drop-in** is tamper-evident, not tamper-proof: a box
  user with `sudo` can remove it between two coverage checks (*Managed hook
  drop-in*, *Limits*). No kernel rule protects it.
- **The gateway scan** can be skipped by a box that holds its own provider
  key, unless an enforce policy pins the box to the gateway
  ([`guardrail-inbound-and-server-policy.md`](guardrail-inbound-and-server-policy.md),
  *Known gaps*).
- **A gated consumer box** reaches whatever an IPv4 enforce policy does not
  cover, and anything over IPv6, unless the operator closes it.
- **Which hosts run with these switches armed** is configuration, not
  code, and is not recorded here.

Kernel-backed enforcement of the guardrail checks is a separate design,
#4372.

## What this does and does not prove

The attestation proves that *these bytes* are the ones *this engine* scanned
under *this policy*, and what the gate concluded. It does **not** prove the
engine was any good: detectors have recall below 100%, and "no findings" is
a measured result, not a proof. For sensitive datasets add a sampled human
review before a tenant's first ship and a configurable threshold rather than
assuming zero.

The signing key must stay with the data owner. If the consumer held it, the
consumer could attest its own input.

## Measured

A synthetic dataset (English and Traditional Chinese: payroll notes, a
support ticket, a CRM export, a call log, release notes as a hard negative)
was run through this flow with an external engine combining rules, NER and
a semantic layer. Mechanics held: zero offset mismatches across 51 findings,
stable tokens, and the re-scan converged to zero residual once the gate was
made token-aware. Recall was a function of the engine's rules pack — one
release behind, it missed every Traditional-Chinese identifier; one release
ahead, it caught all of them and still missed international phone formats,
passports and a spaced IBAN. The architecture did not change between the
two runs; the engine did. That is the division of labour this design
depends on.

## Managed hook drop-in

`containarium guardrail hook <event>` (#3761) redacts what a coding agent
gives the model, inside the box. It only protects a box if the agent loads
it, and a user-level settings file can be switched off with
`disableAllHooks`. So the daemon can install the hook as a Claude Code
**managed-settings drop-in**, which user, project and local settings cannot
disable (#3762, `internal/guardraildropin`).

This is a deliberate exception to "`code install` is user-level, with no
privileged exec": the install of the agent itself is unchanged, and only
this drop-in and its binary are written as root.

**The switch** is per box and belongs to the operator:

```
containarium guardrail dropin enable <box>     # admin
containarium guardrail dropin disable <box>    # admin
containarium guardrail dropin coverage [box]   # one box: its tenant or an admin
containarium guardrail dropin redact <box>     # its tenant or an admin; see "Redaction through the daemon"
containarium guardrail dropin trace <box> (--one-session | --off)   # admin; see below
```

(`GuardrailHookService` in `guardrail.proto`; REST under
`/v1/containers/{username}/guardrail-hook`, `/v1/guardrail/hook-coverage`,
`/v1/containers/{username}/guardrail-redact` and
`/v1/containers/{username}/trace-mode`.)

**The trace switch** (#4383) is a second per-box switch, off by default and
only settable while the hook is on. `trace --one-session` declares that the
box runs one coding agent session at a time and makes its hooks record each
prompt (never its text) and tool call for the agent task trace. It does not
add `--trace` to the drop-in: the drop-in is the same bytes in every box, and
a pinned hook binary older than the flag would reject it and block every tool
call. The daemon instead keeps an empty root-owned file,
`/usr/local/lib/containarium-guardrail/trace`, beside the pinned binary. The
hook looks for it on each run; a binary that predates it records nothing and
keeps working. The periodic check puts the file back if it is removed, and
switching the hook off removes it and clears the trace switch.
It is stored on the box's own config, so it survives a daemon restart.
A newly created box has the switch off: whoever creates boxes that must be
covered enables each one after creating it. There is no host-wide default.

**What `enable` writes**, through the daemon's root exec and file path, into
a running box and again at every start while the switch is on:

1. `/usr/local/lib/containarium-guardrail/containarium`, root-owned: a copy
   of the daemon's own binary, so the hook is pinned to the daemon's
   version. A box image carries no `containarium` binary, and a drop-in
   naming a command that does not run would block every tool. So:
   - the binary must be **statically linked** (`CGO_ENABLED=0`). A box has
     its own libc, which need not be the host's. The daemon refuses to pin
     a dynamically linked file, its own executable included. The released
     `containariumd` is built static, so a stock install pins itself and
     needs no flag (#3823; `scripts/test-release-artifacts.sh` keeps it
     that way). A daemon built with cgo on has to be pointed at a static
     `containarium` with `--guardrail-hook-binary` (the released client
     binary is one); that pinned copy is not refreshed by an upgrade, which
     swaps only the daemon. A daemon that cannot pin its binary logs a
     warning at start, and `SetGuardrailHook` answers `FAILED_PRECONDITION`
     instead of an internal error. The copy costs the binary's size on each
     box's disk;
   - after the push, the daemon **runs it in the box** twice, as the box
     user with a clean environment, and writes the drop-in only if both
     work (#3856). First `guardrail hook --help`, which proves the file
     executes there and has the hook subcommand. Then **the drop-in's own
     `PreToolUse` command line**, exactly the `args` the daemon is about to
     render (so `--engine <address>`, and `--wrap-failed-commands` when that
     option is on), with a synthetic event on stdin: a `Read` of
     `/dev/null`. The hook passes it with exit 0; a binary that rejects an
     argument exits 2 with the flag error. Exit 2 is refused, whatever the
     reason. The smoke run needs no engine and leaves no state: it uses a
     throw-away `HOME`, removed afterwards (the hook creates its state
     directory under `HOME` on every run, and the `--help` check's
     `HOME=/nonexistent` would make it fail), and it adds
     `--engine-wait=100ms`, so that an `--engine` address that answers
     nothing yet, or no engine at all, makes the hook deny the call, which
     is still exit 0, instead of waiting its default 3 s. **With no engine
     configured the answer must also be a deny decision** (#3952): the
     daemon parses the hook's `PreToolUse` answer and refuses anything
     else. A binary from before the built-in rules were removed answers
     with an empty answer (allow), scanning with those rules instead of
     failing closed; it is refused with "the hook binary did not deny with
     no engine configured; it may predate the removal of the built-in
     rules: refresh it". (A binary that cannot be smoke-run at all, a
     non-zero exit, fails the install too, with its own reason.) The same
     smoke run is repeated once per box and daemon run against the
     installed binary, so a box that already holds such a binary (with
     files that otherwise match) is not reported as denying. Only a
     definite answer is acted on: if the hook ran, exited 0 and did not
     deny, the check asks for a repair, the reinstall fails the same way,
     and the box reports `NOT_COVERED_NOT_INSTALLED` with no drop-in, so
     its client runs with no guardrail hooks until the copy is refreshed.
     If the run could not complete (non-zero exit, cannot run, timeout),
     the drop-in is left in place, the box reports `UNKNOWN` ("could not
     verify ... the existing drop-in was left in place"), and the next
     check tries again with backoff (after one check interval, then twice
     as long each time, up to an hour or the interval if longer; inside the
     wait no command runs). The failure is logged once per change, and
     after 3 consecutive attempts the detail starts "could not verify for N
     checks". Nothing is remembered until a run completes, which clears the
     wait. The retired unit's removal does not wait for the re-check. The
     re-check comes after the client check, so a box whose client is below
     the minimum reports `NOT_COVERED_CLIENT_TOO_OLD` first and, if its
     files already match, keeps its drop-in naming whatever binary is
     installed (one that allows, too) until the client is upgraded and the
     re-check runs. With an engine configured only the exit status is
     checked, as before. The binary's version is **not** compared;
     what the drop-in asks for is what is checked, so it keeps working when
     a flag is added. If either run fails, the box reports
     `NOT_COVERED_NOT_INSTALLED` with the reason, which carries the
     binary's own error text (for example `unknown flag:
     --wrap-failed-commands`), and is left with no drop-in, including one
     from an earlier install. **A pinned copy (`--guardrail-hook-binary`)
     must be at least v0.142.0 when `--guardrail-hook-wrap-failed-commands`
     is on**, the first release with `--wrap-failed-commands`; with the
     option off an older copy still installs. The smoke run enforces this:
     refresh the pinned copy after an upgrade that adds a flag. A copy that does
     not know the event `PostToolUseFailure` installs too; it exits 2 there, the
     agent adds that error beside the output of each failed command, and nothing
     else changes. The daemon logs a warning when it installs such a copy; the
     box can still report `COVERED`. Refresh it as well.
2. `/etc/claude-code/managed-settings.d/containarium-guardrail.json`:
   - one **exec-form** hook (`command` plus `args`, no shell) for each of
     `SessionStart`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure`,
     `PostToolBatch`, `UserPromptSubmit` and `InstructionsLoaded`;
   - `--engine <address>` in each hook's `args`: `--guardrail-hook-engine`,
     or `unix:///run/containarium-engine/engine.sock` when
     `--guardrail-hook-engine-unit` names a unit. Without it the hook has
     no engine, so guardrails are not configured and it denies every tool
     call: the default since #3952;
   - with `--guardrail-hook-wrap-failed-commands` (**off by default**,
     #3851), `--wrap-failed-commands` as its own element in the
     `PreToolUse` hook's `args`, and in no other hook's. It turns on the
     failed-command wrapper described in the `PreToolUse` row above, with
     that row's gate: the wrapper applies only where Claude Code will run
     the wrapped command. **The drop-in grants no `Bash` allow**, so the
     option alone wraps nothing, outside `bypassPermissions`, in a session
     whose rules are narrower than all of Bash. For a box to be covered,
     an operator must set one of:
     `bypassPermissions` as the agent's permission mode; or, under
     `default`, `acceptEdits` or `dontAsk`, an allow of `Bash` or
     `Bash(*)` in the managed settings, the box user's settings or the
     project's settings (when the managed settings set
     `allowManagedPermissionRulesOnly`, only the managed settings count for
     this allow). In every mode the wrapper stops if any settings file has a
     `Bash` ask rule or cannot be parsed. The managed files the hook reads
     are `managed-settings.json` and the `managed-settings.d/*.json`
     drop-ins beside it in Claude Code's system directory, on macOS
     (`/Library/Application Support/ClaudeCode/`) as on Linux
     (`/etc/claude-code/`); Claude Code's managed-settings page documents
     the drop-in directory for both (read 2026-12-16). That veto is not narrowed by
     `allowManagedPermissionRulesOnly`: an ask rule in a file the session
     itself ignores still counts, because that errs toward not wrapping.
     Under `bypassPermissions` the `--allowedTools` and `--settings` flags
     make no difference. Sessions in `plan` or `auto` mode are never
     wrapped (for `auto` this is the current truth, not a measured one: with
     a stub endpoint the wrapped command went to auto mode's safety check,
     which the stub cannot serve; whether a real account's check approves it
     is not yet checked live, tracked in #4367, so `auto` keeps the
     failed-command gap until it is), and under the other modes a session given rules only through
     those two flags is not wrapped either. Changing
     the option changes the drop-in's bytes: the coverage check reads a box
     installed under the other setting as "from an earlier daemon
     configuration" and repairs it, in both directions;
   - `onFailure: "block"` and an explicit timeout on each
     (`--guardrail-hook-timeout`, default 15 s);
   - `env.CLAUDE_CODE_DISABLE_FILE_MENTIONS=1`, so an `@`-mentioned file is
     read through the `Read` tool, where the hook sees it, instead of being
     inlined with no tool call;
   - `env.CLAUDE_CODE_DISABLE_ATTACHMENTS=1`, only with
     `--guardrail-hook-disable-attachments` (**off by default**): the client
     then adds no changed-file notes, which no hook sees (see "What the hooks
     do not cover" for what else it turns off). Changing the option repairs
     boxes, as for the wrapper option.

   It sets nothing else: no `allowManagedHooksOnly`, no `forceLoginMethod`,
   no `forceLoginOrgUUID`. Any other managed policy in the box is left as it
   is. Managed hooks also fire under `--bare`.

Root's writes do not follow a link the box user placed. The directories
written into (the three above) must be real directories owned by root and
closed to group and others, or the install refuses and says which one is
not. Each file is
written under a temporary name in its directory and renamed into place,
which replaces a link at the final path and never exposes a half-written
file.

Running sessions pick a change up at their next tool call; nothing is
restarted.

**Timeouts.** The deadline that applies to a scan is the hook's own: it
waits up to 3 s for the engine and gives one scan 2 s by default, sending
a tool result or a prompt of any size (`InstructionsLoaded`, which only
records, sends at most 16 KiB). A separately packaged engine service's own per-scan deadline, 10 s,
is longer and is never reached from a hook. The hook timeout in the drop-in,
15 s by default, is the outer limit: in the common case the hook answers
for itself, with a reason the model sees, well inside it. It does not
bound the worst case. An event that scans many results one after another
(`PostToolBatch` after a large batch of slow scans) can pass 15 s, and the
client then kills the hook and blocks the turn. Raise
`--guardrail-hook-timeout` if that happens.

**Engine service.** The daemon installs no engine (#3952). Once it runs, the
hook denies every tool call while it has no engine, or its engine is not
ready, so a box with the drop-in and no engine is blocked: that is the
fail-closed default. A box whose client is too old or whose hooks are not
firing may be running unguarded instead; coverage tells which. `--guardrail-hook-engine-unit` names your engine's
unit:

| `--guardrail-hook-engine-unit` | The daemon | Drop-in's `--engine` |
| --- | --- | --- |
| empty or `none` (default) | installs no engine and checks no unit | `--guardrail-hook-engine` if set; otherwise none, and the box reports `NOT_COVERED_ENGINE_NOT_CONFIGURED` |
| a unit name | installs nothing; checks that the unit is active and the socket opens for each hook user | `--guardrail-hook-engine` (default `unix:///run/containarium-engine/engine.sock`) |
| `--guardrail-hook-engine-host-socket` (#4065) | attaches a proxy socket from each hook-on box to its tenant's engine on the host and checks that engine's socket on the host; installs no engine and checks no unit in the box | the box socket `unix:///usr/local/lib/containarium-guardrail-engine/engine.sock`; do not combine with the two flags above |
| `builtin` (retired) | read as empty, with a warning at start | as for empty |

**Upgrading from the built-in engine** (#3767 up to #3952). Those daemons
installed `containarium-guardrail-reference-engine.service`, running the
in-tree reference rules engine, which was removed. Its command (`guardrail
engine serve` without `--mock`) now refuses to start. Default, per #3951
and pending owner confirmation, **fail closed**: at a box's next check (the
periodic check sees the drop-in from the earlier configuration and updates
it) the daemon

1. writes the drop-in again, now naming no engine (unless you named one),
   so the box keeps its hooks. With no engine named, once they run they
   deny every tool call (a pinned hook binary that does not deny is
   refused, see above); with an engine named, they scan through it;
2. after the check that follows, stops, disables and deletes the retired
   unit. Only that removal runs, never a reinstall. A failure is logged
   once per box (again only if the error changes); the unit cannot start,
   and the removal is tried again after one check interval, then after
   twice as long each time, up to an hour, or the check interval if longer.
   Success clears the wait. A box
   whose check reports a change the daemon did not make (`TAMPERED` with
   no repair) is left alone, retired unit included;
3. records the install without a unit hash, and reports the box
   `NOT_COVERED_ENGINE_NOT_CONFIGURED` (or `NOT_COVERED_CLIENT_TOO_OLD` /
   `NOT_COVERED_HOOKS_NOT_FIRING`, which are checked first), never `COVERED`. Nothing in that
   state is the daemon's to repair, so the periodic check does not
   reinstall on every tick.

Once their hooks run, those boxes deny every tool call, so agent work there
is blocked until an engine is configured, or until the hook is switched off
for the box with `containarium guardrail dropin disable <box>`. A box whose
client is too old or whose hooks are not firing may be running unguarded
rather than blocked; coverage tells which (`NOT_COVERED_CLIENT_TOO_OLD`,
`NOT_COVERED_HOOKS_NOT_FIRING`). `guardrail dropin enable` with no engine configured
does the same on purpose (an owner decision of #3952, rather than refusing
to enable): it installs the hooks, which deny, and prints a warning. The
`guardrail` group, the `containarium-guardrail` user and the box and run
users' membership are left: the group may be shared with your engine, and
membership grants nothing but an engine's socket. The retired unit's name
is refused as an operator's unit.

With an operator's unit, installing it, and adding the box user to the
group that may open its socket, is the operator's job. The hook runs as the
box user, so the check tests the socket as that user rather than trusting
the unit's state.

**`disable` is the break-glass.** `onFailure: "block"` reads no setting: if
the hook binary or the engine is broken, every tool call in the box is
blocked, switch or no switch. Removing the drop-in is what ends that, so the
file exists only while the switch is on, and `disable` removes it whatever
state the binary is in. A retired built-in engine unit that cannot be
removed does not fail `disable`: it is logged, the binary directory is
removed and the switch is cleared. On a stopped box the removal is recorded and done
when the box next runs.

**The coverage check** runs every 5 minutes
(`--guardrail-hook-check-interval`) on running boxes that have the switch
on, as root from outside the box user's control. It reports one
`GuardrailHookCoverage` value per box:

| Value | Meaning |
| --- | --- |
| `COVERED` | Everything below holds. `client_installed` says whether a client was found: `COVERED` with none means the drop-in is in place and nothing would run without it, not that hooks were seen firing. |
| `NOT_COVERED_FEATURE_OFF` | The switch is off. |
| `NOT_COVERED_NOT_INSTALLED` | The drop-in, the hook binary or one of their directories is missing, or the daemon could not install them (a directory it refuses to write into; a binary that does not run in the box). |
| `NOT_COVERED_TAMPERED` | A change the daemon did not make: the drop-in or the binary differs in content, is not a regular file, is not owned by root, or is writable by group or others; one of the directories is; another file in `/etc/claude-code/` or `managed-settings.d/` sets `disableAllHooks` (a second managed file does turn the hooks off, whichever sorts first), or cannot be checked because it is a link, a FIFO or over 1 MiB. |
| `NOT_COVERED_CLIENT_TOO_OLD` | Claude Code is older than `--guardrail-hook-min-client-version` (default 2.1.326, the oldest version this was tested on; the documented floors of the settings used put the true minimum at 2.1.299 or later). The client is looked for in the installers' usual places and on a default `PATH` for the box user, then among running `claude` processes. Its version is read as the box user, with a clean environment and no login shell, and only when the binary changed. |
| `NOT_COVERED_ENGINE_NOT_RUNNING` | The unit `--guardrail-hook-engine-unit` names is not active, or the engine's socket is missing or cannot be opened by the box user or the agent's run user (for example, the user is not in the socket's group). The detail says which. The engine is the operator's; the daemon does not touch it. With `--guardrail-hook-engine-host-socket`: the box has no usable tenant label, its tenant's host socket is missing, linked, not root-owned, under a directory others can write, or has nothing accepting connections, or the proxy device could not be attached (the detail says which; #4065). |
| `NOT_COVERED_ENGINE_NOT_CONFIGURED` | The daemon names no engine address (#3952): guardrails are not configured. For a checked box: the drop-in and binary are in place, nothing has been changed, the client meets the minimum version (a client below it reports `NOT_COVERED_CLIENT_TOO_OLD` instead), and no long-running client process is without a hook stamp (that reports `NOT_COVERED_HOOKS_NOT_FIRING`, as with an engine; the hooks write stamps with no engine too). The firing check runs even when the client lookup finds no client, since it can miss one the process list still shows. The client fields are filled. The detail says only what is known, in this order: hooks seen firing (each one that runs denies the tool call or refuses the prompt); else no client found and none running long enough to tell; else no client session long enough yet to show they fire. For a box that is stopped or not checked yet, the daemon reports this value without looking into the box: no check time, client not known (the coverage table's CLIENT column says `not checked`). The default, and the state of a box upgraded from the built-in engine. Not repaired: configure an engine. Separately from this value, every box the daemon reports carries `engine_not_configured` while no engine is configured, whatever its coverage; `guardrail dropin enable` warns from it. |
| `NOT_COVERED_HOOKS_NOT_FIRING` | A `claude` process has run for more than a few minutes with no hook stamp since it started. Every hook invocation touches a stamp for its client process under the box user's `$XDG_STATE_HOME/containarium-guardrail/stamps/`; the daemon compares them with process start times from `ps`. This catches what the file checks cannot, such as a higher-ranked managed settings source that makes the client skip the drop-in. |
| `UNKNOWN` | With an engine configured: not checked yet, or the box is stopped. Either way: the check could not run. A failure after the client step keeps the client fields it found. With no engine configured, also the once-per-run re-check of the hook binary when its run could not complete: the drop-in stays in place, the retired unit is still removed, and the re-check is retried with backoff (one interval, then doubling up to an hour or the interval if longer); after 3 such checks the detail starts "could not verify for N checks". |

Two more fields refine that value (#4578); the `--json` output and the API
carry them, the table does not.

- `cause` says why a checked box is not covered.
  `SERVER_MANAGED_SETTINGS_SHADOW`: the hooks are not firing and the process
  has no stamp at all, so a server-managed setting appears to hide the
  drop-in (inferred; the client's settings source is not read).
  `HOOK_RUNNER_STALE`: the hooks are not firing and there is only a stamp
  older than the process. Any other not-covered result is `UNDETERMINED`,
  including a stamp that could not be looked up (the process has no absolute
  `HOME` or `XDG_STATE_HOME`, or `stat` failed with something other than "no
  such file") and a process that exited during the check. A covered or
  unchecked box has none.
- `surfaces_seen` says which `claude` processes were running at the check, by
  owner: `AGENT_RUN` (the agent's run user), `INTERACTIVE` (the box user) or
  `NONE_SEEN`. It is filled whenever the process list was read, also when a
  later step left the coverage `UNKNOWN`. It is empty when the list was not
  read, or when the only such processes belong to other users.

The process list asks for pid, elapsed time, owner and process name, never a
command line. For a client past the grace period the check also reads that
process's environment to find its stamp; no environment value is returned.

The `dropin coverage` table's CLIENT column shows the client version found
(`-` when a client was found but its version not read). It shows `unlocated`
for `NOT_COVERED_HOOKS_NOT_FIRING` when the client lookup found no client but
a client process is running, and `none` when the check reached the client
step and found no client. It shows `not checked` when the client was not
looked at (never checked, box stopped, or a coverage that stops before the
client step). Two cases the response cannot tell apart yet are shown as
`none` and `not checked` respectively: a "seen firing" box with no client
found, and an `UNKNOWN` from a failure after the client step with no client
found.

A missing or changed daemon file is reported at the check that sees it and
then installed again. Another managed file is reported and never deleted:
it is not the daemon's.

A daemon upgrade changes the pinned binary, and a flag change the drop-in
(as does the upgrade past #3952 for a box that had the built-in engine).
That is not tampering. The daemon records the hashes of what it last
installed on the box's config, on the host where the box user cannot edit
it; files that match that record are replaced at the next check and the
box is reported as it is after the update.

Every command the daemon runs in a box has a deadline
(`--guardrail-hook-exec-timeout`, default 10 s), enforced inside the box
and again on the daemon's side, and only regular files are opened: much of
what the check looks at is chosen by the box user. A check that times out
reports `UNKNOWN`. Boxes are checked one after another, each under its own
lock. Switching a box off takes no lock at all, so the break-glass never
waits behind a check, of that box or any other.

The check execs and reads; it writes nothing into the box, and nothing
into its config unless it had to install again. Auto-sleep decides on
recorded network traffic and the last-start stamp only, so a check is not
activity, and stopped boxes are skipped, never woken.

**Limits.** This is tamper-evident, not tamper-proof:

- A box user with `sudo` can remove or change the drop-in, the binary or
  the engine between two checks, and put them back before the next.
- The stamp is written by the box user, so it can be forged.
- A sample every few minutes misses a session shorter than the grace period.
- A stopped engine is seen; an operator's engine replaced by a no-op on the
  same unit is not.
- Any long-lived process named `claude` is expected to run hooks. One that
  never does (a session left at the sign-in screen, the agent run as a
  server for another tool) reads as `NOT_COVERED_HOOKS_NOT_FIRING`. Not yet
  checked on a box.
- Only `disableAllHooks` is looked for in other managed files. Another
  managed file can also set `CLAUDE_CODE_DISABLE_FILE_MENTIONS` back.
- The socket is tested with a fresh process of the box user. A session that
  was already running when the user joined the socket's group keeps its old
  groups, and its tools are denied until it is restarted. That includes the
  first `enable` on a box where `claude` is already running: the daemon adds
  the user to `guardrail` then, and that session must be restarted.

## Open

- Attestation key custody beyond a file: the owner's KMS, or the platform's
  KMS broker (`docs/security/KMS-BROKER-DESIGN.md`) for operators who want
  it brokered. Key rotation and revocation have no story yet.
- A `ship` verb composing apply → transfer, and the consumer recipe, once a
  real engine is available to measure against.
- TLS on the engine link for an engine that is not on loopback.
