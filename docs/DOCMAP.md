# Doc map

One row per page (or per section of a long page). `Sources` are the paths,
routes, commands and config keys the section makes claims about — globs
allowed. `Verified` is the commit the section was last checked against;
`/writer-docs audit` diffs the sources since then
(`git diff --stat <verified>..HEAD -- <sources>`), re-runs the section's
commands, and checks every flag against `--help`.

Status: 🟢 verified on `Verified` · 🟡 verified statically only (flags,
links, code) — the commands need a fresh VM to run · 🔴 stale (issue
linked) · 🔴 unverified (no commit on record) · ✎ editorial (prose with
no code to diff; checked for links only).

| Page | Section | Sources | Figures | Verified | Status |
|------|---------|---------|---------|----------|--------|
| README.md | Header, badges | `go.mod`, `LICENSE`, `docs/images/quickstart.gif` | — | `106a18b3` | 🟢 |
| README.md | Choose your path · Why an agent runtime? | — | — | `106a18b3` | ✎ |
| README.md | Quick start (steps 1–3) | `hacks/install.sh`, `hacks/install-cli.sh`, `internal/cmd/quickstart.go`, `internal/cmd/ssh_config.go`, `internal/cmd/code.go`, `internal/cmd/list.go`, `internal/agentbox/**`, `cmd/agent-box/**` | — | `106a18b3` | 🟡 |
| README.md | After your first box | `internal/cmd/code*.go`, `internal/cmd/expose_port.go`, `internal/cmd/quickstart.go`, `docs/integrations/pi.md` | — | `106a18b3` | 🟡 |
| README.md | The four primitives | `internal/agentbox/**`, `internal/mcp/**`, `cmd/mcp-server/**`, `internal/cmd/*.go`, `docs/SENTINEL-DESIGN.md` | — | `106a18b3` | 🟢 |
| README.md | Architecture (diagram, env-var table) | `internal/gateway/**`, `internal/server/**`, `internal/secrets/**`, `internal/audit/**`, `docs/MULTI-POOL.md`, `docs/security/OPERATOR-SECURITY-RUNBOOK.md`, env `CONTAINARIUM_REQUIRE_IMAGE_DIGEST` `CONTAINARIUM_VERIFY_IMAGE_DIGEST` `CONTAINARIUM_ALLOWED_IMAGE_REGISTRIES` `CONTAINARIUM_KMS_BACKEND` `CONTAINARIUM_REQUIRE_ENVELOPE` `CONTAINARIUM_POSTGRES_URL_FILE` `CONTAINARIUM_POSTGRES_PASSWORD_FILE` `CONTAINARIUM_WAKE_TRUSTED_PROXIES` | — | `106a18b3` | 🟢 |
| README.md | How it's different · Comparison FAQ · Use cases · In the wild | — | — | `106a18b3` | ✎ |
| README.md | What's in the box | `internal/cmd/daemon.go` (`--runtime`), `internal/gateway/webui.go`, `docs/KIND-QUICKSTART.md`, `docs/K8S-AGENT-BOX-RUNTIME-DESIGN.md`, `docs/WINDOWS-VM-SETUP.md`, `terraform/modules/containarium/**` | — | `106a18b3` | 🟢 |
| README.md | CLI reference (essentials) | `internal/cmd/create.go`, `internal/cmd/list.go`, `internal/cmd/info.go`, `internal/cmd/delete.go`, `internal/cmd/expose_port.go`, `internal/cmd/route*.go`, `internal/cmd/passthrough*.go`, `internal/cmd/ssh_config.go`, `internal/cmd/token*.go` | — | `106a18b3` | 🟢 |
| README.md | Deployment · System requirements | `hacks/install.sh`, `hacks/README.md`, `terraform/gce/**`, `cmd/containariumd/**` | — | `106a18b3` | 🟡 |
| README.md | API | `internal/gateway/gateway.go`, `internal/cmd/daemon.go`, `api/swagger/containarium.swagger.json` | — | `106a18b3` | 🟢 |
| README.md | Hardening notes | `internal/agentbox/sandbox.go`, `terraform/gce/**` | — | `106a18b3` | 🟢 |
| README.md | Status · Roadmap · Contributing · License · Acknowledgments · Support | `CLAUDE.md`, `LICENSE`, `CONTRIBUTING.md` | — | `106a18b3` | ✎ |
| docs/OPENSANDBOX-COMPARISON.md | Comparison table and lists | `docs/security/CLAIMS.md`, `proto/containarium/v1/sandbox.proto`, `proto/containarium/v1/backup.proto`, `internal/server/sandbox_server.go`, `internal/auth/**`; upstream OpenSandbox at `b437b312` | — | `1ea1cdd9` | 🟡 |
| docs/architecture/deployment-modes.md | Components, three deployment-mode diagrams (hosted, BYOC, air-gapped), trust boundaries, host prerequisites, sizing (TBD) | `internal/cmd/daemon.go`, `internal/server/dual_server.go`, `internal/cmd/sentinel.go`, `internal/sentinel/**`, `internal/cloud/**`, `internal/auth/**`, `internal/secrets/**`, `internal/hostcheck/**`, `hacks/install.sh`, `hacks/install-cli.sh`, `hacks/offline-install/install.sh`, `pkg/core/incus/**`, `pkg/core/network/portforward.go`, `internal/app/caddy_types.go`, `internal/config/byoc.go`, `internal/config/k8s.go`, `charts/containarium-k8s/Chart.yaml`, `docs/TUNNEL-REVERSE-PROXY.md`, `docs/BYOC-BACKEND-BRINGUP.md` | 3 Mermaid diagrams, parsed with `mermaid@11.4.1` | `4f80e12f` | 🟡 |
| docs/architecture/guardrail.md | `containarium guardrail chat` (flags, exit statuses 0 / 3 / 1, paste handling, restart rule) | `internal/cmd/guardrail_chat.go` | — | — | 🔴 unverified (new command; user-facing page still to be written) |
| docs/architecture/guardrail.md | `containarium guardrail flush` and the findings sink (spool rename to `findings.sending`, flush lock, `flush.error`, the not-enforcing stamp, the run-end flush) | `internal/cmd/guardrail_flush.go`, `internal/guardrailhook/sink.go`, `internal/guardrailhook/flushlock*.go`, `internal/guardrailhook/spoollock*.go`, `internal/server/box_run_start.go` (`runEndFlush`) | — | — | 🔴 unverified (rows on the release verification ticket; real-server behaviour not yet checked) |
| docs/security/CLAIMS.md | Claim → evidence table | `internal/audit/**`, `internal/modelgateway/**`, `internal/server/privileged_policy.go`, `internal/server/image_digest.go`, `internal/server/network_policy_enforcer.go`, `docs/security/multi-tenant-isolation.md` | — | `f78fa547` | 🟡 |
| docs/security/DATA-FLOW-AND-RETENTION.md | Retention classes, legal holds, the dry-run report, audit trail, known limits, store inventory | `proto/containarium/v1/retention.proto`, `internal/retention/**`, `internal/server/retention_server.go`, `internal/cmd/retention.go`, `internal/server/agent_task_store.go`, `internal/server/crew_run_store.go`, `internal/server/run_journal_reaper.go`, `internal/traffic/**`, `internal/audit/**`, `docs/PROOF-PACK.md` | — | — | 🔴 unverified (new page, #2875) |
| docs/security/DATA-FLOW-AND-RETENTION.md | Every day count (class defaults, window cap, inventory enforced defaults); evidence bundles not stored by the daemon | `internal/retention/store.go`, `internal/retention/sweeper.go`, gated by `internal/retention/docfigures_test.go`; decision on #2879 | — | `2a69ebbb` | 🟢 |
| hacks/offline-install/docs/INSTALL.md | Air-gapped install, whole page | `hacks/offline-install/install.sh`, `scripts/bundle/build-bundle.sh`, `.github/workflows/release.yml` (`build-bundle`, `sign-release`), `hacks/offline-install/docs/VERIFY.md`, `internal/cmd/service.go`, `internal/cmd/create.go`, `internal/cmd/root.go`, `internal/cmd/daemon.go`, `hacks/runner/install.sh`; no version pinned, gated by `scripts/ci/check-offline-install-version.sh` | — | `4f80e12f` | 🟡 (bundle contents listed from the latest release; install not run) |
| docs/UPGRADE-AND-ROLLBACK.md | Mechanisms, who can do what, upgrade, checks, rollback, RTO/RPO, supported-release policy | `internal/cmd/backends_upgrade.go`, `internal/cmd/backends_versions.go`, `internal/cmd/upgrade_watchdog.go`, `internal/server/upgrade_watchdog_unit.go`, `internal/server/upgrade_watchdog_main.go`, `internal/server/upgrade_watchdog_health.go`, `internal/server/upgrade_watchdog_address.go`, `internal/server/upgrade_record.go`, `internal/server/autoupdate.go`, `internal/server/github_upgrade.go`, `internal/server/container_rollback.go`, `internal/server/container_snapshot.go`, `internal/server/backup_server.go`, `internal/cmd/backup_restore.go`, `scripts/deploy-binary.sh`, `scripts/containarium-backup.timer`, `scripts/ci/helm-install-upgrade.sh`, `scripts/setup-ssh-container-proxy.sh`, `terraform/modules/containarium/scripts/startup-spot.sh`, `SECURITY.md` | — | — | 🔴 unverified (new page, #2563; flags and links CI-checked, no drill run) |
| docs/DRILL-RECORD-TEMPLATE.md | Drill record template | `docs/UPGRADE-AND-ROLLBACK.md` | — | — | ✎ |
| docs/security/SSH-PQ-CRYPTO-INVENTORY.md | SSH hybrid-PQ KEX policy, verification, SSH/TLS/signing inventory, migration plan | `pkg/core/sshcrypto/**`, `internal/sshconfig/generate.go`, `internal/sshconfig/kexprobe.go`, `internal/mcp/sshexec.go`, `internal/runner/installer_ssh.go`, `pkg/core/sshdpolicy/**`, `images/sshpiper/Dockerfile`, `images/agent-box/**`, `terraform/*/scripts/startup*.sh`, `internal/server/*pki*.go`, `internal/sentinel/tunnel_*.go`, `internal/sshkey/**`, `internal/mcp/sshkey.go`, `internal/auth/**`, `internal/modelgateway/token.go`, `internal/guardrail/attest.go`, `internal/coderun/approval.go`, `pkg/core/catalogsig/**`, `pkg/core/sdlcskills/signature.go`, `pkg/core/secrets/**`, `go.mod` (`golang.org/x/crypto`) | — | — | 🔴 unverified (new page; loopback checks only, sentinel sshpiperd not checked) |
| docs/BOX-LOGS.md | Reading, flags, cursor, statuses, limits | `proto/containarium/v1/box_logs.proto`, `internal/boxlogs/**`, `internal/server/box_logs.go`, `internal/cmd/logs.go`, `internal/mcp/tools.go` (`box_logs`) | — | — | 🔴 unverified (new page, #3643; unit-tested, not yet run against a live box) |
| docs/MCP-INTEGRATION.md | Token minting, roles and scopes, rotation, hardening, production setup | `internal/cmd/token.go`, `internal/auth/scopes.go`, `internal/auth/token.go`, `internal/auth/authz.go`, `internal/server/*_server.go` (admin-role gates), `internal/mcp/config.go`, `internal/mcp/client.go`, `internal/mcp/tool_allowlist.go`, `internal/mcp/tools.go` (`toolScopeAssignments`), env `CONTAINARIUM_STRICT_SCOPES`; examples and scope table gated by `internal/cmd/token_docs_test.go`, `internal/mcp/scope_docs_test.go` | — | `163502aa` | 🟡 (token sections only; not run against a daemon) |
| docs/MCP-QUICKSTART.md | Daemon start, token minting, client config | `internal/cmd/token.go`, `internal/cmd/daemon.go`, `internal/mcp/config.go`, `internal/mcp/client.go`; examples gated by `internal/cmd/token_docs_test.go` | — | `163502aa` | 🟡 (token sections only; not run against a daemon) |
| mcp-registry-submission/README.md | Prerequisites, configuration, security | `internal/cmd/token.go`, `internal/cmd/daemon.go`, `internal/mcp/config.go`; examples gated by `internal/cmd/token_docs_test.go` | — | `163502aa` | 🟡 (token sections only; not run against a daemon) |
| docs/SSH-JUMP-SERVER-SETUP.md | §6 Live authorization (`ssh-authz-keys`, `--daemon-uid`, the listener check) · §7 `hostharden block-tenant-loopback` (default-on, `--disable`/`--enable`) | `internal/cmd/ssh_authz_keys.go`, `internal/cmd/hostharden.go`, `internal/hostharden/tenant_loopback.go`, `internal/hostharden/tenant_loopback_default.go`, `internal/server/tenant_loopback_default.go`, `internal/egressproxy/loopback_owner.go`, `pkg/core/container/jump_server.go` (`joinTenantGroup`) | — | — | 🔴 unverified (§6 listener check and §7 added in #4554, §7 metadata rules in #4580; the rules were applied on real Ubuntu hosts; the default-on and opt-out paths have not been run on one) |
| docs/REST-API-QUICKSTART.md | Generate API token, token expiry and generation examples | `internal/cmd/token.go`, `internal/auth/token.go` | — | `163502aa` | 🟡 (token sections only; not run against a daemon) |

## Run evidence

Executed (not just `--help`-checked) on a fresh Ubuntu 24.04 box on the
hosted cloud, 2026-10-15, against the released **v0.103.3** binary. The box
was deleted afterwards.

| Command | Result |
|---------|--------|
| `curl -fsSL …/hacks/install-cli.sh \| sudo bash` (README step 2, variant B) | ✅ installed `containarium-linux-amd64`, reported `Installed: Containarium v0.103.3` |
| `containarium version` | ✅ `Containarium v0.103.3` |
| `containarium {passthrough,audit,daemon,doctor} --help` | ✅ each reports it lives in `containariumd` on the host |
| every verb and flag the README uses (`quickstart`, `ssh-config sync`, `code run/install`, `token refresh/generate`, `passthrough-route add`, …) | ✅ present on the released binary |

Sections marked 🟡 above have every flag, link and config key checked but
not every command run.
