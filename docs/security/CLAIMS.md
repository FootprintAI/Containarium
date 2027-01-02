# Security claims and the evidence behind them

Every security statement in the README and the product docs should be backed by
code, a test, or a design note that says so. This table lists the claims the
README makes, what actually backs each one, and what is **not** true by default.
It is the place to check before repeating a claim in a deck, a questionnaire or
a README edit.

Status values:

- **Backed**: on by default and enforced in code; the evidence column says where.
- **Opt-in**: real and shipped, but off until an operator turns it on.
- **Scoped**: true for a narrower thing than the wording suggests.
- **Design only**: a design note specifies it; no code or test in this
  repository enforces it. Do not state it as shipped.
- **Not verified**: no evidence was found in the pass that produced this page.
  That is not a statement that it is false; it means do not repeat it without
  checking.

Last reviewed against `main` for #2558. When you add a claim anywhere, add a row
here with a link, or word the claim so it does not need one.

## Isolation

| Claim | Status | Evidence and caveats |
| --- | --- | --- |
| Boxes run in unprivileged LXC containers, so container root is not host root. | **Scoped** | Unprivileged is the default. `enable_podman=true` makes the container privileged with an unconfined AppArmor profile, and the default authorization policy (`CONTAINARIUM_PRIVILEGED_PODMAN_POLICY` unset = `admin-only`) limits it to admins. Set `disabled` to remove it entirely; `all` lets any caller with create permission request it. `internal/server/privileged_policy.go`. |
| Tenants are isolated from each other on the network. | **Not true by default** | Tenants share one bridge with no isolation keys set. Tenant-to-tenant isolation exists only where the operator has armed the eBPF enforcer **and** authored an enforce-mode policy for each tenant. [`multi-tenant-isolation.md`](multi-tenant-isolation.md) records the assessment and the default state per layer. |
| Tenants cannot reach core infrastructure (platform Postgres, metrics). | **Opt-in** | Core-infra guard (`internal/coreguard`). Since #2347 it is on unless `CONTAINARIUM_CORE_GUARD=off`; whether it is in `enforce` mode depends on the deployment. See the status table in `multi-tenant-isolation.md`. |
| Per-tenant eBPF egress policy. | **Opt-in** | `internal/server/network_policy_enforcer.go`; needs the BPF object and enforce mode. The default posture is staged default-deny (#2577): a tenant with no stored policy now runs a default allow-list in `log_only` (observe-only, nothing is dropped), and `enforce` is armed per tenant later. Do not claim "default-deny egress" until the CI proof from stage 4 exists. |
| Denied egress is audit-logged. | **Opt-in, scoped** | Every deny event the enforcer receives is written to the audit log as `network_policy.deny_dropped` or `network_policy.deny_logged` (observe-only), with `network_policy.signature_match` and `network_policy.virtual_patch` for the other reasons (`denyAuditEntry` in `internal/server/network_policy_enforcer.go`). Covered by `TestOnDenyEvent_FollowsProgramVerdict` and `TestDenyAuditEntry_SignatureRecordsVerdict` (`internal/server/network_policy_deny_verdict_test.go`), which check the action, resource and recorded verdict of the audit entry. Caveats: only for tenants whose eBPF enforcer is armed (see the previous row); the write is skipped when the enforcer has no audit store and a failed write is logged, not retried; no test drives the write into a real audit store. Deny events also feed `internal/threatdetect`. |
| A listed file cannot be opened or executed by an unlisted program inside a box whose policy is ENFORCE on a backend with the switch set. | **Opt-in, scoped** | A BPF program on the file-open and exec security hooks (BPF-LSM where `bpf` is in the kernel's LSM list, otherwise fmod_ret on `security_file_open` and `security_bprm_check`; `security sentry status` names which) returns EPERM for a listed file, matched by cgroup, device and inode, so a hardlink or a rename of it is refused too; a program on the entry's allow list (matched by its own inode, never its name) still reads it. Two opt-ins are needed: the box's policy mode ENFORCE (`containarium security file-policy set --mode enforce`) and `CONTAINARIUM_FILE_POLICY_ENFORCE=1` on the daemon; with either missing, matches are recorded, not refused (`internal/netbpf/filepolicy.go`, `internal/server/file_policy_watcher.go`). Evidence: `TestFilePolicy_*` in the `ebpf-load` lane (real kernel: open, hardlink, rename, exec and both io_uring opens refused, unlisted targets unaffected) and the `file-policy-e2e` lane (`scripts/file-policy-e2e.sh`: a real box, the real daemon, a second box unaffected, LOG_ONLY records without refusing). **Not covered:** descriptors opened before the file was listed, a copy made before listing, code injected into an allowed program, nested overlay mounts, files whose file system reports a device other than their mount's (an overlay whose layers span file systems, #4055; a btrfs volume mounted into a box, #4144), which the daemon reports as not enforceable in its log, the interval before the next reconcile pass (10 s), and daemon downtime (the hooks detach when the daemon exits and fail open). It stops unlisted programs, not a determined box owner who can run code inside an allowed one. The feature reports `unavailable (<reason>)` in `security sentry status` on a kernel without the hooks, and fails open there. **Unavailable for boxes on btrfs pools** (any box whose root file system is btrfs, #4144): a btrfs subvolume reports its own device, not the one the hooks see. The deny list refuses nothing there; an armed exec allow list behaves differently, see the next row. `security sentry status` names each such running box (`file-policy: unavailable for <container>`). The effect is expected from kernel behaviour and not yet checked on a real btrfs pool. |
| A box with an exec allow list runs only the admitted programs and their libraries: a copy is refused, also through the dynamic loader. | **Opt-in, scoped** | Same two opt-ins and BPF hooks, plus two on executable memory backed by a file (mapping it, and `mprotect` adding execute), including a read mapping the kernel makes executable itself; files are pinned by SHA-256 (`scripts/file-policy-e2e.sh`, `internal/netbpf` load tests, among them `TestFilePolicy_AllowListRefusesMakingAMappedCopyExecutable` and `TestFilePolicy_AllowListRefusesAReadMappingThatImpliesExec`). Fails open if the daemon stops. **Unavailable for boxes on btrfs pools**, like the row above (#4144), but the list stays armed and fails closed: it is expected to refuse every program there, admitted ones included (not yet checked on a real btrfs pool). Do not arm one on such a box. An allowed shell or interpreter can still run any script, and code already running can make private anonymous memory executable, so it can load code from data it can read. On an overlay mount, `mprotect` adding execute is refused for admitted files too (`TestFilePolicy_AllowListRefusesMprotectOnAnOverlayFile`). |
| Kubernetes boxes get no kube-apiserver token. | **Design only** | The design specifies `automountServiceAccountToken: false` for the box pod ([`../K8S-AGENT-BOX-RUNTIME-DESIGN.md`](../K8S-AGENT-BOX-RUNTIME-DESIGN.md)). Nothing in this repository sets or tests it on the box pod: the pod is created by the sandbox controller, outside this tree. The chart sets `automountServiceAccountToken: true` on the daemon and gateway service accounts, which they need (`charts/containarium-k8s/templates/serviceaccount.yaml`). Do not state it as a shipped property of the product. |
| Kubernetes boxes get a default-deny NetworkPolicy. | **Scoped** | The reconciler creates a per-tenant NetworkPolicy; its ingress and DNS-egress shape is pinned by `TestNetworkPolicyIngressRestrictedToGateway`, `TestNetworkPolicyEgressDNSRestrictedToClusterDNS` and `TestNetworkPolicySelectorAndPolicyTypesUnchanged` (`pkg/core/box/k8s/networkpolicy_test.go`), and a removed tenant policy reverts to the floor, never to allow-all (`internal/server/k8s_netpolicy_reconciler.go`, `TestK8sNetPolicyReconcile_RemovedPolicyRevertsToTheFloor`). A NetworkPolicy only takes effect if the cluster's CNI enforces it. The kind end-to-end test is `TestE2E_NetworkPolicyIsolation` (`pkg/core/box/k8s/e2e_netpol_test.go`, `k8s` build tag). |
| SSH session audit logs per user. | **Not verified** | The sentinel-to-backend audit ingest is a proposal ([`../architecture/sentinel-ssh-session-audit-ingest.md`](../architecture/sentinel-ssh-session-audit-ingest.md), status "proposed"). The Kubernetes backend records control-plane API audit but not in-box SSH sessions (#1189). Do not repeat this claim without checking what the sentinel records today. |
| fail2ban per-user bans; AppArmor profiles per container. | **Not verified** | Not traced in this pass. |

## Secrets and keys

| Claim | Status | Evidence and caveats |
| --- | --- | --- |
| A model gateway keeps provider API keys out of the box. | **Opt-in** | `internal/modelgateway`, `cmd/model-gateway`. Only for boxes configured to call the gateway; a box that still receives a provider key as an environment variable holds it. [`../AGENT-MODEL-GATEWAY-DESIGN.md`](../AGENT-MODEL-GATEWAY-DESIGN.md) states the problem it closes. |
| Through a built-in provider, a gateway token reaches only model calls, not the stored objects on the key. | **Scoped** | `internal/modelgateway/allow.go`: for `anthropic`, `openai`, `gemini` and `gemini-openai` only the listed method and path pairs are forwarded, anything else gets 403 before the key is looked up (`TestAllowLists`, `TestGatewayRefusesAccountWideCalls`, `TestEveryBuiltInProviderHasAnAllowList`). Not closed on a shared key: an object id named in a request body, responses OpenAI stores by default, and OpenAI fine-tuned models, which `GET /v1/models` lists and a forwarded call can use. Providers registered through `<NAME>_UPSTREAM_URL` have no list. [`../../cmd/model-gateway/README.md`](../../cmd/model-gateway/README.md) has the list and the residuals. |
| Tenant secrets use KMS envelope encryption. | **Opt-in** | Needs Vault Transit or GCP Cloud KMS configured. [`KMS-ENVELOPE-DESIGN.md`](KMS-ENVELOPE-DESIGN.md). |
| Refresh tokens are single-use, and a token can be revoked by its `jti`. | **Scoped** | Needs the Postgres revocation store. A refresh claims the old `jti` before minting, and reuse revokes the token family (`RefreshToken` in `internal/server/tokens_server.go`); revoked tokens are refused (`TestAbuse_RevokedTokenIsRejected`, `TestAbuse_RefreshTokenSingleUse`, `internal/auth/abuse_test.go`). Caveats: a failed revocation lookup allows the token, and tokens are validated without the check while the store is not yet installed. |
| JWTs carry `iss`/`aud`/`jti`/`tt`/`scopes`, with a 32-byte minimum secret. | **Not verified** | The secret length is enforced in `NewTokenManager` (`internal/auth/token.go`). The claims were not traced here. |
| Secrets can be delivered through tmpfs files instead of environment variables. | **Opt-in** | `--delivery=file`; the environment-variable risk is in [`SECRETS-ENV-VAR-RISK.md`](SECRETS-ENV-VAR-RISK.md). |

## Audit and detection

| Claim | Status | Evidence and caveats |
| --- | --- | --- |
| The audit log is tamper-evident (SHA-256 hash chain, `audit verify`). | **Scoped** | Against an application- or database-level attacker only. Someone who can write the database can rewrite the rows and recompute every later hash. `internal/audit/hash_chain.go`. |
| The chain root can be anchored outside the database. | **Opt-in, scoped** | Two copies. A local append-only file by default (`internal/audit/anchor.go`), which a database credential does not reach; a host-root attacker could still edit both. With `CONTAINARIUM_AUDIT_ANCHOR_BUCKET` set, each anchor is also written to a GCS bucket, and `audit verify-anchor --anchor-bucket` checks every bucket checkpoint against the database and the local file (checkpoints only the local file holds are still compared with the database, but the bucket does not vouch for them) (`internal/audit/anchor_gcs.go`, `anchor_verify.go`). That copy is only immutable if the bucket's retention policy is **locked**; without it the check warns and the bucket proves nothing against a host-root attacker. What it does and does not cover is in the [operator runbook](OPERATOR-SECURITY-RUNBOOK.md#what-the-bucket-check-does-and-does-not-prove). After a retention purge of the oldest rows (#2878) verification starts from a stored chain base, which records where it starts, not why the earlier rows are gone; see the runbook. With `CONTAINARIUM_AUDIT_ANCHOR_TSA_URL` and `CONTAINARIUM_AUDIT_ANCHOR_TSA_TRUST_BUNDLE` set, each anchor is also stamped by an operator-chosen RFC 3161 timestamp authority, and `audit verify-anchor --anchor-tsa-trust-bundle` checks every stored token against the bundle and the local file (`internal/audit/anchor_tsa.go`, `anchor_tsa_verify.go`). The tokens catch an edited local record but are stored on the host, so their deletion is only warned about; no revocation check is made ([runbook](OPERATOR-SECURITY-RUNBOOK.md#what-a-tsa-timestamp-does-and-does-not-prove)). Anchors hold chain hashes, not signatures, so guardrail attestation key rotation and revocation (#2729) do not affect them. |
| Threat detection finds mining and abuse behaviour. | **Opt-in** | Needs `CONTAINARIUM_THREAT_SENTRY=1` and the eBPF object. Limits are listed in [`../architecture/continuous-threat-detection.md`](../architecture/continuous-threat-detection.md); the process guardrail rule can be evaded by a miner that stays under its CPU bar. |

## Supply chain and scanning

| Claim | Status | Evidence and caveats |
| --- | --- | --- |
| Image-registry allow-list and digest verification. | **Opt-in** | `CONTAINARIUM_REQUIRE_IMAGE_DIGEST` and the registry allow-list (`internal/server/image_digest.go`). Registry-side verification is a design note, not shipped: [`IMAGE-DIGEST-VERIFY-DESIGN.md`](IMAGE-DIGEST-VERIFY-DESIGN.md). |
| Trivy image and dependency scanning. | **Backed** (scanner), **Scoped** (coverage) | Run in CI and as a scanner module; coverage is what the scan job covers, not every image on every backend. |
| ClamAV malware scanning. | **Scoped** | A tenant-run capability: the scan runs inside a box on its owner's request and the verdict is self-reported. It is not a platform-wide control. [`TENANT-MALWARE-SCAN.md`](TENANT-MALWARE-SCAN.md), #2631. |
| `gosec`, `govulncheck`, `trivy` run in CI. | **Backed, not gating** | Present in the workflows. Making the gosec findings gating is tracked in #2564. |
| Coordinated-disclosure policy. | **Backed** | `SECURITY.md`. |

## Deployment

| Claim | Status | Evidence and caveats |
| --- | --- | --- |
| An air-gapped install is possible. | **Scoped** | The install bundle (`make build-bundle`, `offline-install.sh`) carries the packages the **installer** needs, so installing needs no internet. Running features still call out: model gateway to the provider, image pulls, scanner signature updates. |
| Release binaries are signed and have an SBOM. | **Not true yet** | Tracked in #2561. Verify downloads against `SHA256SUMS.txt`. |

## Design documents

A design note's status line must match the code. A note that says "not yet
built" for something that has shipped misleads in the other direction, so when a
note's work lands, update its header in the same change. The model gateway,
tracker broker and inbound-guardrail notes were corrected in #2558.
