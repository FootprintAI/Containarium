# Security Policy

## Reporting a Vulnerability

If you believe you have found a security vulnerability in Containarium,
please report it privately. **Do not open a public issue, discussion,
or pull request that describes the vulnerability.**

### How to report

- **Preferred:** GitHub's private vulnerability reporting at
  <https://github.com/FootprintAI/Containarium/security/advisories/new>.
- **Email:** `security@containarium.dev` — a dedicated address, so a
  report is never missed in a general-purpose inbox and never depends on
  one person being available. No subject prefix needed; everything sent
  there is triaged as a security report.

### This applies to us too

The rule above is not only for external reporters. A vulnerability found by
a maintainer, an internal audit, or an automated sweep goes through the same
private channel — **this repository is public, so an issue describing an
unguarded code path is a disclosure regardless of who opened it**, and it is
a disclosure that lands before a fix is released rather than after.

File the tracking issue once a fix has shipped, describing what changed
rather than what was reachable.

In your report, please include:

1. A description of the issue and its potential impact.
2. Step-by-step instructions to reproduce, including affected
   commits / released versions if known.
3. A proof-of-concept if you have one. Suspected severity is helpful
   but not required — we will triage.

We will acknowledge receipt within **3 business days** and aim to
provide a substantive response (initial triage, severity assessment,
expected remediation timeline) within **10 business days**.

## Disclosure timeline

We follow coordinated disclosure:

- We will work with you to confirm and fix the issue.
- Once a fix is available, we will release a patched version and
  publish a GitHub Security Advisory crediting the reporter (or
  remaining anonymous on request).
- We ask that you give us **at least 90 days** from the initial
  report before public disclosure, unless a shorter window is
  necessary because the issue is being actively exploited.

## Supported versions

<!-- The block between the support-policy markers is kept identical to the
     one in docs/UPGRADE-AND-ROLLBACK.md; internal/cmd/runbook_drift_test.go
     fails if the two differ. -->
<!-- support-policy:begin -->
Containarium is pre-1.0; security fixes land on `main` and are
included in the next tagged release. There is no LTS branch.
Operators running prior releases should upgrade to the latest tag.

From Partner Release 1.0 (target 2026-12-31), each Partner Release has
a 12-month security-fix window. If v1.0 is not cut by then, the Partner
Release is served from a release maintenance branch.

| Branch / version | Supported     |
| ---------------- | ------------- |
| `main`           | ✅ active     |
| Latest release   | ✅ active     |
| Partner Release (from 1.0) | ✅ security fixes for 12 months |
| Older releases   | ❌ upgrade    |
<!-- support-policy:end -->

## Out of scope

The following are explicitly out of scope for this policy. Please
report them as normal issues if you'd like to discuss them:

- Findings against forks or unofficial builds.
- Issues that require an attacker who already has shell access to a
  daemon host (`root` on the host owns everything; that's the trust
  boundary).
- Vulnerabilities in third-party dependencies that don't affect a
  Containarium use case. (We track Go advisories via
  `govulncheck` in CI; if you find one we missed, please report.)
- Denial-of-service via unbounded request volume against a single
  daemon (operators are expected to put rate-limiting in front of
  internet-facing endpoints).

## Automated scanning

The project's CI runs these security scanners on every push to `main`,
every pull request and weekly:

- **gosec** — Go static analysis (SAST). Findings upload to GitHub
  code scanning as SARIF.
- **govulncheck** — Go vulnerability database. Fails the build when
  a known-fixed vuln is detected; tolerates upstream-unfixable
  advisories with a documented exception.
- **Trivy** — dependency vulnerability scan (CRITICAL + HIGH).
  Findings upload to GitHub code scanning. The container image
  workflows also scan the images they build with Trivy.

The workflow lives at
[`.github/workflows/security.yml`](.github/workflows/security.yml).

Two further lanes cover the supply chain:

- **Dependency licences** — the
  [`licenses`](.github/workflows/licenses.yml) workflow fails when a Go
  module or npm package we ship carries a licence outside the allow-list,
  or when `NOTICE` lacks a dependency's notice. Policy:
  [`docs/security/DEPENDENCY-LICENSES.md`](docs/security/DEPENDENCY-LICENSES.md).
- **Release signing and SBOMs** — each release's Linux binaries have an
  SPDX SBOM, and every file on the GitHub Release has a keyless cosign
  signature (`<file>.sigstore.json`) made by the release workflow. To
  verify a download, see
  [`docs/security/VERIFYING-RELEASES.md`](docs/security/VERIFYING-RELEASES.md).

- **Pinned GitHub Actions and workflow lint** — every `uses:` in
  `.github/workflows` is pinned to a full commit SHA (version kept as a
  trailing comment), and the
  [`workflow-lint`](.github/workflows/workflow-lint.yml) workflow runs
  `actionlint` and fails on any unpinned action. It also runs `zizmor` and
  fails on `pull_request_target`, template injection from event data in
  `run:` blocks, and over-broad `permissions:`; a seeded violation of each
  rule is part of the lane's self-test. Workflows that pin a
  branch were frozen at the branch head on the day of pinning; Dependabot
  moves the pin forward.

Dependabot opens weekly update PRs for Go modules and GitHub Actions
([`.github/dependabot.yml`](.github/dependabot.yml)).

**Planned, not in place yet:** an OpenSSF Scorecard lane
([#2791](https://github.com/FootprintAI/Containarium/issues/2791)), code
owners with required review on dependency, build and CI paths
([#2792](https://github.com/FootprintAI/Containarium/issues/2792)),
a dependency-change gate
([#2794](https://github.com/FootprintAI/Containarium/issues/2794)), and
lockfiles with pinned build-time downloads
([#2795](https://github.com/FootprintAI/Containarium/issues/2795)). They
are tracked in
[#2649](https://github.com/FootprintAI/Containarium/issues/2649). This
section will describe each one when it ships.

Contributor rules for dependency, build and CI changes are in
[`CONTRIBUTING.md`](CONTRIBUTING.md#dependencies-build-and-ci-changes).

## Audit history

A point-in-time zero-trust security audit (May 2026) drove the
hardening tracked in
[`docs/security/ZERO-TRUST-TODO.md`](docs/security/ZERO-TRUST-TODO.md).
The findings are folded into PRs tagged `sec/zero-trust-*` in the
git history. Major shipped items at the time of writing:

- Per-RPC RBAC + OAuth2-style scope enforcement
  ([PRs #246](https://github.com/FootprintAI/Containarium/pull/246),
   [#247](https://github.com/FootprintAI/Containarium/pull/247),
   [#251](https://github.com/FootprintAI/Containarium/pull/251),
   [#253](https://github.com/FootprintAI/Containarium/pull/253)).
- Short-lived access tokens + refresh tokens with single-use rotation
  ([#254](https://github.com/FootprintAI/Containarium/pull/254),
   [#255](https://github.com/FootprintAI/Containarium/pull/255)).
- JWT revocation list with CLI / RPC kill-switch
  ([#248](https://github.com/FootprintAI/Containarium/pull/248),
   [#249](https://github.com/FootprintAI/Containarium/pull/249)).
- WebSocket subprotocol auth
  ([#245](https://github.com/FootprintAI/Containarium/pull/245)).
- Wake-handler source-IP lockdown
  ([#244](https://github.com/FootprintAI/Containarium/pull/244)).

For the full open / closed status, see the audit TODO doc. For
day-to-day operator procedures (token rotation, leak response,
least-privilege agent tokens, audit-chain verification), see the
[operator security runbook](docs/security/OPERATOR-SECURITY-RUNBOOK.md).

## Security FAQ

For an honest answer to "how does Containarium actually isolate
tenants, and what's it good for" — including how it compares to
hypervisor-based platforms — see the
[security FAQ](docs/security/SECURITY-FAQ.md).

## BYOC host hardening baseline

Bring-your-own-compute means the machine is yours, in your own account,
running an image we didn't build. What to check on it — disk
encryption, Secure Boot, sshd hardening, audit logging, and more —
before treating it as a security boundary is in the
[BYOC host hardening baseline](docs/security/BYOC-HOST-HARDENING-BASELINE.md).

## Thank you

Security reports help keep Containarium operators safe. We're
grateful to everyone who takes the time to find and report
vulnerabilities responsibly.

## Acknowledgments

We thank the following people for responsibly reporting vulnerabilities.

| Date | Reporter | Advisory | Severity | Summary |
| ---- | -------- | -------- | -------- | ------- |
| 2026-12-22 | Rein | [GHSA-8pp3-f7rf-hvp2](https://github.com/FootprintAI/Containarium/security/advisories/GHSA-8pp3-f7rf-hvp2) | Medium | Guacamole connection ownership check |
| 2026-12-20 | Anonymous | [GHSA-cf82-xqrf-jcp3](https://github.com/FootprintAI/Containarium/security/advisories/GHSA-cf82-xqrf-jcp3) | High | Alert relay authentication |
| 2026-09-24 | awaiiro | [GHSA-95q2-wf27-c7c7](https://github.com/FootprintAI/Containarium/security/advisories/GHSA-95q2-wf27-c7c7) | Critical | gRPC control plane caller identity |
| 2026-09-16 | Furkan Arslan | [GHSA-vmxr-r78x-mprm](https://github.com/FootprintAI/Containarium/security/advisories/GHSA-vmxr-r78x-mprm) | Medium | Egress proxy tenant-ownership check |
| 2026-12-24 | Erlend Røsvik | [GHSA-3673-w374-9hv9](https://github.com/FootprintAI/Containarium/security/advisories/GHSA-3673-w374-9hv9) | Medium | Tracker connection destination restriction |
| 2026-12-24 | Erlend Røsvik | [GHSA-934f-h4j5-gf2x](https://github.com/FootprintAI/Containarium/security/advisories/GHSA-934f-h4j5-gf2x) | High | Threat-detection finding ownership check |
| 2026-12-30 | [Qedix by Qohere](https://qedix.qohere.ai) (@qedix) | [GHSA-h999-39vq-g6g9](https://github.com/FootprintAI/Containarium/security/advisories/GHSA-h999-39vq-g6g9) | Medium | Route listing tenant scoping |
