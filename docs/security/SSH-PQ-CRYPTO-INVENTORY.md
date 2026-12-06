# SSH post-quantum key exchange, key hygiene, and crypto inventory

Status: first pass. The SSH key-exchange policy for the clients this repo
configures or runs is in code (`pkg/core/sshcrypto`). The server side,
key passphrases, FIDO2, and the non-SSH migration are a plan, listed
below with what blocks each step.

**Threat.** Harvest-now-decrypt-later: an observer records SSH and TLS
sessions today and decrypts them once a large quantum computer can break
X25519 / ECDH / finite-field DH. Hybrid key exchange (a post-quantum KEM
combined with X25519) closes that. Signatures (host keys, user keys, CA
keys) can only be forged *after* that point, not retroactively, so they are
a later, separate migration.

## 1. What this repo now does

| Consumer | Before | After | Where |
| --- | --- | --- | --- |
| `containarium ssh-config show/sync` and the MCP `sync_ssh_config` tool (same generator) | No `KexAlgorithms`, no `ForwardAgent` | Every `Host` block, jump aliases included, gets `ForwardAgent no` and, if the local `ssh -Q kex` probe succeeds, `KexAlgorithms` = the policy order filtered to what that binary supports | `internal/sshconfig/generate.go`, `internal/sshconfig/kexprobe.go` |
| MCP pure-Go ssh exec (`internal/mcp/sshexec.go`) | x/crypto default list, which still includes `diffie-hellman-group14-sha1` | `mlkem768x25519-sha256` first, classical fallbacks after, no SHA-1 DH | `pkg/core/sshcrypto.ClientConfig()` |
| Runner installer ssh client (`internal/runner/installer_ssh.go`) | same as above | same as above | same |

Policy order for OpenSSH clients (`sshcrypto.OpenSSHKex`):

1. `mlkem768x25519-sha256` (OpenSSH 9.9+, the default from 10.0)
2. `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com` (8.5+, the default from 9.0)
3. Classical fallbacks: `curve25519-sha256`, `curve25519-sha256@libssh.org`,
   `ecdh-sha2-nistp256/384/521`, `diffie-hellman-group-exchange-sha256`,
   `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512`,
   `diffie-hellman-group14-sha256`.

Never written: `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`,
`diffie-hellman-group-exchange-sha1`.

Classical fallbacks are kept on purpose. Nothing is PQ-only yet. The list
is not hard-coded into the file for this reason: **OpenSSH rejects the
whole config if it contains one KEX name it doesn't know**. With OpenSSH
9.6p1, a `KexAlgorithms` line that names `mlkem768x25519-sha256` makes
both `ssh` and `sshd -t` exit with status 255 (`Bad SSH2 KexAlgorithms`). The `^`
(prepend) form fails the same way. A static list would break every
pre-9.9 client, so the generator writes only names the local `ssh`
reports. If the probe fails, it writes no line, and the client keeps its
default list. That default already puts hybrid PQ first on OpenSSH 9.0+.

What the generated line actually changes, by client version:

- **8.5–8.9** (for example, Ubuntu 22.04): sntrup761 is available but not
  the default. The generated line moves it to the front. This is the main
  gain.
- **9.0–9.8:** the default is already sntrup761 first with no SHA-1 KEX.
  The line only makes that explicit, which matters when the user's own
  config would otherwise change it.
- **9.9+:** `mlkem768x25519-sha256` goes first.
- **8.4 and older:** there is no hybrid KEX to choose. The line only
  removes SHA-1 DH. Upgrade the client.

Like every ssh_config keyword, these lines apply only when
`Include ~/.containarium/ssh_config` comes before any `Host *` that sets
the same keyword. ssh_config uses the first value it finds.

Go side: the pinned `golang.org/x/crypto v0.59.0` implements
`mlkem768x25519-sha256` (`ssh/mlkem.go`, Go 1.24+). It does not implement
sntrup761. Its comment says ML-KEM works under `GODEBUG=fips140=on` but
not `fips140=only`. No dependency was changed.

## 2. Verification (how to reproduce)

| Check | Command | Result |
| --- | --- | --- |
| Local OpenSSH | `ssh -V`, `ssh -Q kex` | `OpenSSH_9.6p1`. Lists `sntrup761x25519-sha512@openssh.com`, **not** `mlkem768x25519-sha256` |
| Unknown name is fatal | `sshd -t -f <conf>` with `KexAlgorithms mlkem768x25519-sha256,...` | `Bad SSH2 KexAlgorithms`, exit 255. Same for `ssh -G` |
| PQ negotiation, OpenSSH loopback | non-root `sshd -d` on `127.0.0.1:<port>`, then `ssh -vv` using the generated `KexAlgorithms` line | client and server both log `kex: algorithm: sntrup761x25519-sha512@openssh.com` |
| Classical fallback | same, with server `-o KexAlgorithms=curve25519-sha256` | `kex: algorithm: curve25519-sha256` |
| SHA-1 refused | same, with server `-o KexAlgorithms=diffie-hellman-group14-sha1` | `no matching key exchange method found` |
| Dropbear (the agent-box server) | `scripts/ci/agent-box-kex-check.sh <image>` (`ssh -vv` against the built image) | Offers `sntrup761x25519-sha512` and `mlkem768x25519-sha256`, no SHA-1 exchange. See §6.1 |
| Go clients | `go test ./pkg/core/sshcrypto/ ./internal/mcp/ ./internal/runner/` | ML-KEM-only server: handshake succeeds. curve25519-only: succeeds. group14-sha1-only: refused. Each test was seen failing once with the policy removed |
| Go TLS default | loopback `crypto/tls` with the repo's config shape (`MinVersion` set, `CurvePreferences` unset), module `go 1.26` | negotiated group `X25519MLKEM768` |

The Go TLS check depends on the `go` directive. Built in GOPATH mode,
which uses older GODEBUG defaults, the same program negotiates plain
`X25519`. Anything built outside this module, or with a `godebug`
override such as `tlsmlkem=0`, loses hybrid TLS.

**Not verified:** the sentinel's `sshpiperd`. It is the hop an outside
observer can record, and it was not tested against a running instance.
See open question 1.

## 3. SSH inventory

Data path for a user session, through the sentinel:

```
user ssh client ──(1)──▶ sentinel sshpiperd :22 ──(2)──▶ backend host sshd ──▶ containarium-shell ──▶ incus exec ──▶ box
```

Direct mode: `user ssh ──▶ box sshd` (optionally via `ProxyJump` through
the backend host sshd).

| Endpoint | Implementation / version | Hybrid PQ KEX | Notes |
| --- | --- | --- | --- |
| User's ssh client | whatever the user runs | 9.0+: yes by default. 8.5–8.9: yes with the generated config. ≤8.4: no | Configured by `containarium ssh-config` |
| (1) Sentinel public ingress | `sshpiperd` built from upstream `v1.6.1` (`images/sshpiper/Dockerfile`, `terraform/*/scripts/startup-sentinel.sh`) | **Unverified.** sshpiper's root module pins `golang.org/x/crypto v0.53.0`, which implements ML-KEM. Whether `sshpiperd` (a nested module, possibly a fork of x/crypto) offers it, and which hybrids it offers, is not checked | Most exposed hop. Verify first |
| (2) Sentinel → backend | sshpiperd client → backend host sshd | depends on sshpiperd's client list and the backend's OpenSSH | Private network. Lower HNDL exposure |
| Backend host sshd | Ubuntu 24.04 default image (`terraform/*/variables.tf`) → OpenSSH 9.6p1 | sntrup761 by default. No ML-KEM | Hardening drop-in in `terraform/*/scripts/startup.sh` sets no KEX. The OS default (`sshd -T`) is already PQ-first with no SHA-1 KEX |
| Sentinel management sshd (`Port 2222`) | same OS image | same | Accessed via IAP / operator path |
| Box sshd, `OS_TYPE_UBUNTU_2404` | OpenSSH 9.6p1 (Ubuntu 24.04 package series; matches the version on the host this was checked on) | sntrup761 by default | Managed drop-in `pkg/core/sshdpolicy` sets password policy only, see §6 |
| Box sshd, `OS_TYPE_ROCKY_9` / `OS_TYPE_RHEL_9` | expected OpenSSH 8.7p1 plus system-wide crypto-policies (not checked here) | **Unverified.** Needs checking on a real image | Do not write a static KEX list into these. The RHEL family controls KEX through crypto-policies |
| Agent-box image (`images/agent-box`, reached through sshpiper on the Kubernetes backend) | dropbear 2025.89 from Debian trixie (`dropbear-bin`) | **Yes**: sntrup761 and ML-KEM. No SHA-1 exchange | Checked in CI against the built image, see §6.1. Boxes on an older image keep the old server until re-created from a newer one |
| MCP ssh exec, runner installer | Go x/crypto v0.59.0 | Yes: ML-KEM when the server supports it | `pkg/core/sshcrypto` |
| `containarium connect` / `code attach` | shells out to the local `ssh` | client default | Uses `-o IdentitiesOnly=yes` and no KEX override. It reads `~/.containarium/ssh_config` only through the user's Include |

### SSH keys and certificates

| Credential | Algorithm | Generated by | Storage |
| --- | --- | --- | --- |
| CLI user key (`containarium ssh setup`, login `--with-ssh-setup`), when newly generated | ed25519 | `internal/sshkey/local.go` | `~/.ssh/containarium_*`, mode 0600, **no passphrase**. These path and passphrase facts hold only for keys it generates: by default `ssh setup` first reuses an existing `id_ed25519.pub` or `id_rsa.pub`, which can have a passphrase and a different path |
| MCP ephemeral per-box key | ed25519 | `internal/mcp/sshkey.go` | returned to the agent, and the private half is also saved (best effort) under `~/.containarium/keys/<username>` or `CONTAINARIUM_KEYS_DIR`, mode 0600. Include that directory in key cleanup. No passphrase |
| Accepted user key types | ed25519, ecdsa, rsa, sk-ed25519, sk-ecdsa (`internal/sshkey/keytype.go`, `SSHKeyType` enum) | user-supplied | box `authorized_keys` / sshpiper |
| SSH user certificates | issued outside this repo. Trusted via sshpiper `trusted_user_ca_keys` (`internal/sentinel/keysync.go`) | — | CA private key not in this repo |
| Sentinel host key / sentinel→daemon keypair | ed25519 (`internal/cmd/sentinel_keygen.go`, `startup-sentinel.sh`) | operator | `/etc/containarium/` on the sentinel |
| Agent-box host keys | ed25519 + RSA (RSA kept for the sshpiper rsa-sha2 host-key path, `images/agent-box/entrypoint.sh`) | image entrypoint | mounted |

## 4. TLS and PKI inventory

| Use | Code | Key / version | Hybrid PQ |
| --- | --- | --- | --- |
| Peer-to-peer daemon mTLS, cluster CA | `internal/server/cluster_ca_pki.go`, `internal/server/peer_pki.go`, `internal/gateway/peer_tls_listener.go` | ECDSA P-256 CA and leaves. TLS ≥1.2 | KEX: yes when both ends use TLS 1.3 under Go 1.24+ defaults. Signatures: classical |
| Peer bootstrap | `internal/server/peer_pki.go` | `InsecureSkipVerify` for one bootstrap call, authenticated by an HMAC on the request | flag for review. The request HMAC authenticates the caller, not the response. Because `FetchPeerPKI` skips certificate verification, an active on-path attacker can substitute the returned certificate and CA, which the client then installs. KEX (hybrid or not) does not protect against that. Tracked in #3963 |
| Sentinel ↔ backend tunnel | `internal/sentinel/tunnel_server.go` (TLS 1.3), `tunnel_identity.go` (ECDSA P-256) | — | yes (TLS 1.3, Go default) |
| Sentinel maintenance / backend transport | `internal/sentinel/maintenance.go`, `backend_transport.go` | self-signed ECDSA P-256, TLS ≥1.2 | yes when TLS 1.3 is negotiated |
| MCP client TLS | `internal/mcp/client_tls.go` | TLS ≥1.2 | yes against TLS 1.3 + ML-KEM servers |
| Public HTTPS ingress | Caddy `v2.11.4` (`Makefile` `CADDY_VERSION`), ACME certificates | — | Caddy on Go 1.24+ offers X25519MLKEM768 by default. Not verified on a live listener |

No `CurvePreferences` is set anywhere in `internal/`, `pkg/`, or `cmd/`,
so every Go TLS endpoint gets the toolchain's hybrid default, unless a `GODEBUG=tlsmlkem=0` setting or an older `go` directive turns it off (see §2). Keep it
unset, and check that in review: setting it to a classical-only list turns
hybrid TLS off without any error.

## 5. Signing and symmetric credentials

| Use | Code | Algorithm | Quantum note |
| --- | --- | --- | --- |
| API tokens (JWT) | `internal/auth/token.go` | HS256 | symmetric. Not affected by HNDL |
| Model-gateway tokens | `internal/modelgateway/token.go` | HS256 | same |
| Sentinel request signing v2 | `internal/auth/sentinel_sigv2.go`, `sentinel_ed25519.go` | HMAC-SHA256 + ed25519 | ed25519 part is classical. Rotate to ML-DSA when Go ships it |
| Guardrail attestations, code-run approvals | `internal/guardrail/attest.go`, `internal/coderun/approval.go` | ed25519 | same |
| Catalog signatures | `pkg/core/catalogsig` | ed25519 (verify) | same |
| SDLC skills release signatures | `pkg/core/sdlcskills/signature.go` | ECDSA P-256 (cosign public key) | same |
| Release artifacts | `docs/security/VERIFYING-RELEASES.md` | cosign keyless (Sigstore) | follows Sigstore's roadmap |
| Secrets at rest | `pkg/core/secrets/crypto.go`, `kms.go` | AES-256-GCM, envelope | 256-bit symmetric. No change needed |

## 6. What was deliberately not changed

- **Box sshd drop-in (`pkg/core/sshdpolicy`).** Adding `KexAlgorithms`
  there would mean one static file across Ubuntu 24.04 (9.6) and
  Rocky/RHEL 9 (8.7 + crypto-policies). An unknown name stops sshd from
  starting, which locks the owner out of their box. Changing the drop-in
  also changes its `MarkerValue`, and the posture reconciler would
  re-assert it on every existing box. That needs a per-OS rendering
  (query `ssh -Q kex` or `sshd -T` inside the box first) and a rollout
  decision.
- **Host / sentinel sshd templates (`terraform/*/scripts/startup*.sh`).**
  The default image's sshd is already PQ-first with no SHA-1 KEX, so a
  line would add risk and gain nothing. Revisit when the image moves to
  OpenSSH 9.9+/10.x (then ML-KEM is the default anyway), or if a
  compliance profile needs the list pinned.
- **Passphrases on CLI-generated keys.** `containarium ssh setup` writes
  an unencrypted ed25519 key so that non-interactive flows (MCP, CI, the
  runner) work. Requiring a passphrase means reading it at use time, or
  an agent, or switching to `ed25519-sk`. That is a product decision, see
  open question 3.
- **MACs.** OpenSSH 9.6's server default still includes `hmac-sha1` and
  `umac-64` variants. That isn't a quantum issue. Tighten it in the same
  per-OS rendering as the KEX list.

### 6.1 Agent-box dropbear: legacy exception closed (#3961)

The image was briefly recorded here as an accepted legacy exception
(dropbear 2022.83: no hybrid post-quantum KEX, and
`diffie-hellman-group14-sha1` offered). That decision was overridden and
the image changed: its runtime base moved from Debian bookworm to Debian
trixie, whose packaged dropbear is 2025.89. Upstream added the hybrid
exchanges and disabled SHA-1 algorithms by default in 2025.87. No
exception remains for images built from this change on.

| Property | State |
| --- | --- |
| Server | dropbear 2025.89 (Debian trixie `dropbear-bin`) |
| Hybrid post-quantum KEX offered | `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, `mlkem768x25519-sha256` |
| SHA-1 KEX | None offered |
| Negotiated, OpenSSH 9.6 client | `sntrup761x25519-sha512@openssh.com` |
| Negotiated, OpenSSH 10.0 client | `mlkem768x25519-sha256` |
| Negotiated, `sshpiperd` v1.6.1 gateway to the box | `mlkem768x25519-sha256` (local containers, `workingdir` plugin) |

CI guard: `.github/workflows/agent-box-image.yml` runs
`scripts/ci/agent-box-kex-check.sh` against the built image. It reads the
server's own KEX offer from `ssh -vv` and fails if no hybrid exchange is
offered, if any SHA-1 exchange is offered, or if the offer cannot be
captured. It runs on changes to the image and weekly. The same script run
against the previous bookworm image fails on both counts.

Rollout: the fix reaches a deployment with the next published
`containarium-agent-box` image. Boxes already running an older image keep
the old server until they are re-created from the new one; until then,
keep their SSH port off public ingress.

## 7. Migration plan

1. **Verify the public ingress.** First confirm the client lists the
   name: `ssh -Q kex | grep mlkem768x25519-sha256`. The OpenSSH 9.6
   client used for the checks here rejects that name before it connects,
   so the result would say nothing about the sentinel; use a client 9.9+
   for that name, or the sntrup761 name on older clients. Then run
   `ssh -vv -o KexAlgorithms=<name> <box>@<cluster>.example.com` against a
   *test* sentinel and read the `kex: algorithm:` line. If sshpiperd
   offers neither, raise it with upstream or carry a patch in
   `images/sshpiper/Dockerfile`. Until it is tested, the public hop's
   protection is **unknown**: it may already negotiate a hybrid
   exchange, and it may still be classical whatever the client does.
2. **Agent-box dropbear.** Done in the image (§6.1). What remains is
   operational: re-create boxes still running an older image.
3. **Box sshd per-OS KEX.** Extend `sshdpolicy` to render KEX from the
   box's own `ssh -Q kex`, using `sshcrypto.OpenSSHKex`. On the RHEL
   family, set the crypto-policy (for example, a subpolicy that removes
   SHA-1 KEX) instead of editing sshd_config.
4. **Host image.** When the default image ships OpenSSH ≥ 9.9 (10.x
   preferred), check that `sshd -T | grep kexalgorithms` starts with
   `mlkem768x25519-sha256`.
5. **Key hygiene.** Default `ed25519-sk` for humans where a FIDO2
   authenticator is present (the `SSHKeyType` enum already distinguishes
   it). Add an optional passphrase path for `containarium ssh setup`.
   Keep unencrypted keys only for machine identities with a short
   lifetime, preferably SSH certificates.
6. **Signatures.** Once Go ships ML-DSA, give `sshcrypto` a signature
   policy, and rotate ed25519 / ECDSA P-256 signing keys (§5) behind a
   versioned key id. `sdlcskills` already verifies against a keyring.
   `catalogsig.LoadVerifier` already loads several trusted ed25519 keys
   and `Verify` accepts a signature from any of them, so old and new
   ed25519 keys can coexist today without a key id. A new signature
   algorithm (for example ML-DSA) is separate work: the signature
   envelope has no algorithm or key id field to say which key and scheme
   signed.
7. **Monitoring.** Count negotiated KEX per connection on the sentinel
   (the sshpiper log level permitting), plus the client's offered KEX
   list if it can be logged. SSH picks the first algorithm in the
   *client's* list that the server also offers, so a classical session is
   not by itself a downgrade: a client that lists a classical KEX first
   negotiates classical even when a hybrid one is shared. Alert only when
   the first KEX the client and server share is hybrid and a classical
   one was negotiated. Until the sentinel offers a hybrid KEX on the public
   port (step 1) nothing is shared, so every session is classical and
   this alert cannot fire meaningfully; track the share of classical
   sessions instead.

## 8. Open questions

1. Which KEX list does `sshpiperd` v1.6.1 offer on the public port, and
   which on its upstream (backend-facing) client side?
2. Is FIPS 140 / CNSA 2.0 in scope for any deployment? If so: the key
   default becomes `ecdsa-sha2-nistp384`; hybrid KEX would need
   `mlkem768nistp256-sha256` / `mlkem1024nistp384-sha384` (OpenSSH 10.x
   only); x/crypto's ML-KEM hybrid does not work under
   `GODEBUG=fips140=only`; and sntrup761 is not FIPS-approved.
3. Should `containarium ssh setup` require a passphrase, offer `-sk`
   generation, or both? The MCP and runner flows need a non-interactive
   identity.
4. Should the backend host sshd set `AllowAgentForwarding no`? Tenants
   share that host, so a forwarded agent socket there is exposed to
   anyone with root on it. The client side now pins `ForwardAgent no`,
   but a user can still override it with `ssh -A`.
