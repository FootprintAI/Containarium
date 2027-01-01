# Operator Security Runbook

A "what do I do when X" reference for operators running Containarium
in production. Engineering-facing detail lives in
[ZERO-TRUST-AUDIT.md](ZERO-TRUST-AUDIT.md) and
[ZERO-TRUST-TODO.md](ZERO-TRUST-TODO.md); this file is the
operational counterpart — short procedures, the exact commands, and
the rationale in one or two sentences.

If you find yourself doing something here more than once, automate it.
If a procedure here is wrong, update it.

## Table of contents

- [Token lifecycle](#token-lifecycle)
- [Suspected credential leak](#suspected-credential-leak)
- [Issuing least-privilege tokens for agents](#issuing-least-privilege-tokens-for-agents)
- [Rotating the JWT signing secret](#rotating-the-jwt-signing-secret)
- [Rotating Postgres credentials](#rotating-postgres-credentials)
- [Switching Postgres to unix-socket auth (no password on the wire)](#switching-postgres-to-unix-socket-auth-no-password-on-the-wire)
- [Enabling KMS envelope encryption for secrets](#enabling-kms-envelope-encryption-for-secrets)
- [Pinning and verifying container image digests](#pinning-and-verifying-container-image-digests)
- [Locking down `/wake/` to a known load balancer](#locking-down-wake-to-a-known-load-balancer)
- [Allowing a self-managed tracker on a private address](#allowing-a-self-managed-tracker-on-a-private-address)
- [Pinning per-tenant network policy](#pinning-per-tenant-network-policy)
- [Guardrail and egress policy stores unavailable (Postgres down)](#guardrail-and-egress-policy-stores-unavailable-postgres-down)
- [Auditing recent administrative actions](#auditing-recent-administrative-actions)
- [Verifying the audit-log hash chain](#verifying-the-audit-log-hash-chain)

---

## Token lifecycle

Containarium issues JWTs in three forms (Phase 1.6):

| Form          | `tt` claim   | Default TTL | What it can do                 |
| ------------- | ------------ | ----------- | ------------------------------ |
| **access**    | `access`     | 15 min      | Authenticate to the API        |
| **refresh**   | `refresh`    | 30 days     | Exchange at `/v1/tokens/refresh` for a new access + refresh pair |
| **legacy**    | (omitted)    | 24h (CLI default) | Behaves as access on the API surface — kept for backwards compat |

A refresh token **cannot** authenticate to any API surface. Stealing
one only buys the attacker one rotation cycle before the legitimate
holder's next exchange revokes it.

### Mint an operator access token (interactive)

```bash
containarium token generate \
    --username "$YOUR_USERNAME" --roles admin \
    --token-type access --expiry 8h \
    --secret-file /etc/containarium/jwt.secret
```

15-minute defaults are aimed at agents. For an operator session,
`--expiry 8h` is reasonable; the access token cannot be revoked
mid-session except via the kill-switch below.

### Mint a long-lived refresh + short-lived access pair

```bash
# Mint the refresh; store it somewhere only you can read.
containarium token generate \
    --username "$YOUR_USERNAME" --roles admin \
    --token-type refresh --expiry 720h \
    --secret-file /etc/containarium/jwt.secret \
    --raw > ~/.containarium/refresh
chmod 0600 ~/.containarium/refresh

# Whenever you need a fresh access token (e.g. on session start):
containarium token refresh \
    --refresh-token-file ~/.containarium/refresh \
    --server https://<cluster>.example.com
```

`token refresh` prints the new access token (use for the next ~15
minutes) and a new refresh token (replaces the old one — the prior
file's contents are now revoked server-side).

---

## Suspected credential leak

You believe a JWT, refresh token, or operator credential has been
exposed (pushed to a public gist, leaked via a tenant logfile,
present in a screen recording, …).

### Step 1 — Find the `jti`

Every authenticated request the leaked token made was audit-logged
with its `jti` claim. Pull it from the audit log:

```bash
containarium audit query \
    --username "$LEAKED_USERNAME" \
    --from "2026-05-20T00:00:00Z" \
    --limit 50
```

Each row carries the `jti` in the detail column. If you have the raw
JWT, the `inspect` subcommand decodes it for you (no daemon contact
required):

```bash
containarium token inspect "$LEAKED_TOKEN"

# Or for scripting:
containarium token inspect "$LEAKED_TOKEN" --raw | jq -r .jti
```

Optionally pass `--secret-file /etc/containarium/jwt.secret` to also
validate the signature (confirms the token was genuinely issued by
this daemon and hasn't expired).

### Step 2 — Revoke

```bash
containarium token revoke \
    --jti "$JTI" \
    --reason "leaked_to_public_gist_$(date -u +%Y%m%d)" \
    --server https://<cluster>.example.com \
    --token "$ADMIN_TOKEN"
```

Idempotent — running it twice with the same `jti` preserves the first
reason. From this point on, any request bearing the revoked token
gets `401 invalid token`.

Confirm the revoke landed (admin + `tokens:write` scope required):

```bash
containarium token list-revoked \
    --jti-prefix "$JTI_FIRST_CHARS" \
    --server https://<cluster>.example.com \
    --token "$ADMIN_TOKEN"
```

Pass `--include-expired` to enumerate the full history (forensic).

### Step 3 — If the leaked token was a refresh token

The exchange endpoint won't accept it once revoked, BUT the
attacker may already have exchanged it for a fresh pair before you
caught the leak. To be safe:

1. Revoke every refresh-token jti the user issued in the suspicious
   window (filter audit by `action=token_refresh`).
2. Force the user to re-mint at the daemon (`containarium token
   generate --token-type refresh`).

### Step 4 — Look for lateral movement

```bash
# Anything the leaked user did between issuance and revocation
containarium audit query --username "$LEAKED_USERNAME" --from "$ISSUE_TIME"
```

Triage by action type: container create/delete, secret read,
`expose_port`, `toggle_monitoring` — anything write-shaped is worth
manual review.

---

## Issuing least-privilege tokens for agents

LLM agents (Claude, Cursor, etc.) consuming the MCP server should
NOT be carrying admin-role unrestricted tokens. The Phase 1.7 scope
model (`internal/auth/scopes.go`) lets you mint narrow tokens:

```bash
# Read-only agent — can list and inspect, can't mutate
containarium token generate \
    --username "agent-claude-readonly" --roles user \
    --scopes containers:read,secrets:read,routes:read \
    --token-type access --expiry 24h \
    --secret-file /etc/containarium/jwt.secret

# Container-ops agent — can lifecycle containers but not touch secrets
containarium token generate \
    --username "agent-claude-ops" --roles user \
    --scopes containers:read,containers:write,routes:read,routes:write,ssh:write \
    --token-type access --expiry 24h \
    --secret-file /etc/containarium/jwt.secret
```

Available scopes (full list in `internal/auth/scopes.go`):

| Scope                | Tools                                                |
| -------------------- | ---------------------------------------------------- |
| `containers:read`    | list/get/debug containers, metrics, system info      |
| `containers:write`   | create/delete/start/stop/resize/move containers; web terminal and serial console (`/terminal`, `/console-attach`) |
| `secrets:read`       | get/list secrets                                     |
| `secrets:write`      | set/delete/refresh secrets                           |
| `routes:read`        | list routes                                          |
| `routes:write`       | expose ports                                         |
| `security:read`      | view findings                                        |
| `security:write`     | trigger scans, remediate                             |
| `alerts:read`        | view alert rules + webhook deliveries                |
| `alerts:write`       | create/update/delete alert rules, webhook config     |
| `traffic:read`       | query traffic history + subscribe to events          |
| `ssh:write`          | add/remove SSH keys, sync ssh-config                 |
| `logs:read`          | read a box's logs (`box_logs`); `ssh:write` also can |
| `code:write`         | `push`, `sync` developer-loop tools                  |
| `tokens:write`       | revoke other JWTs                                    |
| `gateway:admin`      | set/delete/status of model-gateway provider keys (an unscoped token also needs the `admin` role) |
| `*`                  | wildcard — everything (avoid for agent tokens)       |

The MCP server filters `tools/list` to scopes the JWT grants and
rejects out-of-scope `tools/call` locally before the request hits the
network. The daemon enforces the same gates on REST/gRPC, so a
non-MCP REST caller using a scoped token gets the same restrictions.

---

## Rotating the JWT signing secret

The signing secret lives at `/etc/containarium/jwt.secret` (mode
`0600`). Rotating it invalidates **every** issued token — operators
included — so plan the cutover.

```bash
# 1. Generate a new secret (>=32 bytes for HMAC-SHA256 floor)
openssl rand -base64 48 | sudo tee /etc/containarium/jwt.secret.new
sudo chmod 0600 /etc/containarium/jwt.secret.new
sudo chown root:root /etc/containarium/jwt.secret.new

# 2. Swap atomically
sudo mv /etc/containarium/jwt.secret.new /etc/containarium/jwt.secret

# 3. Restart the daemon (token validation reads on each call but
#    the secret is captured at NewTokenManager time, so a restart
#    is required to pick it up)
sudo systemctl restart containarium

# 4. Re-mint your own admin token immediately (use the new secret)
containarium token generate --username "$YOUR_USERNAME" --roles admin \
    --token-type access --expiry 8h \
    --secret-file /etc/containarium/jwt.secret
```

The audit-log entry for the restart will be missing the daemon's
self-issued system token (which is re-minted on startup against the
new secret); that's expected.

---

## Rotating Postgres credentials

Containarium reads Postgres credentials from (in order):
`CONTAINARIUM_POSTGRES_URL_FILE` → `CONTAINARIUM_POSTGRES_URL` →
auto-detect with password from `CONTAINARIUM_POSTGRES_PASSWORD_FILE` /
`CONTAINARIUM_POSTGRES_PASSWORD` / compiled-in dev default.

Auto-detect means the host's core PostgreSQL container. There is no fallback
address: when the daemon finds no container to use, it starts without its
database-backed features and repeats the lookup while it runs.

### Recommended deployment shape

```bash
sudo install -m 0600 -o root -g root \
    <(echo -n "$NEW_PG_PASSWORD") \
    /etc/containarium/postgres.password
```

Set in the daemon's systemd unit:

```ini
Environment="CONTAINARIUM_POSTGRES_PASSWORD_FILE=/etc/containarium/postgres.password"
```

The daemon refuses to start if the file is world-readable — same
contract as the JWT token file (Phase C-HIGH-7).

**First install.** Set the password file (or env var) *before* the first
start. The daemon creates the core Postgres role with the password it
resolves, so a host configured up front never has the compiled-in default.
(Before #2091 the role was always created with the default, whatever was
configured.)

### Rotating a running host

The file is only what the daemon *presents*. The password the database
*accepts* lives in Postgres, so rotating means changing both, in this order.
Changing only the file and restarting leaves the daemon unable to log in.

Letters and digits (`A-Za-z0-9`) are the simplest choice. The daemon escapes
the password when it builds its connection URL, and Grafana's config quotes
values it would read as comments, so `@ / : #` are handled. Avoid single quotes
and backslashes: the `ALTER ROLE` statement in step 2 is written as SQL and
does not escape them.

1. **Stage the new password** in the file (mode 0600, root) and make sure the
   daemon's environment points at it, as above. Nothing reads it until the
   daemon restarts.

2. **Change it in Postgres.** Pipe the statement on stdin so the password
   never appears in a process argument list:

   ```bash
   printf "ALTER ROLE containarium WITH PASSWORD '%s';\n" "$(cat /etc/containarium/postgres.password)" \
     | sudo incus exec containarium-core-postgres -- sudo -u postgres psql
   ```

   From here new connections made with the old password fail, and so does
   Grafana's, until steps 3 and 4 finish. Existing daemon connections keep
   working. Do the next steps straight away.

3. **Restart the daemon.** It reads the file, reconnects, and brings Grafana's
   database password in line on its own: it rewrites `[database] password` in
   Grafana's config and restarts Grafana, but only if the new password
   actually connects to Grafana's database, so a host that was rotated by hand
   is never overwritten with something wrong.

   ```bash
   sudo systemctl restart containarium
   ```

   (On a daemon older than #2091, edit `[database] password` in
   `/etc/grafana/grafana.ini` inside the metrics container and restart
   `grafana-server` yourself.)

4. **Verify** the old password is rejected and the new one works, and that
   Grafana is healthy. Neither check should print a password:

   ```bash
   sudo incus exec containarium-core-postgres -- \
     env PGPASSWORD=containarium psql -w -h <postgres-ip> -U containarium -d containarium -Atc 'select 1' \
     && echo "STILL ACCEPTS THE DEFAULT" || echo "default rejected"
   sudo incus exec containarium-core-victoriametrics -- curl -s localhost:3000/api/health
   ```

### The Grafana admin login

A new host generates a random Grafana admin password at first provisioning and
saves it to `/etc/containarium/grafana-admin.password` (mode 0600; override the
path with `CONTAINARIUM_GRAFANA_ADMIN_PASSWORD_FILE`). If the daemon cannot save
it, it leaves the key out, logs a warning, and Grafana falls back to its own
default login with a prompt to change it at first login: change it straight
away, because the dashboard port is reachable from every tenant on the bridge.

A host provisioned before #2091 still has the literal login `admin` /
`containarium`. Grafana only reads `admin_password` the first time it starts, so
the daemon cannot change a live account for you. Reset it yourself, and save the
new value where the operator can find it:

```bash
NEW=$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | cut -c1-32)
printf '%s\n' "$NEW" | sudo install -m 0600 -o root -g root /dev/stdin /etc/containarium/grafana-admin.password
sudo incus exec containarium-core-victoriametrics -- \
  grafana-cli --config /etc/grafana/grafana.ini admin reset-admin-password "$NEW"
unset NEW
```

### Restrict who can connect

A default install lets every address on the container bridge, tenants
included, attempt to log in to the core Postgres. After rotating, narrow the
`pg_hba.conf` rule to the clients that need it, using `scram-sha-256`. On a
standard host those are the daemon (the bridge gateway address) and Grafana
(the metrics container). A client you leave out is locked out, so list the
live ones first:

```bash
sudo incus exec containarium-core-postgres -- sudo -u postgres psql -Atc \
  "select client_addr, usename, datname, count(*) from pg_stat_activity
   where backend_type='client backend' group by 1,2,3"
```

Replace the bridge-wide `md5` line with one `scram-sha-256` line per client,
reload (`select pg_reload_conf();`), and turn on connection logging
(`alter system set log_connections = on;`, then reload) so an unexpected client
shows up. Blocking tenant traffic to the core services at the network layer is
the stronger control; see the core-guard runbook.

---

## Switching Postgres to unix-socket auth (no password on the wire)

Phase 4.7 deeper half. The daemon's Postgres driver (`pgx`)
already supports unix-socket connections out of the box —
this is purely an operator-configuration change to remove
the password from the connection string entirely, replacing
network authentication with Postgres's filesystem-permission-
based `peer` auth.

Why bother:

- **No shared secret on the wire.** Even with TLS, a
  password is one substitution away from a credential leak;
  unix-socket peer auth removes the secret entirely.
- **Local-only by definition.** Anything that can reach
  `/var/run/postgresql/.s.PGSQL.5432` is already root or in
  the `postgres` group on the host — you've already lost.
- **No password to rotate.** The deeper half of Phase 4.7
  is just: don't have one.

This only applies when Postgres runs **on the same host as
the daemon**. Network-attached Postgres (managed RDS, Cloud
SQL with a sidecar, etc.) keeps the password path.

### Configure Postgres for peer auth

Edit `pg_hba.conf` to permit peer auth from the daemon's
Linux user:

```
# TYPE  DATABASE      USER          ADDRESS  METHOD
local   containarium  containarium           peer
```

Then in `postgresql.conf` confirm the socket directory:

```
unix_socket_directories = '/var/run/postgresql'
```

Restart Postgres to pick up the change:

```bash
sudo systemctl restart postgresql
```

Confirm peer auth works for the daemon's user before
flipping the daemon over:

```bash
sudo -u containarium psql -d containarium -c 'SELECT 1'
```

If that succeeds with no password prompt, peer auth is
live.

### Switch the daemon's connection string

The daemon's connection string DSN supports the
`host=/path` keyword that pgx routes to a unix socket
instead of TCP. Two equivalent forms work:

```bash
# URI form — pass host as a query parameter
CONTAINARIUM_POSTGRES_URL='postgres://containarium@/containarium?host=/var/run/postgresql&sslmode=disable'

# Keyword form
CONTAINARIUM_POSTGRES_URL='user=containarium dbname=containarium host=/var/run/postgresql sslmode=disable'
```

`sslmode=disable` is correct for a unix socket — TLS over
a local filesystem socket is decorative; the socket itself
is the authentication boundary.

Apply via the daemon's systemd `Environment=`:

```ini
Environment="CONTAINARIUM_POSTGRES_URL=postgres://containarium@/containarium?host=/var/run/postgresql&sslmode=disable"
```

Drop any `CONTAINARIUM_POSTGRES_URL_FILE` /
`CONTAINARIUM_POSTGRES_PASSWORD_FILE` from the unit — they
override the URL and would re-add the password path.

Restart:

```bash
sudo systemctl restart containarium
```

Daemon startup log should show:

```
[postgres] DSN source: env
Detected PostgreSQL at: <auto-detect skipped, URL was provided>
```

If you see `Detected PostgreSQL at: <private-ip> (password
source: default)` instead, the URL didn't take — check the
unit for stray `CONTAINARIUM_POSTGRES_*` overrides.

### Verify the password is no longer on the wire

A short loopback `tcpdump` confirms the daemon isn't
opening TCP connections to port 5432:

```bash
sudo tcpdump -i lo -nn -c 5 'tcp port 5432'
# Should produce 0 packets after the daemon has been
# restarted and made a few queries. If it does produce
# packets, the daemon is still using a TCP DSN somewhere.
```

The daemon's queries should now show up as unix-socket
file accesses instead — verifiable via `strace -e connect`
on the daemon PID.

### Rolling back

If anything misbehaves, the rollback is symmetric: restore
the password-bearing URL (or `_FILE`) in the systemd unit,
restart, and Postgres serves both paths concurrently while
`pg_hba.conf` still has the `peer` line. Drop the `peer`
line from `pg_hba.conf` and reload Postgres if you want
to definitively cut off unix-socket access.

---

## Enabling KMS envelope encryption for secrets

Phase 4.1 (audit C-HIGH-6). By default the daemon encrypts
tenant secrets with the master key at
`/etc/containarium/secrets.key`. That's enough for many
deployments but leaves the secret data exposed to anyone
who can read the keyfile (root on the host, backup tapes,
forensic dumps). Envelope encryption moves the protection
into an external KMS — the daemon performs cryptographic
operations through Vault / GCP KMS / etc., never seeing
the master key material directly.

Pick a backend via `CONTAINARIUM_KMS_BACKEND`. Supported:

| Value      | What it does                                     |
| ---------- | ------------------------------------------------ |
| `none`     | Default. No KMS; behaves identically to pre-4.1. |
| `inproc`   | In-process wrap under the master key. Dev/test mostly — protection level is unchanged from legacy, but it writes envelope-shaped rows so a future cutover to a real KMS doesn't re-touch every row. |
| `vault`    | Vault Transit secret engine over HTTP. See setup below. |
| `gcp`      | Google Cloud KMS via the REST API. See setup below. |
| `aws`      | AWS KMS via the REST API (SigV4-signed). See setup below. |

### Vault Transit setup

```bash
# 1. In Vault, mount the transit engine and create a key.
vault secrets enable transit
vault write -f transit/keys/containarium-secrets

# 2. Mint a policy that only allows encrypt + decrypt against
#    the containarium-secrets key — narrowest possible token
#    surface.
cat > containarium-kms-policy.hcl <<EOF
path "transit/encrypt/containarium-secrets" {
  capabilities = ["update"]
}
path "transit/decrypt/containarium-secrets" {
  capabilities = ["update"]
}
EOF
vault policy write containarium-kms containarium-kms-policy.hcl

# 3. Issue a token bound to that policy. For long-lived
#    daemons, prefer Vault Agent (auto-renews) over a static
#    token here.
vault token create -policy=containarium-kms -ttl=720h -format=json | jq -r .auth.client_token \
    | sudo install -m 0600 -o root /dev/stdin /etc/containarium/vault.token

# 4. Configure the daemon. Add to systemd Environment=:
CONTAINARIUM_KMS_BACKEND=vault
CONTAINARIUM_VAULT_ADDR=https://vault.internal:8200
CONTAINARIUM_VAULT_TOKEN_FILE=/etc/containarium/vault.token
CONTAINARIUM_VAULT_TRANSIT_KEY=containarium-secrets
# Optional: CONTAINARIUM_VAULT_TRANSIT_MOUNT=transit (default)
# Optional: CONTAINARIUM_VAULT_TIMEOUT=5s

# 5. Restart the daemon. Confirm the startup log shows:
#    Secrets store ready (file-keyed AES-256-GCM, envelope: vault transit (...))
sudo systemctl restart containarium
```

### Migrating existing legacy rows to envelope

New writes after the daemon restart are envelope-shaped.
Existing legacy rows (`wrapped_dek IS NULL`) still decrypt
fine via the master-key fallback, but should be migrated
so the master key can eventually be retired:

```bash
# Dry run — verifies every legacy row would migrate cleanly
CONTAINARIUM_KMS_BACKEND=vault \
CONTAINARIUM_VAULT_ADDR=https://vault.internal:8200 \
CONTAINARIUM_VAULT_TOKEN_FILE=/etc/containarium/vault.token \
CONTAINARIUM_VAULT_TRANSIT_KEY=containarium-secrets \
containarium secrets migrate-to-envelope --dry-run

# Real run
containarium secrets migrate-to-envelope

# Check progress
containarium secrets envelope-coverage
```

Output of `envelope-coverage` reports total / legacy /
envelope counts. When `legacy = 0`, every row has been
re-wrapped and the master key is no longer required for
decryption (Phase E master-key retirement is then a safe
operator decision).

### Retiring the master key (Phase E)

Once `envelope-coverage` reports `legacy = 0` and the
daemon's reads have run cleanly for long enough to be
confident, the master key file (`/etc/containarium/secrets.key`)
is no longer used for any production decrypt. Phase E
gates the cutover so the legacy path can't accidentally be
re-touched.

```bash
# 1. Confirm 100% envelope coverage. Repeat over a few
#    minutes if writes are ongoing; the count should
#    stabilize at legacy=0.
containarium secrets envelope-coverage

# 2. Add to the daemon's systemd Environment=:
CONTAINARIUM_REQUIRE_ENVELOPE=true

# 3. Restart the daemon. The startup log line now ends
#    "[legacy-rejected]" — that's the confirmation the
#    gate is on.
sudo systemctl restart containarium

# 4. Smoke-test a Get; any legacy row that slipped through
#    the migration surfaces here as an error rather than
#    silently decrypting under the master key.
containarium secrets get <user> <name>

# 5. After a soak period (24h+ recommended for production),
#    remove the master key file. The daemon still loads it
#    at startup — Phase E doesn't yet remove the dependency
#    — but every decrypt path goes through the KMS, so
#    losing the file no longer means losing the data. Keep
#    a backup off-host in case envelope-coverage was wrong.
sudo mv /etc/containarium/secrets.key /etc/containarium/secrets.key.retired
```

If a row WAS missed (because the migrator ran with
`--max-rows` and a chunk was forgotten, or because of a
race during migration), Phase E rejects it with:

```
secret <user>/<name> is legacy-encrypted but
require_envelope=true (run `containarium secrets
migrate-to-envelope` before retiring the master key)
```

Re-run the migration, then retry the Get.

### Rotating the Vault Transit key

```bash
vault write -f transit/keys/containarium-secrets/rotate
```

Existing wrapped DEKs reference the prior key version
(encoded in the `vault:v<n>:...` blob); Vault transparently
decrypts under whichever version each row was wrapped
against. To force re-wrap under the new version:

```bash
# Re-wrap every envelope row through the latest key.
# Idempotent — already-current rows are skipped.
containarium secrets migrate-to-envelope
```

(Rewrap support is a future enhancement; today the migrator
only converts legacy → envelope.)

### GCP Cloud KMS setup

Cloud KMS exposes per-key encrypt / decrypt REST endpoints;
the named CryptoKey is the KEK. The key material never
leaves Google's HSM-backed boundary — the daemon submits
the plaintext DEK and gets back an opaque ciphertext.

```bash
# 1. Create the keyring + key in Cloud KMS. Pick a location
#    in the same region as your daemon to minimize call
#    latency. Algorithm `google-symmetric-encryption` is the
#    one Cloud KMS exposes via :encrypt / :decrypt; rotated
#    versions remain transparently decryptable.
gcloud kms keyrings create containarium \
    --location=us-west1
gcloud kms keys create secrets \
    --location=us-west1 \
    --keyring=containarium \
    --purpose=encryption

# 2. Grant the daemon's service account the narrow IAM role
#    that allows encrypt + decrypt against that one key
#    (NOT Encrypter/Decrypter at project scope — the
#    blast-radius matters).
gcloud kms keys add-iam-policy-binding secrets \
    --location=us-west1 \
    --keyring=containarium \
    --member="serviceAccount:containarium-daemon@$PROJECT.iam.gserviceaccount.com" \
    --role=roles/cloudkms.cryptoKeyEncrypterDecrypter

# 3. Set up token delivery. The daemon expects a static
#    bearer token in CONTAINARIUM_GCP_KMS_TOKEN_FILE; a tiny
#    sidecar refreshes it periodically. On GCE/GKE with
#    workload identity, the metadata server is the source:
#
#    while true; do
#      curl -sH 'Metadata-Flavor: Google' \
#        'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token' \
#        | jq -r .access_token \
#        | install -m 0600 /dev/stdin /etc/containarium/gcp-kms.token
#      sleep 1800
#    done
#
#    Off-cloud: have an operator run
#    `gcloud auth print-access-token | sudo tee /etc/containarium/gcp-kms.token`
#    every ~50 minutes (gcloud tokens last 1h). Long-lived
#    deployments should prefer Workload Identity Federation
#    so the file is never stale.

# 4. Configure the daemon. Add to systemd Environment=:
CONTAINARIUM_KMS_BACKEND=gcp
CONTAINARIUM_GCP_KMS_KEY_NAME=projects/$PROJECT/locations/us-west1/keyRings/containarium/cryptoKeys/secrets
CONTAINARIUM_GCP_KMS_TOKEN_FILE=/etc/containarium/gcp-kms.token
# Optional: CONTAINARIUM_GCP_KMS_ENDPOINT (override for
#           private endpoint deployments).
# Optional: CONTAINARIUM_GCP_KMS_TIMEOUT=5s

# 5. Restart the daemon. Confirm the startup log shows:
#    Secrets store ready (file-keyed AES-256-GCM, envelope: gcp cloud kms (key=...))
sudo systemctl restart containarium
```

Migration and Phase E retirement work the same as the Vault
path — `containarium secrets migrate-to-envelope` re-wraps
legacy rows under the GCP KEK; `envelope-coverage` reports
progress; `CONTAINARIUM_REQUIRE_ENVELOPE=true` rejects any
remaining legacy rows.

### Rotating the GCP Cloud KMS key

```bash
gcloud kms keys versions create \
    --location=us-west1 \
    --keyring=containarium \
    --key=secrets \
    --primary
```

Existing wrapped DEKs reference the prior key version (the
version is baked into the ciphertext); Cloud KMS
transparently decrypts under whichever version each row
was wrapped against. To force re-wrap under the new
primary:

```bash
containarium secrets migrate-to-envelope
```

### AWS KMS setup

```bash
# 1. Create a symmetric KMS key and a friendly alias. The
#    key never leaves AWS; the daemon only ever calls
#    Encrypt/Decrypt against it.
KEY_ID=$(aws kms create-key \
    --description "containarium secrets KEK" \
    --query KeyMetadata.KeyId --output text)
aws kms create-alias \
    --alias-name alias/containarium-secrets \
    --target-key-id "$KEY_ID"

# 2. Grant the daemon's IAM principal the narrowest policy:
#    kms:Encrypt + kms:Decrypt against THIS key only (not a
#    wildcard resource — the blast radius matters). Attach
#    to the IAM user / role the daemon runs as, e.g.:
#    {
#      "Effect": "Allow",
#      "Action": ["kms:Encrypt", "kms:Decrypt"],
#      "Resource": "arn:aws:kms:us-west-2:<acct>:key/<KEY_ID>"
#    }

# 3. Deliver credentials. The daemon signs requests with
#    SigV4 from an access-key / secret pair (+ optional
#    session token for STS temp creds). The secret is the
#    sensitive part — keep it 0600 and out of the env where
#    practical:
#
#    On EC2/EKS, an IRSA or IMDS sidecar refreshes temp creds
#    into files the daemon reads:
#      aws sts assume-role ... | jq -r .Credentials.SecretAccessKey \
#        | sudo install -m 0600 /dev/stdin /etc/containarium/aws-kms.secret
#      (and likewise the SessionToken file)
#    Off-cloud: a static IAM user's secret in the file, no
#    session token.

# 4. Configure the daemon. Add to systemd Environment=:
CONTAINARIUM_KMS_BACKEND=aws
CONTAINARIUM_AWS_KMS_REGION=us-west-2
CONTAINARIUM_AWS_KMS_KEY_ID=alias/containarium-secrets
CONTAINARIUM_AWS_ACCESS_KEY_ID=AKIA...
CONTAINARIUM_AWS_SECRET_ACCESS_KEY_FILE=/etc/containarium/aws-kms.secret
# Optional: CONTAINARIUM_AWS_SESSION_TOKEN_FILE=/etc/containarium/aws-kms.session
#           (required when the access key is an STS temp cred)
# Optional: CONTAINARIUM_AWS_KMS_ENDPOINT (override for a
#           VPC endpoint / air-gapped deployment).
# Optional: CONTAINARIUM_AWS_KMS_TIMEOUT=5s

# 5. Restart the daemon. Confirm the startup log shows:
#    Secrets store ready (file-keyed AES-256-GCM, envelope: aws kms (region=... key=...))
sudo systemctl restart containarium
```

Migration and Phase E retirement work the same as the Vault
and GCP paths — `containarium secrets migrate-to-envelope`
re-wraps legacy rows under the AWS KEK; `envelope-coverage`
reports progress; `CONTAINARIUM_REQUIRE_ENVELOPE=true`
rejects any remaining legacy rows.

### Rotating the AWS KMS key

```bash
# Enable annual automatic rotation (recommended):
aws kms enable-key-rotation --key-id alias/containarium-secrets
```

Existing wrapped DEKs reference the prior key material (the
version is baked into the CiphertextBlob); AWS KMS
transparently decrypts under whichever backing key each row
was wrapped against. To force re-wrap under the new primary:

```bash
containarium secrets migrate-to-envelope
```

## Pinning and verifying container image digests

Audit B-HIGH-1. By default Containarium accepts any image
reference the operator passes — including a bare tag like
`images:ubuntu/24.04` that the registry can quietly
re-publish under different bytes tomorrow. Two layered
environment toggles harden that:

| Env var                              | Default | What it does                                                                 |
| ------------------------------------ | ------- | ---------------------------------------------------------------------------- |
| `CONTAINARIUM_REQUIRE_IMAGE_DIGEST`  | `false` | Refuse any image reference that doesn't end with `@sha256:<64 lowercase hex>`. Syntax gate. |
| `CONTAINARIUM_VERIFY_IMAGE_DIGEST`   | `false` | Resolve the alias in the registry's simplestreams index and refuse if the operator-supplied digest doesn't appear there. Content gate. |

The two gates are independent — you can require digests
(syntax) without verifying them (content), but verifying
without requiring is pointless because non-digest
references trivially skip verification. Recommended
deployment: turn on REQUIRE first, soak, then add VERIFY.

The daemon logs a `WARNING` at startup when VERIFY is on
but REQUIRE is off, so this misconfiguration is loud
rather than silent. The configuration is still allowed
(some operators legitimately want "verify when pinned,
but pinning optional"), just flagged.

### Step 1 — find a published digest for an image

`containarium audit` doesn't help here; the digest lives
in the registry's simplestreams index. The handful of
ways to fetch it:

```bash
# A. Curl the simplestreams index directly. Search for
#    the alias under products, then read the per-item
#    sha256 fields. Returns multiple digests per version
#    (rootfs, metadata, combined); ANY of them is
#    acceptable as the operator-supplied digest.
curl -sL https://images.linuxcontainers.org/streams/v1/images.json \
    | jq -r '.products
            | to_entries[]
            | select(.value.aliases | split(",") | map(ltrimstr(" ") | rtrimstr(" ")) | contains(["ubuntu/24.04"]))
            | .value.versions
            | to_entries[]
            | .value.items
            | to_entries[]
            | "\(.value.ftype)\t\(.value.sha256)"'

# B. If you already have a known-good pull on a dev host,
#    read the fingerprint Incus computed.
incus image list --format=json \
    | jq -r '.[] | select(.aliases[]?.name=="ubuntu/24.04") | .fingerprint'
#    Note: Incus's fingerprint is the sha256 of the unified
#    image; it should appear in the simplestreams index
#    above as one of the per-item digests.

# C. From the release-notes / signed digest record the
#    image publisher posts out-of-band. Always the
#    strongest source — the bytes the publisher meant.
```

### Step 2 — turn on REQUIRE

Update each container-create call to pin a digest:

```bash
# Before
containarium create-container --image="images:ubuntu/24.04" ...

# After
containarium create-container \
    --image="images:ubuntu/24.04@sha256:<digest>" \
    ...
```

Then flip the gate in the daemon's systemd
`Environment=`:

```
CONTAINARIUM_REQUIRE_IMAGE_DIGEST=true
```

Restart the daemon. The startup log line includes:

```
[image-digest] required: every CreateContainer must name a `@sha256:<64hex>` digest (audit B-HIGH-1 follow-up)
```

Any operator who tries to create a container without a
digest now gets an InvalidArgument with the exact
malformed image string.

### Step 3 — soak

Watch the daemon log for `image-digest` lines for a
day or two. The common failure modes:

| Error                             | What happened                  | Fix                              |
| --------------------------------- | ------------------------------ | -------------------------------- |
| "missing a digest"                | An automation forgot to pin    | Pin it; re-run                   |
| "invalid digest"                  | Hand-typed typo                | Re-copy the 64-hex string        |
| "expected `sha256:` + 64 lowercase hex" | Uppercase / wrong algo  | Lowercase; ensure sha256 not sha384/sha512 |

When the log is quiet of these for a soak period, you're
ready for content verification.

### Step 4 — turn on VERIFY

Add to the daemon's systemd `Environment=`:

```
CONTAINARIUM_VERIFY_IMAGE_DIGEST=true
```

Restart. The startup log line includes:

```
[image-digest] registry verification ENABLED: every `@sha256:` digest is checked against the registry's published index before pull (audit B-HIGH-1 Phase B)
```

From this point, every CreateContainer with a digest
will:

1. Resolve the (server, alias) from the image string.
2. Fetch `streams/v1/images.json` from the registry.
3. Match the supplied digest against the union of all
   per-item sha256 values published for the alias.
4. Reject with FailedPrecondition if no match.

Pre-pull, fail-fast, no bandwidth wasted, no partial
container state to clean up.

### Soak-mode rollout pattern (optional but recommended)

Production deployments serving real tenants should
**not** flip from "off" to "on" in one step — a typo in
a single CreateContainer payload becomes a tenant
outage. Instead:

1. **Audit-only soak.** Leave VERIFY off; periodically
   re-resolve every tenant's pinned digest against the
   registry index via a small script (cron + the
   `curl | jq` recipe above) and alert on misses. Run
   for 1-2 weeks.
2. **Single-tenant pilot.** Flip VERIFY on for a single
   non-critical tenant's dedicated daemon. Confirm pulls
   still work end-to-end.
3. **Fleet rollout.** Roll the gate out one daemon at a
   time, watching the daemon log for `registry digest
   verification` errors.

### Troubleshooting

```
registry digest verification: fetch https://images.linuxcontainers.org/streams/v1/images.json for "ubuntu/24.04": ... (timeout|conn refused|TLS error)
```

The registry index is unreachable. The gate fails closed
(rejects the create) rather than skipping verification.
Diagnose:

```bash
# Is the daemon's network path to the registry healthy?
sudo -u containarium curl -fsSI \
    https://images.linuxcontainers.org/streams/v1/images.json
```

Temporary mitigations:
- Flip VERIFY off in systemd Environment and restart while
  you fix DNS / TLS / network — REQUIRE stays on, so
  operators still need to pin a digest.

```
registry digest verification: alias "ubuntu/24.04" not found in https://images.linuxcontainers.org/streams/v1/images.json
```

The alias doesn't resolve to any product in the index.
Causes:
- Typo (the alias is case-sensitive)
- Recently-removed product (registry retired the alias)
- Stale index cache somewhere up the network path

Diagnose: re-run the Step 1 curl recipe and look for the
alias under `aliases:`.

```
registry digest verification: image "..." declares <X> but the registry at <server> publishes a different set of digests for alias "..."
```

The alias resolves but the digest doesn't. This is the
case the gate exists to catch:
- The image was re-published with new bytes; your pinned
  digest is stale. Update to the current digest if you
  trust the new bytes.
- The registry has been compromised. **DO NOT** update
  the pin until you've independently verified the new
  bytes (e.g. from the release-notes record).
- The daemon's view of the registry has been MITM'd.
  Investigate TLS / DNS for the daemon's outbound path.

### Index caching

The resolver caches each registry's `streams/v1/images.json`
for 5 minutes by default. A fleet rollout that creates
50 containers against `images.linuxcontainers.org` in
quick succession collapses into a single index fetch.

The TTL is short enough that a freshly-published image
becomes verifiable within one pull cycle. If you've just
published a new image and want the daemon to see it
immediately, restart the daemon (clears the in-process
cache).

### Post-pull defense-in-depth (Phase C)

When VERIFY is on, Containarium also re-checks the image
*after* the pull. It reads the Incus-computed fingerprint
from `volatile.base_image` and asserts it matches the
operator's declared digest (with a registry-side
"two faces of the same image" reconciliation step for the
common case where the operator pinned one item type and
Incus stored a different one).

A mismatch deletes the just-created container and returns
`FailedPrecondition` — the attacker's payload doesn't get
to run.

Practically: Phase B (pre-pull) catches a compromised
registry; Phase C (post-pull) catches local-store
tampering between pull and start. Both run for free when
VERIFY is on.

### Limits
- The combined gates do NOT catch registry-account
  compromise where the attacker pushes new bytes AND
  updates the index. Only out-of-band digest custody
  (signed release records, the publisher's own
  announcement) catches that class.
- Containers created via non-simplestreams paths (e.g.,
  snapshot copy, image import) have no
  `volatile.base_image` and skip the Phase C check;
  Phase B still runs if VERIFY is on and the image string
  carries a `@sha256:`.

## Locking down `/wake/` to a known load balancer

The wake-on-HTTP handler (Phase 1.9) is reachable on the daemon's
public HTTP port. Without an explicit allowlist, any source can
trigger a container wake by crafting the `Host` header. In production
where Caddy lives on the same host as the daemon, loopback is always
trusted — but operators with off-host Caddy / GLB / sentinel paths
should pin the source:

```bash
# Set in the daemon's systemd Environment=
CONTAINARIUM_WAKE_TRUSTED_PROXIES=10.0.0.0/8,192.168.1.5,fd00::/8
```

The handler rejects any source not in the allowlist with `403 wake:
source not permitted`. Wildcard `/0` prefixes are explicitly refused
at load — defeating the gate would be worse than turning it off.

If `CONTAINARIUM_WAKE_TRUSTED_PROXIES` is unset and Caddy is NOT on
the same host, you'll see the startup `WARNING` log line and every
non-loopback source will be accepted (pre-1.9 behavior). Setting the
env var is the safe default.

---

## Allowing a self-managed tracker on a private address

Tenants choose a tracker connection's base URL and the daemon makes the
request, so by default it only connects to public addresses. To allow a
self-managed GitHub Enterprise Server or GitLab that is not on one, set this in
the daemon's environment and restart:

```
CONTAINARIUM_TRACKER_ALLOWED_HOSTS=ghes.example.com,10.20.0.0/16
```

Entries are hostnames, IP addresses or CIDRs. Every tenant can reach whatever
you list, including any path on it, so list only tracker hosts. A CIDR opens
every address in it. Host git 2.37 or later is needed for `git push` to stay on
the address that was checked. Behind an HTTP proxy, the proxy resolves names
itself, so restrict destinations there too.

## Pinning per-tenant network policy

Per-tenant network isolation (eBPF, #315) fences what a tenant's containers can
reach: deny-by-default container-to-container traffic plus an egress allow-list
by CIDR and domain, enforced at each container's host veth. Design detail:
[`NETWORK-ISOLATION-DESIGN.md`](NETWORK-ISOLATION-DESIGN.md). It is **off unless
you opt in**, and dropping is a **second** opt-in on top of that — so rolling it
out can never silently cut a tenant off.

### The two opt-ins

```bash
# Set in the daemon's systemd Environment= (or EnvironmentFile), then restart.

# 1. Enable the enforcer — OBSERVE only. Resolves policies, attaches the BPF
#    program, audits would-deny flows. Drops NOTHING.
#    Value is either the keyword `embedded` (use the object compiled into the
#    release binary — no clang on the backend) or a path to a custom object:
CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT=embedded
#    …or…
CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT=/etc/containarium/netpolicy.bpf.o

# 2. Arm enforcement — only now does `--mode enforce` actually drop. Without
#    this, a stored enforce policy stays observation-only.
CONTAINARIUM_NETWORK_POLICY_ENFORCE=1
```

#### Where the BPF object comes from

`=embedded` is the normal path: official release binaries (≥ the release that
ships #629) bake the object in, so there is **nothing to build on the backend**.
If the daemon logs that no embedded object is present, the binary was built
without it — set a **path** instead, or use an official release.

A **path** value loads the object from that file. Build one only if you're
iterating on the program or running a binary without the embedded object
(kernel ≥ 6.6 for TCX), from `experimental/ebpf-phaseA/netpolicy.bpf.c`:

```bash
clang -O2 -g -target bpfel -mcpu=v3 -I/usr/include/$(uname -m)-linux-gnu \
    -c netpolicy.bpf.c -o /etc/containarium/netpolicy.bpf.o
```

Either way the kernel verifier runs at load time, so a fresh kernel still
validates the program on first start. The keyword forms `1`/`true`/`yes`/`on`
are accepted as synonyms for `embedded`.

### Authoring a policy

```bash
# Allow only the listed egress; deny everything else (incl. other tenants).
containarium network-policy set alice \
    --egress-cidr 10.0.0.0/8 \
    --egress-domain api.github.com \
    --allow-intra-tenant \
    --mode log_only          # start in log_only — see the soak workflow below

containarium network-policy get alice
containarium network-policy list
```

A container is matched to its tenant by the `<tenant>-container` name; a
container whose tenant has **no** policy is left in log_only (never dropped), so
enabling enforcement only affects tenants you've written a policy for.

### Soak before you arm (the safe rollout)

Enforcement is only as good as the allow-list, and an allow-list that forgets a
dependency will **break the tenant** once armed. So soak first:

1. Set the policy with `--mode log_only` and enable opt-in #1 (not #2).
2. Run the tenant's normal workload and watch the daemon log for the flows that
   *would* be denied:
   ```bash
   journalctl -u containarium -f | grep '\[netpolicy\] deny:'
   # deny: tenant="alice" src=… dst=140.82.112.3 proto=6 dport=443 log_only (not dropped)
   ```
   These are also audit rows — `action=network_policy.deny_logged`:
   ```bash
   containarium audit query --action network_policy.deny_logged --limit 200
   ```
3. For every legitimate destination, add it to the allow-list (`--egress-cidr` /
   `--egress-domain`). **Include the tenant's DNS resolver / bridge gateway** —
   an enforce policy that omits its resolver blackholes the container (name
   resolution itself is egress). The [allow-list-only preset](#allow-list-only-preset-and-plan)
   adds the resolver for you, and `network-policy plan` lists the destinations
   to add. Re-run `set` until the would-deny stream is empty for normal
   operation.
4. Flip the policy to `--mode enforce` and set opt-in #2. Denied flows now drop,
   audited as `action=network_policy.deny_dropped`:
   ```bash
   containarium audit query --action network_policy.deny_dropped --limit 200
   ```

`--mode enforce` and `--mode log_only` can be flipped per tenant at any time; you
can keep some tenants observing while others enforce.

### Allow-list-only preset and plan

Locking a tenant's egress down to an allow-list is already what `--mode enforce`
with `--egress-cidr` / `--egress-domain` does. Two things made it awkward: the
resolver had to be remembered, and the allow-list had to be written from memory.

```bash
# 1. Preset: the allow-list is the whole policy, and the box's DNS resolver (the
#    bridge gateway) is allowed implicitly, so a forgotten resolver cannot
#    blackhole name resolution. The mode is yours: soak in log_only first.
containarium network-policy set alice --egress-preset allow-list-only --mode log_only

# 2. Let the tenant work, then ask what the policy would have blocked:
containarium network-policy plan alice --since 24h
#   DESTINATION      PORT   PROTO  COUNT   STATE    LAST SEEN
#   140.82.112.3     443    tcp    212     logged   2026-10-10T12:00:00Z
#   ...
#   --egress-cidr 140.82.112.3/32 --egress-cidr ...

# 3. Review the addresses, re-run set with the ones you accept, repeat until the
#    plan is empty for normal work, then flip to enforce.
containarium network-policy set alice --egress-preset allow-list-only \
    --egress-cidr 140.82.112.3/32 --mode enforce
```

What to know:

- `set` declares the whole allow-policy, so leaving `--egress-preset` off a later
  `set` clears the preset, like every other field.
- The implicit entry is the bridge gateway, `/32`, and it is not stored on the
  policy: `get` shows what you wrote. The gateway also hosts the daemon, so a
  preset tenant can reach the host's listeners on the bridge address, exactly as
  if you had listed it by hand as this runbook has always advised.
- `plan` reads the deny audit rows (`deny_logged` and `deny_dropped`), so it
  needs the daemon's audit store and an enabled enforcer; with enforcement
  unarmed, `logged` is the honest state. It subtracts destinations your current
  `--egress-cidr` entries already cover. Destinations allowed only through
  `--egress-domain` are not subtracted, and it says so. Counts are denied flows,
  not packets, and a busy tenant can hit the 5000-row cap per action (reported).
- `plan` lists addresses a tenant *reached*. That is evidence for writing the
  list, not a statement that they are safe; review it before pasting.
- Under the preset a reverse-tunnel relay is simply not on the list, so it is
  blocked in enforce mode and shows up in `plan` while soaking.

### Limiting what boxes reach on the host itself

On a dedicated host whose boxes should reach the model gateway and nothing else
there, add a host-side limit next to the allow-list-only preset:

```bash
# 8080: the port in the gateway URL the boxes use (the daemon's HTTP port)
sudo containarium hostharden limit-bridge --gateway-port 8080 --persist incusbr0
```

From the bridge, only DHCP, that port and replies to connections the host opened
are accepted, on every address the host has. All IPv6 from the bridge to the host or
through it is dropped. `--persist` adds a boot unit; `--remove` takes out the rules and the unit.

- Boxes no longer resolve names through the host. Install what a box needs first,
  and give it the gateway by address, not by name. A recipe that installs packages
  fails on a box created after the limit.
- It covers everything on the bridge, including the daemon's own service
  containers: they lose name resolution too, so certificate issuance and package or
  signature updates in them stop. Egress through the client's own connection, which
  uses a relay on the bridge address, stops as well. Do not use the limit on a host
  that serves public routes or other tenants.
- It covers this bridge only, and needs iptables, ip6tables and Incus's nftables
  firewall driver. The command refuses to run without that driver.
- The allowed port serves the daemon's whole HTTP API, not only the gateway;
  authentication on that API still decides what a box can do with it.
- It does not limit IPv4 traffic to other hosts, or any traffic between two containers
  on the same bridge, IPv6 included. Keep the network policy, and check
  with `containarium network-policy status` that it is enforcing.
- Run it again after another tool changes or reloads the firewall: it puts its rules
  back at the top. Nothing watches for this.
- If the boot unit fails, boxes still start and the unit keeps retrying. After a
  reboot, check `systemctl status containarium-bridge-limit-<bridge>`.

### Cloud metadata is denied by default

The metadata service (`169.254.169.254`) hands out instance credentials and is
**denied even if your egress allow-list would otherwise cover it** (including a
broad `0.0.0.0/0`). A tenant that genuinely needs instance metadata must opt in
explicitly:

```bash
containarium network-policy set alice --allow-metadata …
```

### Removing a policy

```bash
containarium network-policy delete alice
```

The container drops back to log_only on the next reconcile (≤ a few seconds);
the egress map entries are pruned automatically.

---

## Guardrail and egress policy stores unavailable (Postgres down)

The guardrail policy (`containarium guardrail policy`, `/v1/guardrail/policy`)
and the coding-tool egress policy (`containarium code egress-policy`,
`/v1/code/egress-policy`) are stored in the daemon's Postgres. When Postgres
is configured, both **fail closed** until their Postgres store is installed:
the daemon never answers from an empty in-memory store, because an empty
store would read as "no guardrail policy" (turning the inbound scan and the
deploy gate off) and "every tenant unrestricted", and would drop admin writes
at the next restart. Outside Kubernetes the daemon fills in a default
Postgres address, so this applies to most hosts.

**Symptom.** Postgres is down or unreachable when the daemon starts (or the
store's table setup fails):

- `containarium guardrail policy get` / `set` fail; the REST route answers
  HTTP 500 (`read guardrail policy failed`). Guardrail-gated recipe deploys
  are refused (`cannot read the server guardrail policy`), and the model
  gateway cannot load the inbound policy.
- `containarium code egress-policy get` / `set` / `delete` fail with
  `UNAVAILABLE` (HTTP 503).
- The daemon log has `guardrail policy store UNAVAILABLE` and
  `Failed to create Postgres coding-tool egress policy store`, then one line
  per retry: `policy store still UNAVAILABLE (its APIs fail closed): ...;
  next attempt in 10s`.
- `containarium doctor` on the host prints, after the host checks:

  ```
  Daemon readiness (advisory — does not affect the exit code):
    ! guardrail policy store — unavailable: ...
    ! coding-tool egress policy store — unavailable: ...
  ```

  `doctor` reads this from the local daemon's REST gateway
  (`--daemon-url`, default `http://localhost:8080`), which serves the
  standard `grpc.health.v1` status at `GET /v1/health?service=<name>`: one
  status per policy service, `containarium.v1.GuardrailPolicyService` and
  `containarium.v1.CodingToolEgressPolicyService` (200 `SERVING`, 503
  `NOT_SERVING`). The endpoint needs no token. A cloud-enrolled daemon also
  reports both as advisory `readiness: <service>` checks in its status
  report. Neither changes the doctor exit code or `self_check_ok`.

**Recovery.** Start Postgres (or fix connectivity). The daemon retries the
store install in the background: first after 5 s, then doubling to every
60 s. On the first attempt after Postgres answers it installs the Postgres
store, logs `Policy stores recovered`, and both readiness lines turn to
`✓ ... — ready`. No restart is needed; the deploy gate and the model gateway
pick up the installed store on their next read. Policies stored before the
outage are in Postgres and come back unchanged. Restarting the daemon also
works, and is the only option on a daemon older than this change.

The retry only ever installs the Postgres store. If you want a host with no
durable policy storage, run it without Postgres configured: then the
in-memory store is the store, and a policy set is lost on restart.

## Daemon starting while core Postgres is down

With REST enabled, the daemon binds its HTTP port before waiting for core
containers and Postgres (#3044, #3130). During those waits, `GET /health`
answers HTTP 200 with `status: degraded`, the daemon version, and a fixed
reason such as `waiting for core containers` or `postgres unavailable`.
Other HTTP paths answer 503 with `Retry-After: 5` until the gateway takes
over the same listener. The listener remains open during the handover.

Every database-backed store shares one **startup Postgres check** (#2824).
That covers secrets, tracker, app hosting, routes, passthrough,
collaborators, the security/pentest/ZAP scan stores, audit, alerts, the
credential-expiry watch and the threat-detection finding store. The check
pings Postgres until `CONTAINARIUM_STARTUP_POSTGRES_TIMEOUT` (a Go duration,
default `20s`) runs out. If Postgres has not answered by then, the daemon
skips every one of those stores at once and serves **DEGRADED** on the
normal gateway. Before this change each store retried on its own, one after
another, and the API stayed dark for minutes.

While DEGRADED:

- `GET /health` continues to answer HTTP 200 with
  `{"status":"degraded","reason":"postgres unavailable","version":"..."}`
  after the startup listener hands over to the gateway. HTTP 200 means the
  daemon is alive; inspect the body or the readiness endpoint to determine
  whether its database-backed features are ready. A TCP connection to
  Postgres returning is not enough to mark the skipped stores healthy.
- The log has one line,
  `DEGRADED: startup Postgres check failed within 20s (...); skipping database-backed stores`.
- `containarium doctor` prints
  `! core Postgres (database-backed stores) — unavailable (DEGRADED): ...`.
- `GET /v1/health?service=containarium.core_postgres` answers 503
  `NOT_SERVING` (200 `SERVING` when the startup check passed). A
  cloud-enrolled daemon also reports this as an advisory readiness check.
- Behaviour is the same degraded behaviour as before, only reached sooner.
  The skipped stores' APIs are not registered. With no audit store, no
  audit path accepts writes it cannot persist and the threat-detection
  sentry is not built. The secrets store stays off, and its
  REQUIRE_ENVELOPE/KMS checks run unchanged on the next normal start. The
  guardrail and egress policy stores keep their own background retry
  (previous section).
- When the network-policy store is the in-memory fallback for a configured
  Postgres, operator policy set, deny-rule patch, policy delete, signature
  set and signature delete calls return `UNAVAILABLE` (HTTP 503), explaining
  that the store is degraded and nothing was changed (#3131). Reads still
  work. Cloud policy sync, agent-skill launch policies and auto-quarantine
  keep writing to memory so their live enforcement remains active; these
  writes are not durable. A deliberately configured memory-only daemon
  (no Postgres connection string) keeps accepting policy writes.

**Recovery.** By default you restart the daemon once Postgres is back. To
have it restart itself, set `CONTAINARIUM_RESTART_ON_POSTGRES_RECOVERY=1`:

- A daemon whose startup check failed then pings Postgres in the background,
  backing off from 5 s to 60 s.
- Once Postgres answers **3 pings in a row**, the daemon shuts down
  gracefully and exits with status **75**. The supervisor starts it again,
  and every store is wired through the normal path.
- Flap guard: it never exits before `CONTAINARIUM_POSTGRES_RECOVERY_MIN_UPTIME`
  (default `2m`), and any failed ping resets the count.
- A daemon whose startup check passed exits for this only if it did not read
  its saved config (below).
- Store families that recover in-process (#3326) are installed in the
  running daemon as soon as Postgres answers, each with its own
  `/v1/health?service=<family>` entry that turns `SERVING`; the daemon
  holds the self-restart while any such family is still pending, then
  restarts as above for the families that still need it. The log line
  `holding the restart while store families recover in-process` marks the
  hold.

**Saved daemon config (#4609).** The daemon reads the settings saved in
Postgres (base domain, ports, listen address, mTLS, REST, app hosting, alert
webhook) once, before it opens its ports. If Postgres is down at that moment,
or its container is stopped or not set up yet, the daemon runs on its flag
values. This can happen even when the startup check later passes. Then:

- The log has a line starting
  `DEGRADED: the daemon config store was not available at startup`.
- `GET /v1/health?service=containarium.daemon_config` answers 503
  `NOT_SERVING`, and `containarium doctor` prints
  `! daemon config store (saved settings) — unavailable (DEGRADED): ...`.
  `GET /health` does not change for this alone.
- The saved values are left as they are; this start's flag values are not
  written over them.
- Without the opt-in, the daemon keeps running like this until you restart it.
  With `CONTAINARIUM_RESTART_ON_POSTGRES_RECOVERY=1` it restarts itself, under
  the same three-in-a-row and minimum-uptime rules, once it can find Postgres
  and read the saved config. If the config cannot be read for another reason,
  such as a missing privilege, that reason is logged and there is no restart
  for it.

A host's first start creates its Postgres after this read, so the entry is
`NOT_SERVING` until the next restart; with the opt-in, that restart happens by
itself.

**Supervisor requirement.** The self-restart needs a supervisor that
restarts the daemon after a non-zero exit. Every unit this repository ships
has `Restart=on-failure`: `containarium service install`,
`scripts/containarium.service` and the Terraform startup scripts. If you run
your own unit, check for `Restart=on-failure` (or `always`), and check that
75 is not listed in `SuccessExitStatus=`. Otherwise leave the flag off.

For manual recovery, restore Postgres connectivity, run
`sudo systemctl restart containarium`, then check both endpoints:

```bash
curl --fail --silent http://localhost:8080/health
curl --fail --silent 'http://localhost:8080/v1/health?service=containarium.core_postgres'
```

Use the daemon's configured HTTP port if it differs from 8080. Expect
`status: healthy` and `status: SERVING`, respectively. Retry any operator
policy changes that were rejected; they were not queued. Inspect the
daemon log if either endpoint still reports degraded or NOT_SERVING.

Only the guardrail and coding-tool egress policy stores currently recover
in-process. The other stores skipped at startup, including the
network-policy store, need the manual restart or opt-in supervised restart
above. General recovery without restarting is tracked separately in #2855.
The deployed outage drill is documented in
[Daemon Postgres degraded-start verification](../testing/daemon-postgres-degraded-start.md).

## Auditing recent administrative actions

Every authenticated request lands in the `audit_logs` table (Phase
4.5) with timestamp, username, action, resource, source IP, and
optional detail. The CLI can query directly:

```bash
# Everything an admin did in the last hour
containarium audit query \
    --username ops --from "$(date -u -d '1 hour ago' --iso-8601=seconds)" \
    --limit 100

# Token revocations made over REST this month
containarium audit query \
    --action api_post --raw \
    --from "$(date -u -d '1 month ago' --iso-8601=seconds)" \
    --limit 1000 | grep '/v1/tokens/revoke'
```

A REST call's row holds the method and path, the request id and the
duration, not the request body, so it does not name the revoked `jti`;
use `containarium token list-revoked` for that. **Tenant secrets values
are scrubbed** by the
`internal/audit/redact.go` redactor before write — operators reading
the table never see plaintext credentials.

---

## Verifying the audit-log hash chain

Each row's `row_hash` is a SHA-256 of its content + the previous
row's hash (Phase 4.5). A tampered or inserted row breaks the chain
at that point. The daemon does NOT auto-verify on every read; ops
runs the verifier when forensics are needed:

```bash
# Verify from the chain start
containarium audit verify

# Verify from a specific row ID (faster for large tables)
containarium audit verify --from-id 100000
```

The verifier reports the row ID where the chain breaks, or "intact"
when every row's `row_hash` recomputes to its stored value.

If the chain is broken:

1. Note the `firstBad` ID. Everything before it is trusted; the row
   at `firstBad` and everything after are suspect.
2. Pull recent operator-shell history on the daemon host — only
   someone with database write access to `audit_logs` can break the
   chain, and that's a small list.
3. Restore the table from the most recent verified backup (the
   chain root from the backup is the authoritative "good" state).

### The gap `audit verify` alone cannot close

`audit verify` only proves internal consistency. Someone with
Postgres write access can edit a row and then correctly recompute
every `row_hash` after it — the chain that produces is internally
consistent by construction, so `audit verify` reports "intact" even
though a row was rewritten.

The daemon closes this by periodically publishing the chain's
current tip to a local file Postgres has no access to
(`CONTAINARIUM_AUDIT_ANCHOR_PATH`, default
`/var/lib/containarium/audit-anchors.jsonl`; cadence
`CONTAINARIUM_AUDIT_ANCHOR_INTERVAL`, default 15m). Run:

```bash
containarium audit verify-anchor
```

This re-reads the row at the last anchored checkpoint from the
database and compares it against the anchored value — catching
exactly the rewrite-and-recompute case `audit verify` cannot — and
also re-runs internal consistency for everything logged since that
checkpoint. A rewrite of a row anchored less than one anchoring
interval ago is undetectable until the next anchor publishes a
checkpoint past it; that window is inherent to periodic anchoring,
not a bug.

The anchor file itself is only as trustworthy as the host's
filesystem permissions — it defends against a Postgres-privileged
attacker, not a host-root one who could edit both. Back it up
off-host (it's a plain append-only JSON-lines file) for anything
stronger.

### The daemon refuses to anchor the audit chain

The anchor file only moves forward. If the chain's current checkpoint
is below the file's last checkpoint, the daemon refuses to anchor it.
That refusal is the rollback protection: it stops a privileged writer
from presenting an older chain. A checkpoint that is already anchored
with a different root is refused the same way. Each anchoring tick
retries and is refused again, until the chain passes the last anchored
checkpoint or a publish otherwise succeeds. While it lasts:

| Where | What it shows |
| --- | --- |
| `GET /health` | `"status": "degraded"`, `"reason": "audit anchor refused"` (HTTP 200: the daemon is still live). A failed startup Postgres check is reported first. |
| `containarium doctor` | `! audit hash-chain anchoring — unavailable (DEGRADED): ...` in the advisory daemon-readiness section (readiness entry `containarium.audit_anchor`; the exit code is unchanged). The cloud status probe carries the same entry. |
| Metrics | `containarium.audit.anchor.degraded` is 1, and the counter `containarium.audit.anchor.refusals` grows by one per refused tick. Both are emitted only on a daemon with audit logging and metrics on. |
| Daemon log | One `[audit-anchor] DEGRADED: ...` line when the refusals start, naming both checkpoints. Then the existing `ERROR: publish anchor at checkpoint N: ...` line on each tick, and `anchoring resumed` once a publish succeeds. |

All of them clear at the first successful publish. A failure that may
pass on its own, such as an unreadable database, a full disk or a bucket
timeout, is not a refusal. It is logged on each tick as before and
changes none of the signals above.

The usual cause of "behind the anchor" is that the audit database was
recreated, or restored from an older copy, while the anchor file on the
host survived. The chain then starts again near checkpoint 1. The daemon
cannot tell that apart from a rewrite. Confirm what happened before
acting on it:

- Compare the anchor file's last checkpoint and its `anchored_at` with
  when the platform Postgres was recreated or restored. A first refusal
  just after the database came back points at the database.
- `containarium audit verify` still checks the new chain's internal
  consistency.
- Keep the anchor file. Do not delete, truncate or edit it: once the old
  rows are gone, it is the only remaining evidence of the anchored
  history, and editing it is exactly what the refusal guards against.

Anchoring resumes on its own once the chain passes the last anchored
checkpoint. If the database was recreated or restored on purpose, do not
wait for that: record the break with the steps in
[The audit database was recreated or restored](#the-audit-database-was-recreated-or-restored).

A chain that is already behind the anchor when the daemon starts is
reported at startup (`DEGRADED (found at startup)` in the daemon log, and
the readiness entry goes NOT_SERVING at once), not after the first anchor
interval (`CONTAINARIUM_AUDIT_ANCHOR_INTERVAL`, 15 minutes by default). The
state is held in memory, so a restart reports it again. A conflict (a
checkpoint already anchored with a different root) that persists across
ticks is not the "database recreated" case: run
`containarium audit verify-anchor` and treat a mismatch as a possible
rewrite. A single conflict that clears on the next tick can happen when a
recreated chain lands exactly on the last anchored checkpoint while it
climbs past it.

### The audit database was recreated or restored

Use this when the platform Postgres was recreated, or restored from an older
copy, you have confirmed that is what happened (see the checks above), and the
daemon refuses to anchor the new chain. `new-epoch` does not reset the anchor.
It ends the old anchor history on the record and starts a new one, and
`verify-anchor` shows the break.

1. **Stop anchoring.** Stop the daemon, or run the command while it is
   refusing. A publish that lands while the command works makes it abort and
   change nothing.

2. **Start the new epoch**, as root, with a reason and the confirmation flag:

   ```bash
   sudo containarium audit anchor new-epoch \
       --reason "audit database restored from the <date> backup" \
       --confirm-new-epoch
   ```

   `--anchor-path` defaults to `CONTAINARIUM_AUDIT_ANCHOR_PATH`, then the
   daemon's default. The command refuses, before it touches the file or the
   database, when `--confirm-new-epoch` or `--reason` is missing or the caller
   is not root. The actor is the user behind `sudo` (`$SUDO_USER`), else the
   current user.

3. **What it did.** It prints the archive path, the archive's sha256 and the
   last anchor the old file held, and:
   - copied the old anchor file, whole, to `<anchor-path>.archived-<UTC time>`
     (mode 0600, never over an existing file). The old file is archived, never
     deleted: keep the archive, with the rest of your evidence, for as long as
     you keep the audit log;
   - replaced the anchor file, atomically, with a new one whose first line is
     a break record: when, who, why, the archive and its sha256, the last
     checkpoint and root, and the epoch number (the first break starts epoch
     2);
   - recorded the same in the audit chain, as action
     `audit_anchor_new_epoch` (`containarium audit query --action
     audit_anchor_new_epoch`). If the database write fails the command says the
     file was changed, names the archive and sha256, and the break record in the
     file still names the actor.

4. **Start the daemon.** The next tick publishes at the chain's current
   checkpoint and anchoring resumes. Rollback protection applies again from
   there.

With `CONTAINARIUM_AUDIT_ANCHOR_BUCKET` or a timestamp authority configured,
the objects are keyed by checkpoint, and a new epoch restarts at low
checkpoints. Epoch 1 keeps its original names. Epoch *n* after it publishes
under `<prefix>epoch-<n>/` in the bucket and under
`<anchor-path>.tsa/epoch-<n>/` for tokens, so nothing already written moves or
is overwritten. The daemon follows the anchor file's epoch, so a break made
while it runs takes effect on the next publish.

#### What `verify-anchor` shows afterwards

`containarium audit verify-anchor` prints each recorded break as a break (when,
who, why, the archive and its sha256) and says the archive is present and
unchanged. This is not a failure. It checks, for every break including those
recorded inside archives:

| Result | Meaning | Exit |
| --- | --- | --- |
| ⚠ | A recorded break. The archive is present, matches its recorded sha256 and ends at the last anchor the break records. | 0 |
| ✗ | The archive is missing, has changed, or does not end at the anchor the break records. Deleting the old history after a break does not pass as a clean break. | non-zero |
| ✗ | With `--anchor-bucket`: an earlier epoch's bucket prefix holds an object the epoch's archive does not hold, or one with a different root. | non-zero |
| ✗ | With `--anchor-tsa-trust-bundle`: an earlier epoch's token is for a record the archive does not hold, is stamped over a different record, or is not signed by a trusted TSA. | non-zero |
| ⚠ | An earlier epoch's archive holds checkpoints the bucket does not (an upload that never succeeded, or a different prefix). | 0 |
| ✗ | A drop in the anchor with **no** break record. This is the unexplained case and still fails, exactly as before. | non-zero |

The current epoch is checked against the database as always. Earlier epochs
are not: their rows are gone with the old database, so they are compared with
their archive, and the archive with the sha256 in the break record.

#### What this does not protect against

- The break record is written by whoever runs the command as root. It makes
  the break visible and attributable; it does not prove the reason is true.
  Review `audit_anchor_new_epoch` entries, and the archive, when you audit.
- A host-root attacker can still stop the daemon, run `new-epoch`, and start a
  new history. What they cannot do is make it unrecorded: the break record,
  the archive with its sha256, the audit entry, and any bucket or timestamp
  copy of the earlier epoch remain. Keep an off-host copy of the anchor file
  and the archives; the bucket copy of the earlier epochs is what a host-root
  attacker cannot edit.
- A rollback is not a recovery. If the database was *not* recreated or
  restored, do not run this: verify first (`containarium audit verify-anchor`).

### Anchoring to a bucket

The local anchor file is only as trustworthy as the host: a host-root
attacker can edit it and the database together. To keep a copy the host
cannot rewrite, point the daemon at a GCS bucket:

```bash
CONTAINARIUM_AUDIT_ANCHOR_BUCKET=gs://<bucket>[/<prefix>]
```

The daemon then writes each anchor to the local file first and to the
bucket second, one object per checkpoint (`<prefix>/<20-digit checkpoint>.json`),
using the host's `gcloud` credentials. Lock the bucket's retention policy
(Bucket Lock) so an object can be neither deleted nor overwritten until its
retention period ends; the daemon warns at startup when the policy is
missing or unlocked, and anchors anyway.

Check the database and the local file against the bucket:

```bash
containarium audit verify-anchor --anchor-bucket gs://<bucket>[/<prefix>]
```

`--anchor-bucket` defaults to `CONTAINARIUM_AUDIT_ANCHOR_BUCKET`; with
neither set, `verify-anchor` checks the local file only, as before. The
command reads every checkpoint in the bucket, not just the highest one:

| Result | Meaning | Exit |
| --- | --- | --- |
| ✗ | A bucket checkpoint's root differs from the database row's hash, or the row no longer exists. | non-zero |
| ✗ | A bucket checkpoint and the local file record different roots, or the bucket has a checkpoint the local file lacks. | non-zero |
| ✗ | A bucket checkpoint is above the database's highest row id, or its content does not match its name. The daemon cannot have written it. | non-zero |
| ✗ | A checkpoint only the local file holds (not in the bucket) differs from the database row, or the row no longer exists. The database is checked against the local file for these exactly as it is without `--anchor-bucket`, so turning the bucket on never weakens the local check. | non-zero |
| ✗ | The chain is internally inconsistent after the latest checkpoint in either copy. | non-zero |
| ⚠ | The local file holds checkpoints the bucket does not (an upload is still being retried, or the prefix is wrong or empty). The bucket does not vouch for them; they are checked against the database only. | 0 |
| ⚠ | The bucket has no retention policy, or an unlocked one, or it could not be read. | 0 |
| ⚠ | An object under the prefix is not named like an anchor; it is ignored. | 0 |

An unreachable bucket or a permission error on the listing is an error,
never a clean result.

#### What the bucket check does and does not prove

With a **locked** retention policy, it proves that every anchor the daemon
uploaded is still as uploaded, and that the database and the local file
agree with each one. That catches:

- a database writer rewriting or deleting a row at or below an uploaded
  checkpoint, even with every later hash recomputed;
- a host-root attacker editing or truncating the local anchor file;
- an object planted in the bucket to hide the real latest anchor (the
  retention lock stops deletes and overwrites, not new objects, so every
  object is checked rather than trusting the highest name).

It does **not** protect against:

- a rewrite of rows after the latest uploaded checkpoint, until the next
  anchoring tick (15 minutes by default) uploads a newer one;
- a checkpoint whose upload failed and was superseded: it exists only in the
  local file, so only the local file vouches for it (the database is still
  compared with it, but a host-root attacker can edit both);
- a bucket whose retention policy is missing or unlocked: anyone with delete
  rights can then remove or replace anchors, and the check can only warn;
- a host-root attacker who stops the daemon, or who alters the `containarium`
  binary or the host's `gcloud` that performs this check. Run it from a
  machine you trust, with its own read-only credentials;
- anyone who controls the cloud project and can wait out the retention
  period.

An attacker holding the host's `gcloud` credentials can also pre-plant an
object at a checkpoint id the daemon has not anchored yet. The daemon's
create-only upload of that checkpoint then fails (HTTP 412, logged as an
anchor conflict on each tick), so the operator first sees a failing upload in
the daemon log. `verify-anchor` reports the same object as ✗ (above the
database's highest row id, missing from the local file, or a root that
differs from the database), so a planted object never passes as an anchor.

Nothing runs this check on a schedule; an operator or a monitor has to.

#### After a retention purge

Once retention is in enforce mode (see
[DATA-FLOW-AND-RETENTION.md](DATA-FLOW-AND-RETENTION.md#the-hash-chained-audit-log)),
the oldest `audit_logs` rows are removed and the daemon stores a **chain
base**: the id and hash of the last purged row. What changes for the checks
above:

- `audit verify` starts from the base instead of the first row, and prints
  that it did. A clean result means "intact since the base", not "intact since
  the first row ever written".
- `audit verify-anchor`, with or without `--anchor-bucket`, no longer treats a
  checkpoint below the base as a deleted row. Those checkpoints are still
  compared between the bucket and the local file, and the checkpoint at the
  base is compared with the base hash; the output counts them as "below the
  chain base". A checkpoint at or above the base is compared with the database
  as before.
- A purge never removes the latest anchored row or anything after it, and is
  refused when that row no longer matches its anchor.

The base records where verification starts, not why the rows before it are
gone. A database writer who deletes the oldest rows and writes a matching base
looks like a purge to both commands: by the database alone, a rewritten chain
base is indistinguishable from a legitimate purge. What tells them apart is the
anchor bucket, and the comparison is yours to make: `audit verify-anchor
--anchor-bucket` reports how many checkpoints lie "below the chain base", and
you compare that with the bucket's own listing. The bucket's checkpoints are
write-once, so rows that vanished while the bucket still holds anchors for
them, or a base far above the bucket's latest checkpoint, are not explained by
any purge. `verify-anchor` does not flag either of those: they are manual
judgements. If an attacker moves the base over those rows, the checkpoints sit
below the base, the database is no longer compared with them, and the only
automatic check left is the comparison between the bucket and the local anchor
file, which needs a non-empty local record at the same checkpoint. What
`verify-anchor` does fail is a bucket object below the base that the local file
has no record of (the missing-locally rule, also for an object with an empty
root or when the local file is empty) or whose root differs from the local
file's. Check an unexpected base against the
audit log (`containarium audit query --action retention.sweep` and
`--action retention.sweep.result`): every authorised purge writes a
`retention.sweep` entry before it deletes (with `previous_base_id`, the base it
started from) and, if it removed rows, a `retention.sweep.result` entry after
it with `base_id`, the new base. The `base_id` of the latest result entry
equals the stored base, and its `previous_base_id` equals the `base_id` of the
result before it, unless a result entry could not be written (the daemon log
says so, and the sweep report notes it). A base with no matching entry and no
such note is the thing to investigate.

Those entries are ordinary rows of the chain and use the gateway-logs window
(90 days by default), so a later purge removes them like any other admin event.
The base outlives them. To keep the proof of authorisation longer than that
window, export the `retention.sweep`, `retention.sweep.result`,
`retention.mode.set`, `retention.policy.set`, `retention.hold.set` and
`retention.hold.release` entries before they age out
(`containarium audit query --action <action> --raw > <file>`) and store the
exports with the anchor copies. Whether admin events should be kept longer
than gateway logs is an open decision (#2979); today they are not.

### Anchoring to a timestamp authority

Where no object store with a retention lock is available, the daemon can
have each anchor stamped by an RFC 3161 timestamp authority (TSA) instead,
or as well. There is no built-in TSA: choose one, and give the daemon its URL
and a PEM bundle of the root (and any intermediate) certificates its tokens
chain to:

```bash
CONTAINARIUM_AUDIT_ANCHOR_TSA_URL=https://<tsa-host>/<path>
CONTAINARIUM_AUDIT_ANCHOR_TSA_TRUST_BUNDLE=/etc/containarium/tsa-roots.pem
```

Both are required; one without the other disables TSA anchoring and logs an
error at startup. Plain `http://` is accepted, because the token is signed and
checked against the bundle, not trusted for the channel it came over; any
credentials in the URL are redacted in logs.

On each anchoring tick the daemon writes the local file first (as without a
TSA), then sends the TSA a request over the SHA-256 of the canonical record
`{"checkpoint":<id>,"root":"<root>"}` with a random 64-bit nonce and
`certReq` set. It stores the reply's token only after checking it: valid
signature, a signing certificate with the timeStamping extended key usage that
chains to the bundle at the token's time, the hash it sent, and the nonce it
sent. Every token and reply must be strict DER of at most 256 KiB before it is
parsed, and a stored token that is not a regular file or is over that size is
reported as invalid without being read whole. Tokens are stored one per checkpoint as
`<anchor-path>.tsa/<20-digit checkpoint>.tsr` (DER). If the TSA is
unreachable, refuses (a `grantedWithMods` reply counts as a refusal, so a TSA
that only answers that way is retried on every tick and never stamps), or
returns a token that fails any of those checks,
nothing is stored, the error is logged, and the next tick retries; there is no
fallback TSA and no unstamped "success". The TSA can be combined with
`CONTAINARIUM_AUDIT_ANCHOR_BUCKET`; the bucket and the TSA are written
independently after the file, so one failing does not hold up the other.

Check the database and the local file against the tokens:

```bash
containarium audit verify-anchor --anchor-tsa-trust-bundle /etc/containarium/tsa-roots.pem
```

`--anchor-tsa-trust-bundle` defaults to
`CONTAINARIUM_AUDIT_ANCHOR_TSA_TRUST_BUNDLE`. The check is offline: it needs the
bundle, not the TSA. It can be combined with `--anchor-bucket`; the run fails if
either check fails.

| Result | Meaning | Exit |
| --- | --- | --- |
| ✗ | A token does not parse, its signature does not verify, or it carries no TSA certificate. | non-zero |
| ✗ | A token's signing certificate does not chain to the bundle at the token's time, or lacks the timeStamping extended key usage. | non-zero |
| ✗ | A token covers a different record than the local file holds for its checkpoint: the line was edited after it was stamped. | non-zero |
| ✗ | A token exists for a checkpoint the local file has no record of. | non-zero |
| ✗ | A local checkpoint's root differs from the database row's hash, or the row no longer exists. Every local checkpoint is checked, stamped or not. | non-zero |
| ✗ | The chain is internally inconsistent after the latest local checkpoint. | non-zero |
| ⚠ | Local checkpoints have no token (anchored before the TSA was configured, or a stamp still being retried). They are checked against the database only. | 0 |
| ⚠ | A file in the token directory is not named like a token; it is ignored. | 0 |

#### What a TSA timestamp does and does not prove

A valid token proves that the TSA saw the SHA-256 of that exact anchor record
no later than the token's time. Because the TSA signs it and the signature is
checked against a bundle the host does not control, a host-root attacker who
later edits a stamped line in the local anchor file, together with the
database, is caught: the edited record no longer matches the token.

It does **not** prove or protect against:

- **Deletion.** Tokens are stored on the same host as the anchor file. A
  host-root attacker can delete token files, or the whole directory, and the
  check can only warn that those checkpoints have no token. Copy the token
  directory off the host if deletion is in your threat model, or use the
  bucket with a locked retention policy, which does stop deletes.
- **A rewrite before the next stamp.** As with the other sinks, rows after the
  latest stamped checkpoint are protected only once the next tick stamps a
  newer one (15 minutes by default).
- **Revocation.** No CRL or OCSP check is made. A token signed with a TSA key
  that was later revoked still verifies. The chain is checked at the token's
  time, not now, so tokens stay verifiable after the TSA certificate expires.
- **A compromised or misissuing TSA,** or a bundle that trusts more than the
  TSA you meant: anything that chains to the bundle is accepted. Keep the
  bundle to the TSA's own root.
- **The TSA's policy and accuracy.** The token's policy OID and accuracy are
  not checked; the time is the TSA's claim. Nor are the token's eContentType
  (`id-ct-TSTInfo`) or whether the TSA reuses a serial number.
- **Strict RFC 3161 certificate profile.** The signing certificate must
  allow the timeStamping extended key usage, but one that also lists other
  usages, or does not mark it critical, is accepted.
- **An altered `containarium` binary** on the host that performs the check.
  Run it from a machine you trust, with a copy of the anchor file and tokens.

The TSA library verifies the CMS signature with the certificates carried in the
token; it does not check the ESS signing-certificate attribute that binds the
signer to a specific certificate. The trust-bundle check above is what ties the
signer to your TSA.

### Integrity self-measurement heartbeat

The daemon also emits a self-measurement digest to its log on a periodic
heartbeat. Set `CONTAINARIUM_INTEGRITY_HEARTBEAT_INTERVAL` in the daemon's
systemd `Environment=` or `EnvironmentFile` to a Go duration such as `30s`,
`5m`, or `1h`. It defaults to `5m`. Invalid, zero, and negative values fall
back to that default; values below `30s` are clamped to `30s` to avoid a log
flood. The daemon logs the effective interval when the heartbeat starts.

When `CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT` selects the built-in object
(`embedded`, `1`, `true`, `yes` or `on`), the measurement's `programDigests`
holds one entry named `embedded`: the SHA-256 of the object bundled in the
binary, which is the object the enforcer loads. With a file path, the entry is
named by that path and digests the file.

When the exec watcher has actually loaded and attached its object (the
threat-detection sentry is enabled and the exec telemetry status is `ok`), the
daemon runs a second object from the same setting, and `programDigests`
carries one more entry for it: `execwatch-embedded` (the bundled exec-watch object) for the same aliases, or, with a file path, an
entry named by the sibling `execwatch.bpf.o` path in the same directory. It is
checked on every heartbeat and left out whenever the watcher is not running
(load or attach failed, status `unavailable`, or the enforcer did not start).
A verifier that rejects unknown `programDigests` names must accept it.

---

## References

- [Vulnerability disclosure policy](../../SECURITY.md)
- [Zero-trust audit findings](ZERO-TRUST-AUDIT.md) — engineering detail
- [Zero-trust remediation status](ZERO-TRUST-TODO.md) — phase tracker
- [Phase 0 operator runbook](PHASE-0-OPERATOR-RUNBOOK.md) — bootstrap
  steps for a fresh deployment (mTLS, sentinel HMAC, peer CA)
- [Container env-var introspection risk](SECRETS-ENV-VAR-RISK.md) —
  what stamping secrets via env actually exposes
