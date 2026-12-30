# Sentinel → daemon ed25519 auth — migration runbook (#688)

Migrates the sentinel→daemon authentication from the deployment-wide
**symmetric HMAC secret** (`CONTAINARIUM_SENTINEL_AUTH_SECRET`, see
[SENTINEL-AUTH-SECRET.md](./SENTINEL-AUTH-SECRET.md)) to an **asymmetric ed25519**
scheme. Available since **v0.45.0**.

## Why

The HMAC secret is symmetric and shared by the whole cluster: every daemon that
must *verify* a sentinel request also holds the key to *forge* one. On a
multi-tenant deployment that is a **cross-tenant escalation** — a BYO-compute
(BYOC) host only needs to *accept* the sentinel's keysync/certsync, but holding
the shared secret lets it forge a request the shared host accepts and push
attacker-controlled SSH keys into other tenants' boxes via
`/authorized-keys/sentinel`.

With ed25519 the sentinel→daemon direction becomes "sentinel signs, daemon
verifies":

| Key | Lives on | Env var | Sensitivity |
| --- | --- | --- | --- |
| ed25519 **private** | the sentinel only | `CONTAINARIUM_SENTINEL_SIGNING_KEY` | **secret** |
| ed25519 **public** | every daemon | `CONTAINARIUM_SENTINEL_PUBLIC_KEY` | safe to distribute (incl. BYOC) |

A daemon holding only the public key can verify the sentinel but **cannot
forge** a request. The endpoints covered are the same three the HMAC scheme
gated (`/authorized-keys`, `/authorized-keys/sentinel`, `/certs`) plus the
`/sentinel/peers` discovery response.

> The daemon→sentinel PKI bootstrap (`/sentinel/ca`, `/sentinel/peer-cert`) is a
> **different trust direction** with its own threat model and is **not** changed
> by this migration — it stays on the shared secret.

## Safe-by-default

The verifier accepts ed25519 when a public key is configured, and the legacy
HMAC secret when **no** public key is configured. With **no ed25519 env set,
behavior is identical to the HMAC scheme**, so the release can be deployed
everywhere before any key is introduced. Once a daemon has the public key it
ignores the shared secret for sentinel signatures (#4567), unless
`CONTAINARIUM_SENTINEL_ALLOW_HMAC=1` is set; that opt-in is what makes the
daemon accept both during the steps below. The migration only takes effect as
you set the env vars in the order below.

> **Env is read once at process start.** The daemon and sentinel cache these
> values on first use, so **every env change requires a process restart** to
> take effect. There is no hot reload.

## Prerequisite

**v0.45.0+ on the sentinel and every daemon** (including BYOC hosts). Verify:

```bash
containarium version    # daemon hosts
# sentinel host:
containarium-sentinel --version 2>/dev/null || containarium version
```

A daemon still on an older binary does not understand
`CONTAINARIUM_SENTINEL_PUBLIC_KEY` and will reject ed25519 signatures — which is
exactly why the signing key goes on the sentinel **last** (see ordering).

---

## Step 0 — generate the keypair (once per cluster)

On any host with the v0.45.0 binary:

```bash
containariumd sentinel keygen
```

Output (two env lines):

```
CONTAINARIUM_SENTINEL_SIGNING_KEY=<base64 ed25519 private key>   # sentinel only — keep secret
CONTAINARIUM_SENTINEL_PUBLIC_KEY=<base64 ed25519 public key>     # every daemon — safe to distribute
```

Store the **signing key** somewhere durable and off-host (secrets manager /
vault), the same way you handle `CONTAINARIUM_SENTINEL_AUTH_SECRET`. Losing it
means regenerating + redistributing the public key to the whole fleet.

---

## Step 1 — public key to **every** daemon (first)

On **each** daemon host — primary, every peer, and **every BYOC host** — append
the public key **and the HMAC migration opt-in** to the existing secrets file
and restart so both are picked up.

> **Set `CONTAINARIUM_SENTINEL_ALLOW_HMAC=1` in this step.** A daemon that holds
> the public key stops accepting the shared HMAC secret by default (#4567). The
> sentinel keeps signing with HMAC until Step 2. Without the opt-in, every
> daemon you finish in this step gets 401 on keysync and certsync, refuses
> peer discovery and refuses auto-update answers until Step 2 is done. With the
> opt-in the daemon accepts both schemes until you remove it after Step 3.

```bash
# As root on each daemon host.
umask 077
printf '%s\n' 'CONTAINARIUM_SENTINEL_PUBLIC_KEY=<public key from Step 0>' \
  'CONTAINARIUM_SENTINEL_ALLOW_HMAC=1' \
  | sudo tee -a /etc/containarium/env.secrets >/dev/null
sudo chmod 0600 /etc/containarium/env.secrets
sudo systemctl restart containarium
```

> Uses the same `/etc/containarium/env.secrets` + `EnvironmentFile=-` drop-in as
> [SENTINEL-AUTH-SECRET.md](./SENTINEL-AUTH-SECRET.md#distribute-to-the-sentinel-and-every-daemon).
> If that drop-in isn't installed yet, install it first.

Confirm each daemon logged that the public key was accepted:

```bash
journalctl -u containarium --since '-2min' | grep -i 'ed25519 public key configured'
# want: "Sentinel ed25519 public key configured — ... accept ed25519-signed requests"

journalctl -u containarium --since '-2min' | grep 'shared HMAC secret ignored'
# want: nothing. If this prints, the opt-in did not take effect (typo, or a
# value other than 1/true): fix it and restart before the next host.
```

**Do not proceed to Step 2 until every daemon — including BYOC — shows this.**
A daemon that hasn't received the public key will reject the sentinel's ed25519
signatures in Step 2 and its keysync/certsync will start 401-ing (the #341
silent-lockout failure mode).

---

## Step 2 — signing key on the sentinel

Now the sentinel can start signing ed25519. Every daemon already verifies it,
and with the Step 1 opt-in the daemons still accept HMAC, so there is no window
where a daemon can't authenticate the sentinel.

```bash
# As root on the SENTINEL host.
umask 077
echo 'CONTAINARIUM_SENTINEL_SIGNING_KEY=<signing key from Step 0>' \
  | sudo tee -a /etc/containarium/env.secrets >/dev/null
sudo chmod 0600 /etc/containarium/env.secrets
sudo systemctl restart containarium-sentinel
```

Confirm the sentinel switched to ed25519 signing:

```bash
journalctl -u containarium-sentinel --since '-2min' | grep -i 'ed25519 signing key configured'
# want: "ed25519 signing key configured — outbound sentinel→daemon requests/responses are ed25519-signed"
```

---

## Step 3 — verify ed25519 is in use end-to-end

Keysync/certsync and peer discovery should be flowing with no auth errors:

```bash
# On a daemon host — no sentinel-auth failures in the last few minutes:
journalctl -u containarium --since '-5min' | grep -iE 'sentinel auth failed|sentinel-hmac|signature verify failed'
# want: nothing

# A fresh box's SSH proves the full sshpiper upstream path (keysync working):
ssh <tenant>@<sentinel-apex> -i ~/.containarium/keys/<tenant> hostname
```

At this point both schemes are accepted (because of the Step 1 opt-in);
ed25519 is what's actually being used.

### Step 3b — remove the HMAC opt-in from every daemon

This stops the daemons accepting the shared secret for sentinel→daemon
requests, which removes the forgery risk of the shared secret in that
direction. It also removes the HMAC fallback, so it is safe only once the
sentinel **really** signs with ed25519.

**A clean Step 3 does not prove that.** While the opt-in is on, a daemon accepts
an HMAC-signed sentinel too, so Step 3 is clean either way. A sentinel whose
signing key is mistyped logs one warning and falls back to HMAC, and looks the
same from the daemons.

Pre-check, on **every** sentinel that serves these daemons, against the
running process:

```bash
journalctl -u containarium-sentinel -b | grep -E 'ed25519 signing key configured|SIGNING_KEY is set but invalid'
# want: the "ed25519 signing key configured" line, newer than the last
# restart, and no "is set but invalid" line. Anything else: the sentinel is on
# HMAC signing. Fix Step 2 there first.
```

Also make sure whatever provisions the sentinel's secrets file carries
`CONTAINARIUM_SENTINEL_SIGNING_KEY`. The sentinel startup script
(`startup-sentinel.sh`) manages only the two shared secrets
(`CONTAINARIUM_SENTINEL_AUTH_SECRET`, `CONTAINARIUM_SENTINEL_ADMIN_SECRET`) in
that file. A sentinel host that is re-created without the signing key comes up
signing with HMAC.

Then remove the opt-in on **one** daemon first:

```bash
# As root on that daemon host.
sudo sed -i '/^CONTAINARIUM_SENTINEL_ALLOW_HMAC=/d' /etc/containarium/env.secrets
sudo systemctl restart containarium
```

Check it from both sides before doing the rest:

```bash
# On the sentinel: keysync for this backend succeeds after the daemon restart.
journalctl -u containarium-sentinel --since '-5min' | grep -E "keysync\] (sync OK for|backend .* rejected the signed)"
# want: "sync OK for <backend>"; a "rejected the signed /authorized-keys
# request with 401" line for this backend means it refuses the sentinel.

# On the daemon: peer discovery still verifies.
journalctl -u containarium --since '-5min' | grep 'discovery signature verify failed'
# want: nothing
```

`sentinel auth failed` is only the body of the 401 the daemon sends back; the
daemon does not log it, so grepping the daemon journal for it shows nothing even
when it is refusing the sentinel. The SSH check from Step 3 does not catch this
either: existing tenants keep working from the last synced key map. Use the
sentinel's `keysync` line and the daemon's peer-discovery line above.

When that daemon is clean, repeat on the others, with the same checks on each.
If a check fails, put the opt-in back on that daemon, restart it, and check
Step 2 on its sentinel.

**After Step 3b there is no HMAC fallback.** A sentinel that later starts
without its signing key (re-created host, lost secrets file, rollback) signs
with HMAC and is refused by every daemon: keysync, certsync, peer discovery and
auto-update all stop. To recover, set `CONTAINARIUM_SENTINEL_ALLOW_HMAC=1` on
the daemons again and restart them, then restore the signing key on the
sentinel and repeat this step.

---

## Step 4 — keep the shared secret on every daemon

**Do not remove** `CONTAINARIUM_SENTINEL_AUTH_SECRET` from daemon hosts as part
of this migration. Ed25519 changes only sentinel→daemon authentication. The
daemon→sentinel requests below still use the shared HMAC secret:

- Primary registration, heartbeat and deregistration sign requests to
  `/sentinel/primaries` (`internal/server/primary_register.go`). If the secret
  is missing or too short, registration is skipped; if it does not match the
  sentinel, registration and heartbeats are rejected.
- Peer PKI bootstrap calls `FetchPeerPKI` at daemon startup, which requires the
  secret and signs `POST /sentinel/peer-cert`
  (`internal/server/peer.go`, `internal/server/peer_pki.go`). Without a usable
  secret, the daemon cannot bootstrap its peer certificate and remains on
  plain HTTP for peer calls.

Keep the AUTH secret alongside `CONTAINARIUM_SENTINEL_PUBLIC_KEY` on each
daemon. The public key verifies sentinel signatures; it does not replace the
secret used by daemon→sentinel requests.

The daemon still holds the shared secret, but once it has the public key and
the opt-in is removed (Step 3b) its verifier no longer accepts HMAC for
sentinel→daemon requests, auto-update answers or peer discovery. The sentinel
still accepts the shared secret for daemon→sentinel requests, so a holder of the
secret can still sign requests *to* the sentinel. Removing that needs a
separate change that replaces daemon→sentinel HMAC.

## Step 5 — keep the shared secret on the sentinel

**Do not remove** `CONTAINARIUM_SENTINEL_AUTH_SECRET` from the sentinel as part
of this migration either. The sentinel uses it to authenticate incoming
daemon requests. In particular, `/sentinel/primaries`, `/sentinel/ca`, and
`/sentinel/peer-cert` are behind the HMAC gate in
`internal/sentinel/binaryserver.go`; registration and PKI bootstrap would be
rejected if the secret were removed. The shared secret can be retired only
after daemon→sentinel authentication is migrated separately; this runbook does
not make that change.

---

## Rollback

The shared AUTH secret remains on the sentinel and every daemon throughout this
migration, so the HMAC path stays available for rollback. A daemon that holds
the public key accepts it only while `CONTAINARIUM_SENTINEL_ALLOW_HMAC=1` is
set, so every rollback starts by making sure the opt-in is on.

- **Before Step 2:** no rollback action is needed. The sentinel is still using
  HMAC, and the Step 1 opt-in keeps the daemons accepting it. To undo Step 1
  completely, remove both `CONTAINARIUM_SENTINEL_PUBLIC_KEY` and the opt-in
  from the daemon and restart it.
- **After Step 2:** first set `CONTAINARIUM_SENTINEL_ALLOW_HMAC=1` on every
  daemon that holds the public key and restart it (it is still there if you
  have not done Step 3b). Then remove `CONTAINARIUM_SENTINEL_SIGNING_KEY` from
  the sentinel and restart it. With a usable `CONTAINARIUM_SENTINEL_AUTH_SECRET`
  retained, the sentinel's `SignRequest` calls and `/sentinel/peers` responses
  fall back to HMAC, which the daemons accept because of the opt-in. Removing
  the signing key **before** the opt-in is on locks those daemons out of
  keysync, certsync, peer discovery and auto-update.

## Hosts that hold only the shared secret

A host with `CONTAINARIUM_SENTINEL_AUTH_SECRET` but no
`CONTAINARIUM_SENTINEL_PUBLIC_KEY` cannot check an ed25519 signature. When its
sentinel signs with ed25519, sentinel auto-update on that host logs one
`cannot verify` warning and **accepts the answer unverified**, so a fleet can
move the sentinel first. Someone who can alter traffic on a plain-HTTP sentinel
hop can use this to choose the binary the host installs.

The fix is Step 1: give the host the public key and the HMAC opt-in, so it
keeps accepting the sentinel's HMAC signatures until Step 2. If the sentinel
already signs with ed25519, adding only the public key is enough; if you follow
Step 1 while the sentinel still signs with HMAC, remove the opt-in in Step 3b
later. To refuse such answers in the meantime, opt in on that host (#4573):

```bash
# As root on the daemon host.
echo 'CONTAINARIUM_AUTO_UPDATE_REQUIRE_SIGNED=1' \
  | sudo tee -a /etc/containarium/env.secrets >/dev/null
sudo systemctl restart containarium
```

- Off by default. It takes `1` or `true`; a value that is not a boolean leaves
  it off and is logged.
- With it on, sentinel auto-update refuses every answer the host cannot verify.
  If the sentinel signs with ed25519 and the host has no public key,
  auto-update **stops** there until the key is installed. A host with no
  sentinel key at all stops auto-updating too.
- Each refusal is logged as `[auto-update] check failed: ...`. The first check
  runs about 7 minutes after the daemon starts.
- It covers sentinel auto-update only, not key sync, cert sync or peer
  discovery.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| Daemon logs `sentinel auth failed` / keysync 401 right after Step 2 | A daemon didn't get the public key in Step 1 (skipped host, or not restarted). Re-do Step 1 on it. |
| Daemon logs `sentinel auth failed` / keysync 401 right after Step 1, or after taking a release with #4567 | The daemon has the public key but not `CONTAINARIUM_SENTINEL_ALLOW_HMAC=1`, while its sentinel still signs with HMAC. Set the opt-in and restart the daemon, or finish Step 2. |
| `CONTAINARIUM_SENTINEL_PUBLIC_KEY is set but invalid` | The value is truncated or not the base64 from `keygen`. Re-copy the whole line and restart the daemon. Until then the daemon does not fall back to the shared secret (#4573): key sync, cert sync, peer discovery and auto-update are refused unless `CONTAINARIUM_SENTINEL_ALLOW_HMAC=1` is set and the sentinel signs with HMAC. |
| `[auto-update] check failed: ... no key to verify it` | `CONTAINARIUM_AUTO_UPDATE_REQUIRE_SIGNED=1` is set and the host has no key for the algorithm the sentinel signs with. If the sentinel signs with ed25519, install the public key (Step 1). If it still signs with HMAC, install the shared secret (`CONTAINARIUM_SENTINEL_AUTH_SECRET`); a host that also has the public key needs `CONTAINARIUM_SENTINEL_ALLOW_HMAC=1` until Step 2. Restart the daemon. |
| Peer discovery `signature verify failed` | Sentinel signing key and daemon public key are from different `keygen` runs. Regenerate once and redistribute. |
| Tenant SSH `Permission denied` after migration | The frozen-sshpiper-map failure mode (#341) — a daemon's keysync is 401-ing. Check the daemon's journal for `sentinel auth failed`. |

Env changes never take effect without a **restart** — re-check that first.

## Relationship to the HMAC doc

[SENTINEL-AUTH-SECRET.md](./SENTINEL-AUTH-SECRET.md) remains the reference for the
legacy scheme and the `env.secrets` / drop-in plumbing. This runbook layers the
ed25519 keys on top of that mechanism for sentinel→daemon authentication while
retaining the shared secret for daemon→sentinel authentication.
