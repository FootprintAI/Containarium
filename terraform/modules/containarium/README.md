# `containarium` Terraform module

Provisions a Containarium deployment on GCP (spot daemon + optional sentinel
HA front). Consume by `?ref=`-pinning a tag:

```hcl
module "containarium" {
  source = "git::https://github.com/FootprintAI/Containarium//terraform/modules/containarium?ref=v0.21.0"
  # ...
}
```

Requires **Terraform >= 1.2** (for the `sentinel_auth_secret` precondition).

## Sentinel SSH failure budgets

`ssh_ban_max_failures` (default `100`), `ssh_ban_duration_seconds` (default `300`),
and `ssh_ban_ignore_cidrs` (default `[]`) configure both SSH listener units.
The duration is a fixed window from first connection; successful sessions do not
consume failures. Exemptions never bypass key authentication. Use narrow,
controlled egress CIDRs, not entire shared public-runner networks.

Install `containariumd` with `sentinel ssh-ban-plugin` and the tested sshpiperd
v1.6.1 before publishing these units to running sentinels. The existing metadata
reconciler restarts SSH when unit content changes. Verify effective settings
through the admin-HMAC-protected `/sentinel/ssh-bans/*` API. See
[SSH diagnosis and rollout](../../../docs/SSH-JUMP-SERVER-SETUP.md#source-ip-failure-budgets-on-the-sentinel-shared-nat-automation).

Run `bash scripts/test-ssh-ban-templates.sh` from the repository root with
Terraform 1.13.4 to test the actual policy locals/templates without providers or
GCP credentials. Set `TERRAFORM=/path/to/terraform` to select that binary.

---

## Migration: `0.9.x` → `0.21.x`

This is a **breaking variable-API change**. A consumer pinned at `0.9.1` that
bumps `?ref=` to `v0.21.0` will fail `terraform plan` with `Unsupported
argument` until the removed variables below are deleted from the module block.
(Var count: 37 → 44.)

### Removed variables

| Removed | Why |
|---|---|
| `enable_glb_backend` | **GLB dropped** (`077c84b`). The GCP Global Load Balancer (~$648/mo) was replaced by **Caddy TLS termination**. |
| `enable_health_check_firewall` | Belonged to the GLB health-check path, removed with the GLB. |

**This removal is intentional.** External HTTPS now flows
**sentinel DNAT → Caddy → Let's Encrypt (HTTP-01 ACME)** instead of through a
Google-managed HTTPS load balancer.

**How the daemon is fronted now:** the daemon's REST (`:8080`) and gRPC
(`:50051`) ports are **no longer exposed externally** — they were removed from
the sentinel DNAT forwarded-ports default. Reach the daemon through **Caddy on
`:443`** (which terminates TLS and reverse-proxies). If you were fronting `:8080`
with the GLB, that path is gone; use the Caddy/`:443` ingress.

To migrate a GLB-less consumer (the common case): **just delete** the
`enable_glb_backend` / `enable_health_check_firewall` lines — there is no
replacement variable to set.

### Added variables (`v0.21.0`)

| Variable | Default | Notes |
|---|---|---|
| `base_domain` | set | Apex for Caddy-managed certs / routing. |
| `enable_app_hosting` | `false` | Caddy app-hosting / public route management. |
| `enable_proxy_protocol` | `false` | Prepend PROXY v2 so Caddy sees the real client IP. |
| `proxy_protocol_trusted_cidrs` | defaulted | Trusted sources for the PROXY header. |
| `dns_passthrough_hosts` | `[]` | Deprecated, ignored (#2734): the daemon no longer writes the bridge DNS record this carved names out of. Removed in #2735. |
| `ssh_host` | `""` | The sentinel's SSH hostname (`--ssh-host`), surfaced to clients as the host to dial. |
| `allowed_management_sources` | defaulted | CIDRs allowed to reach management/SSH. |
| `sentinel_auth_secret` | `""` | **Sentinel↔daemon HMAC secret (32+ bytes).** See below. |
| `enable_peer_mtls` | `false` | Phase 0.5 peer mTLS. **Requires `sentinel_auth_secret`.** |
| `anon_door_addr` | `""` | Anonymous-box door (`ssh new.<domain>`): listen `host:port` for the door's own `sshpiperd` (`sshpiper-anon.service`). A dedicated IP on `:22` in production, `0.0.0.0:2022` on a dev sentinel with no spare IP. Empty = no door; an installed unit is removed on the next reconcile. |
| `anon_daemon_url` | `""` | REST base URL of the anon-pool daemon the door creates boxes on, e.g. `http://<private ip>:8080`. Required with `anon_door_addr`. |
| `kms_key_self_link` | `""` | KMS key for encryption integrations. |
| `zfs_encryption_keyfile` | `""` | Per-host ZFS encryption keyfile path. |

### Required variables

**None of the new variables are Terraform-required** — all have defaults, so
omitting them will not error `plan`. Two need a closer read:

- **`sentinel_auth_secret`** defaults to `""`, which means *"fall back to
  pre-Phase-0 behavior with the audit-known vulnerabilities."* It is **not**
  enforced by Terraform, but you **should set it** (32+ bytes, the same value on
  the sentinel and every daemon it talks to) whenever `enable_sentinel = true`.
  An empty/short secret is exactly the path into the silent keysync/certsync
  **401 lockout** tracked in [#341]: both daemons report `active`, but every
  sync fails until the secret is configured.

- **`enable_peer_mtls = true` now requires `sentinel_auth_secret`** to be 32+
  bytes — enforced by a `precondition`, so a mismatch fails at **plan time**
  with a clear message instead of coming up broken. (This is why the module now
  requires Terraform >= 1.2.)

### Secrets and instance metadata

By default (`secrets_in_startup_script = false`) the module does **not** render
`jwt_secret`, `sentinel_auth_secret` or `sentinel_admin_secret` into the startup
script. The script is stored in instance metadata, which anything on the VM
that can reach the metadata server, and any principal with
`compute.instances.get`, can read; the values would also sit in Terraform state.
Instead the startup scripts:

- keep an existing `/etc/containarium/env.secrets` and `/etc/containarium/jwt.secret`
  untouched on every boot (an empty value never deletes or overwrites a file),
- generate a JWT secret only when `jwt.secret` is absent,
- log a warning when `env.secrets` is absent and no sentinel secret was supplied.

You then place the sentinel secrets on each host yourself (root-only, mode
`0600`, `CONTAINARIUM_SENTINEL_AUTH_SECRET=...` and, on the sentinel,
`CONTAINARIUM_SENTINEL_ADMIN_SECRET=...`), then restart the services that
read it (`systemctl restart containarium` on a backend,
`systemctl restart containarium-sentinel` on the sentinel): they read the file
once at start-up, so writing it does not change a running process. Trade-off: a rebuilt VM no longer
re-seeds these files from Terraform, so keep the values in your secret store.
Set `secrets_in_startup_script = true` to restore the old behaviour (values
rendered into the script and written by the full startup path; an
already-initialized spot instance takes the `.setup_complete` fast path on
reboot, which exits before the secret writes, so a changed value only reaches
such a host through a first boot or a re-run of the full path; the `enable_peer_mtls`
precondition on `sentinel_auth_secret` applies again). Existing deployments
that rely on the old behaviour must set it when upgrading.

### Service account

`service_account_scopes` (default `["cloud-platform"]`, unchanged) sets the
OAuth scopes of all instances, and `sentinel_service_account_email` (default
`null`, meaning `service_account_email`) lets the sentinel run as a different,
narrower account than the backend. `sentinel_service_account_scopes` (default
`null`, meaning `service_account_scopes`) sets the sentinel's OAuth scopes
separately, so they can be narrower than the workload host's.

The sentinel starts a preempted spot host through the Compute Engine API, so
its scopes must include `compute-rw` (`https://www.googleapis.com/auth/compute`)
or `cloud-platform`. With only `compute-ro` or logging and monitoring scopes
the start call is refused and spot recovery stops working. Its account also
needs the IAM permissions `compute.instances.get`, `compute.instances.start`
and `compute.zoneOperations.list` in the spot host's project.

Changing the sentinel's scopes or account (including `service_account_scopes`
or `service_account_email` while the sentinel inherits them) stops and
restarts the sentinel: Compute Engine only changes these on a stopped VM, and
the module sets `allow_stopping_for_update`, so `terraform apply` does it in
place. The sentinel holds the public IP, so SSH, HTTP and HTTPS ingress is
down until it is running again. Apply such a change in a maintenance window.

Tests: `bash scripts/test-startup-secrets.sh` (needs `terraform`).

[#341]: https://github.com/FootprintAI/Containarium/issues/341

## Upgrading the daemon (`containarium_version`)

The startup script reconciles the installed binary to `containarium_version`
on **every boot**: it compares `containariumd version` against the requested
value (substring match) and only re-downloads + `systemctl restart
containarium` when they differ. So bumping the version *does* upgrade the
daemon — with two caveats that bit a prod sentinel-HA deployment ([#385]):

- **A metadata-only `terraform apply` does not restart the instance.** The new
  `startup-script` lands in instance metadata but only runs on the next boot.
  To upgrade an existing VM either reboot it, let a preemption-recovery cycle
  it, or force a replacement:

  ```sh
  # workhorse (spot VM); use ...sentinel[0] for the sentinel
  terraform apply -replace='module.containarium.google_compute_instance.jump_server_spot[0]'
  ```

- **Sentinel-HA recovery can't silently downgrade anymore.** A recovered
  workhorse pulls from the sentinel's `:8888` binary server first, but now
  **declines** a sentinel-served binary whose version doesn't match
  `containarium_version`, falling back to `containarium_binary_url` (the
  authoritative source for a pinned version). Still, **upgrade the sentinel
  first** so its `:8888` server hands out the matching version and the
  workhorse can take the fast same-version path on recovery.

  > Both VMs are now version-aware: `startup-sentinel.sh` reconciles its own
  > binary to `containarium_version` the same way, so a rebooted/replaced
  > sentinel serves the requested version on `:8888`. The metadata-apply
  > caveat above still applies — the sentinel only re-reads its startup script
  > on its next boot, so reboot or `-replace` it (sentinel first) to roll a
  > version.

**The SSH login wrapper is not reconciled.** `/usr/local/bin/containarium-shell`
is written on a spot host's first boot only. A later boot logs a warning when it
differs from the module's copy and leaves it as it is. To upgrade it, run
`scripts/setup-ssh-container-proxy.sh` once on the host; see
[UPGRADE-AND-ROLLBACK.md](../../../docs/UPGRADE-AND-ROLLBACK.md#ssh-login-wrapper).

**Out-of-band swap** (when you can't reboot, e.g. a live upgrade): on the
**sentinel first**, then the workhorse — `curl` the release binary to
`/usr/local/bin/containariumd.new`, `chmod +x`, verify `.new version`, atomic
`mv` over `/usr/local/bin/containariumd`, then `systemctl restart containarium`
(workhorse) / `containarium-sentinel` (sentinel). The sentinel's admin sshd is
on **port 2222** (22 is sshpiper), and restarting the sentinel briefly serves a
self-signed cert on the public `:443`.

[#385]: https://github.com/FootprintAI/Containarium/issues/385
