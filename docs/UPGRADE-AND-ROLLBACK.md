# Upgrade and rollback runbook

How to upgrade a Containarium daemon, check the result, and roll back,
using only the mechanisms that exist in the code today. Every step names
the source it relies on. Tracked in #2563.

> **Status: skeleton.** No drill has been run against this runbook yet.
> Every RTO and RPO below is **TBD — measured by drill**, and nothing here
> is a claim that a drill has proven. Record drills with
> [DRILL-RECORD-TEMPLATE.md](DRILL-RECORD-TEMPLATE.md).

Related: [RELEASE-PROCESS.md](RELEASE-PROCESS.md) (cutting a release),
[DISASTER-RECOVERY.md](DISASTER-RECOVERY.md) (host loss),
[DB-BACKUP-OPERATIONS.md](DB-BACKUP-OPERATIONS.md) (database backups).
CI checks the commands and links on this page against the real CLI
(`internal/cmd/runbook_drift_test.go`).

## The mechanisms

| Mechanism | What it does | Source |
| --- | --- | --- |
| Sentinel auto-update | When the daemon has a sentinel URL, it checks the sentinel every 5 minutes (first check 2 minutes after start) and installs a changed binary. | [autoupdate.go](../internal/server/autoupdate.go), [dual_server.go](../internal/server/dual_server.go) |
| On-demand upgrade | `containarium backends upgrade [backend-id]` runs the same check now. `--github-tag` installs a named GitHub release tag instead; a tag older than the running version is refused unless `--allow-downgrade` is also given. The `upgrade_backend` MCP tool takes the same `github_tag` and `allow_downgrade` arguments. `--force` re-installs a matching binary, and one that was rolled back on this host. | [backends_upgrade.go](../internal/cmd/backends_upgrade.go), [github_upgrade.go](../internal/server/github_upgrade.go) |
| Pre-swap checks | The SHA-256 is checked, then the new binary must run `version`. The running binary is renamed to `.old` and the new one moved in. | [autoupdate.go](../internal/server/autoupdate.go) |
| Upgrade watchdog | `containariumd upgrade-watchdog` (hidden) is started by the daemon before it restarts, and first moves itself into a systemd unit of its own (`containarium-upgrade-watchdog-*`), because the restart stops everything in the daemon's unit. It waits 10 s, then polls `/health` every 5 s. An answer counts only when the service's main process runs the new binary, because the old daemon goes on answering until it has stopped. The new daemon counts as healthy when it has finished its startup and has run on for 15 s (see "What counts as healthy" below). It has 90 s for that from when the old one is gone, plus up to 10 min while it says that it is still starting; a daemon that keeps crashing gets no extra time. Its output is appended to `upgrade-watchdog.log` in the binary's directory (mode 0600). On success it renames `.old` to `.prev`, replacing the `.prev` of the earlier upgrade. On timeout it restores `.old`, allows up to 30 s for `systemctl try-restart containarium-waf.service` if the unit is running and unmasked, then runs `systemctl restart containarium` (or `containarium-daemon` if that fails) even if the WAF restart fails. | [upgrade_watchdog.go](../internal/cmd/upgrade_watchdog.go), [upgrade_watchdog_unit.go](../internal/server/upgrade_watchdog_unit.go), [autoupdate.go](../internal/server/autoupdate.go) |
| Version overview | `containarium backends versions` lists each backend's version against the latest release. | [backends_versions.go](../internal/cmd/backends_versions.go) |
| Container snapshots | `containarium snapshot create`, `list` and `rollback`. ZFS backends only. | [snapshot.go](../internal/cmd/snapshot.go), [container_rollback.go](../internal/server/container_rollback.go) |
| Database backups | `containarium backup create`, `verify` and `restore`. These are logical Postgres dumps of tenant databases only (#2372). | [backup_restore.go](../internal/cmd/backup_restore.go), [DB-BACKUP-OPERATIONS.md](DB-BACKUP-OPERATIONS.md) |
| Host recovery | `containariumd recover` rebuilds the network, pool and profile from a surviving ZFS disk. | [DISASTER-RECOVERY.md](DISASTER-RECOVERY.md) |
| Fleet deploy script | Copies one binary to the sentinel, the primary and the peers. On the sentinel and primary it keeps the replaced binary as `containariumd.old`, checks health after the restart, and on failure restores `.old` and stops the deploy. A primary health answer that still says the daemon is starting does not count as healthy. It starts no watchdog. | [deploy-binary.sh](../scripts/deploy-binary.sh) |
| Helm upgrade lane | CI installs the previous published chart, upgrades it to the target version, then runs `helm rollback` to the first revision and checks that revision serves again. | [helm-install-upgrade.yml](../.github/workflows/helm-install-upgrade.yml), [helm-install-upgrade.sh](../scripts/ci/helm-install-upgrade.sh) |

Limits a reader needs to know before relying on these:

- **Upgrades to v0.161.1 or older have no working watchdog.** In those
  releases the restart stops the watchdog as well (#4756): a failed upgrade is
  not rolled back, a good one leaves no `.prev`, and `upgrade-watchdog.log`
  stays empty. What counts is the version you upgrade *to*, because its
  watchdog runs. An upgrade from an old release to a fixed one is watched,
  except on a heavily overloaded host, where the old daemon can restart before
  the watchdog has moved (the log is then empty). A downgrade to an old release
  is not. After an upgrade that is not watched,
  check `/health` yourself; the previous binary is at
  `/usr/local/bin/containariumd.old` (see [Rollback](#rollback)).
- **The watchdog needs `systemd-run` and the daemon's REST port.** Without a
  working `systemd-run` it stays inside the daemon's unit and is stopped with
  it. With `--rest=false` there is no `/health`, so the upgrade is not watched
  at all, rather than undo a good one. The daemon's journal then says that
  rollback is not available. A reboot of the host within the window also ends
  the watch.
- **Any `--http-port` works, from the first release with #4768 on.** The daemon
  passes the watchdog the port it serves. If the new daemon does not listen
  there, the watchdog asks the ports it does listen on, because the restart can
  change the port: an edited unit counts from then on, and a port that is only
  in the saved daemon config is served once the daemon has read it from
  Postgres. Until then, or if it cannot read it, it serves the default 8080. An
  answer from another program on the port does not count.
- **A good release can still be rolled back because of its port** in these cases.
  Upgrading to a release with #4768:
  - The port is only in the saved config, another program holds 8080, and the
    daemon needs more than 90 s to read that config (it waits for the core
    containers and Postgres first).
  - The watchdog cannot see the daemon's ports, for example behind a wrapper
    script, and for more than 90 s the daemon does not serve the port of the
    one it replaces: the restart changed the port, or the port is only in the
    saved config. (Another program that answers on that port is then taken for
    the daemon, and a bad release stays.)
  - REST was switched off by hand in the saved config, not by a flag.

  Installing an older release that has a working watchdog, from a daemon with
  #4768 on another port than 8080 (what counts is the version you upgrade *to*):
  - The same restart changes the port or switches REST off.
  - The port is only in the saved config, and the start takes more than 90 s or
    cannot read that config.

  An explicit `--http-port` in the unit, not changed with the upgrade, avoids
  all of these but the two about REST.
- **The watchdog gives up after about 5 minutes if it cannot tell.** That is
  when the old daemon still has not stopped, or when `/health` answers but the
  service's main process is not the installed binary (for example a wrapper
  script). It then logs a `WARNING`, rolls nothing back and leaves the previous
  binary as `.old`. Without an answer from `/health` for 90 s it does roll back.
- **A rolled-back release is not installed again, if the daemon you went back
  to knows how to skip it.** The daemon that installs a release records its
  checksum and that of the binary it replaces in
  `/usr/local/bin/upgrade-record.json` (mode 0600). When the replaced binary is
  back, it skips the release, whether the sentinel or a GitHub tag offers it
  ([upgrade_record.go](../internal/server/upgrade_record.go)). Auto-update logs
  the skip once. `containarium backends upgrade`, with or without
  `--github-tag`, answers `noop` with the reason; `--force` installs the
  release anyway, and once the watchdog has seen it healthy it is no longer
  skipped. Any other checksum is installed as usual.
  What counts is the version you upgrade *from*, because that daemon is the one
  that is restored:

  | From | To | After a rollback |
  | --- | --- | --- |
  | without #4767 (v0.161.1 and older) | any | not skipped |
  | with #4767 | with #4756 | skipped |
  | with #4767 | without #4756 (v0.161.1 and older) | no automatic rollback (see above); skipped if you restore `.old` yourself |

  Where it is not skipped, auto-update installs it again within about 7 minutes
  and the host goes down until the next rollback, so first replace the binary
  on the sentinel. The same holds if the record is missing, damaged or
  unreadable: the daemon updates as if there were no record, and logs a
  `WARNING` unless the file is simply missing.
  A healthy release can also be reported as rolled back: a release without
  #4767, which never clears the record, once you have gone to it and back
  again; or any release whose upgrade was not watched, if you put the earlier
  binary back by hand. Install it with `--force` then.
- **What counts as healthy.** The daemon
  opens its port early: while it waits for the core containers and for Postgres
  (up to 2 minutes each), `/health` answers 200 with `"status":"degraded"` and
  `"starting":true`. The watchdog waits for the end of that, for up to 10 min,
  and logs what the daemon waits for. If the daemon exits meanwhile, systemd
  starts it again, and one such restart may take its time too, within the same
  10 min. After any further restart only the usual 90 s run, and then it is
  rolled back. So a release whose startup always fails is rolled back at the
  latest about 12 min after the new daemon first answered. Once `starting` is
  gone the daemon must run on for 15 s without a restart. `degraded` alone is no
  failure: a daemon that goes on without Postgres is kept. If the host itself
  restarts during the watch, the release is no longer watched; `.old` is still
  there.
- **The watchdog only checks `/health`.** A release that answers `/health`
  but is broken in some other way stays installed. Its predecessor is kept
  as `.prev` (see Rollback), but nothing restores it automatically.
- **The downgrade guard is conservative.** `--github-tag` refuses a tag
  older than the running version unless `--allow-downgrade` is given, and so
  does `containarium sentinel fetch-release --tag` for the sentinel's own
  binary. They cannot compare against a dev build with a non-semver version,
  so they do not refuse there. `latest` follows the same rule: both compare
  the tag it resolves to. A
  pre-release (`v1.2.0-rc1`) counts as older than its release (`1.2.0`).
  A daemon installing the binary its sentinel serves has no such check.
  Whether a downgrade works after an upgrade has changed state is not
  established.
  For example, the 0.116.0 retention clamp rewrites stored rows (see
  [CHANGELOG.md](../CHANGELOG.md)). Read each release's **Upgrading** notes.
- **A tag must be a release tag.** Both commands accept `vX.Y.Z` with an
  optional pre-release suffix, or `latest`, and refuse anything else before
  they make a request. `--github-tag` needs the leading `v`.

## Who can do what

This is the access the code enforces today. It is also the default split for
a partner operator until a different one is agreed.

| Action | Needs | Enforced in |
| --- | --- | --- |
| `containarium backends upgrade` | admin role plus the `containers:write` scope (`containers:read` for `GetUpgradeStatus`); tokens with no scopes claim stay unrestricted. Refused against the hosted control plane. | `TriggerUpgrade` in [container_server.go](../internal/server/container_server.go), `isCloudTarget` in [backends_upgrade.go](../internal/cmd/backends_upgrade.go) |
| `containarium snapshot create` / `rollback` | `containers:write`, and you must be the tenant or an admin | `snapshotDatasetFor` in [container_snapshot.go](../internal/server/container_snapshot.go) |
| `containarium snapshot list` | `containers:read`, and you must be the tenant or an admin | same |
| `containarium backup create` / `restore` / `prune` | `backups:write` | [backup_server.go](../internal/server/backup_server.go) |
| `containarium backup verify` | `backups:verify`; legacy `backups:write` verifier tokens are refused after the v0.120.1 migration window. Re-mint with `backups:read,backups:verify` using the [verifier token command](DB-BACKUP-OPERATIONS.md#a-least-privilege-token-for-the-restore-test-verifier-2401). | same |
| `containarium backup list` / `get` | `backups:read` | same |
| `containarium debug <username>` | the tenant or an admin | `DebugContainer` in [debug_container.go](../internal/server/debug_container.go), `AuthorizeTenant` in [authz.go](../internal/auth/authz.go) |
| `containariumd recover`, `containarium doctor`, `containarium service status` | a shell on the host. The DR guide runs `recover` with `sudo`. | [DISASTER-RECOVERY.md](DISASTER-RECOVERY.md) |

Scoped tokens are minted with `containarium token generate --scopes`
([scopes.go](../internal/auth/scopes.go)). For SSH problems, start with
`containarium debug <username>`.

## Before you upgrade

The `http://<host>:8080` commands on this page send an administrator token. To a
remote host the CLI refuses that over plain HTTP (#4400). Run them on the host
against `http://127.0.0.1:8080`, tunnel to it
(`ssh -L 8080:127.0.0.1:8080 <host>`), use an `https://` endpoint if you front
the API with TLS, or set `CONTAINARIUM_ALLOW_PLAINTEXT_FALLBACK=1` to accept
that the token crosses the network unencrypted.

```bash
# 1. Record what is running now.
containarium backends versions --server http://<host>:8080
# 2. Check the host can run the daemon (run on each backend host).
sudo containarium doctor
# 3. Snapshot each tenant container you cannot afford to lose (ZFS only).
containarium snapshot create <username> --name before-upgrade --server <host>
# 4. Take a fresh database backup, then restore-test it.
containarium backup create <username> --database app --dest gcs \
  --gcs-bucket gs://<your-backup-bucket>/pg --server <host>
containarium backup verify <backup-id> --target <username> --server <host>
```

Also read the target release's **Upgrading** section in
[CHANGELOG.md](../CHANGELOG.md). Write down the previous tag: you need it to
roll back. Upgrading an Incus host from before v0.123.0 also needs the host
toolchain installed (see
[Managed toolchain](#managed-toolchain-v01230-and-later)).

## Upgrade

Run one backend at a time. Check each one before you start the next.

```bash
# Single host: the binary the sentinel serves, or a named release tag.
containarium backends upgrade --server http://<host>:8080
containarium backends upgrade --github-tag <target-tag> --server http://<host>:8080
# Multi-backend: list the backend ids, then upgrade one peer at a time.
containarium backends list --server http://<host>:8080
containarium backends upgrade <backend-id> --server http://<host>:8080
```

- **The upgrade is asynchronous.** The command returns a job id and the
  daemon restarts. If the version does not change, run
  `containarium backends upgrade-status <job-id>`: it shows whether the upgrade
  failed, and why. For a peer, add its id: `upgrade-status <job-id> <backend-id>`.
  A job is known only until the daemon that runs it restarts. A `--github-tag` download has no overall time limit; it fails
  after one minute without data. A peer restarts `containarium-tunnel` first, then
  `containarium` (`checkAndUpdate` in [autoupdate.go](../internal/server/autoupdate.go)).
- **Auto-update writes beside the running binary.** The updater stages
  `<binary>.new` and renames it into place, so the generated unit
  (`containarium service install`, `scripts/containarium.service`) lists the
  binary's directory, `/usr/local/bin`, in `ReadWritePaths` while keeping
  `ProtectSystem=strict`. This makes every file in that directory writable by
  the daemon. A unit installed before this change lacks the grant and fails
  the download with a read-only file system error until `service install` is
  re-run.
- **The new daemon brings the in-host WAF service along.** When it starts it
  installs, enables and restarts `containarium-waf.service` (unless masked),
  which resets the connections that service is inspecting. A failure there is
  logged and never fails or rolls back the upgrade. On automatic rollback,
  the watchdog tries to restart the running WAF on the restored binary
  ([runbook](security/INHOST-WAF-RUNBOOK.md#the-service)).
- **A binary on the sentinel goes to every backend.** Each daemon with a
  sentinel URL installs whatever the sentinel serves within about 5 minutes.
  Uploading a binary to the sentinel is therefore a fleet-wide rollout, not
  a staged one.
- **The sentinel itself** is upgraded by
  [deploy-binary.sh](../scripts/deploy-binary.sh), which also does the primary
  and the peers. Set `PRIMARY_SERVICE` and `SENTINEL_SERVICE` to the host's
  real unit names; the script's header explains why.
  After each restart the script waits up to `HEALTH_TRIES` x `HEALTH_INTERVAL`
  seconds (defaults 15 x 2, so 30 seconds). The primary passes on the first
  successful `PRIMARY_HEALTH_URL` check whose body does not say
  `"starting":true`. A body without that field still counts, so an older
  release can be deployed. While the daemon says it is still starting, the
  script waits up to `STARTING_TRIES` x `HEALTH_INTERVAL` (defaults 300 x 2,
  so 10 minutes), and those probes do not spend `HEALTH_TRIES`. If startup
  then fails, or the daemon is still starting when that wait ends, `.old` is
  put back. The sentinel passes only if its unit stays active for the whole
  window, so a binary that crashes a moment after start is rolled back. A
  successful sentinel deploy therefore always takes the full window (about 30
  seconds by default). The knobs must be plain decimal integers with no sign
  and no leading zeros: `HEALTH_TRIES` and `STARTING_TRIES` from 1 to 9999,
  `HEALTH_INTERVAL` from 0 to 9999 (a bare `0` is valid; `05` is not). The
  script refuses anything else, including an empty value, before its first
  `gcloud` call, and quotes the rejected value in the message. A healthy
  daemon that needs longer than the window is rolled back too: raise
  `HEALTH_TRIES` (for example `HEALTH_TRIES=60`) before deploying to a slow
  host, or `STARTING_TRIES` when startup itself takes longer than 10 minutes.
- **Kubernetes:** `helm upgrade` with the published chart is what CI tests
  ([helm-install-upgrade.sh](../scripts/ci/helm-install-upgrade.sh)).

## After the upgrade: check

- [ ] `containarium backends versions --server http://<host>:8080` shows the target version on every backend.
- [ ] `containarium service status` on each host shows the unit active.
- [ ] `sudo containarium doctor` passes on each host.
- [ ] `containarium list --server <host>` shows the containers in the state they were in before.
- [ ] `containarium debug <username>` is clean for a sample tenant.
- [ ] On each backend host, the SSH login wrapper is current (see [SSH login wrapper](#ssh-login-wrapper)).
- [ ] On a BYOC backend, run the checks in [BYOC-BACKEND-BRINGUP.md](BYOC-BACKEND-BRINGUP.md#verify).
- [ ] On each Incus host upgraded to v0.123.0 or later, a managed toolchain release is active (see [Managed toolchain](#managed-toolchain-v01230-and-later)).

### Managed toolchain (v0.123.0 and later)

From v0.123.0 (#3285), a run at tool-access level `BUILD_TOOLS` is refused
with `FailedPrecondition` naming `/opt/containarium/toolchains` unless the
Incus host has a managed toolchain release installed. From v0.124.0 the
refusal carries the typed reason `HOST_MANAGED_TOOLCHAIN_MISSING`. Every
upgrade path on this page is binary-only: `containarium backends upgrade`,
sentinel auto-update, [deploy-binary.sh](../scripts/deploy-binary.sh) and
[redeploy-workhorse.sh](../scripts/redeploy-workhorse.sh) swap the binary and
install no toolchain. So when you first upgrade a host to v0.123.0 or later,
also install the toolchain release on that host. Use the
same release tag and the host's CPU architecture: download
`toolchains-linux-<arch>.tar.gz` and its `.sigstore.json`, verify it with
`cosign verify-blob`, extract it, then run `sudo bash install.sh` from the
extracted directory. The exact commands are in
[MANAGED-TOOLCHAINS.md](MANAGED-TOOLCHAINS.md#install-on-each-host). `NONE`
and `FULL_SUDO` runs work without it. Check on the host:

```bash
readlink /opt/containarium/toolchains/current
```

It prints `releases/<release>`. No such file means no release is active,
and `BUILD_TOOLS` runs on this host will be refused. Rolling the daemon back
does not remove the toolchain; to roll the toolchain back, see
[MANAGED-TOOLCHAINS.md](MANAGED-TOOLCHAINS.md#update-and-rollback).

### SSH login wrapper

`/usr/local/bin/containarium-shell`, the wrapper that takes an SSH login into
its box, is not part of the daemon binary. No daemon upgrade updates it. A spot
host built by the Terraform module replaces it at restart in two cases only: the
installed wrapper still runs `incus` through sudo, or none is installed. To
upgrade it anywhere else, run the installer once on each backend host, from a
checkout of the release you upgraded to, after the daemon upgrade:

```bash
sudo bash scripts/setup-ssh-container-proxy.sh
```

If it reports that the daemon is not serving the wake socket yet, run
`sudo systemctl restart containarium`.

On such a host each restart also compares the installed wrapper with the
module's copy
([startup-spot.sh](../terraform/modules/containarium/scripts/startup-spot.sh)).
If they differ it logs a warning and leaves the wrapper as it is, because the installed wrapper may be a newer copy you installed by
hand (#4653). Look for it on the host:

```bash
sudo journalctl -b -t containarium-startup | grep -A2 'SSH login wrapper'
```

- No output: the wrapper is the module's copy, or the host still runs a
  startup script from before this check. A new script reaches the host with
  `terraform apply` and runs from the next boot.
- `differs from the copy in this Terraform module`: run the installer, unless
  you know the installed wrapper is newer than the module. In that case the
  warning stops once the module is updated to the same release and applied.

The module's non-spot startup script installs no wrapper and does not check for
one. Run the installer on such a host too.

### Sentinel sshpiperd unit

Sentinel units are not part of the binary. The sshpiperd unit comes from
`sshpiper.service.tmpl` or the sentinel startup script, so a binary-only
rollout (`containarium backends upgrade`, `deploy-binary.sh`) does not change
it. A release that adds a sshpiperd flag therefore needs the unit re-rendered,
or the startup script re-applied, on each existing sentinel, then sshpiper
restarted. v0.119.0 is one: it adds `--login-grace-time 90s`, and without it
sshpiperd keeps its 30 s default and drops a login while a user approves a
device (the approval cap is 60 s). It matters only where device approval is
on (`ssh-authz-plugin --ssh-authz-enforce`). Check on the sentinel:

```bash
ps -eo args | grep '[s]shpiperd'
```

The line must contain `--login-grace-time 90s`. When `--ssh-authz-enforce` is
on, the plugin also logs a `WARN ssh-authz: parent sshpiperd ...` line at
startup if the flag is missing or shorter than 70 s (the 60 s cap plus a 10 s
margin).

To fix a stale unit in place, without re-rendering it (other flags are kept):

```bash
sudo containarium sentinel sshpiper-unit-repair --restart
```

It adds `--login-grace-time 90s` (or raises a value below 70 s) and runs
`systemctl daemon-reload`. It is idempotent. `--restart` restarts sshpiper so
the flag takes effect, which drops open SSH sessions; omit it and restart in a
quiet window. Re-check with the `ps` line above. The repair is a command the
operator runs; the self-update path does not run it (#3125).

## Rollback

**Automatic.** If `/health` does not return 200 from the new daemon within 90 s
of the old one's end,
the watchdog restores `.old`. If there is no `.old`, it gives up with
"manual intervention required". If the binary was replaced again in the
meantime, by a second upgrade or by hand, it leaves everything as it is. The
[limits above](#the-mechanisms) say when an upgrade is not watched.

Before restarting the daemon, the watchdog allows up to 30 s for
`systemctl try-restart containarium-waf.service` to restart the in-host WAF
on the restored binary. It leaves a masked, inactive or absent unit alone.
The watchdog logs any WAF restart failure as a warning and continues with
`systemctl restart containarium`. It does not restart `containarium-tunnel`: on
a peer, restart that yourself so it also runs the restored binary.

The watchdog's output, including the reason for a rollback, is in
`upgrade-watchdog.log` beside the binary (for example
`/usr/local/bin/upgrade-watchdog.log`). Read it with `sudo cat`. The watchdog
appends to the file across upgrades. While it runs,
`systemctl list-units 'containarium-upgrade-watchdog-*'` shows its unit.

**Manual, upgrade not watched.** The previous binary is still `.old`:

```bash
sudo mv /usr/local/bin/containariumd.old /usr/local/bin/containariumd
sudo systemctl restart containarium
```

**Manual, release passed `/health` but is broken.** After a healthy check
the previous binary is kept as `/usr/local/bin/containariumd.prev` (path is
the binary path plus `.prev`). It lives until the next upgrade's healthy
check replaces it. Restore it (`mv` swaps the file atomically; `cp` over a
running binary fails with "text file busy"):

```bash
sudo mv /usr/local/bin/containariumd.prev /usr/local/bin/containariumd
sudo systemctl restart containarium
```

Auto-update does not skip a release that passed `/health`. If the sentinel
still serves it, replace the binary there first.

**Manual, daemon still up.** Install the previous tag, then check again. `--allow-downgrade` is required because the tag is older than the running version:

```bash
containarium backends upgrade --github-tag <previous-tag> --allow-downgrade --server http://<host>:8080
containarium backends versions --server http://<host>:8080
```

**Manual, daemon down.** Copy the previous release binary over
`/usr/local/bin/containariumd` and restart the unit. This is the same thing
[deploy-binary.sh](../scripts/deploy-binary.sh) does. The release assets are
listed in [RELEASE-PROCESS.md](RELEASE-PROCESS.md#what-a-tag-push-actually-publishes).

**Tenant loopback block.** A release that blocks tenant connections to the
host's loopback and metadata address by default (#4828) leaves the firewall
rules and the boot unit behind when you roll the binary back. An earlier release
does not read the opt-out file and has no `--disable`, so its boot unit applies
the rules again at every boot. If you do not want the block after the rollback,
run this **before** it:

```bash
sudo containarium hostharden block-tenant-loopback --disable
```

After the rollback, or after an automatic one, remove the boot unit and the
rules by hand. A rule or unit that is not there gives an error you can ignore:

```bash
sudo systemctl disable containarium-tenant-loopback-block.service
sudo rm /etc/systemd/system/containarium-tenant-loopback-block.service
sudo systemctl daemon-reload
match='-p tcp --syn -m owner --gid-owner containarium-tenants --suppl-groups -j REJECT --reject-with tcp-reset'
sudo iptables -w 5 -D OUTPUT -o lo $match
sudo iptables -w 5 -D OUTPUT -d 169.254.169.254 $match
sudo ip6tables -w 5 -D OUTPUT -o lo $match
sudo ip6tables -w 5 -D OUTPUT -d fd00:ec2::254 $match
sudo ip6tables -w 5 -D OUTPUT -d fd20:ce::254 $match
```

The opt-out file stays after `--disable`, so the next upgrade leaves the block
off; `--enable` turns it on again. Details are in
[SSH-JUMP-SERVER-SETUP.md](SSH-JUMP-SERVER-SETUP.md#7-blocking-tenant-connections-to-the-host-loopback-and-the-cloud-metadata-address-on-by-default).

**Tenant storage.** This discards everything written since the snapshot.
The container is left stopped.

```bash
containarium snapshot rollback <username> before-upgrade --force --server <host>
containarium wake <username> --server <host>
```

**Tenant database.** Add `--clean` to drop objects before the restore:

```bash
containarium backup restore <backup-id> --clean --server <host>
```

**Host lost.** Follow [DISASTER-RECOVERY.md](DISASTER-RECOVERY.md):
run `containariumd recover --dry-run` as root first, then again without
`--dry-run`.

## RTO and RPO targets

No target has been measured yet. "Bound" is what the code allows, not
something a drill has shown.

| Component | Recovered by | RTO | RPO | Bound from code or config |
| --- | --- | --- | --- | --- |
| Daemon binary, health check fails | Watchdog | TBD — measured by drill | No data involved | The watchdog rolls back 90 s after the old daemon is gone, or after the startups that `/health` reported (two at most, 10 min in all) have failed, and polls every 5 s from 10 s after the swap. The old daemon can take up to its stop timeout (90 s by default) to go, and still serves meanwhile. |
| Daemon binary, health check passes but the release is bad | `backends upgrade --github-tag <previous-tag> --allow-downgrade` | TBD — measured by drill | No data involved | — |
| Tenant container storage | `snapshot rollback` | TBD — measured by drill | TBD — measured by drill | Only as recent as the last snapshot. Nothing in this repo schedules snapshots. |
| Tenant database | `backup restore` | TBD — measured by drill | TBD — measured by drill | The shipped timer runs daily at 02:30 ([containarium-backup.timer](../scripts/containarium-backup.timer)). WAL archiving is not provided. |
| Whole box: files, packages, non-Postgres state | Nothing today | Not recoverable from backup | Not recoverable from backup | Backup is DB-only (#2372). Whole-box backup is in progress (#2809). |
| Host | `containariumd recover` | TBD — measured by drill | TBD — measured by drill | Only works if the ZFS data disk survives. |

**Read before quoting an RPO:** until #2809 ships, a box can only be
restored from backup as far as its Postgres databases go. Anything else on
the box can only come back from a ZFS snapshot on the same pool, or from
the surviving disk. An RPO for "the box" cannot honestly be promised yet.

## Supported-release policy

This block is identical to the one in [SECURITY.md](../SECURITY.md#supported-versions).
CI fails if they differ.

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

## Drills still owed

Partner Release 1.0 needs these drills, each recorded with
[DRILL-RECORD-TEMPLATE.md](DRILL-RECORD-TEMPLATE.md):

1. A backup/restore drill on a BYOC host and on a self-hosted install. Its
   timings fill in the RTO and RPO table above.
2. An upgrade-and-rollback drill on each of those two setups, following
   this runbook from start to finish.
