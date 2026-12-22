#!/bin/bash
set -euo pipefail

# Sentinel VM startup script — minimal setup
# Only installs the containarium binary and runs it in sentinel mode.
# No Incus, no Caddy, no ZFS — just networking and the binary.

exec 1> >(logger -s -t containarium-sentinel-startup) 2>&1
echo "=== Containarium Sentinel Startup ==="

# Template variables
ADMIN_USERS="${join(",", admin_users)}"
CONTAINARIUM_VERSION="${containarium_version}"
CONTAINARIUM_BINARY_URL="${containarium_binary_url}"
SPOT_VM_NAME="${spot_vm_name}"
ZONE="${zone}"
PROJECT_ID="${project_id}"

# reconcile_containarium_binary installs/updates /usr/local/bin/containariumd
# to the desired version (CONTAINARIUM_VERSION), then leaves the service
# install+restart below to pick it up. The sentinel serves THIS SAME binary to
# recovered workhorses on :8888 (internal/sentinel/binaryserver.go's
# defaultBinaryPath, #1779) and runs its own sentinel process from it, so it
# must honor the requested version — and the previous unconditional
# `curl -o <live binary>` was both non-version-aware and unsafe (a failed
# download under `set -e` aborted the whole boot, and it overwrote the running
# binary in place). See #385.
#
# A real pinned version that already matches is a no-op (faster boots, and the
# sentinel won't re-pull a same-version binary). "dev"/unset keep the prior
# always-pull-from-URL behavior so the dev iteration loop is unchanged. Download
# is to a temp path + atomic swap, and the whole thing is best-effort.
reconcile_containarium_binary() {
    desired="$CONTAINARIUM_VERSION"
    current=""
    if [ -x /usr/local/bin/containariumd ]; then
        current="$(/usr/local/bin/containariumd version 2>/dev/null || true)"
    fi

    # Skip only for a real pinned version that already matches. "dev" and unset
    # always re-pull (preserving the sentinel's prior every-boot behavior).
    if [ -n "$desired" ] && [ "$desired" != "dev" ] && printf '%s' "$current" | grep -qF "$desired"; then
        echo "containariumd already at desired version ($desired) — skipping download"
        return 0
    fi

    if [ -z "$CONTAINARIUM_BINARY_URL" ]; then
        if [ -x /usr/local/bin/containariumd ]; then
            echo "no containarium_binary_url; keeping existing binary ($current)"
        else
            echo "WARNING: no containarium binary source available"
        fi
        return 0
    fi

    echo "Downloading containariumd from $CONTAINARIUM_BINARY_URL"
    tmp=/usr/local/bin/.containariumd.new
    rm -f "$tmp"
    if curl -fsSL "$CONTAINARIUM_BINARY_URL" -o "$tmp"; then
        chmod +x "$tmp"
        mv -f "$tmp" /usr/local/bin/containariumd
        # Rollout Phase 1 (#1781): keep the old name working as a symlink so
        # any runbook/cron this inventory missed keeps working.
        ln -sf /usr/local/bin/containariumd /usr/local/bin/containarium
        echo "Containariumd version: $(/usr/local/bin/containariumd version 2>/dev/null || echo unknown)"
    else
        rm -f "$tmp"
        if [ -x /usr/local/bin/containariumd ]; then
            echo "WARNING: download failed; keeping existing binary ($current)"
        else
            echo "WARNING: download failed and no existing binary; sentinel will not start"
        fi
    fi
    return 0
}

# Trim unnecessary services that consume 150-200 MB on the sentinel (#770).
# snapd (~38 MB), multipathd (~27 MB), update-notifier/check-new-release (~90 MB
# transient) are irrelevant on a pure-forwarder VM. Removing them frees headroom
# so a reconnect storm or GC spike can't freeze the entire host.
systemctl stop snapd.service snapd.socket 2>/dev/null || true
systemctl disable snapd.service snapd.socket 2>/dev/null || true
apt-get purge -y -qq snapd 2>/dev/null || true
apt-get purge -y -qq update-notifier update-notifier-common 2>/dev/null || true
systemctl stop multipathd.service multipathd.socket 2>/dev/null || true
systemctl disable multipathd.service multipathd.socket 2>/dev/null || true
systemctl mask multipathd.service multipathd.socket 2>/dev/null || true

# Disable apt auto-upgrade timers — manual patching only.
# Auto-upgrades on a small sentinel VM caused OOM hangs when
# unattended-upgrades + packagekit + sshpiper ran concurrently.
# Re-enable with: systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true

# System update (minimal)
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl fail2ban > /dev/null

# Persist the admin sshd (port 2222) host key across restarts/redeploys
# (#1596). It was observed to regenerate on every containarium-sentinel
# (re)start on this image, which degrades StrictHostKeyChecking from a
# real MITM signal into routine "host key has changed" noise that trains
# operators to blindly ssh-keygen -R and move on — exactly the response a
# real attack needs. Generate our own key once, the same idempotent
# pattern already used below for sshpiper's own host_key (which has never
# shown this problem — same disk, so the persistence itself is fine; the
# bug is specifically in leaving this to the OS's own /etc/ssh/ssh_host_*
# lifecycle), and make sshd use ONLY this key.
mkdir -p /etc/containarium
if [ ! -f /etc/containarium/ssh_host_ed25519_key ]; then
    ssh-keygen -t ed25519 -f /etc/containarium/ssh_host_ed25519_key -N ""
    echo "admin sshd host key generated"
fi
chmod 600 /etc/containarium/ssh_host_ed25519_key

# Harden SSH — sshd listens on port 2222 ONLY (management/IAP access)
# Port 22 is now owned by sshpiper (SSH reverse proxy with fail-to-ban)
cat > /etc/ssh/sshd_config.d/containarium.conf <<EOF
PasswordAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
HostKey /etc/containarium/ssh_host_ed25519_key
EOF
# Drop the distro's default HostKey lines (same removal pattern as Port
# below) so sshd offers ONLY our persisted key, not whatever it or cloud-init
# regenerated under /etc/ssh/ this boot.
sed -i '/^HostKey /d' /etc/ssh/sshd_config
# Set sshd to port 2222 only — port 22 is reserved for sshpiper
sed -i '/^Port /d' /etc/ssh/sshd_config
echo "Port 2222" >> /etc/ssh/sshd_config
# Ubuntu 24.04 uses systemd socket activation — override ssh.socket too
mkdir -p /etc/systemd/system/ssh.socket.d
cat > /etc/systemd/system/ssh.socket.d/override.conf <<EOF
[Socket]
ListenStream=
ListenStream=0.0.0.0:2222
ListenStream=[::]:2222
EOF
systemctl daemon-reload
systemctl restart ssh.socket || true
systemctl restart ssh || systemctl restart sshd || true

# Create admin users
IFS=',' read -ra USERS <<< "$ADMIN_USERS"
for username in "$${USERS[@]}"; do
    username=$(echo "$username" | xargs)
    if [ -z "$username" ]; then continue; fi
    if ! id "$username" &>/dev/null; then
        # Create user without creating a new primary group (use existing or
        # fall back to "users") — a bare useradd tries to auto-create a
        # same-named primary group, which fails outright if a group of that
        # name already exists (e.g. "admin" collides with a pre-existing
        # system group shipped in the stock Ubuntu image; kafeido-infra#41).
        # This script runs under `set -euo pipefail`, so an unhandled
        # failure here previously aborted the ENTIRE sentinel bootstrap
        # (sshpiper, containarium, everything) over one bad username.
        useradd -m -s /bin/bash -N -G sudo "$username" || useradd -m -s /bin/bash -g users -G sudo "$username"
        echo "$username ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/"$username"
        chmod 440 /etc/sudoers.d/"$username"
        mkdir -p /home/"$username"/.ssh
        chmod 700 /home/"$username"/.ssh
        chown -R "$username":"$username" /home/"$username"/.ssh
    fi
done

# Install sshpiper — SSH reverse proxy with built-in fail-to-ban
# sshpiper sits on port 22, sees real client IPs, and bans after failed auths
echo "==> Installing sshpiper..."
SSHPIPER_VERSION="v1.6.1"
# sha256 from the v1.6.1 release checksums.txt; keep in step with
# .github/workflows/ssh-ban.yml (scripts/ci/check-sentinel-sshpiper-checksum.sh).
SSHPIPER_SHA256="95d423a70e843a7512a72fbb16c0fa5dc59217cf064cb3e277520fddffded1e1"
if [ ! -f /usr/local/bin/sshpiperd ]; then
    cd /tmp
    curl -fsSL "https://github.com/tg123/sshpiper/releases/download/$${SSHPIPER_VERSION}/sshpiperd_with_plugins_linux_x86_64.tar.gz" \
      -o sshpiper.tar.gz
    # A mismatch fails the boot step (set -e) before anything is extracted.
    echo "$${SSHPIPER_SHA256}  sshpiper.tar.gz" | sha256sum -c -
    tar xzf sshpiper.tar.gz
    mv sshpiperd /usr/local/bin/sshpiperd
    chmod +x /usr/local/bin/sshpiperd
    # Plugins are separate binaries (yaml, failtoban, etc.)
    cp plugins/* /usr/local/bin/
    chmod +x /usr/local/bin/yaml /usr/local/bin/failtoban
    rm -rf sshpiper.tar.gz plugins LICENSE README.md
    echo "sshpiper $${SSHPIPER_VERSION} installed"
else
    echo "sshpiper already installed"
fi

# Generate sshpiper host key + upstream key for authenticating to spot VM
mkdir -p /etc/sshpiper/users
if [ ! -f /etc/sshpiper/host_key ]; then
    ssh-keygen -t ed25519 -f /etc/sshpiper/host_key -N ""
    echo "sshpiper host key generated"
fi
if [ ! -f /etc/sshpiper/upstream_key ]; then
    ssh-keygen -t ed25519 -f /etc/sshpiper/upstream_key -N ""
    echo "sshpiper upstream key generated"
fi

# reconcile_sshpiper_service fetches the desired /etc/systemd/system/sshpiper.service
# content LIVE from the "sshpiper-service-unit" instance-metadata key (not an
# inline heredoc) and applies it only if it differs from what's on disk.
#
# Why: this whole startup-script only runs once, at first boot. A `terraform
# apply` that tunes the unit (e.g. failtoban's --max-failures/--ban-duration)
# updates the instance's metadata immediately, but an already-running
# sentinel never re-reads it — the change silently never reaches production
# until someone manually intervenes or the VM is recreated (issue #933: a
# sentinel was found running month-old, far more aggressive failtoban
# settings than what had shipped in this repo twice since). GCE metadata
# values ARE fetchable live at any time via the metadata server, so this
# function is installed as a periodic systemd timer (below) in addition to
# running here at boot — the SAME source of truth both times, no drift.
reconcile_ssh_upstream_control() {
    policy="$(curl -fsS -H 'Metadata-Flavor: Google' \
        'http://metadata.google.internal/computeMetadata/v1/instance/attributes/ssh-upstream-policy')" || return 1
    install -d -m 0700 /etc/containarium/ssh-upstream
    install -d -m 0755 /etc/systemd/system/containarium-sentinel.service.d
    dropin=/etc/systemd/system/containarium-sentinel.service.d/ssh-upstream.conf
    active=/etc/containarium/ssh-upstream/policy.json
    pending=/etc/containarium/ssh-upstream/policy.pending.json
    changed=false
    dropin_created=false
    if [ ! -f "$active" ]; then
        printf '%s' "$policy" > "$active"
        chmod 0600 "$active"
        changed=true
    elif [ "$(cat "$active")" != "$policy" ]; then
        # Keep the active policy/checkpoint pair valid even if an unrelated
        # restart happens before the operator's maintenance window.
        if [ ! -f "$pending" ] || [ "$(cat "$pending")" != "$policy" ]; then
            printf '%s' "$policy" > "$pending"
            chmod 0600 "$pending"
            changed=true
        fi
        logger -t ssh-upstream-reconcile "SSH upstream policy staged in policy.pending.json; apply through the maintenance procedure"
    elif [ -f "$pending" ]; then
        rm -f "$pending"
        changed=true
    fi
    desired_dropin="$(printf '%s\n' '[Service]' 'Environment=CONTAINARIUM_SSH_UPSTREAM_POLICY=/etc/containarium/ssh-upstream/policy.json' 'ExecStartPost=-/bin/systemctl --no-block start sshpiper.service sshpiper-anon.service')"
    if [ ! -f "$dropin" ]; then
        dropin_created=true
    fi
    if [ ! -f "$dropin" ] || [ "$(cat "$dropin")" != "$desired_dropin" ]; then
        printf '%s\n' "$desired_dropin" > "$dropin"
        changed=true
    fi
    if [ "$changed" = true ]; then
        systemctl daemon-reload
        if [ "$dropin_created" = true ] && systemctl is-active --quiet containarium-sentinel; then
            systemctl restart containarium-sentinel
        fi
    fi
}

# The periodic reconciler uses this same function before switching either router.
declare -f reconcile_ssh_upstream_control > /usr/local/bin/reconcile-ssh-upstream-control.sh
reconcile_ssh_upstream_control

reconcile_sshpiper_service() {
    desired="$(curl -fsS -H 'Metadata-Flavor: Google' \
        'http://metadata.google.internal/computeMetadata/v1/instance/attributes/sshpiper-service-unit')" || {
        echo "WARNING: failed to fetch sshpiper-service-unit metadata; leaving sshpiper.service as-is"
        return 0
    }

    if [ -f /etc/systemd/system/sshpiper.service ] && [ "$(cat /etc/systemd/system/sshpiper.service)" = "$desired" ]; then
        return 0
    fi

    printf '%s' "$desired" > /etc/systemd/system/sshpiper.service
    systemctl daemon-reload
    systemctl enable sshpiper >/dev/null 2>&1 || true

    # Only restart if it was already running — on a fresh boot nothing has
    # started it yet (that happens further down, after config.yaml is seeded).
    if systemctl is-active --quiet sshpiper; then
        systemctl restart sshpiper
        echo "sshpiper.service content changed; reloaded and restarted"
    else
        echo "sshpiper.service content installed (not yet started)"
    fi
}

reconcile_sshpiper_service

# reconcile_sshpiper_anon_service is the same live-metadata reconcile for the
# anonymous-box door's own sshpiperd (sshpiper-anon.service, #2198), keyed on
# "sshpiper-anon-service-unit". That key exists only when Terraform's
# anon_door_addr is set: a 404 means "no door" — disable and remove the unit
# if one is installed — so turning the door off is a terraform apply too.
reconcile_sshpiper_anon_service() {
    http_code="$(curl -sS -o /tmp/sshpiper-anon.unit -w '%%{http_code}' -H 'Metadata-Flavor: Google' \
        'http://metadata.google.internal/computeMetadata/v1/instance/attributes/sshpiper-anon-service-unit')" || {
        echo "WARNING: failed to fetch sshpiper-anon-service-unit metadata; leaving sshpiper-anon.service as-is"
        return 0
    }
    if [ "$http_code" = "404" ]; then
        if [ -f /etc/systemd/system/sshpiper-anon.service ]; then
            systemctl disable --now sshpiper-anon >/dev/null 2>&1 || true
            rm -f /etc/systemd/system/sshpiper-anon.service
            systemctl daemon-reload
            echo "sshpiper-anon.service removed (door disabled)"
        fi
        return 0
    fi
    if [ "$http_code" != "200" ]; then
        echo "WARNING: sshpiper-anon-service-unit metadata returned HTTP $http_code; leaving sshpiper-anon.service as-is"
        return 0
    fi
    desired="$(cat /tmp/sshpiper-anon.unit)"
    if [ -f /etc/systemd/system/sshpiper-anon.service ] && [ "$(cat /etc/systemd/system/sshpiper-anon.service)" = "$desired" ]; then
        return 0
    fi
    printf '%s' "$desired" > /etc/systemd/system/sshpiper-anon.service
    systemctl daemon-reload
    # Unlike sshpiper.service it needs no seeded config.yaml, so it can start
    # as soon as it is installed.
    systemctl enable --now sshpiper-anon >/dev/null 2>&1 || true
    if systemctl is-active --quiet sshpiper-anon; then
        systemctl restart sshpiper-anon
        echo "sshpiper-anon.service content changed; reloaded and restarted"
    fi
}

reconcile_sshpiper_anon_service

# SSH session sink rotation + retention (#2415, ISO 27001 A.8.15).
# The sshpiperd ssh-session-plugin appends one JSONL record per accepted/closed
# session to this file; the shipper (inside `containarium sentinel`) copies each
# record into the owning backend's tamper-evident audit chain. This stanza only
# bounds the LOCAL copy: without it the file grows without limit and no
# retention period can be stated.
#
#  - `create` + a SIGHUP to the plugin (which reopens its sink). NOT
#    copytruncate: that loses records written between the copy and the
#    truncate, and replaces no inode, so the shipper could not tell the file
#    had rotated.
#  - delaycompress keeps the just-rotated file (.1) uncompressed for one more
#    cycle, which is the file the shipper reads to finish its tail.
#  - The pkill pattern is ANCHORED: sshpiperd's own command line contains the
#    plugin's, and it must not receive the signal. It matches both writers:
#    ssh-authz-plugin appends enforced denials to the same file (#2520).
#  - Retention = `rotate N` with `daily`, i.e. N days. Set via the Terraform
#    variable ssh_session_log_retention_days (default 90).
cat > /etc/logrotate.d/containarium-ssh-sessions <<'LOGROTATE_EOF'
/var/log/containarium/ssh-sessions.jsonl {
    daily
    rotate ${ssh_session_log_retention_days}
    compress
    delaycompress
    missingok
    notifempty
    create 0600 root root
    postrotate
        pkill -HUP -f '^/usr/local/bin/containariumd? sentinel ssh-session-plugin' || true
        pkill -HUP -f '^/usr/local/bin/containariumd? sentinel ssh-ban-plugin .*--records-file' || true
        pkill -HUP -f '^/usr/local/bin/containariumd? sentinel ssh-authz-plugin .*--ssh-authz-enforce' || true
    endscript
}
LOGROTATE_EOF
chmod 0644 /etc/logrotate.d/containarium-ssh-sessions

# Periodic reconcile timer: re-runs reconcile_sshpiper_service every 6h so a
# terraform-side tuning change reaches this sentinel without waiting for a
# reboot/recreation (issue #933).
cat > /usr/local/bin/reconcile-sshpiper-service.sh <<'RECONCILE_EOF'
#!/bin/bash
set -euo pipefail
source /usr/local/bin/reconcile-ssh-upstream-control.sh
reconcile_ssh_upstream_control
desired="$(curl -fsS -H 'Metadata-Flavor: Google' \
    'http://metadata.google.internal/computeMetadata/v1/instance/attributes/sshpiper-service-unit')" || exit 0
if [ -f /etc/systemd/system/sshpiper.service ] && [ "$(cat /etc/systemd/system/sshpiper.service)" = "$desired" ]; then
    exit 0
fi
printf '%s' "$desired" > /etc/systemd/system/sshpiper.service
systemctl daemon-reload
systemctl enable sshpiper >/dev/null 2>&1 || true
if systemctl is-active --quiet sshpiper; then
    systemctl restart sshpiper
    logger -t sshpiper-reconcile "sshpiper.service content changed; reloaded and restarted"
fi
RECONCILE_EOF
chmod +x /usr/local/bin/reconcile-sshpiper-service.sh

# Door unit (#2198): same reconcile, separate script so a metadata fetch
# failure on one never blocks the other.
cat > /usr/local/bin/reconcile-sshpiper-anon-service.sh <<'RECONCILE_EOF'
#!/bin/bash
set -euo pipefail
source /usr/local/bin/reconcile-ssh-upstream-control.sh
reconcile_ssh_upstream_control
unit=/etc/systemd/system/sshpiper-anon.service
code="$(curl -sS -o /tmp/sshpiper-anon.unit -w '%%{http_code}' -H 'Metadata-Flavor: Google' \
    'http://metadata.google.internal/computeMetadata/v1/instance/attributes/sshpiper-anon-service-unit')" || exit 0
if [ "$code" = "404" ]; then
    if [ -f "$unit" ]; then
        systemctl disable --now sshpiper-anon >/dev/null 2>&1 || true
        rm -f "$unit"
        systemctl daemon-reload
        logger -t sshpiper-reconcile "sshpiper-anon.service removed (door disabled)"
    fi
    exit 0
fi
[ "$code" = "200" ] || exit 0
desired="$(cat /tmp/sshpiper-anon.unit)"
if [ -f "$unit" ] && [ "$(cat "$unit")" = "$desired" ]; then
    exit 0
fi
printf '%s' "$desired" > "$unit"
systemctl daemon-reload
systemctl enable --now sshpiper-anon >/dev/null 2>&1 || true
if systemctl is-active --quiet sshpiper-anon; then
    systemctl restart sshpiper-anon
    logger -t sshpiper-reconcile "sshpiper-anon.service content changed; reloaded and restarted"
fi
RECONCILE_EOF
chmod +x /usr/local/bin/reconcile-sshpiper-anon-service.sh

cat > /etc/systemd/system/sshpiper-reconcile.service <<'EOF'
[Unit]
Description=Reconcile sshpiper.service against current instance metadata (issue #933)

[Service]
Type=oneshot
ExecStart=/usr/local/bin/reconcile-sshpiper-service.sh
ExecStart=/usr/local/bin/reconcile-sshpiper-anon-service.sh
EOF

cat > /etc/systemd/system/sshpiper-reconcile.timer <<'EOF'
[Unit]
Description=Periodically reconcile sshpiper.service against current instance metadata (issue #933)

[Timer]
OnUnitActiveSec=6h
OnBootSec=15min
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now sshpiper-reconcile.timer

# Seed a minimal (no-routes) config so sshpiper can bind :22 from boot;
# keysync overwrites it with real per-tenant pipes once the first
# container exists (the yaml plugin re-reads config.yaml per connection).
if [ ! -f /etc/sshpiper/config.yaml ]; then
    printf 'version: "1.0"\npipes: []\n' > /etc/sshpiper/config.yaml
    chmod 600 /etc/sshpiper/config.yaml
fi

# START it now — being merely 'enabled' isn't enough. Nothing else starts
# sshpiper (keysync stopped restarting it in #404), and Restart=always only
# applies to a service that has run at least once. With StartLimitIntervalSec=0
# above, this retries until config.yaml is valid even if the seed is rejected.
systemctl start sshpiper || true
echo "sshpiper service installed and started (config seeded; keysync populates routes)"

# Download/upgrade the containarium binary (version-aware + atomic +
# best-effort; the service install+restart below picks it up). #385.
# `|| true` also suspends set -e inside the function so a failed download
# can't abort the sentinel boot.
reconcile_containarium_binary || true

# --- Phase 0.4 / 0.5 secret + CA bootstrap --------------------------
#
# /etc/containarium holds the durable secret material the sentinel
# daemon reads via env vars (set in the systemd drop-in below).
# We use 0700 so an accidentally world-readable parent doesn't
# expose the key files; the files themselves are 0600/0400.
mkdir -p /etc/containarium
chmod 0700 /etc/containarium

# Sentinel↔daemon shared HMAC secret (Phase 0.4) lives in an
# EnvironmentFile that systemd loads when the unit starts. Mode
# 0600 root-only so it never appears in `ps` or in `systemctl cat`.
# Empty terraform var → file omitted → daemon logs a loud WARNING
# and the audit-known endpoints stay vulnerable.
SENTINEL_AUTH_SECRET="${sentinel_auth_secret}"
# CONTAINARIUM_SENTINEL_ADMIN_SECRET gates POST /sentinel/tunnel-tokens —
# see variables.tf's sentinel_admin_secret doc comment. Separate secret from
# CONTAINARIUM_SENTINEL_AUTH_SECRET on purpose (bigger capability).
SENTINEL_ADMIN_SECRET="${sentinel_admin_secret}"
# Set one KEY=value line in /etc/containarium/env.secrets, leaving every other
# line (and the 0600 mode) intact. Never called with an empty value.
upsert_env_secret() {
    local f=/etc/containarium/env.secrets tmp rc
    tmp=$(mktemp /etc/containarium/.env.secrets.XXXXXX)
    if [ -f "$f" ]; then
        # grep exits 1 when no line is left (fine); anything above 1 is a read or
        # write error and must not replace the real file with a partial copy.
        rc=0
        grep -v "^$1=" "$f" > "$tmp" || rc=$?
        if [ "$rc" -gt 1 ]; then rm -f "$tmp"; return 1; fi
    fi
    printf '%s=%s\n' "$1" "$2" >> "$tmp"
    chmod 0600 "$tmp"
    mv "$tmp" "$f"
}

# Empty values (the default; see secrets_in_startup_script) never touch an
# existing file: a rebuilt or rebooted host keeps the secrets already on disk.
if [ -n "$SENTINEL_AUTH_SECRET" ] || [ -n "$SENTINEL_ADMIN_SECRET" ]; then
    umask 077
    if [ -n "$SENTINEL_AUTH_SECRET" ]; then
        upsert_env_secret CONTAINARIUM_SENTINEL_AUTH_SECRET "$SENTINEL_AUTH_SECRET" || echo "⚠ could not update /etc/containarium/env.secrets; the existing file was left untouched"
    fi
    if [ -n "$SENTINEL_ADMIN_SECRET" ]; then
        upsert_env_secret CONTAINARIUM_SENTINEL_ADMIN_SECRET "$SENTINEL_ADMIN_SECRET" || echo "⚠ could not update /etc/containarium/env.secrets; the existing file was left untouched"
    fi
    echo "✓ /etc/containarium/env.secrets updated from terraform vars"
elif [ -f /etc/containarium/env.secrets ]; then
    echo "✓ /etc/containarium/env.secrets kept as is (no sentinel secrets supplied via terraform)"
else
    echo "⚠ /etc/containarium/env.secrets is absent and no sentinel secrets were supplied via terraform — Phase 0.4/0.6 disabled (sentinel endpoints return 401/unsigned) AND /sentinel/tunnel-tokens is disabled (dynamic BYOC join-token registration will not work — Containarium#935/#936). Write CONTAINARIUM_SENTINEL_AUTH_SECRET / CONTAINARIUM_SENTINEL_ADMIN_SECRET there (root-only, mode 0600) or set secrets_in_startup_script = true"
fi

# Peer-CA private key (Phase 0.5). Auto-generated on first boot if
# enable_peer_mtls=true and the file doesn't already exist. We use
# `containarium pki generate-ca` once the binary is in place. The
# file is mode 0400 root-owned so only the sentinel daemon can
# read it. Replace this file on the host to rotate the CA (and
# every leaf cert in the fleet expires within 7 days afterwards).
#
# IMPORTANT: this key is not in Terraform state; back it up
# off-host (the audit-known operational gap is the only durable
# secret being on a single VM).
%{ if enable_peer_mtls ~}
if [ ! -f /etc/containarium/ca.key ] && [ -x /usr/local/bin/containariumd ]; then
    echo "==> Generating peer-CA private key (one-time)..."
    umask 077
    if /usr/local/bin/containariumd pki generate-ca > /etc/containarium/ca.key 2>/dev/null; then
        chmod 0400 /etc/containarium/ca.key
        echo "✓ /etc/containarium/ca.key generated (RSA-4096). BACK THIS UP OFF-HOST."
    else
        echo "⚠ 'containarium pki generate-ca' failed — Phase 0.5 disabled until ca.key is provisioned manually"
    fi
elif [ -f /etc/containarium/ca.key ]; then
    echo "✓ /etc/containarium/ca.key already present"
fi
%{ else ~}
echo "[sentinel] enable_peer_mtls=false — skipping CA bootstrap (Phase 0.5 off)"
%{ endif ~}

# Install and start sentinel service
if [ -f /usr/local/bin/containariumd ]; then
    /usr/local/bin/containariumd sentinel service install \
        --spot-vm "$SPOT_VM_NAME" \
        --zone "$ZONE" \
        --project "$PROJECT_ID"
    echo "Sentinel service installed and running"

    # Drop-in pulls Phase 0.4/0.5/0.6 env vars into the unit:
    #   - CONTAINARIUM_SENTINEL_AUTH_SECRET  (HMAC for /authorized-keys,
    #     /certs, /sentinel/ca, /sentinel/peer-cert; signs
    #     /sentinel/peers response)
    #   - CONTAINARIUM_SENTINEL_ADMIN_SECRET (HMAC gating POST
    #     /sentinel/tunnel-tokens — dynamic BYOC join-token registration)
    #   - CONTAINARIUM_CA_KEY_FILE           (peer-CA private key path)
    #
    # `EnvironmentFile=-/path` with the leading dash tells systemd to
    # ignore the file if absent (rollout-friendly: a sentinel that
    # hasn't been given the secret yet still boots, just without
    # the security layer). The secret file is mode 0600 so it
    # never appears in `ps` or `systemctl cat`.
    mkdir -p /etc/systemd/system/containarium-sentinel.service.d
    cat > /etc/systemd/system/containarium-sentinel.service.d/secrets.conf <<'EOF'
[Service]
EnvironmentFile=-/etc/containarium/env.secrets
EOF
%{ if enable_peer_mtls ~}
    cat >> /etc/systemd/system/containarium-sentinel.service.d/secrets.conf <<'EOF'
Environment=CONTAINARIUM_CA_KEY_FILE=/etc/containarium/ca.key
EOF
%{ endif ~}
%{ if backend_insecure_http ~}
    # Plaintext opt-out (var.sentinel_backend_insecure_http): the backend has
    # no certificate to serve yet. Without this, cert and key sync fail.
    cat >> /etc/systemd/system/containarium-sentinel.service.d/secrets.conf <<'EOF'
Environment=CONTAINARIUM_BACKEND_INSECURE_HTTP=1
EOF
    echo "WARNING: sentinel to backend calls use plain http (sentinel_backend_insecure_http)"
%{ endif ~}
    chmod 0644 /etc/systemd/system/containarium-sentinel.service.d/secrets.conf
    systemctl daemon-reload
    systemctl restart containarium-sentinel.service
    echo "✓ wrote secrets.conf systemd drop-in"

    # Optional override.conf for --proxy-protocol on the sentinel.
    #
    # `sentinel service install` generates a fixed ExecStart without
    # this flag. With --proxy-protocol the sentinel runs a userspace
    # TCP forwarder on :80/:443 (Containarium v0.16.7+) that prepends
    # a PROXY v2 frame to each connection, so the downstream Caddy
    # sees the real client IP. Without the flag, the sentinel
    # forwards via kernel iptables DNAT and the real source is lost
    # to MASQUERADE — apps then see the bridge gateway IP.
%{ if enable_proxy_protocol ~}
    mkdir -p /etc/systemd/system/containarium-sentinel.service.d
    cat > /etc/systemd/system/containarium-sentinel.service.d/proxyproto.conf <<EOF
[Service]
ExecStart=
ExecStart=/usr/local/bin/containariumd sentinel --spot-vm $SPOT_VM_NAME --zone $ZONE --project $PROJECT_ID --proxy-protocol
EOF
    echo "wrote proxyproto.conf for sentinel"
    systemctl daemon-reload
    systemctl restart containarium-sentinel.service
%{ endif ~}
else
    echo "WARNING: containarium binary not found, sentinel not started"
fi

echo "=== Sentinel Startup Complete ==="
