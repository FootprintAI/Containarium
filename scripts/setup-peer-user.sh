#!/bin/bash
#
# Setup a jump server user on a peer node that proxies SSH into an Incus container.
#
# Usage: sudo bash setup-peer-user.sh <username> [sentinel_pubkey]
#
# This creates:
#   1. Host-level user with containarium-shell as login shell
#   2. Authorized keys (sentinel upstream key + user key from container)
#   3. A root-owned record of the one box the login reaches
#   4. The login wrapper and its sudoers rule, by running
#      setup-ssh-container-proxy.sh, which must sit next to this script
#

set -euo pipefail

USERNAME="${1:-}"
# Default sentinel pubkey: empty. Operators MUST pass the second arg
# (or set SENTINEL_PUBKEY env). Pubkeys are not secrets, but the
# `comment` field bundled with them — `<user>@<sentinel-host>` —
# leaks the sentinel hostname per CLAUDE.md.
SENTINEL_PUBKEY="${2:-${SENTINEL_PUBKEY:-}}"

# refuse_symlink PATH: abort if PATH is a symlink. This script runs as root
# against a home the account may own, so a symlink there would redirect a
# write or chown to an arbitrary target.
refuse_symlink() {
    if [[ -L "$1" ]]; then
        echo "Error: $1 is a symlink; refusing to write through it" >&2
        exit 1
    fi
}

# valid_tenant_login LOGIN: the daemon's isValidUsername rule (letters,
# digits, '-', '_', at most 32), so the login is safe in a file name.
valid_tenant_login() {
    [[ "$1" =~ ^[A-Za-z0-9_-]{1,32}$ ]]
}

if [[ -z "$USERNAME" ]]; then
    echo "Usage: sudo $0 <username> [sentinel_pubkey]"
    echo "Example: sudo $0 <tenant-username>"
    exit 1
fi

if ! valid_tenant_login "$USERNAME"; then
    echo "Error: invalid username '$USERNAME': letters, digits, '-' and '_' only, at most 32" >&2
    exit 1
fi

if [[ -z "$SENTINEL_PUBKEY" ]]; then
    echo "Error: sentinel pubkey required — pass as 2nd arg or via SENTINEL_PUBKEY env"
    exit 1
fi

if [[ $EUID -ne 0 ]]; then
    echo "Error: must run as root (use sudo)"
    exit 1
fi

if [[ "$USERNAME" == "incus" ]]; then
    echo "Error: the login 'incus' is reserved (its sudoers file is the shared containarium-incus rule)" >&2
    exit 1
fi

CONTAINER="${USERNAME}-container"
# A collaborator login "<owner>-container-<name>" reaches the owner's box. An
# older owner name may contain "-container-" too, so ask which box exists and
# refuse to guess. CONTAINARIUM_BOX=<box> settles it.
case "$USERNAME" in
    *-container-*)
        OWNER_BOX="${USERNAME%-container-*}-container"
        HAS_OWN=; HAS_OWNER=
        # A failed lookup is not "no such box".
        if ! BOXES=$(incus list --format csv -c n); then
            echo "Error: cannot list boxes, so cannot tell which one $USERNAME is for." >&2
            exit 1
        fi
        if grep -qxF "$CONTAINER" <<<"$BOXES"; then HAS_OWN=1; fi
        if grep -qxF "$OWNER_BOX" <<<"$BOXES"; then HAS_OWNER=1; fi
        if [[ -z "${CONTAINARIUM_BOX:-}" && "$HAS_OWN" == "$HAS_OWNER" ]]; then
            echo "Error: cannot tell whether $USERNAME is for $CONTAINER or $OWNER_BOX." >&2
            echo "       Run again with: sudo CONTAINARIUM_BOX=<box> bash $0 ..." >&2
            exit 1
        fi
        if [[ -n "$HAS_OWNER" ]]; then CONTAINER="$OWNER_BOX"; fi
        ;;
esac
CONTAINER="${CONTAINARIUM_BOX:-$CONTAINER}"

# 2. Create or update host user
if id "$USERNAME" &>/dev/null; then
    echo "==> User $USERNAME exists, updating shell..."
    usermod -s /usr/local/bin/containarium-shell "$USERNAME"
else
    echo "==> Creating user $USERNAME..."
    useradd -m -s /usr/local/bin/containarium-shell "$USERNAME"
fi

# Unlock the account (useradd creates locked accounts by default, sshd rejects them)
passwd -d "$USERNAME" >/dev/null 2>&1
refuse_symlink "/home/$USERNAME"
chmod 755 "/home/$USERNAME"

# The group the tenant loopback and metadata block names (hostharden.TenantGroup).
# Joined before any key is installed, so no session starts outside the block.
groupadd -f containarium-tenants
usermod -aG containarium-tenants "$USERNAME"

# 3. Setup authorized_keys
echo "==> Setting up SSH keys..."
refuse_symlink "/home/$USERNAME/.ssh"
mkdir -p "/home/$USERNAME/.ssh"

# Start with sentinel upstream key
refuse_symlink "/home/$USERNAME/.ssh/authorized_keys"
echo "$SENTINEL_PUBKEY" > "/home/$USERNAME/.ssh/authorized_keys"

# Try to copy user's SSH key from the container
if incus info "$CONTAINER" &>/dev/null; then
    CONTAINER_KEY=$(incus exec "$CONTAINER" -- cat "/home/$USERNAME/.ssh/authorized_keys" 2>/dev/null | grep -v "sentinel" || true)
    if [[ -n "$CONTAINER_KEY" ]]; then
        echo "$CONTAINER_KEY" >> "/home/$USERNAME/.ssh/authorized_keys"
        echo "  Added user key from container"
    else
        echo "  Warning: no user SSH key found in container, add manually later"
    fi
fi

chown -R -h "$USERNAME:$USERNAME" "/home/$USERNAME/.ssh"
chmod 700 "/home/$USERNAME/.ssh"
chmod 600 "/home/$USERNAME/.ssh/authorized_keys"

# 4. Record the one box this login reaches
echo "==> Recording box access..."
groupadd -f -r containarium-box
install -d -m 755 /etc/containarium/box-accounts
echo "$CONTAINER" > "/etc/containarium/box-accounts/$USERNAME"
chmod 644 "/etc/containarium/box-accounts/$USERNAME"
usermod -aG containarium-box "$USERNAME"

# 5. Install the login wrapper and its sudoers rule, after the login is recorded.
# The one copy of both is in setup-ssh-container-proxy.sh, next to this script.
bash "$(dirname "$0")/setup-ssh-container-proxy.sh"

echo ""
echo "=== Done ==="
echo "  User: $USERNAME"
echo "  Shell: /usr/local/bin/containarium-shell"
echo "  Container: $CONTAINER"
echo "  Keys: $(wc -l < /home/$USERNAME/.ssh/authorized_keys) entries"
