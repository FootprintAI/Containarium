#!/bin/bash
# setup-ssh-container-proxy.sh
#
# Configures the host sshd to proxy SSH sessions into Incus containers.
# When a user with a "containarium user" account SSHes to the host,
# their session is automatically forwarded into their container via incus exec.
#
# This is needed on standalone/tunnel backends where the sentinel's sshpiper
# routes SSH to the host, but the container runs inside Incus.
#
# What it sets up:
#   1. containarium-shell wrapper (replaces nologin for containarium users)
#      - Interactive: incus exec <container> -t -- su -l <user>
#      - Non-interactive (ssh host "cmd"): handles -c arg and SSH_ORIGINAL_COMMAND
#   2. Sudoers letting box logins run one command as root: the box-exec helper,
#      which reaches only the caller's own box
#   3. sshd config to suppress host MOTD for containarium users
#   4. Containarium MOTD banner
#   5. The daemon's runtime directory for the wake socket: the wrapper asks
#      the daemon to start a stopped box (containariumd ssh-wake)
#
# Run it again after upgrading the daemon: an installed wrapper is not updated
# by a daemon upgrade.
#
set -e

WRAPPER_SCRIPT="/usr/local/bin/containarium-shell"
HELPER="/usr/local/bin/containariumd"
BOX_GROUP="containarium-box"
RECORD_DIR="/etc/containarium/box-accounts"
SUDOERS_FILE="/etc/sudoers.d/containarium-incus"

echo "==> Setting up SSH container proxy..."

# Nothing is changed unless the helper can take over.
if ! "$HELPER" box-exec version >/dev/null 2>&1; then
    echo "ERROR: $HELPER has no box-exec command. Upgrade the daemon first." >&2
    exit 1
fi
if [ "$(stat -c %u "$HELPER")" != 0 ] || [ -n "$(find "$HELPER" -perm /022)" ]; then
    echo "ERROR: $HELPER must be owned by root and writable only by root." >&2
    exit 1
fi

groupadd -f -r "$BOX_GROUP"

# A login with no record or group cannot reach its box once the new wrapper is in.
UNRECORDED=""
for u in $(getent passwd | awk -F: -v s="$WRAPPER_SCRIPT" '$7==s{print $1}'); do
    if [ ! -f "$RECORD_DIR/$u" ] || ! id -nG "$u" | tr ' ' '\n' | grep -qx "$BOX_GROUP"; then
        UNRECORDED="$UNRECORDED $u"
    fi
done
if [ -n "$UNRECORDED" ] && [ "${CONTAINARIUM_ALLOW_UNRECORDED:-}" != 1 ]; then
    cat >&2 <<MSG
ERROR: these logins have no box record or are not in $BOX_GROUP:$UNRECORDED
  Restart the upgraded daemon (systemctl restart containarium), which records
  them, and run this again. For a login the daemon does not know, write the box
  name to $RECORD_DIR/<login> and add it to the $BOX_GROUP group.
  To continue and refuse those logins: CONTAINARIUM_ALLOW_UNRECORDED=1
MSG
    exit 1
fi

# Sudoers before the wrapper: box logins may run the helper, and nothing else.
# Written beside the target (sudo ignores names with a dot), checked, moved in.
write_rule() {
    rm -f "$SUDOERS_FILE.tmp"
    cat > "$SUDOERS_FILE.tmp" << SUDOEOF
# containarium-shell reaches the caller's own box through this helper only.
%$BOX_GROUP ALL=(root) ${1}NOPASSWD: $HELPER box-exec *
SUDOEOF
}
write_rule "CWD=/ "
if ! visudo -cf "$SUDOERS_FILE.tmp" >/dev/null 2>&1; then
    # sudo before 1.9.3 has no CWD=; box-exec changes to / itself.
    write_rule ""
fi
chmod 440 "$SUDOERS_FILE.tmp"
visudo -cf "$SUDOERS_FILE.tmp" >/dev/null
rm -f "$SUDOERS_FILE.prev"
if [ -f "$SUDOERS_FILE" ]; then
    cp -p "$SUDOERS_FILE" "$SUDOERS_FILE.prev"
fi
mv -f "$SUDOERS_FILE.tmp" "$SUDOERS_FILE"

# visudo accepting a rule does not show this sudo matches it (sudo-rs 0.2.8
# does not match the trailing "*"). Ask as one real box login.
for u in $(getent passwd | awk -F: -v s="$WRAPPER_SCRIPT" '$7==s{print $1}'); do
    id -nG "$u" | tr ' ' '\n' | grep -qx "$BOX_GROUP" || continue
    if ! runuser -u "$u" -- sudo -n "$HELPER" box-exec version >/dev/null 2>&1; then
        if [ -f "$SUDOERS_FILE.prev" ]; then
            mv -f "$SUDOERS_FILE.prev" "$SUDOERS_FILE"
        else
            rm -f "$SUDOERS_FILE"
        fi
        echo "ERROR: $u cannot run $HELPER box-exec through sudo. Nothing was changed; this sudo may not support the rule." >&2
        exit 1
    fi
    break
done
rm -f "$SUDOERS_FILE.prev"
echo "  Wrote $SUDOERS_FILE"

# ============================================================
# 1. Create containarium-shell wrapper
# ============================================================
cat > "$WRAPPER_SCRIPT" << 'SHELLEOF'
#!/bin/bash
# containarium-shell: Proxy SSH sessions into Incus containers

USERNAME="$(whoami)"
# The box this login reaches is fixed by a root-owned record that box-exec
# reads; CONTAINER is only used in messages here.
BOX_EXEC=(sudo -n /usr/local/bin/containariumd box-exec)
CONTAINER="${USERNAME}-container"
# Collaborator jump accounts are "<owner>-container-<collab>" (see
# CollaboratorManager.AddCollaborator); the container they access is
# "<owner>-container", NOT "<login>-container". Owner logins never contain the
# "-container-" infix, so they are unaffected. Without this a collaborator
# session resolves to "<owner>-container-<collab>-container" and dies with
# "Container ... not found" — the SSH-session half of the #1140 fix (the other
# half is the keysync orphan filter, fixed separately).
case "$USERNAME" in
    *-container-*) CONTAINER="${USERNAME%-container-*}-container" ;;
esac

# Stdin belongs to the session. "incus exec" forwards its stdin to the command
# it runs, so every command before the session reads /dev/null instead: a check
# that reads it leaves piped data (tar, scp, rsync) cut short or gone.

# Check if container exists and is running
if ! "${BOX_EXEC[@]}" status </dev/null >/dev/null 2>&1; then
    echo "Error: Container $CONTAINER not found" >&2
    exit 1
fi

STATE=$("${BOX_EXEC[@]}" status </dev/null 2>/dev/null | grep "^Status:" | awk '{print $2}')
if [ "$STATE" != "RUNNING" ]; then
    # wake-on-SSH (#539/#593): transparently start an auto-slept box on an
    # inbound SSH connection, parity with wake-on-HTTP. The daemon starts it,
    # never this wrapper (#4530), so an operator hold, boot.autostart, the
    # stop bookkeeping and the storage unlock are handled in one place.
    # ssh-wake takes no box name: the daemon knows the login from the socket
    # and wakes only that login's box. If the daemon refuses or does not
    # answer, the session is refused; there is no fallback.
    # A timeout is not a refusal: the daemon finishes an admitted start after
    # the client gives up, so that case must not claim the box stayed stopped.
    # Then wait (bounded, ~30s like wake-on-HTTP) for the box to be RUNNING
    # and exec-ready before proceeding.
    echo "Waking $CONTAINER (was: $STATE)..." >&2
    WAKE_LOG=$(/usr/local/bin/containariumd ssh-wake </dev/null 2>&1)
    WAKE_STATUS=$?
    [ -n "$WAKE_LOG" ] && echo "$WAKE_LOG" >&2
    if [ "$WAKE_STATUS" -ne 0 ]; then
        case "$WAKE_LOG" in
            *"did not finish starting your box in time"*)
                echo "Error: $CONTAINER may still be starting; check it, then try again" >&2
                ;;
            *)
                echo "Error: $CONTAINER is stopped and was not started" >&2
                ;;
        esac
        exit 1
    fi
    READY=
    for _ in $(seq 1 30); do
        STATE=$("${BOX_EXEC[@]}" status </dev/null 2>/dev/null | grep "^Status:" | awk '{print $2}')
        if [ "$STATE" = "RUNNING" ] && "${BOX_EXEC[@]}" ready </dev/null >/dev/null 2>&1; then
            READY=1
            break
        fi
        sleep 1
    done
    if [ -z "$READY" ]; then
        echo "Error: $CONTAINER did not become ready in time" >&2
        exit 1
    fi
fi

# Resolve the command to run, if any.
# Three possible invocation modes:
#   1. SSH_ORIGINAL_COMMAND is set: ForceCommand mode
#   2. Called as "containarium-shell -c <cmd>": sshpiper forwarded exec request;
#      the upstream sshd invokes the user's shell as "<shell> -c <cmd>"
#   3. No command: interactive session
COMMAND="${SSH_ORIGINAL_COMMAND}"
if [ -z "$COMMAND" ] && [ "$1" = "-c" ]; then
    COMMAND="$2"
fi

# Verify the in-container account exists before handing off to su. A box
# whose in-container provisioning never completed (#1487) otherwise dies
# several layers down with a bare "su: user X does not exist", which says
# nothing about which half of provisioning is missing or what to run next.
if ! "${BOX_EXEC[@]}" has-account </dev/null >/dev/null 2>&1; then
    cat >&2 <<MSG
Error: account '$USERNAME' does not exist inside $CONTAINER.
  Host-side login succeeded, but the in-container half of provisioning
  never completed, so there is no account to log in to.
  Diagnose:  containarium debug $USERNAME
  Details:   https://github.com/FootprintAI/Containarium/issues/1487
MSG
    exit 1
fi

if [ -n "$COMMAND" ]; then
    exec "${BOX_EXEC[@]}" run "$COMMAND"
fi

# Show banner for interactive sessions
IP=$("${BOX_EXEC[@]}" status </dev/null 2>/dev/null | awk '/eth0:/,/inet:/{if(/inet:/) print $2}' | head -1 | cut -d/ -f1)

cat << 'BANNER'

   ____            _        _                 _
  / ___|___  _ __ | |_ __ _(_)_ __   __ _ _ __(_)_   _ _ __ ___
 | |   / _ \| '_ \| __/ _` | | '_ \ / _` | '__| | | | | '_ ` _ \
 | |__| (_) | | | | || (_| | | | | | (_| | |  | | |_| | | | | | |
  \____\___/|_| |_|\__\__,_|_|_| |_|\__,_|_|  |_|\__,_|_| |_| |_|

BANNER

echo "  Container:   ${CONTAINER}"
echo "  User:        ${USERNAME}"
[ -n "$IP" ] && echo "  IP:          ${IP}"
echo "  Host:        $(hostname)"
echo ""

# Interactive shell
exec "${BOX_EXEC[@]}" shell
SHELLEOF

chmod 755 "$WRAPPER_SCRIPT"
echo "  Created $WRAPPER_SCRIPT"

# Add to /etc/shells if not present (required for sshd to accept it)
if ! grep -q "$WRAPPER_SCRIPT" /etc/shells 2>/dev/null; then
    echo "$WRAPPER_SCRIPT" >> /etc/shells
    echo "  Added $WRAPPER_SCRIPT to /etc/shells"
fi

# ============================================================
# 3. sshd config — suppress host MOTD for containarium users
# ============================================================
SSHD_MATCH_FILE="/etc/ssh/sshd_config.d/containarium-motd.conf"
SSHD_BIN="$(command -v sshd || echo /usr/sbin/sshd)"

# NO `Match` BLOCK HERE — this is load-bearing (#1137).
#
# PrintMotd and PrintLastLog are not permitted inside a Match block. Wrapping
# them in one makes the ENTIRE sshd config unparseable, so sshd refuses to
# start on its next restart:
#
#   sshd_config.d/containarium-motd.conf line 2: Directive 'PrintMotd' is
#   not allowed within a Match block
#
# That takes SSH to the host down, and with it every box on the backend
# (sshpiper's upstream is this host's sshd) — while the daemon, the tunnel
# and the containers all keep running and the backend still reports healthy.
# Nothing surfaces it until someone tries to connect, and recovery needs the
# machine's console. It is not restricted to the drop-in either: the same
# block appended to the main sshd_config is equally invalid, because the
# restriction is on Match, not on where the file lives.
#
# Global scope is therefore the only option — the directives cannot be
# per-user. In practice the cost is nil on Ubuntu, which already sets
# `PrintMotd no` globally in its stock sshd_config and prints the MOTD from
# pam_motd rather than sshd; the one real change is that admin logins lose
# the "Last login:" line. On rocky9/rhel9, where PrintMotd defaults to yes,
# the setting does the job it was written for.
write_sshd_dropin() {
    cat > "$SSHD_MATCH_FILE" << 'SSHDEOF'
# Suppress host MOTD/last-login for containarium container users.
# containarium-shell shows its own banner with container info.
#
# Global, NOT inside a Match block: PrintMotd/PrintLastLog are rejected
# inside Match and would make sshd_config unparseable (#1137).
PrintMotd no
PrintLastLog no
SSHDEOF
}

# BEGIN reload_ssh_service
# Reload the SSH daemon under whichever unit name this host uses. Debian and
# Ubuntu call it `ssh` (and, on a socket-activated Ubuntu, have no `sshd` alias
# at all); RHEL and Rocky call it `sshd`. `systemctl reload sshd` alone failed
# on the first kind, and with `set -e` that stopped the whole installer before
# the MOTD and the wake-socket directory were written (#4640).
reload_ssh_service() {
    local unit
    for unit in ssh sshd; do
        if systemctl cat "${unit}.service" >/dev/null 2>&1; then
            systemctl reload "$unit"
            return
        fi
    done
    echo "ERROR: neither ssh.service nor sshd.service exists on this host." >&2
    return 1
}
# END reload_ssh_service

# Validate before reloading, and fail loudly.
#
# `sshd -t` parses the whole config, drop-ins included. Previously this was
# `systemctl reload sshd 2>/dev/null || true`, which discarded both the
# output and the exit status — and since the running sshd keeps serving its
# already-loaded config, the host looked healthy for hours or days. The
# breakage landed at the next restart, in practice an unattended-upgrades
# openssh update at an arbitrary time. Checking here turns a delayed,
# console-only outage into an immediate install failure.
reload_sshd_or_revert() {
    local revert_cmd="$1"
    if ! "$SSHD_BIN" -t 2>&1; then
        echo "ERROR: sshd config is invalid after writing the containarium MOTD settings." >&2
        echo "       Reverting so sshd keeps starting; SSH to this host is not at risk." >&2
        eval "$revert_cmd"
        if "$SSHD_BIN" -t 2>/dev/null; then
            echo "       Revert succeeded — the config is valid again." >&2
        else
            echo "       WARNING: config is STILL invalid after revert; do not restart sshd." >&2
        fi
        exit 1
    fi
    reload_ssh_service || echo "WARNING: the SSH daemon was not reloaded; the new settings apply after you reload it yourself." >&2
}

if [ -d /etc/ssh/sshd_config.d ]; then
    write_sshd_dropin
    echo "  Created $SSHD_MATCH_FILE"
    reload_sshd_or_revert "rm -f '$SSHD_MATCH_FILE'"
else
    # Fallback: append to main sshd_config if the .d directory doesn't exist.
    if ! grep -q "containarium-motd" /etc/ssh/sshd_config 2>/dev/null; then
        cp /etc/ssh/sshd_config /etc/ssh/sshd_config.containarium-bak
        cat >> /etc/ssh/sshd_config << 'SSHDEOF'

# containarium-motd: suppress host MOTD/last-login for container users.
# Global, NOT inside a Match block — see #1137.
PrintMotd no
PrintLastLog no
SSHDEOF
        echo "  Updated /etc/ssh/sshd_config"
        reload_sshd_or_revert "mv -f /etc/ssh/sshd_config.containarium-bak /etc/ssh/sshd_config"
    fi
fi

# ============================================================
# 4. Containarium MOTD banner
# ============================================================
HOSTNAME=$(hostname)
GPU_INFO=""
if command -v nvidia-smi &>/dev/null; then
    GPU_NAME=$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1)
    [ -n "$GPU_NAME" ] && GPU_INFO=" ($GPU_NAME)"
fi

cat > /etc/motd << MOTDEOF

   ____            _        _                 _
  / ___|___  _ __ | |_ __ _(_)_ __   __ _ _ __(_)_   _ _ __ ___
 | |   / _ \| '_ \| __/ _\` | | '_ \ / _\` | '__| | | | | '_ \` _ \\
 | |__| (_) | | | | || (_| | | | | | (_| | |  | | |_| | | | | | |
  \\____\\___/|_| |_|\\__\\__,_|_|_| |_|\\__,_|_|  |_|\\__,_|_| |_| |_|

  Container Platform — ${HOSTNAME}${GPU_INFO}

  Documentation: https://github.com/footprintai/Containarium

MOTDEOF
echo "  Created /etc/motd"

# ============================================================
# 5. Wake socket directory
# ============================================================
# The daemon's unit is ProtectSystem=strict, so it can only create the wake
# socket in a directory systemd makes for it. New units have this setting; the
# drop-in covers a unit installed by an earlier version.
WAKE_SOCKET="/run/containarium-wake/wake.sock"
if systemctl cat containarium.service &>/dev/null; then
    mkdir -p /etc/systemd/system/containarium.service.d
    cat > /etc/systemd/system/containarium.service.d/50-containarium-ssh-wake.conf << 'WAKEEOF'
# Directory of the socket SSH logins use to wake their own box (#4530).
[Service]
RuntimeDirectory=containarium-wake
RuntimeDirectoryMode=0755
WAKEEOF
    systemctl daemon-reload
    echo "  Created the wake socket directory setting for containarium.service"
fi
if [ ! -S "$WAKE_SOCKET" ]; then
    echo "  NOTE: the daemon is not serving $WAKE_SOCKET yet." >&2
    echo "        Until it does, SSH to a stopped box is refused. Running boxes are not affected." >&2
    echo "        Upgrade the daemon if needed, then: systemctl restart containarium" >&2
fi

# The daemon removes the old wrapper's broader per-account sudoers entries when
# it starts and finds the new wrapper.
if systemctl cat containarium.service &>/dev/null; then
    echo "  Restarting containarium"
    systemctl try-restart containarium.service
fi

echo ""
echo "==> SSH container proxy setup complete!"
echo ""
