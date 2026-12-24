#!/bin/bash
#
# Setup a jump server user on a peer node that proxies SSH into an Incus container.
#
# Usage: sudo bash setup-peer-user.sh <username> [sentinel_pubkey]
#
# This creates:
#   1. containarium-shell script (if not already installed)
#   2. Host-level user with containarium-shell as login shell
#   3. Authorized keys (sentinel upstream key + user key from container)
#   4. Sudoers entry: passwordless `incus info` and `incus exec` on the
#      user's own container (the broad `incus` entry only while an older
#      wrapper that starts the box itself is installed, #4544)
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

# BEGIN write_tenant_sudoers
# valid_tenant_login LOGIN: the daemon's isValidUsername rule (letters,
# digits, '-', '_', at most 32), so the login is safe in a sudoers line and a
# file name.
valid_tenant_login() {
    [[ "$1" =~ ^[A-Za-z0-9_-]{1,32}$ ]]
}

# tenant_wrapper_is_current WRAPPER: succeeds only when the file has no NUL
# byte (bash drops one, so it can hide an operator or split a name) and, on
# every line that is not a comment, `eval` and `alias` are absent, the
# split-word check finds nothing (an escape before a letter or digit, a
# backslash at the line end after one, a quote between word characters,
# `${`/`$(` after a word character, and `$` followed by anything but a letter
# or `_`, a backtick, `{` or `[` right after a letter or digit), every `sudo`
# runs `incus` or /usr/bin/incus written out, every word `incus` is
# `incus info|exec` on "$CONTAINER" (and `info` takes nothing but
# redirections), and every word CONTAINER or USERNAME is a reference or an
# assignment of the value the repo wrappers give it (the login's or the
# owner's box; "$(whoami)"); the same rule as the daemon's
# tenantWrapperNeedsBroadEntry (wrapperLineProblem). Anything else, or a file
# that cannot be read, fails: the wrapper may need more than the narrow entry.
#
# The rule reads only this file, as text, line by line. It does not see:
#   - what the wrapper runs through another file (a sourced file or a helper
#     program that calls sudo itself);
#   - a command or variable name assembled at run time ($S$D, ${U}NAME,
#     decoded from a string);
#   - a name split in a way the split-word check does not list: an empty
#     expansion after a blank, a quote or "_" rather than a letter or digit
#     ("$@"sudo, su$E_$!do, su$_$'do'); a quoted piece followed by a
#     character that is not a word character (su"$!"do, su"${Z}"do,
#     $'su'$'do', "su"$"do"); a backslash-newline after a character that is
#     not a letter or digit, also inside a quoted piece; "{" or "[" not right
#     after a letter or digit ([s]udo); the globs "?" and "*" (sud?, inc*s);
#   - `whoami` replaced by a function or a changed PATH before
#     USERNAME="$(whoami)";
#   - a call on a line inside a multi-line string whose first character is
#     "#" (skipped as a comment).
# A line with a byte that is not valid UTF-8 makes BWK awk in a UTF-8 locale
# exit, so the wrapper reads as old (the safe side). Checked with BWK awk
# only, not with mawk or gawk.
tenant_wrapper_is_current() {
    # A NUL byte anywhere: tr and cmp are POSIX and behave the same on BSD
    # and GNU; a file tr cannot read differs too.
    if ! LC_ALL=C tr -d '\000' < "$1" 2>/dev/null | cmp -s - "$1" 2>/dev/null; then
        return 1
    fi
    awk '
    BEGIN { SPLITQ = "[A-Za-z0-9_][\"\047]+[A-Za-z0-9_]" }
    function wch(c) { return c != "" && c ~ /[A-Za-z0-9_-]/ }
    function vch(c) { return c != "" && c ~ /[A-Za-z0-9_]/ }
    # whole(s, i, n, v): the n characters at i are a whole word (v: a
    # variable name, so "-" ends it).
    function whole(s, i, n, v,    b, a) {
        b = (i > 1) ? substr(s, i - 1, 1) : ""
        a = substr(s, i + n, 1)
        if (v) return !vch(b) && !vch(a)
        return !wch(b) && !wch(a)
    }
    function ok_arg(a) {
        return a == "\"$CONTAINER\"" || a == "$CONTAINER" || a == "\"${CONTAINER}\"" || a == "${CONTAINER}"
    }
    function ok_val(name, v) {
        if (name == "CONTAINER") return v == "\"${USERNAME}-container\"" || v == "\"${USERNAME%-container-*}-container\""
        return v == "\"$(whoami)\""
    }
    function ok_brace(name, r) {
        if (substr(r, 1, 1) == "}") return 1
        return name == "USERNAME" && substr(r, 1, 14) == "%-container-*}"
    }
    # next_word(t): the word after leading blanks in t, or "" if t does not
    # start with a blank; the text after it is left in AFTER.
    function next_word(t,    w) {
        AFTER = ""
        if (!match(t, /^[ \t]+/)) return ""
        t = substr(t, RLENGTH + 1)
        match(t, /^[^ \t]*/)
        w = substr(t, 1, RLENGTH)
        AFTER = substr(t, RLENGTH + 1)
        return w
    }
    function ok_incus(t,    sc, arg) {
        sc = next_word(t)
        arg = next_word(AFTER)
        if (sc != "info" && sc != "exec") return 0
        if (!ok_arg(arg)) return 0
        # Only redirections may follow `info <c>`, then the end of the line
        # or of the command; `&>` is a redirection, `&\` at the line end is
        # joined by bash with a `>` on the next line into `&>`, and a target
        # never ends in a backslash (a continued line).
        if (sc == "info" &&
            AFTER !~ /^([ \t]+([0-9]*(<|>>?)&?|&>>?)[ \t]*[^ \t;&|()<>\\]+)*[ \t]*$/ &&
            AFTER !~ /^([ \t]+([0-9]*(<|>>?)&?|&>>?)[ \t]*[^ \t;&|()<>\\]+)*[ \t]*[;|)]/ &&
            AFTER !~ /^([ \t]+([0-9]*(<|>>?)&?|&>>?)[ \t]*[^ \t;&|()<>\\]+)*[ \t]*&[^>\\]/ &&
            AFTER !~ /^([ \t]+([0-9]*(<|>>?)&?|&>>?)[ \t]*[^ \t;&|()<>\\]+)*[ \t]*&$/) return 0
        return 1
    }
    # ok_var(s, i, name): the watched variable name at i is a reference or an
    # allowed assignment.
    function ok_var(s, i, name,    rest, b, t, val) {
        rest = substr(s, i + length(name))
        b = (i > 1) ? substr(s, i - 1, 1) : ""
        if (b == "$") return 1
        if (i > 2 && substr(s, i - 2, 2) == "${") return ok_brace(name, rest)
        if (b == "{" || substr(rest, 1, 1) != "=") return 0
        t = substr(rest, 2)
        if (substr(t, 1, 1) == "\"") {
            if (!match(t, /^"[^"]*"/)) return 0
        } else {
            match(t, /^[^ \t;)]*/)
        }
        val = substr(t, 1, RLENGTH)
        t = substr(t, RLENGTH + 1)
        return ok_val(name, val) && (t == "" || t ~ /^[ \t;)]/)
    }
    # each(s, w, v, kind): check every whole-word w in s.
    function each(s, w, v, kind,    off, j, i, t) {
        off = 1
        while ((j = index(substr(s, off), w)) > 0) {
            i = off + j - 1
            off = i + 1
            if (!whole(s, i, length(w), v)) continue
            if (kind == "never") return 0
            if (kind == "sudo") {
                t = next_word(substr(s, i + 4))
                if (t != "incus" && t != "/usr/bin/incus") return 0
            }
            if (kind == "incus") {
                if (!ok_incus(substr(s, i + 5))) return 0
                calls++
            }
            if (kind == "var" && !ok_var(s, i, w)) return 0
        }
        return 1
    }
    {
        line = $0
        code = line
        sub(/^[ \t]+/, "", code)
        if (substr(code, 1, 1) == "#") next
        # The split-word check (wrapperSplitWord): a word split by an escape,
        # an end-of-line backslash, a quote, an expansion, a backtick, brace or
        # `[` can hide a name (`?` and `*` are not flagged).
        if (line ~ /\\[A-Za-z0-9]/ || line ~ /[A-Za-z0-9]\\$/ || line ~ SPLITQ ||
            line ~ /[A-Za-z0-9_][$][{(]/ || line ~ /[A-Za-z0-9][$][^A-Za-z_]/ ||
            line ~ /[A-Za-z0-9]`/ || line ~ /[A-Za-z0-9][{[]/) bad = 1
        if (!each(line, "eval", 0, "never") || !each(line, "alias", 0, "never") ||
            !each(line, "sudo", 0, "sudo") || !each(line, "incus", 0, "incus") ||
            !each(line, "CONTAINER", 1, "var") || !each(line, "USERNAME", 1, "var")) bad = 1
    }
    END { exit (bad || calls == 0) ? 1 : 0 }
    ' "$1" 2>/dev/null
}

# tenant_login_maps_to_other_box LOGIN: succeeds (and says why on stderr) when
# the box this script would use for LOGIN may not be its own; the same rule as
# the daemon's tenantLoginMapsToOtherBox. A login with the "-container-" infix
# maps to "<owner>-container", which is right for a collaborator account. An
# owner named before the naming rule may carry the infix too, and then its box
# is "<login>-container" and the mapped one is another tenant's. If
# "<login>-container" exists, or the lookup fails, the answer is yes. The
# lookup is bounded where `timeout` is installed.
tenant_login_maps_to_other_box() {
    local login="$1" own names
    case "$login" in
        *-container-*) ;;
        *) return 1 ;;
    esac
    own="${login}-container"
    local -a lookup=(incus list --format csv --columns n)
    if command -v timeout >/dev/null 2>&1; then
        lookup=(timeout 15 "${lookup[@]}")
    fi
    if ! names=$("${lookup[@]}" 2>/dev/null); then
        echo "Error: cannot check whether $own exists (incus list failed); refusing to guess which container $login belongs to" >&2
        return 0
    fi
    if grep -Fxq -- "$own" <<< "$names"; then
        echo "Error: $own exists, so $login is an owner named before the naming rule, and this script would map it to ${login%-container-*}-container, another account's container" >&2
        return 0
    fi
    return 1
}

# write_tenant_sudoers USERNAME CONTAINER WRAPPER SUDOERS_DIR
#
# Writes SUDOERS_DIR/containarium-USERNAME with the same line the daemon
# writes (#4544): `incus info` and `incus exec` on CONTAINER only. If WRAPPER
# is not recognised as current (it starts or reconfigures the box itself, as
# the v0.159.0 wrapper does; probes another name first, as this script's
# wrapper before #4555 does; was edited; or cannot be read), the broad
# `incus` entry it may need is written instead, with a warning. The entry goes to a dot-named temp file (sudo skips
# it), is checked with visudo -cf, and only then replaces the old file; a
# rejected entry leaves the old file in place.
write_tenant_sudoers() {
    local user="$1" container="$2" wrapper="$3" dir="$4"
    local final="$dir/containarium-$user" entry tmp old=0
    if ! valid_tenant_login "$user"; then
        echo "Error: invalid username '$user': letters, digits, '-' and '_' only, at most 32" >&2
        return 1
    fi
    if [[ "$user" == "incus" ]]; then
        echo "Error: the login 'incus' is reserved: its sudoers file would replace the shared containarium-incus rule" >&2
        return 1
    fi
    if [[ -e "$wrapper" ]] && ! tenant_wrapper_is_current "$wrapper"; then
        old=1
    fi
    if [[ $old -eq 1 ]]; then
        echo "WARNING: $wrapper is not a wrapper this script recognises as current (it may run more than 'incus info'/'incus exec' on its container, or cannot be read); keeping the broad sudo entry for $user. Rerun scripts/setup-ssh-container-proxy.sh, then restart the daemon." >&2
        entry="$user ALL=(root) NOPASSWD: /usr/bin/incus"
    else
        entry="$user ALL=(root) NOPASSWD: /usr/bin/incus info $container, /usr/bin/incus exec $container *"
    fi
    tmp=$(mktemp "$dir/.containarium-$user.XXXXXX")
    printf '%s\n' "$entry" > "$tmp"
    chmod 440 "$tmp"
    if ! visudo -cf "$tmp" >/dev/null; then
        rm -f -- "$tmp"
        echo "Error: visudo rejected the sudoers entry for $user; the existing entry is unchanged" >&2
        return 1
    fi
    mv -f -- "$tmp" "$final"
}
# END write_tenant_sudoers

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

# A login with the "-container-" infix is mapped to the owner's container
# below, and step 3 copies authorized_keys out of that container. For a legacy
# owner carrying the infix that container is another tenant's, so stop here,
# before any account file is changed.
if tenant_login_maps_to_other_box "$USERNAME"; then
    echo "Error: not setting up $USERNAME: nothing was changed. Set this account up by hand, with its own ${USERNAME}-container." >&2
    exit 1
fi

# A collaborator login "<owner>-container-<collaborator>" reaches the owner's
# container, as containarium-shell resolves it.
CONTAINER="${USERNAME}-container"
case "$USERNAME" in
    *-container-*) CONTAINER="${USERNAME%-container-*}-container" ;;
esac

# 1. Install containarium-shell if missing
if [[ ! -f /usr/local/bin/containarium-shell ]]; then
    echo "==> Installing containarium-shell..."
    cat > /usr/local/bin/containarium-shell << 'SHELL'
#!/bin/bash
# containarium-shell: Proxy SSH sessions into Incus containers
USERNAME="$(whoami)"
CONTAINER="${USERNAME}-container"

# Collaborator accounts are "<owner>-container-<collaborator>" and reach the
# owner's container. Resolved from the name, never by probing another
# container: the sudo entry allows info/exec on this one only.
case "$USERNAME" in
    *-container-*) CONTAINER="${USERNAME%-container-*}-container" ;;
esac

if ! sudo incus info "$CONTAINER" &>/dev/null; then
    echo "Error: Container $CONTAINER not found" >&2
    exit 1
fi

STATE=$(sudo incus info "$CONTAINER" 2>/dev/null | grep "^Status:" | awk '{print $2}')
if [ "$STATE" != "RUNNING" ]; then
    echo "Error: Container $CONTAINER is not running (status: $STATE)" >&2
    exit 1
fi

COMMAND="${SSH_ORIGINAL_COMMAND}"
if [ -z "$COMMAND" ] && [ "$1" = "-c" ]; then
    COMMAND="$2"
fi

# Verify the in-container account exists before handing off to su. A box
# whose in-container provisioning never completed (#1487) otherwise dies
# several layers down with a bare "su: user X does not exist", which says
# nothing about which half of provisioning is missing or what to run next.
if ! sudo incus exec "$CONTAINER" --mode non-interactive -- id "$USERNAME" </dev/null >/dev/null 2>&1; then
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
    exec sudo incus exec "$CONTAINER" --mode non-interactive -- su - "$USERNAME" -c "$COMMAND"
fi

exec sudo incus exec "$CONTAINER" -t -- su -l "$USERNAME"
SHELL
    chmod +x /usr/local/bin/containarium-shell
    echo "  containarium-shell installed"
else
    echo "==> containarium-shell already installed"
fi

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

# 4. Sudoers for incus access
echo "==> Setting up sudoers..."
write_tenant_sudoers "$USERNAME" "$CONTAINER" /usr/local/bin/containarium-shell /etc/sudoers.d

echo ""
echo "=== Done ==="
echo "  User: $USERNAME"
echo "  Shell: /usr/local/bin/containarium-shell"
echo "  Container: $CONTAINER"
echo "  Keys: $(wc -l < /home/$USERNAME/.ssh/authorized_keys) entries"
