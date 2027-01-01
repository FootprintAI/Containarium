# SSH Jump Server Setup Guide

This guide explains how to configure SSH access to Containarium containers through the jump server (bastion host).

## Architecture Overview

### With Sentinel HA (Production)

When using the sentinel + spot VM architecture, SSH traffic flows through sshpiper on the sentinel:

```
┌─────────────┐      ┌────────────────────┐      ┌──────────────┐      ┌─────────────────┐
│ User Laptop │─────▶│  Sentinel (e2-micro)│─────▶│  Spot VM     │─────▶│ LXC Containers  │
│             │ SSH  │  sshpiper on :22   │ SSH  │  (Jump Host) │ SSH  │ (10.x.x.x)      │
└─────────────┘      └────────────────────┘      └──────────────┘      └─────────────────┘
                      Static IP                   Internal IP           Private IPs
                      35.x.x.x                    10.130.0.x            10.0.3.100
                                                                        10.0.3.101
```

- **sshpiper** (port 22) acts as an SSH reverse proxy on the sentinel. It sees real client IPs. The `containariumd sentinel ssh-ban-plugin` enforces a configurable failure budget (default 100 failed callbacks per source IP in a fixed 300-second window).
- **sshd** on the sentinel listens on port 2222 for management/IAP access only.
- Authorized keys are synced from the spot VM whenever the daemon's key set changes — creating a box, deleting one, or adding/removing a key makes the daemon call the sentinel's `POST /sentinel/keys/resync`, so a new box is SSH-reachable as soon as it is running. A 2-minute periodic sync remains as the convergence backstop for anything a notification missed (sentinel restart, daemon crash mid-create). sshpiper routes each user to the spot VM automatically.
- Client SSH config is unchanged — users connect to the sentinel's static IP on port 22 as before.

### Single VM (Development)

```
┌─────────────┐      ┌──────────────────┐      ┌─────────────────┐
│ User Laptop │─────▶│  GCE VM (Jump)   │─────▶│ LXC Containers  │
│             │ SSH  │  (Bastion Host)  │ SSH  │ (10.x.x.x)      │
└─────────────┘      └──────────────────┘      └─────────────────┘
                      Public IP                  Private IPs
                      35.x.x.x                  10.0.3.100
                                                10.0.3.101
                                                10.0.3.102
```

## Two Approaches

### Approach 1: SSH ProxyJump (Recommended) ⭐

**Advantages**:
- Native SSH feature (OpenSSH 7.3+)
- Seamless experience (feels like direct SSH)
- Secure (keys never leave your machine)
- Works with SCP, rsync, VS Code Remote

**How it works**: SSH connects to jump server, then automatically jumps to target container in one command.

### Approach 2: Port Forwarding (Alternative)

**Advantages**:
- Simple setup
- Each container gets a unique port on jump server
- Compatible with older SSH clients

**How it works**: GCE VM port 2201 → Container 1, port 2202 → Container 2, etc.

---

## Method 1: SSH ProxyJump Setup (Recommended)

### Step 1: Configure GCE VM (Jump Server)

The Terraform configuration automatically sets this up, but here's what happens:

```bash
# On GCE VM - Incus networking creates a bridge
incus network list
# NAME      TYPE      MANAGED  IPV4            IPV6  DESCRIPTION
# incusbr0  bridge    YES      10.0.3.1/24     -     Container network

# Containers get IPs from this subnet
# alice-container: 10.0.3.100
# bob-container:   10.0.3.101
```

### Step 2: User SSH Config

Users configure their `~/.ssh/config`:

```ssh-config
# Jump server (bastion host)
Host containarium-jump
    HostName 35.x.x.x          # Your GCE VM public IP
    User admin                  # Admin user on jump server
    IdentityFile ~/.ssh/id_rsa

# Alice's container
Host alice-dev
    HostName 10.0.3.100         # Container's private IP
    User alice
    ProxyJump containarium-jump
    IdentityFile ~/.ssh/alice_key

# Bob's container
Host bob-dev
    HostName 10.0.3.101
    User bob
    ProxyJump containarium-jump
    IdentityFile ~/.ssh/bob_key

# Or use wildcard pattern for all containers
Host *.containarium
    ProxyJump containarium-jump
    User %r
```

### Step 3: Connect to Containers

```bash
# Direct connection (SSH automatically jumps through bastion)
ssh alice-dev

# Or with username@host
ssh alice@alice-dev

# SCP files
scp myfile.txt alice-dev:/home/alice/

# Rsync
rsync -av ./project/ alice-dev:/home/alice/project/

# VS Code Remote SSH
# Just select "alice-dev" from SSH targets
code --remote ssh-remote+alice-dev /home/alice/project
```

### Step 4: One-Line ProxyJump (Without Config)

```bash
# Direct command without ~/.ssh/config
ssh -J admin@35.x.x.x alice@10.0.3.100

# Or multiple jumps (if needed)
ssh -J jump1,jump2 alice@10.0.3.100
```

### Phone clients: mosh and a persistent tmux session

Every box ships `tmux` and `mosh-server`, and an interactive SSH login (plain
`ssh alice-dev`, no command) lands in a tmux session named `main`
(`tmux new -A -s main`): drop the connection, log in again, and you are back
where you were; a second login attaches to the same session. Nothing else is
affected: `ssh host <command>`, `ssh -t host <command>`, scp/sftp/rsync,
`containarium connect --exec` / `--session`, and IDE remote terminals (VS Code,
JetBrains) get the same shell as before. The hook is
`/etc/profile.d/containarium-tmux.sh`; if tmux can't start, the login falls
back to a plain shell.

Things worth knowing:

- Detaching (`Ctrl-b d`) and `exit` both end the SSH session; they do not drop
  you to a plain shell. Logging in again re-attaches to the same session.
- To opt out, run `mkdir -p ~/.containarium && touch ~/.containarium/no-tmux`
  on the box. `CONTAINARIUM_NO_TMUX=1` also works, but only if the variable is
  already in the login environment (for example set in `/etc/environment`).
  The hook runs from `/etc/profile.d`, before `~/.profile`, `~/.bash_profile`
  and `~/.bashrc` are read, so setting it there has no effect, and the default
  sshd `AcceptEnv` does not carry it over from the client. Only the literal
  value `1` opts out; `0`, `true` or an empty value do not.
- For a one-off plain shell, run `ssh -t alice-dev bash -l`.
- A scripted `ssh -tt alice-dev` (forced pty, commands piped to stdin, no
  command argument) goes through tmux and loses the remote exit status. For
  scripts, use `ssh alice-dev <command>`, or the opt-out file.
- Users whose login shell is zsh or fish silently get no tmux, because those
  shells do not read `/etc/profile`. Box users are created with bash, so this
  only affects users who change their shell.
- On RHEL/Rocky, mosh comes from EPEL. The box install enables the distro's own
  EPEL repository (`epel-release`) and leaves it enabled, so box users with
  sudo can install packages from it and system updates include it.

A mosh login (`mosh alice-dev`) starts the same session. **Network
prerequisite:** mosh bootstraps over SSH, then talks UDP on ports
60000-61000 directly to the box, so that range must be reachable from the
client (or the client must be on a VPN into the box network). Whether a given
edge or platform forwards it is deployment-specific and outside the box
image; without it, use plain SSH and let tmux carry the persistence. Boxes
created from a base image baked before this change (see
[IMAGE-BAKE.md](IMAGE-BAKE.md)) pick this up on the next re-bake.

---

## Method 2: Port Forwarding Setup

### Step 1: Configure Port Forwarding on GCE VM

When creating containers, assign unique ports:

```bash
# Alice's container → port 2201
incus config device add alice-container ssh-proxy proxy \
    listen=tcp:0.0.0.0:2201 \
    connect=tcp:127.0.0.1:22

# Bob's container → port 2202
incus config device add bob-container ssh-proxy proxy \
    listen=tcp:0.0.0.0:2202 \
    connect=tcp:127.0.0.1:22
```

### Step 2: GCE Firewall Rules

Open ports in GCE firewall:

```bash
# In Terraform (see terraform/gce/main.tf)
# Allow ports 2200-2299 for container SSH access
```

### Step 3: User SSH Config

```ssh-config
Host alice-dev
    HostName 35.x.x.x           # GCE VM public IP
    Port 2201                    # Alice's assigned port
    User alice
    IdentityFile ~/.ssh/alice_key

Host bob-dev
    HostName 35.x.x.x
    Port 2202                    # Bob's assigned port
    User bob
    IdentityFile ~/.ssh/bob_key
```

### Step 4: Connect to Containers

```bash
# Connect to alice's container
ssh alice-dev

# Or direct
ssh -p 2201 alice@35.x.x.x
```

---

## Security Considerations

### 1. SSH Brute-Force Protection (Sentinel Architecture)

When using the sentinel HA architecture, SSH brute-force protection is handled by **sshpiper** with Containarium's `ssh-ban-plugin`, which preserves the pinned upstream `failtoban` callback accounting and adds authoritative inspection and targeted unban:

- sshpiper sits on the sentinel's port 22 and sees real client IPs
- After `ssh_ban_max_failures` failed callbacks (default 100) within the fixed `ssh_ban_duration_seconds` window from first connection (default 300s), the source IP is blocked until that window expires
- This replaces the previous iptables DNAT approach, which masked real client IPs and caused fail2ban on the spot VM to ban the sentinel itself (blocking all users)

**Verify sshpiper is running:**
```bash
# SSH to sentinel via IAP (port 2222)
gcloud compute ssh <sentinel-vm> --tunnel-through-iap --ssh-flag="-p 2222"

# Check sshpiper status
systemctl status sshpiper

# Check which IPs are banned
journalctl -u sshpiper | grep "banned"

# Check sshpiper config (auto-generated from key sync)
cat /etc/sshpiper/config.yaml
```

### 2. Jump Server Hardening

```bash
# On GCE VM - Edit /etc/ssh/sshd_config
PasswordAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
AllowUsers admin alice bob

# Restart SSH
systemctl restart sshd
```

### 3. SSH Key Management

```bash
# Generate separate keys for jump server and containers
ssh-keygen -t ed25519 -f ~/.ssh/containarium_jump -C "jump-server"
ssh-keygen -t ed25519 -f ~/.ssh/alice_container -C "alice-container"

# Use SSH agent to avoid typing passphrases
eval $(ssh-agent)
ssh-add ~/.ssh/containarium_jump
ssh-add ~/.ssh/alice_container
```

### 4. Firewall Rules

**With sentinel architecture**:
- Port 22 on sentinel: sshpiper (SSH reverse proxy with source-IP ban plugin)
- Port 2222 on sentinel: sshd (management/IAP access)
- Port 80/443/8080: DNAT'd to spot VM
- Spot VM has no external IP (internal VPC only)

**Without sentinel (single VM)**:
- Only port 22 open on GCE VM (jump server)
- Containers only accessible via jump server

### 5. Audit Logging

```bash
# On jump server - Log all SSH sessions
# /etc/ssh/sshd_config
LogLevel VERBOSE

# View SSH logs
journalctl -u ssh -f

# View sshpiper logs (sentinel only)
journalctl -u sshpiper -f
```

### 6. Live Authorization for Direct Logins (AuthorizedKeysCommand)

A box can be reachable without the sentinel, for example over a private LAN
or an overlay network straight to the jump host's sshd. Those logins never
reach the sentinel's SSH authorization check. The jump host can ask the
daemon itself: sshd's `AuthorizedKeysCommand` runs
`containarium ssh-authz-keys`, which calls the local daemon's
`SSHAuthzService.Authorize` and prints the key only on ALLOW (#2527).

**Off by default.** Enable it with the Terraform module variable:

```hcl
module "containarium" {
  # ...
  ssh_authz_keys_command = true   # install the AuthorizedKeysCommand
  ssh_authz_keys_enforce = false  # audit-only (default) or enforce
}
```

The variables apply to both the regular VM (`startup.sh`) and the spot
backend (`startup-spot.sh`). The startup script then:

- creates `containarium-authz`, a dedicated unprivileged
  `AuthorizedKeysCommandUser`;
- mints a JWT carrying only the `ssh:authorize` scope into
  `/etc/containarium-authz/ssh-authz-keys.token`, readable only by that
  account (the sentinel secret is never exposed to it). The token lives 24h;
  `containarium-ssh-authz-token.timer` re-mints it at boot and every 6h.
  If you set `CONTAINARIUM_MAX_TOKEN_EXPIRY_HOURS` below 24, the token is
  capped to that, so keep it above 6;
- starts the daemon with `CONTAINARIUM_SSH_AUTHZ_KEYS_COMMAND=true`
  (`--ssh-authz-keys-command`), so `/v1/ssh/authorize` accepts that token
  alongside the sentinel signature. Only a token that carries
  `ssh:authorize` literally is accepted; the `*` wildcard is not;
- writes `/etc/ssh/sshd_config.d/containarium-ssh-authz.conf` and validates
  it with `sshd -t` before restarting sshd:

```
AuthorizedKeysCommand /usr/local/bin/containariumd ssh-authz-keys --token-file /etc/containarium-authz/ssh-authz-keys.token %u %f %t %k
AuthorizedKeysCommandUser containarium-authz
```

When the daemon cannot be asked (down, token refused, timeout), the command
prints nothing and exits 0 in audit-only mode, 1 with `--enforce`.

**Scope.** LXC jump hosts only; the K8s runtime is not covered. The static
`authorized_keys` files are left in place because they are the sentinel's
upstream path, and sshd accepts a key found in either source. A key that is
still listed in an `authorized_keys` file is therefore accepted on a direct
login whatever the daemon answers; the command decides for keys that are not
in the file.

**Who answers on the daemon port.** Before it reads the token or sends
anything, `ssh-authz-keys` checks that the loopback port in `--daemon-url`
is served by a socket owned by `--daemon-uid` (default `0`, root). On a host
several tenants share, any tenant account with an `ssh -R` forward can bind
a free loopback port; without the check that listener would receive the
token and could answer ALLOW for any key. After the daemon answers, the
command checks again that the same listener still holds the port and
discards the answer if it does not (the token has already been sent by
then; the second check only stops a forged answer from being used).

- If the daemon runs as another user, set `--daemon-uid <uid>` in the sshd
  drop-in. `--daemon-uid -1` turns the check off.
- Only a `--daemon-url` with the literal host `127.0.0.1` can be checked.
  `localhost`, `::1`, other loopback addresses, the unspecified addresses
  `0.0.0.0` and `[::]` (which dial the local host), and host names that
  resolve to any of these are refused, because the connection could reach a
  socket the check did not look at; use
  `http://127.0.0.1:<port>` (the default) instead. A URL whose host is not
  loopback is not checked.

### 7. Blocking Tenant Connections to the Host Loopback and the Cloud Metadata Address (on by default)

The daemon applies this block at every start and installs the boot unit
below. It does not on the Kubernetes backend, or when it is not root. Running
the command by hand applies it without restarting the daemon:

```bash
sudo containarium hostharden block-tenant-loopback [--persist]
```

To opt a host out, and to undo that:

```bash
sudo containarium hostharden block-tenant-loopback --disable
sudo containarium hostharden block-tenant-loopback --enable
```

`--disable` writes `/etc/containarium/tenant-loopback-block.disabled`, removes
the rules and the boot unit, and leaves tenant accounts in their group. While
the file exists neither the daemon nor this command applies the block. If the
`containarium-tenants` group was deleted, the rules can no longer be told from
another group's: `--disable` then leaves them in place, lists them and exits
non-zero, and you remove the right ones by hand. Do not take a later
`--disable` that succeeds as proof that they are gone: setting up a tenant
account creates the group again, possibly with a new number, and the command
then no longer finds rules that carry the old one. Check with
`sudo iptables -S OUTPUT` and `sudo ip6tables -S OUTPUT`.

To opt out **before** upgrading to a release with this default, create the file first:

```bash
sudo mkdir -p /etc/containarium
sudo touch /etc/containarium/tenant-loopback-block.disabled
```

On a host that uses the `iptables-legacy` backend, the daemon's unit does not
let it write the firewall lock under `/run`, so it logs a `[tenant-block]`
warning; run the command with `--persist` once by hand there.

A tenant can open a connection to the jump host's own loopback through SSH
port forwarding (`ssh -L`), because sshd opens it as the tenant's account.
The loopback holds services that are not meant for tenants (the daemon, the
proxy admin API), and the cloud metadata address serves the host's instance
credentials. The `block-metadata` command covers traffic from containers
through the bridge; a forward that sshd opens on the host leaves through
`OUTPUT` instead and needs its own rule. This command:

- creates the `containarium-tenants` group and adds every tenant account to
  it: accounts with a regular uid, a home under `/home`, and either the
  `containarium-shell` shell or a `nologin` shell with the comment
  `Containarium user - <name>` that the daemon writes. An operator login or
  a service account is not added;
- inserts an `OUTPUT` rule for IPv4 and, when IPv6 is enabled on `lo`,
  IPv6, that rejects a TCP connection attempt to the loopback made by a
  process in that group:

  ```
  -o lo -p tcp --syn -m owner --gid-owner containarium-tenants --suppl-groups -j REJECT --reject-with tcp-reset
  ```

  Only connection attempts (a SYN without ACK) match. Replies sent from a
  tenant's own listener (an `ssh -R` forward that the daemon connects to for
  egress-via-client), UDP, and connections to container addresses
  (ProxyJump) are not affected. Traffic to any of the host's own addresses
  (for example the bridge address) also leaves through `lo`, so it is covered
  too. The rule goes in before the accounts are added;
- inserts an `OUTPUT` rule of the same shape for the cloud metadata
  address: `169.254.169.254` with `iptables` and, when IPv6 is enabled on
  `lo`, the IPv6 metadata endpoints `fd00:ec2::254` (AWS) and
  `fd20:ce::254` (GCP) with `ip6tables`:

  ```
  -d 169.254.169.254 -p tcp --syn -m owner --gid-owner containarium-tenants --suppl-groups -j REJECT --reject-with tcp-reset
  ```

  It has no `-o` match, since the route to the address depends on the host.
  Root and the host's own tooling (the daemon, the cloud guest agent) run as
  other accounts and are not affected. Its position relative to the loopback
  rule does not matter: no packet matches both;
- if the IPv4 metadata rule cannot be inserted, the command prints a
  `WARNING` and exits non-zero; the loopback rule stays in place and every
  account is still added to the group;
- if IPv6 is enabled on `lo` but `ip6tables` is missing or fails, the
  command prints a `WARNING` for each IPv6 rule that is not in place
  (loopback `[::1]`, each IPv6 metadata address) and exits non-zero; the
  IPv4 rules stay in place. With IPv6 off on `lo` it notes that the IPv6
  rules were skipped and that, if IPv6 is on another interface, the IPv6
  metadata endpoints are not covered on that host (exit 0);
- with `--persist`, installs and enables
  `containarium-tenant-loopback-block.service`, a oneshot unit ordered after
  `netfilter-persistent`, `firewalld` and `ufw` (when present) and before
  sshd, that re-applies the rules at boot. The unit is installed whenever the
  IPv4 loopback rule is in place, even if a metadata rule or adding an
  account failed.

The daemon adds each tenant account it creates to the group, as the last
step of account setup. On both account-creation paths the join runs under
the daemon's account lock and the cross-process account lock file, with a
retry on a passwd/group lock error. The `useradd` of the SSH-key create path
takes the same locks; the `useradd` of the box-create path does not, so a
join can still overlap with it (the retry covers the resulting lock error).
When the rule is in place and an account cannot be added, account setup
fails. An account created by that call is then removed again (under the same
locks), and so is a new account whose earlier setup steps failed, on both
creation paths, so no tenant is left outside the block without notice. If
that removal itself fails, the error says so and names the account, which
may still be able to log in. Creating the group also runs under the account
locks.

To decide whether the block is in place, the daemon checks for any of the
rules above (loopback or metadata, IPv4 or IPv6): one found is enough. A rule
check that cannot answer (for
example the firewall lock is held past five seconds, or the daemon is not
root) counts as the rule being in place. The one exception is a host where
the `containarium-tenants` group was never created: if the check fails only
because the group name does not resolve and the chain holds no tenant rule,
the block counts as not applied. Every host gets the
`containarium-tenants` group and its tenant accounts are added to it whether
or not the block is applied; the group does nothing on its own.

Limits:

- It is on by default (see above). After an upgrade or a first install, check
  that tenants can still connect and `ssh -R` forwards still work; opt out with
  `--disable` if something you rely on opened host loopback connections as a
  tenant account.
- The rule names the group's numeric id. If the `containarium-tenants` group
  is deleted and created again, it gets a new id and the rule no longer
  matches anyone until the command is run again.
- The boot unit waits up to 30 seconds for the firewall lock on each rule
  call; run by hand, the command waits up to 5 (`--xtables-wait`).
- IPv6 is checked when the command runs. If IPv6 is enabled on `lo` later,
  there are no IPv6 rules until the command runs again. The test is whether
  IPv6 is enabled on `lo`: a host with IPv6 off on `lo` but on another
  interface gets no IPv6 metadata rules.
- Hosts that ran an earlier version have only the loopback rule. Run the
  command again to add the metadata rules; a `--persist` host also gets
  them at the next boot if its unit runs the updated binary.
- Only the listed metadata addresses are covered. A provider endpoint on
  another address (for example a container-credentials or platform agent
  endpoint), and a host that rewrites the metadata address in `nat OUTPUT`
  to a non-local proxy, are outside these rules.
- A session that logged in before its account joined the group keeps its
  old groups until it reconnects.
- The rule is runtime state. Anything that flushes `OUTPUT` removes it until
  the command runs again (or the next boot with `--persist`).
- Unix-socket forwarding (`streamlocal`) is not covered by an IP rule.

---

## Automated Setup with Containarium CLI

The `containarium` CLI will automate this:

```bash
# Create container and show SSH config.
# --wait blocks until the box is RUNNING: a create against a remote
# daemon (--server) returns while the box is still provisioning.
containarium create alice --ssh-key ~/.ssh/alice.pub --wait

# Output:
# ✓ Container created: alice-container
# IP: 10.0.3.100
#
# Add to ~/.ssh/config:
# Host alice-dev
#     HostName 10.0.3.100
#     User alice
#     ProxyJump admin@35.x.x.x
```

Or generate entire SSH config:

```bash
# Generate SSH config for all containers
containarium ssh-config

# Output:
# Host containarium-jump
#     HostName 35.x.x.x
#     User admin
#
# Host alice-dev
#     HostName 10.0.3.100
#     User alice
#     ProxyJump containarium-jump
#
# Host bob-dev
#     HostName 10.0.3.101
#     User bob
#     ProxyJump containarium-jump
```

Copy to your SSH config:

```bash
containarium ssh-config >> ~/.ssh/config
```

---

## Common Scenarios

### Scenario 1: Developer Wants to Use VS Code

```bash
# Install "Remote - SSH" extension in VS Code
# Add to ~/.ssh/config (ProxyJump method)
Host alice-dev
    HostName 10.0.3.100
    User alice
    ProxyJump admin@35.x.x.x

# In VS Code: Command Palette → Remote-SSH: Connect to Host → alice-dev
```

### Scenario 2: CI/CD Pipeline Needs Access

```bash
# Use SSH key-based auth (no ProxyJump needed if on same network)
# Or use ProxyJump with service account keys

# GitHub Actions example
- name: Deploy to container
  run: |
    ssh -J admin@35.x.x.x alice@10.0.3.100 'cd /app && git pull'
```

### Scenario 3: Multiple Team Members

```bash
# Each person gets their own container (--wait: ready to SSH into
# once the command returns)
containarium create alice --ssh-key ~/.ssh/alice.pub --wait
containarium create bob --ssh-key ~/.ssh/bob.pub --wait
containarium create charlie --ssh-key ~/.ssh/charlie.pub --wait

# Each person configures their own SSH config
# All use the same jump server
```

### Scenario 4: Copy Files Between Containers

```bash
# From alice's container to bob's container
# On alice's container:
scp myfile.txt bob@bob-container:/tmp/

# Or from your laptop using ProxyJump
scp -o ProxyJump=admin@35.x.x.x \
    alice@10.0.3.100:/app/build.tar.gz \
    bob@10.0.3.101:/tmp/
```

---

## Troubleshooting

### Can't Connect to Jump Server

```bash
# Check if jump server is accessible
ping 35.x.x.x

# Test SSH connection
ssh -v admin@35.x.x.x

# Check GCE firewall rules
gcloud compute firewall-rules list
```

### Can't Connect to Container via ProxyJump

```bash
# Test jump server first
ssh admin@35.x.x.x

# From jump server, test container
ssh alice@10.0.3.100

# Check container is running
incus list

# Check container SSH service
incus exec alice-container -- systemctl status ssh
```

### ProxyJump Command Not Found

```bash
# Update SSH (need OpenSSH 7.3+)
ssh -V

# For older SSH, use ProxyCommand instead
Host alice-dev
    HostName 10.0.3.100
    User alice
    ProxyCommand ssh admin@35.x.x.x -W %h:%p
```

### DNS Not Resolving Container Hostnames

```bash
# Use IP addresses instead of hostnames
# Or set up /etc/hosts on jump server
sudo tee -a /etc/hosts <<EOF
10.0.3.100  alice-container
10.0.3.101  bob-container
10.0.3.102  charlie-container
EOF
```

---

## Known Limitations

### SSH `-R`/`-L` port-forwards bind in the host network namespace, not the box

When you open a port-forward against a box (`ssh -R`/`-L`), the tunnel endpoint lives in the **host** network namespace on the jump server — not inside the box. This is a direct consequence of how sshpiper works: the SSH transport terminates on the host sshd, which then executes `containarium-shell` to proxy commands into the box via `incus exec`. The forwarded socket is opened before the `incus exec` hand-off, so it never enters the box's network namespace.

**What this means in practice:**

- `ssh -R 1080 user@host` creates a listener at `host:127.0.0.1:1080`. A process **inside the box** cannot reach that listener because the box's `127.0.0.1` is a separate network namespace.
- `ssh -L 8080:localhost:80 user@host` similarly binds on your **local** machine, but the tunnel's upstream (`localhost:80`) is resolved in the host netns, not the box's.

**Recommended workaround — initiate the tunnel from inside the box:**

Instead of forwarding a port *to* the box, run the SSH client *from* inside the box so the listener is created in the right network namespace:

```bash
# 1. SSH into the box normally
ssh <username>@<sentinel-host>

# 2. From inside the box, establish a SOCKS or local-forward tunnel
#    outbound to your workstation (which runs a SOCKS server or target port):
ssh -fN -L 1080:127.0.0.1:1080 <you>@<your-workstation>

# 3. Any process inside the box can now use socks5://127.0.0.1:1080
```

This is safe for multi-tenant deployments: the listener binds inside the box's netns and is not reachable by other tenants.

> **Note:** There is no single-command solution today for "create an in-box listener reachable inside the box from an outside SSH session" — this requires a design change to run an sshd inside each box. See [issue #808](https://github.com/FootprintAI/Containarium/issues/808) for discussion.

### Source-IP failure budgets on the sentinel (shared-NAT automation)

The gateway tracks failed authentication and pipe-creation callbacks per source
IP. Successful short-lived connections do not consume the failure budget.
Pipe-creation failures can also describe negotiation or backend problems, so
the count is not a count of proven bad keys. Clients behind one NAT share the
budget: one broken workflow can block another workflow with a valid key (#933).

For compatibility with `failtoban` v1.6.1, the fixed window starts at the first
connection, not when the threshold is crossed. Increasing the count does not
refresh that window. A persistently failing workflow can trigger a new ban in
the next window; observing repeated bans does not prove one expiry was extended.

**Configuration.** The Terraform module accepts the same policy for the main
and enabled anonymous listeners:

```hcl
ssh_ban_max_failures     = 100
ssh_ban_duration_seconds = 300
ssh_ban_ignore_cidrs     = ["192.0.2.4/32", "2001:db8::/48"] # replace with controlled egress
```

The default exemption list is empty. Exemptions skip source-IP banning only;
keys, routing and authorization are still checked. Avoid exempting entire
shared public-runner fleets. Invalid thresholds, durations and CIDRs fail
validation. Each listener holds at most 65,536 live source entries; at capacity
it rejects additional untracked sources rather than evicting active bans.

**Authoritative diagnosis.** The existing sentinel admin HTTP server exposes
these protobuf-defined routes, all requiring its **admin HMAC**, like the
tunnel-token admin API. They query the enforcing process through its private
Unix socket; `/sentinel/fail2ban/*` controls the separate system fail2ban only.

| Request | Result |
|---------|--------|
| `GET /sentinel/ssh-bans/SSH_BAN_LISTENER_MAIN/192.0.2.4` | State, callback count, actual expiry, effective policy/hash, generation, sentinel ID |
| `GET /sentinel/ssh-bans/SSH_BAN_LISTENER_MAIN?page_size=100` | Bounded current-ban page; pass `next_page_token` as `page_token` |
| `POST /sentinel/ssh-bans/SSH_BAN_LISTENER_MAIN/unban` with `{"ip":"192.0.2.4","reason":"fixed invalid deploy key"}` | Clears exactly that IP's counter and ban, leaving other sources intact |

Use `SSH_BAN_LISTENER_ANONYMOUS` for the independently enforcing anonymous door.
Inspect every sentinel endpoint the client might reach. A disabled listener is
404; an unreachable enforcing process is 503 and means **unknown state**, never
an empty ban table. Restarting the plugin clears its in-memory state and changes
its generation. Operational journal events record policy loading, failures,
ban/expiry transitions and targeted unban; they are not the source of truth.

Both `Connection closed` and `Permission denied (publickey)` can accompany a
blocked source; neither string alone establishes the cause. If a ban is
confirmed, wait until the reported expiry plus jitter, bounded by the job's
deadline. If an authoritative authorization check rejects the key, fix that
cause. Otherwise preserve the original SSH error and use bounded backoff. Fresh
boxes may need a short retry window for key synchronization. Do not give tenant
CI the sentinel admin secret or label every master-connect failure a rate limit.

Select one identity (`IdentitiesOnly=yes`, `IdentityAgent=none` with an explicit
key when appropriate), fix unregistered deploy keys, and reuse a master
connection with `ControlMaster`/`ControlPersist` to reduce unnecessary handshakes.
These are mitigations; operators can now diagnose and clear the actual ban.

**Rollout.** Install a daemon binary supporting `sentinel ssh-ban-plugin` and
confirm `sshpiperd --version` is the tested v1.6.1 before applying the new unit
metadata. Older sentinels may retain their original sshpiperd binary because
startup installation skips an existing binary; upgrade that explicitly first.
The existing six-hour reconcile timer (#934)
applies changed units; install the timer explicitly on older sentinels that
never received it. Verify the effective policy hash on each listener. A unit
change restarts `sshpiper.service` or `sshpiper-anon.service` and can interrupt
sessions; schedule it accordingly. It does not require restarting the separate
`containarium-sentinel` process. Rollback to the upstream-plugin unit also
restarts the SSH service and clears counters.

---

## Best Practices

1. **Use SSH ProxyJump** instead of port forwarding for better security
2. **Use SSH keys** everywhere (no passwords)
3. **Use SSH agent** to avoid typing passphrases repeatedly
4. **Use separate keys** for jump server vs containers
5. **Enable SSH multiplexing** for faster connections:

```ssh-config
Host *
    ControlMaster auto
    ControlPath ~/.ssh/sockets/%r@%h-%p
    ControlPersist 600
```

6. **Keep ~/.ssh/config organized** with comments:

```ssh-config
# Containarium Jump Server
Host containarium-jump
    HostName 35.x.x.x
    User admin

# Development Team Containers
Host alice-dev bob-dev charlie-dev
    ProxyJump containarium-jump

Host alice-dev
    HostName 10.0.3.100
    User alice
```

---

## Next Steps

1. ✅ Deploy GCE VM with Terraform
2. ✅ Configure Incus networking
3. ✅ Create containers with `containarium create`
4. ✅ Configure users' `~/.ssh/config`
5. ✅ Test SSH access
6. ✅ Distribute SSH config snippets to team

The Terraform configuration (coming next) will automate most of this setup!
