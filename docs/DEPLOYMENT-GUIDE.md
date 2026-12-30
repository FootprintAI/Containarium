# Containarium Deployment Guide

Complete step-by-step guide from zero to running containers.

## Overview

**What happens during deployment**:

1. **Terraform** deploys GCE VM with Incus installed (automatic)
2. **You** build and copy the `containariumd` daemon to the VM (manual, one-time)
3. **You** create containers using `containarium create` (per user)
4. **Users** SSH to their containers (ongoing use)

---

## Step-by-Step Deployment

### Phase 1: Deploy Infrastructure (5 minutes)

#### 1.1. Configure Terraform

```bash
cd terraform/gce

# Copy example configuration
cp examples/horizontal-scaling-3-servers.tfvars terraform.tfvars

# Edit with your details
vim terraform.tfvars
```

**Required changes in `terraform.tfvars`**:
```hcl
# Your GCP project ID
project_id = "my-actual-gcp-project"  # CHANGE THIS

# Your SSH key for admin access
admin_ssh_keys = {
  admin = "ssh-ed25519 AAAAC3NzaC... your-actual-key"  # CHANGE THIS
}

# Security: Restrict SSH access (production)
allowed_ssh_sources = [
  "203.0.113.0/24"  # Your office/VPN IP range - CHANGE THIS
]
```

#### 1.2. Deploy with Terraform

```bash
# Initialize Terraform (first time only)
terraform init

# Review what will be created
terraform plan

# Deploy (takes 3-5 minutes)
terraform apply

# Type 'yes' when prompted
```

#### 1.3. Save the Outputs

After `terraform apply` completes, you'll see:

```
Outputs:

jump_server_ip = "198.51.100.11"

jump_servers_ips = {
  "jump-1" = "198.51.100.11"
  "jump-2" = "198.51.100.12"
  "jump-3" = "198.51.100.13"
}

load_balancer_ip = "198.51.100.50"

ssh_command = "ssh admin@198.51.100.50"
```

**Save these IPs!** You'll need them.

#### 1.4. What Terraform Created

At this point, you have:
- ✅ GCE VMs running Ubuntu 24.04
- ✅ Incus installed and initialized
- ✅ Persistent disks attached
- ✅ Load balancer configured
- ✅ Firewall rules set up
- ✅ SSH access ready
- ✅ Kernel modules loaded for Docker

**What you DON'T have yet**:
- ❌ `containarium` CLI (you'll install this next)
- ❌ Containers (you'll create these after)

---

### Phase 2: Install Containarium CLI (5 minutes)

#### 2.1. Build the Binary

On your **local machine**:

```bash
cd Containarium

# Build for Linux (your jump servers are Linux)
make build-linux

# Verify binary was created
ls -lh bin/containariumd-linux-amd64
# Should show ~16MB binary
```

#### 2.2. Copy Binary to Jump Server(s)

**Option A: Single Jump Server**

```bash
# Copy to jump server
scp bin/containariumd-linux-amd64 admin@198.51.100.11:/tmp/

# SSH and install
ssh admin@198.51.100.11

# On the jump server (#1781: install as containariumd, symlink the old
# name for compat with anything still invoking `containarium <verb>`):
sudo mv /tmp/containariumd-linux-amd64 /usr/local/bin/containariumd
sudo chmod +x /usr/local/bin/containariumd
sudo ln -sf /usr/local/bin/containariumd /usr/local/bin/containarium

# Verify installation
containariumd version
# Output: Containarium dev

# Exit back to your local machine
exit
```

**Option B: Multiple Jump Servers (Horizontal Scaling)**

If you deployed 3 jump servers, install on each:

```bash
# Create a script to deploy to all servers
cat > deploy-cli.sh <<'EOF'
#!/bin/bash
SERVERS=("198.51.100.11" "198.51.100.12" "198.51.100.13")

for server in "${SERVERS[@]}"; do
  echo "Deploying to $server..."
  scp bin/containariumd-linux-amd64 admin@$server:/tmp/
  ssh admin@$server "sudo mv /tmp/containariumd-linux-amd64 /usr/local/bin/containariumd && sudo chmod +x /usr/local/bin/containariumd && sudo ln -sf /usr/local/bin/containariumd /usr/local/bin/containarium"
  echo "✓ Deployed to $server"
done
EOF

chmod +x deploy-cli.sh
./deploy-cli.sh
```

#### 2.3. Verify Incus is Running

SSH to a jump server and check:

```bash
ssh admin@198.51.100.11

# Check Incus is running
sudo incus --version
# Output: 6.0.0 (or similar)

# Check network is configured
sudo incus network list
# Should show incusbr0 with 10.0.3.1/24

# Check no containers exist yet
sudo incus list
# Should be empty

# Exit
exit
```

---

### Phase 3: Create Containers (1 minute per user)

Now you can create containers!

#### 3.1. Decide User Distribution

**For single server**:
- All users on one server

**For horizontal scaling (3 servers)**:
- Jump-1 → Team A (alice, dave, greg...)
- Jump-2 → Team B (bob, eve, hannah...)
- Jump-3 → Team C (charlie, frank, iris...)

#### 3.2. Create First Container

```bash
# SSH to jump-1
ssh admin@198.51.100.11

# Create container for alice (with SSH key)
sudo containarium create alice --ssh-key ~/.ssh/alice.pub --verbose

# Output shows progress:
Creating container for user: alice
  [1/6] Creating container...
  [2/6] Starting container...
  [3/6] Waiting for network...
  Container IP: 10.0.3.100
  [4/6] Installing Docker, SSH, and tools...
  [5/6] Creating user: alice...
  [6/6] Adding SSH keys (1 keys)...

✓ Container alice-container created successfully!

Container Information:
  Name:         alice-container
  Username:     alice
  IP Address:   10.0.3.100
  State:        Running
  CPU:          4 cores
  Memory:       4GB
  Docker:       true
  Auto-start:   enabled
```

**This takes ~60 seconds** and does everything automatically:
- Creates Ubuntu 24.04 container
- Installs Docker, SSH, sudo, git, vim, etc.
- Creates user `alice` with sudo privileges
- Adds alice to docker group
- Configures SSH key
- Enables auto-start (for spot recovery)

#### 3.3. Create More Containers

```bash
# On jump-1 - Team A
sudo containarium create dave --ssh-key ~/.ssh/dave.pub
sudo containarium create greg --ssh-key ~/.ssh/greg.pub

# List containers
sudo containarium list
# Output:
# CONTAINER NAME         STATUS     IP ADDRESS      CPU/MEMORY
# alice-container        Running    10.0.3.100      4c/4GB
# dave-container         Running    10.0.3.101      4c/4GB
# gail-container         Running    10.0.3.102      4c/4GB
```

For horizontal scaling, repeat on jump-2 and jump-3:

```bash
# SSH to jump-2
ssh admin@198.51.100.12
sudo containarium create bob --ssh-key ~/.ssh/bob.pub
sudo containarium create eve --ssh-key ~/.ssh/eve.pub

# SSH to jump-3
ssh admin@198.51.100.13
sudo containarium create charlie --ssh-key ~/.ssh/charlie.pub
sudo containarium create frank --ssh-key ~/.ssh/frank.pub
```

#### 3.4. Automate Container Creation (Optional)

Create a script to create many containers:

```bash
# create-team-containers.sh
#!/bin/bash

JUMP_SERVER="198.51.100.11"
USERS=("alice" "bob" "charlie" "dave" "eve")

for user in "${USERS[@]}"; do
  echo "Creating container for $user..."
  ssh admin@$JUMP_SERVER "sudo containarium create $user"
done
```

---

### Phase 4: Configure User Access (Per User)

#### 4.1. Get Container IP

From the jump server:

```bash
sudo containarium info alice

# Output shows:
# IP Address: 10.0.3.100
```

#### 4.2. Give Users Their SSH Config

The CLI can generate this config automatically, using the jump account
created for each box's username (no administrator SSH key needed):

```bash
# On the laptop, with API credentials already configured:
containarium ssh-config sync --http --server http://<vm-host>:8080 --identity ~/.ssh/alice_key
```

Add `Include ~/.containarium/ssh_config` at the top of `~/.ssh/config`, then
connect with `ssh alice-container`. Use the same key supplied at box creation.
The CLI refuses to send a token to a remote `http://` server (#4400). Tunnel
the API to localhost, or set `CONTAINARIUM_ALLOW_PLAINTEXT_FALLBACK=1` to accept
that the token crosses the network unencrypted.

When the API is tunneled to localhost, add `--jump-host <vm-host>`; a custom
SSH port can be specified as `--jump-host <vm-host>:2222`.

For deployments that manage SSH config by hand:

Send this to alice:

```ssh-config
# Add to ~/.ssh/config

# Jump server
Host containarium-jump
    HostName 198.51.100.11
    User admin
    IdentityFile ~/.ssh/id_rsa

# Your dev container
Host my-dev
    HostName 10.0.3.100
    User alice
    ProxyJump containarium-jump
    IdentityFile ~/.ssh/alice_key
```

#### 4.3. User Connects

Alice runs on her laptop:

```bash
ssh my-dev

# Alice is now in her Ubuntu container!
alice@alice-container:~$ docker run hello-world
# Docker works!

alice@alice-container:~$ sudo apt install nodejs
# She has sudo access

alice@alice-container:~$ docker-compose up -d
# Everything works!
```

---

### Phase 5: Harden the Daemon (Recommended for Production)

After containers are running and users are accessing them, opt into the
zero-trust controls one at a time. Every gate below defaults to OFF so
upgrading an existing deployment doesn't break anything; flip them on
deliberately, after soaking with the previous step.

The full operator runbook is at
[`docs/security/OPERATOR-SECURITY-RUNBOOK.md`](security/OPERATOR-SECURITY-RUNBOOK.md).
The summary below points at each rollout.

#### 5.1. JWT secret hardening

Verify your `/etc/containarium/jwt.secret` is at least 32 bytes — the
daemon refuses to start with anything shorter as of v0.18.

```bash
wc -c /etc/containarium/jwt.secret   # must be ≥ 33 (32 + newline)
ls -l /etc/containarium/jwt.secret   # must be 0600 root
```

#### 5.2. Refresh-token rotation

Re-mint long-lived operator tokens — pre-v0.18 tokens lack the `tt`
claim and `iss`/`aud` and will not validate against the new daemon.

```bash
# New tokens carry tt=access (short-lived) and an associated refresh
# token (long-lived, single-use). Clients exchange via:
#   POST /v1/tokens/refresh
containarium token generate \
  --username admin \
  --roles admin \
  --secret-file /etc/containarium/jwt.secret
```

#### 5.3. Image-digest pinning (supply-chain hardening)

Two-gate rollout — turn on REQUIRE first, soak for a week, then add
VERIFY.

```bash
# 5.3.1. Update every container-create payload to pin a digest.
#        See OPERATOR-SECURITY-RUNBOOK.md "Pinning and verifying
#        container image digests" for recipes to find a published
#        digest.
containarium create alice \
  --image "images:ubuntu/24.04@sha256:<digest>" \
  --ssh-key ~/.ssh/alice.pub

# 5.3.2. Turn on REQUIRE (syntax gate). Add to systemd Environment=
#        and restart:
#          CONTAINARIUM_REQUIRE_IMAGE_DIGEST=true
#        After this, every create request must end with @sha256:<64hex>.

# 5.3.3. Soak. Watch `journalctl -u containarium -g image-digest` for
#        a week. Failures here mean an automation forgot a pin.

# 5.3.4. Turn on VERIFY (content gate). Add:
#          CONTAINARIUM_VERIFY_IMAGE_DIGEST=true
#        Every digest is now resolved against the registry's
#        published simplestreams index pre-pull AND the local
#        volatile.base_image fingerprint post-pull. Mismatch =
#        FailedPrecondition + container delete.
```

#### 5.4. KMS envelope encryption for tenant secrets

The default daemon encrypts tenant secrets under a master key file at
`/etc/containarium/secrets.key`. For deployments where compromising
that file would be unacceptable, switch to envelope encryption with an
external KMS — the daemon never sees the master key material.

```bash
# 5.4.1. Pick a backend. Vault Transit (on-prem) and GCP Cloud KMS
#        (cloud) are both supported via raw HTTP — no SDK deps.
#        Full setup in OPERATOR-SECURITY-RUNBOOK.md.

# 5.4.2. Configure systemd Environment=:
#          CONTAINARIUM_KMS_BACKEND=vault   (or gcp)
#          CONTAINARIUM_VAULT_ADDR=...      (or _GCP_KMS_KEY_NAME=...)
#          CONTAINARIUM_VAULT_TOKEN_FILE=/etc/containarium/vault.token
#          CONTAINARIUM_VAULT_TRANSIT_KEY=containarium-secrets

# 5.4.3. Migrate existing legacy rows.
containarium secrets migrate-to-envelope --dry-run
containarium secrets migrate-to-envelope
containarium secrets envelope-coverage   # must show legacy=0

# 5.4.4. Retire the master key (Phase E gate).
#          CONTAINARIUM_REQUIRE_ENVELOPE=true
#        After soak, move /etc/containarium/secrets.key off-host.
```

#### 5.5. Audit log + tamper-evidence verification

Audit-log rows ship with a SHA-256 hash chain by default — no opt-in
needed. Verify periodically:

```bash
containarium audit verify
# Expected: "✓ Audit-log chain intact (verified through id=N)"

# Investigate administrative actions
containarium audit query --action api_post --limit 1000 --raw \
    --from "$(date -u -d '7 days ago' +%Y-%m-%dT%H:%M:%SZ)" | grep '/v1/tokens/revoke'
```

#### 5.6. Sentinel `/wake/` allowlist (only if scale-down is enabled)

```bash
# Limit /wake/ callers to the load balancer's source range
CONTAINARIUM_WAKE_TRUSTED_PROXIES=130.211.0.0/22,35.191.0.0/16
```

---

## Optional: the anonymous-box door (`ssh new.<domain>`)

The door hands a fresh Linux **VM** to any SSH key with no signup, keeps it
for a few hours, and lets the user claim it by signing up. Design and
rationale: `docs/architecture/ssh-new-anonymous-box.md`; the security
position: `docs/security/SECURITY-FAQ.md`. It is off by default and
needs its own backend — never enable it on a host that also runs tenant
containers or the core-service LXCs.

### Prerequisites for the anon-pool backend

- **KVM.** The host must expose `/dev/kvm`. On a cloud VM that means
  nested virtualization on an Intel machine family; check with
  `ls -l /dev/kvm` and `incus launch images:ubuntu/24.04/cloud probe --vm`
  (then `incus exec probe -- true` to prove the agent works, and delete it).
- **nftables firewall driver.** The egress guard is an Incus network ACL
  on the VM's NIC, which Incus only enforces under nftables:
  `incus info | grep -A2 firewall` must say `nftables`.
- **Disk.** VM root disks are 20 GB each; put the storage pool on a data
  disk sized for `max boxes × 20 GB`, not on the boot disk.
- The backend's `sshpiper` upstream key must be seeded exactly as for
  tenant boxes (the door pipes sessions with `/etc/sshpiper/upstream_key`).

### Daemon flags

Start the backend daemon with the pool tag and the door enabled:

```bash
CONTAINARIUM_ANON_DOOR=enable containarium daemon \
  --pool=anon \
  --anon-claim-url-base https://<your cloud domain>/claim \
  # optional tuning (defaults shown):
  --anon-max-boxes 20 \
  --anon-key-creates-per-10min 1 --anon-key-burst 2 \
  --anon-ip-creates-per-10min 6  --anon-ip-burst 6 \
  --anon-door-state /var/lib/containarium/anon-door.json
```

- `--anon-claim-url-base` is what the guest's `/etc/containarium/claim-url`
  points at; empty writes the bare token and `containarium claim` prints it
  with a note.
- `--anon-door-state` persists the kill switch and bans; a malformed file
  **closes** the door until `containarium anon enable` rewrites it.
- The daemon logs `AnonymousBox service enabled (VM per key, …)` on start;
  if it logs `disabled: box backend lacks exec/ttl capabilities` you are
  on the Kubernetes backend, which cannot run the door.

### Sentinel

Set the two Terraform variables and apply:

```hcl
anon_door_addr  = "0.0.0.0:2022"            # dev: second port on the existing IP
# anon_door_addr = "<door ip>:22"           # prod: a dedicated IP, with new.<domain> pointing at it
anon_daemon_url = "http://<anon daemon private ip>:8080"
```

The startup script's metadata reconcile installs `sshpiper-anon.service`
(chain: `ssh-session-plugin → anon-door-plugin → failtoban`) within six
hours — run `/usr/local/bin/reconcile-sshpiper-anon-service.sh` on the
sentinel to apply it now — and removes the unit when the variable is
cleared. The door plugin signs its daemon calls with the sentinel's
existing `CONTAINARIUM_SENTINEL_AUTH_SECRET` / signing key; no new secret.

### Operating it

```bash
containarium anon status                      # door open/closed, limits, bans
containarium anon disable --message "closed for maintenance"
containarium anon enable
containarium anon ban SHA256:<fingerprint>    # refuse one key
containarium anon list                        # live anonymous boxes
containarium anon claim <token> --tenant <u>  # bind a box to a tenant (the cloud control plane calls the same RPC)
```

Every step of a key's journey is an `EVENT_TYPE_ANON_*` event on the event
stream and a `containarium_anon_<step>_total` counter in VictoriaMetrics;
the design doc has the three dashboard queries. Unclaimed anonymous boxes
cannot be exposed or routed; claiming lifts that and the TTL.

## Complete Workflow Summary

```
┌─────────────────────────────────────────────────────────────┐
│ 1. YOU: terraform apply                                     │
│    → Creates GCE VMs with Incus                             │
│    → Takes 3-5 minutes                                      │
└─────────────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────┐
│ 2. YOU: Build containarium CLI                              │
│    → make build-linux                                       │
│    → Takes 30 seconds                                       │
└─────────────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────┐
│ 3. YOU: Copy CLI to jump server(s)                          │
│    → scp + ssh + mv to /usr/local/bin/                     │
│    → One-time setup, takes 1 minute                         │
└─────────────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────┐
│ 4. YOU: Create containers for users                         │
│    → ssh to jump server                                     │
│    → sudo containarium create <username>                    │
│    → Takes 60 seconds per user                              │
│    → Automated: Docker + SSH + user setup                   │
└─────────────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────┐
│ 5. USERS: SSH to their containers                           │
│    → Configure ~/.ssh/config with ProxyJump                 │
│    → ssh my-dev                                             │
│    → Use Docker, install packages, develop!                 │
└─────────────────────────────────────────────────────────────┘
```

---

## What Each Component Does

### Terraform Startup Script

Located at `terraform/gce/scripts/startup.sh`, this runs **once** when the VM boots:

```bash
# What it does:
1. Updates system packages
2. Installs Incus
3. Initializes Incus (creates storage pool, network) — the pool's driver is a
   tenant-isolation decision, see [Backend storage-driver selection](BACKEND-STORAGE-DRIVER.md)
4. Loads kernel modules (overlay, br_netfilter for Docker)
5. Configures sysctl
6. Hardens SSH
7. Creates admin users
8. Sets up systemd service for container auto-start
```

**You don't run this manually** - Terraform does it automatically.

### Containarium CLI

The `containarium` binary you install:

```bash
# What it does:
containarium create alice
  1. Creates LXC container via Incus API
  2. Starts the container
  3. Waits for network to be ready
  4. Runs apt-get update && apt-get install (Docker, SSH, etc.)
  5. Creates user alice with sudo
  6. Adds SSH keys
  7. Configures auto-start
  8. Returns IP address
```

**You run this** for each user you want to create.

---

## Common Questions

### Q: Do I need to create LXC containers manually?

**A: NO!** The `containarium create` command does it all automatically.

You do **NOT** need to run:
- ❌ `incus launch ubuntu:24.04`
- ❌ `incus config set ...`
- ❌ `incus exec ... apt-get install`

Just run:
- ✅ `containarium create alice --ssh-key ~/.ssh/alice.pub`

### Q: Do I need to install Incus manually?

**A: NO!** Terraform's startup script installs Incus automatically.

When you SSH to the jump server, Incus is already:
- ✅ Installed
- ✅ Initialized
- ✅ Network configured (incusbr0, 10.0.3.0/24)
- ✅ Ready to create containers

### Q: Do I need to copy the binary every time?

**A: NO!** Only once per jump server.

After the first install, you can create unlimited containers:
```bash
sudo containarium create user1
sudo containarium create user2
sudo containarium create user3
# ... etc
```

### Q: What if I update the containarium code?

**A: Rebuild and re-copy the binary:**

```bash
# On local machine
make build-linux

# Copy to jump server
scp bin/containariumd-linux-amd64 admin@198.51.100.11:/tmp/
ssh admin@198.51.100.11 "sudo mv /tmp/containariumd-linux-amd64 /usr/local/bin/containariumd && sudo chmod +x /usr/local/bin/containariumd && sudo ln -sf /usr/local/bin/containariumd /usr/local/bin/containarium"
```

Existing containers are NOT affected.

### Q: Can I automate the binary deployment?

**A: YES!** Add it to Terraform:

In `terraform/gce/main.tf`, add a `null_resource`:

```hcl
resource "null_resource" "deploy_containarium" {
  depends_on = [google_compute_instance.jump_server]

  provisioner "local-exec" {
    command = <<-EOT
      sleep 30  # Wait for instance to be ready
      scp -o StrictHostKeyChecking=no bin/containariumd-linux-amd64 admin@${google_compute_address.jump_server_ip.address}:/tmp/
      ssh -o StrictHostKeyChecking=no admin@${google_compute_address.jump_server_ip.address} "sudo mv /tmp/containariumd-linux-amd64 /usr/local/bin/containariumd && sudo chmod +x /usr/local/bin/containariumd && sudo ln -sf /usr/local/bin/containariumd /usr/local/bin/containarium"
    EOT
  }
}
```

**But** you need to build the binary first with `make build-linux` before running `terraform apply`.

---

## Checklist: First Deployment

Use this checklist for your first deployment:

```
Infrastructure:
□ Edited terraform.tfvars with project_id, SSH keys, allowed IPs
□ Ran terraform init
□ Ran terraform apply
□ Saved jump server IP addresses from output

CLI Installation:
□ Ran make build-linux on local machine
□ Copied binary to jump server(s) with scp
□ Moved to /usr/local/bin/containariumd on jump server (symlinked as containarium for compat)
□ Verified: containariumd version works
□ Verified: sudo incus list shows no containers

Container Creation:
□ Decided user distribution across servers
□ Created first test container: sudo containarium create alice
□ Verified container is running: sudo containarium list
□ Got container IP: sudo containarium info alice

User Access:
□ Configured ~/.ssh/config with ProxyJump
□ Tested SSH: ssh alice@<container-ip> (from jump server)
□ Tested SSH with ProxyJump: ssh my-dev (from laptop)
□ Verified Docker works: docker run hello-world
□ Verified sudo works: sudo apt update

Documentation:
□ Documented jump server IPs for team
□ Created user onboarding guide with SSH config
□ Set up container request process
```

---

## Quick Reference Commands

**On your local machine:**
```bash
# Deploy infrastructure
cd terraform/gce && terraform apply

# Build CLI
make build-linux

# Copy to server
scp bin/containariumd-linux-amd64 admin@<ip>:/tmp/
```

**On jump server:**
```bash
# Install CLI (one-time)
sudo mv /tmp/containariumd-linux-amd64 /usr/local/bin/containariumd
sudo chmod +x /usr/local/bin/containariumd
sudo ln -sf /usr/local/bin/containariumd /usr/local/bin/containarium

# Create containers
sudo containarium create alice --ssh-key ~/.ssh/alice.pub
sudo containarium create bob --ssh-key ~/.ssh/bob.pub

# Manage containers
sudo containarium list
sudo containarium info alice
sudo containarium delete alice

# Direct Incus access (if needed)
sudo incus list
sudo incus exec alice-container -- bash
```

**User's machine:**
```bash
# SSH to container (via ProxyJump)
ssh my-dev

# Or direct (from jump server)
ssh alice@10.0.3.100
```

---

## Next Steps

After successful deployment:

1. **Create containers for all users** on their assigned jump servers
2. **Distribute SSH configs** to users
3. **Monitor resources**: `sudo incus list` on each jump server
4. **Set up backups**: GCE snapshots run automatically (if enabled)
5. **Scale when needed**: Add more jump servers with `jump_server_count = 5`

---

**That's it!** You now have a complete understanding of the deployment workflow.

**Summary**: Terraform creates infrastructure → You copy containarium binary → You create containers → Users SSH to their containers!
