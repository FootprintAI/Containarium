# Multi-Backend Peer Architecture

The peer system allows a single Containarium deployment to manage containers across multiple backend hosts. The primary daemon (on the GCP spot VM) aggregates containers from all backends, forwarding operations to the correct host transparently.

## Overview

```
┌──────────────────────────────────────────────────────────────────┐
│                    Users (SSH / HTTP / WebSocket)                  │
└───────────────────────────┬──────────────────────────────────────┘
                            │
                            ▼
┌──────────────────────────────────────────────────────────────────┐
│              Sentinel VM (always-on, public IP)                    │
│              Port 22: sshpiper (routes by username)                │
│              Port 443: ConnMux (HTTPS + tunnel multiplexing)      │
│              Port 8888: binary server + peer API proxy            │
│                                                                    │
│              Loopback aliases per tunnel backend:                  │
│                127.0.0.x:20022 → tunnel → backend SSH             │
│                127.0.0.x:8080  → tunnel → backend API             │
└───────────┬──────────────────────────────┬───────────────────────┘
            │ VPC internal                 │ yamux tunnel (outbound)
            ▼                              ▼
┌────────────────────────┐    ┌──────────────────────────────────┐
│ GCP Spot VM (primary)  │    │ Bare Metal / Remote Host          │
│ • Same VPC as sentinel │    │ • Behind firewall / NAT           │
│ • Runs primary daemon  │    │ • Runs daemon (--standalone)      │
│ • Aggregates all peers │    │ • Runs tunnel client              │
│ • Hosts WebUI + API    │    │ • Connects outbound to :443       │
│ • Direct IP reachable  │    │ • IP not reachable from sentinel  │
│                        │    │                                    │
│  Incus containers:     │    │  Incus containers:                │
│  ├─ erin-container     │    │  ├─ test-4090-container (GPU)     │
│  ├─ api-container      │    │  └─ ml-training-container         │
│  └─ devbox-container   │    │                                    │
└────────────────────────┘    └──────────────────────────────────┘
```

## Peer Discovery

The primary daemon discovers peers via the sentinel's `/sentinel/peers` endpoint (polled every 30 seconds). Each tunnel-connected backend appears as a peer with a proxy path through the sentinel.

```go
// PeerPool auto-discovers tunnel backends from sentinel
pool := NewPeerPool("spot-vm-id", "https://sentinel:8889", nil, "")
pool.StartDiscovery(ctx)
```

Peer addresses follow the format: `sentinel-host:8889/peer/{backend-id}`

> **Not supported yet: daemon calls to discovered peers (#4102).** The
> sentinel's `/peer/` proxy accepts only the sentinel admin secret, which is
> the control plane's credential. A daemon does not hold it and does not sign
> its peer calls, so every call a daemon makes to a sentinel-discovered peer
> (container listing, forwarded operations, terminals) is refused with 401,
> on http and https alike. Such peers show up as unreachable. The control
> plane still drives tunnel-joined backends through `/peer/`, and static
> `--peers` entries are not affected.
>
> Do not work around this by giving daemons the admin secret: it also
> unlocks the sentinel's token, cordon, ingress-binding, ban and profiling
> routes. Support is planned through per-backend mTLS on `/peer/`, once
> sentinel-issued peer certificates are bound to the caller's identity
> (#4142).

## Static Peers

A backend that is not tunnel-joined can be added by hand with `--peers`:

```bash
containarium daemon --peers 10.0.0.12:8080                  # keyed by its address
containarium daemon --peers backend-b=10.0.0.12:8080        # keyed by an explicit id
```

A peer on another host also needs TLS or `--insecure-peer-http`: see [Plain HTTP to a static peer](#plain-http-to-a-static-peer).

An address-only peer is keyed by its address. That is enough to list and forward operations, but not to **move** containers to it: `move --target <id>` takes the peer's key and then requires an incus remote with that same name, and a remote name cannot contain a colon.

To move containers to a static peer, give it an id and register the matching remote on the source host:

```bash
containarium daemon --peers backend-b=10.0.0.12:8080       # source daemon
incus remote add backend-b https://10.0.0.12:8443 --token <trust-token>
containarium move <user> --target backend-b
```

An id is letters, digits, `.`, `_` or `-`, starting with a letter or digit, and cannot start with `tunnel-` (reserved for sentinel-discovered peers, which discovery removes when the sentinel stops listing them). That is a safe subset of what incus allows in a remote name, so a remote named outside it cannot be matched. An IPv6 address needs brackets: `backend-b=[::1]:8080`.

The daemon refuses to start on a malformed `id=` entry, two peers that share an id, one address listed under two ids, or an id equal to its own backend id. A blank entry (a trailing comma) is ignored, and an entry repeated exactly is collapsed. The port of an `id=` entry must be a number from 1 to 65535. Sentinel discovery never removes a static peer or rewrites its address, even if the sentinel lists the same id.

### Health and what works

The daemon probes each static peer itself, with `GET /health` on the peer's address, at startup and then every 30 seconds. No sentinel is needed, and with one the probe still runs: the sentinel's opinion of a static peer is not used.

- **Healthy**: the peer answered with a daemon health status and has finished starting. The operations under [Operation Routing](#operation-routing) reach it: its boxes are listed with the local ones, and reads, deletes and the other forwarded calls go to it. Forwarded calls carry the caller's token, so the peer must accept tokens issued by this daemon (the same JWT secret).
- **Down** (no answer within 5 seconds, an error, an answer that is not a daemon's health status, or still starting): the peer is skipped and reported as unreachable with the reason `static peer is not passing this daemon's health checks`. Its boxes are missing from the list, which names the peer as unreachable. An operation that searches the peers for its box, such as start, stop, resize or delete, and does not find it says a backend is unreachable, not that the box does not exist. Get Container does not say so: it can answer not found for a box on a peer that is down.
- **Refused** (plain HTTP to another host without the opt-in, see [Plain HTTP](#plain-http-to-a-static-peer)): handled as a peer that is down, with a reason that names `--insecure-peer-http`. Nothing is sent to it, not even the probe.
- **Back**: the next probe that succeeds puts it back in use. No restart is needed.

A static peer has no pool tag, so a create that names only a `pool` is never placed on it. Name the peer with `backend_id` instead.

### Plain HTTP to a static peer

Without sentinel certificates, calls to a static peer, including the caller's token, would use plain HTTP. The daemon refuses that for an address off its own host, as it does for a sentinel-discovered peer. A loopback address (`localhost`, `127.0.0.0/8`, `::1`) needs nothing. For any other address, either:

- **Use TLS.** Give this daemon and the peer a sentinel-issued certificate ([peer mTLS](security/PHASE-0-OPERATOR-RUNBOOK.md#step-b-enable-peer-mtls-phase-05)); calls to static peers then use HTTPS. That certificate names only the peer's backend id, so the host in the `--peers` address must be that id, in a form this daemon can resolve. An IP address does not pass the check.
- **Accept plain HTTP** with `--insecure-peer-http` (`CONTAINARIUM_INSECURE_PEER_HTTP=1`). Tokens and terminal traffic then cross the network unencrypted, so use it only on a network you trust. It applies to every peer of this daemon.

```bash
containarium daemon --peers backend-b=10.0.0.12:8080 --insecure-peer-http
```

## Backend Health

`ListBackends` (`GET /v1/backends`, `containarium backends list`, the MCP `list_backends` tool) reports `healthy` for every backend and, when it is false, `unhealthy_reason` (#3722). Both come from the same inputs, so `healthy` is true exactly when the reason is `BACKEND_UNHEALTHY_REASON_UNSPECIFIED`.

| Reason | Backend | Meaning | CLI `HEALTH` |
|---|---|---|---|
| `NO_RECENT_HEARTBEAT` | peer | The peer was healthy, and its health checks (the sentinel's, or this daemon's own for a static `--peers` entry) no longer pass. `last_seen_at` is when it was last healthy. | `✗ no heartbeat` |
| `NEVER_SEEN` | peer | The peer has not been healthy since this daemon started tracking it: the sentinel listed it as unhealthy from the start, or it is a static `--peers` entry that has not passed this daemon's own health check yet. `last_seen_at` is empty. | `✗ never seen` |
| `DRIVER_ERROR` | local | The Incus liveness probe failed or did not answer within `CONTAINARIUM_LOCAL_HEALTH_TIMEOUT`, and no probe succeeded within the grace window. See [the local health probe](CPU-CAPACITY-ADMISSION.md#the-local-health-probe-on-a-busy-host-2317). | `✗ driver error` |

An unhealthy backend with no reason (a bare `✗` in the CLI) comes from a daemon that predates the field: the reason is unknown.

## Operation Routing

All container operations follow the same pattern:

1. Try the operation locally
2. On failure (container not found), search all healthy peers
3. Forward the request to the peer that owns the container

The peer handles a forwarded get, delete, debug, box-hook read or refresh, start, stop, resize, disk cleanup, collaborator call or terminal itself. It does not ask its own peers or send the request on, so two daemons that list each other do not keep asking each other. A box that only a peer's own peer has is therefore not reached: list that backend as a peer of this daemon too.

### One user with boxes on two backends

A read and a delete choose the box by the same rule:

1. The box on the daemon that is asked, if it has one.
2. Otherwise the last create this daemon sent to a backend decides. A box listed elsewhere that is known to be newer than that create replaces it; beside boxes known to be older, the create's own box is meant. A box is older when it was listed before the create was sent, or when its creation time says so; newer when its creation time says so.
3. Otherwise the box the only listing backend has.

When it cannot be told whether a box listed elsewhere is older or newer than the create, a read reports the create, and a delete is refused, with `force` too.

If several backends list a box and none of these decides, a read answers the same one each time, and a delete is refused: nothing is removed, and the error names the backends. This includes one box seen twice. A peer answers another daemon with its own boxes only, but a peer on an older version may still list the boxes of its own peers too. Backend ids are each daemon's own names, so the daemon cannot prove that two entries are the same box. It holds with a create to compare with as well: a read then takes such an entry for the box of the backend it names, but a delete is refused unless the entry is known to be older than the create. A delete is also refused when:

- the backend the last create was sent to cannot be reached, and the box another backend lists is not known to be older or newer;
- another delete was sent to a different backend, and is still running or ended in the last 10 minutes, with no create since. A repeated request must not remove the box that is left. A delete that found no box, or that the peer answered with a client error (4xx, except a timeout), does not count; one that failed in any other way may still have removed the box, and counts. Deletes that name a backend, and those the daemon makes itself, such as an expired TTL, do not count.

**One delete can remove two boxes.** While an older create of the user still runs on this daemon and a newer one was accepted by a peer, a read reports the older one as creating. A delete then ends that older create, and removes the box it has already made here as well as the newer create's box on its peer. It is refused before anything is removed if the peer gives no usable answer, or if another backend lists a box that could be the one meant; name this daemon to remove only the box here. It is refused in the same way when there is no box here yet, unless the box listed elsewhere is known to be newer than the newer create: that box is then the one deleted. `force` also still removes a box known to be older than the newer create when that create's peer gives no usable answer. If the newer create left nothing, the delete ends only the older one and leaves every box on other backends that is not known to be newer; while a backend cannot be listed and there is no box here yet, it is an error instead and ends nothing: try again once that backend answers, or name this daemon to end only the older create. A delete that is refused, here or by a peer, does not end an older create that finishes meanwhile, and the same delete sent again still knows which box is the newer one. The same delete sent again within 10 minutes does not reach those boxes either. If the box here is gone and the peer then fails to delete its own, the error says so, and the same delete sent again finishes on that peer.

**When an older create goes on after a delete.** A create that finishes while deletes of the same user run waits for those that arrived before it finished, because one that is refused must not end it. It waits until each of them has deleted the box here or has its answer, not for the cleanup after that (routes, host account, collaborators), and not for deletes that arrive later: those find the finished box and remove it themselves. Only if another create on this backend is under way, or has made the box, does a cancelled create wait for the cleanup too, before it decides whether the box is its own. A new asynchronous create of the user is refused as already in progress until the cleanups of those deletes have ended.

If the daemon has a box of the user and cannot delete it, or cannot tell whether it has one, that error is the answer and no peer is asked.

To delete one of the boxes, name its backend:

```bash
containarium delete alice --backend-id backend-b --server <daemon>
```

The API field is `backend_id` (`DELETE /v1/containers/alice?backend_id=backend-b`). A named delete touches no other backend: the peer is told to stay with its own box, and "not found" is the answer if it has none itself. On a Kubernetes daemon, `k8s`, the backend its list shows, names that daemon.

**Upgrade the peers before you use `backend_id`.** A daemon that predates the field ignores it. Until then, naming a backend that itself has peers can delete a box on one of those.

While the backend of a newer create gives no usable answer and a box listed elsewhere is known to be older, a read is an error, also once that create has finished, and a delete is refused. With `force` the delete removes that older box only: the newer create is not cancelled, and may still have or build a box.

Any other backend being unreachable does not stop a delete. When the delete goes to a peer, the reply names the backends that were not checked; a delete of the daemon's own box asks no peer, except in the case of two boxes above. A peer that answers with an HTTP error counts as unreachable, so deleting a box that no backend lists then says "cannot confirm", not "not found". What the daemon knows about earlier creates and deletes is in memory, so after a restart two boxes that could be told apart before are refused. Operations other than get and delete do not use this rule: with two boxes they act on the first one found ([#4868](https://github.com/FootprintAI/Containarium/issues/4868)). The web UI cannot name a backend yet ([#4867](https://github.com/FootprintAI/Containarium/issues/4867)).

### Supported Peer Operations

| Operation | Method | Peer Path |
|---|---|---|
| List Containers | Fan-out GET | `/v1/containers` (all peers) |
| Create Container | POST | `/v1/containers` (target peer by `backend_id`) |
| Get Container | GET | `/v1/containers/{username}` |
| Delete Container | DELETE | `/v1/containers/{username}` |
| Debug Container | GET | `/v1/containers/{username}/debug` |
| Read Box Hook | GET | `/v1/containers/{username}/box-hook` |
| Refresh Box Hook | POST | `/v1/containers/{username}/box-hook:refresh` |
| Start/Stop | POST | `/v1/containers/{username}/start\|stop` |
| Resize | PUT | `/v1/containers/{username}/resize` |
| Cleanup Disk | POST | `/v1/containers/{username}/cleanup-disk` |
| Add Collaborator | POST | `/v1/containers/{owner}/collaborators` |
| Remove Collaborator | DELETE | `/v1/containers/{owner}/collaborators/{collab}` |
| List Collaborators | GET | `/v1/containers/{owner}/collaborators` |
| Terminal (WebSocket) | WS | `/v1/containers/{username}/terminal` |
| System Info | GET | `/v1/backends/{id}/system-info` |

### List Containers (fan-out)

The primary daemon merges local containers with results from all healthy peers. Each container is tagged with `backend_id` so the UI can display which host it runs on.

```
Primary daemon                    Peer (tunnel backend)
     │                                  │
     ├─ List local containers           │
     ├─ GET /v1/containers ────────────►│
     │◄──── [{name, state, ...}] ──────┤
     ├─ Tag each with backend_id        │
     └─ Merge and return all            │
```

### Terminal WebSocket Proxy

Terminal sessions for peer containers are proxied at the WebSocket level:

```
Browser  ─ws─►  Gateway  ─ws─►  Peer (via sentinel tunnel)
                   │
                   ├─ PeerTerminalProxy.PeerTerminalURL(username)
                   │  → "ws://sentinel:8888/peer/{id}/v1/containers/{user}/terminal"
                   │
                   └─ Bidirectional WebSocket bridge (client ↔ peer)
```

## SSH Access

SSH access works through sshpiper on the sentinel, which routes connections by username to the correct backend host.

### Connection Flow

```
Client                  Sentinel (sshpiper)           Backend Host
  │                          │                            │
  ├─ ssh user@sentinel ─────►│                            │
  │                          ├─ Match username in config   │
  │                          ├─ Route to backend:          │
  │                          │   Same VPC: host:22         │
  │                          │   Tunnel:   127.0.0.x:20022 │
  │                          │   K8s node: host:<ssh_port> │
  │                          ├─ Auth with upstream key ───►│
  │                          │                            ├─ sshd accepts key
  │                          │                            ├─ containarium-shell
  │                          │                            ├─ incus exec {user}-container
  │◄─── interactive shell ───┤◄───────────────────────────┤
```

### K8s-runtime backends: a second gateway hop

An LXC backend runs its own sshd on the routed port (22, or 20022 through a
tunnel). A **K8s-runtime node** has no per-box sshd on the host — boxes are
pods, reached through an *in-cluster* sshpiper. So the sentinel forwards to
that node's gateway ingress rather than to :22, and the chain grows a hop:

```
agent ──agent key──▶ sentinel sshpiper ──sentinel upstream key──▶
    node in-cluster sshpiper (NodePort/LB) ──node upstream key──▶ box pod → agent-box MCP
```

Each key is scoped to one hop (a leak reaches one hop, not the cluster). The
mechanism reuses the existing sentinel plumbing:

- The node's daemon advertises its gateway SSH ingress in the
  `/authorized-keys` response (`ssh_port`); keysync routes `username →
  <backend>:<ssh_port>` instead of assuming :22. Absent/0 keeps the legacy
  22/20022 convention, so LXC backends and old daemons are unchanged.
- The node serves `/authorized-keys` from box metadata (the agent keys the
  K8s backend records per tenant) — there is no `/home` on a K8s node.
- When the sentinel pushes its upstream key, the node authorizes it at its
  in-cluster gateway (appended to every box's sshpiper Pipe), not in box home
  dirs. Requires gateway-upstream mode.

For a **tunnel-attached** K8s node, the tunnel must forward the advertised
gateway port to the in-cluster sshpiper Service's *reachable* address — a
LoadBalancer ingress, or `<nodeIP>:<NodePort>` (NodePorts aren't reliably
reachable on 127.0.0.1). Use `containarium tunnel --forward
<port>=<addr>`; the daemon logs the resolved target
(`ResolveGatewayDialTarget`: LB ingress first, else node InternalIP +
NodePort). See [TUNNEL-REVERSE-PROXY.md](TUNNEL-REVERSE-PROXY.md).

> **Username collisions** are resolved first-backend-wins (by backend-ID
> sort) — the same exposure the LXC multi-backend fleet has today. Box names
> are globally unique in practice, so this is a note, not a guard.

### containarium-shell

A login shell (`/usr/local/bin/containarium-shell`) installed on backend hosts that proxies SSH sessions into containers:

```bash
#!/bin/bash
USERNAME="$(whoami)"
CONTAINER="${USERNAME}-container"
# For command execution (ssh host "cmd"):
#   sudo incus exec $CONTAINER --mode non-interactive -- su - $USERNAME -c "$SSH_ORIGINAL_COMMAND"
# For interactive sessions:
#   sudo incus exec $CONTAINER -t -- su -l $USERNAME
```

Install with: `sudo bash scripts/setup-ssh-container-proxy.sh`

If the box is stopped, the wrapper runs `containariumd ssh-wake`, which asks the local daemon to start it over `/run/containarium-wake/wake.sock`. The daemon identifies the login from the socket's peer credentials and wakes only that login's box (a collaborator: the owner's box). A box on an operator hold stays stopped. If the daemon does not answer, the session is refused; there is no fallback to `incus start`. Sessions to a running box do not use the daemon.

A daemon upgrade does not update an installed wrapper. Re-run the script after upgrading, then `sudo systemctl restart containarium` if it reports that the wake socket is not served yet.

This replaces `/usr/sbin/nologin` for containarium users. The daemon auto-detects the wrapper at startup — if present, new users get `containarium-shell`; otherwise they get `nologin` (for legacy ProxyJump setups).

### SSH Config (Client)

```ssh-config
# All backends (recommended)
Host my-container
    HostName containarium.example.com
    User my-username
    IdentityFile ~/.ssh/my-key

# Legacy: ProxyJump with container IP (same-VPC backends only)
Host my-container
    HostName 10.0.3.100
    User my-username
    IdentityFile ~/.ssh/my-key
    ProxyJump jump-host
```

### Tunnel SSH Port (20022)

sshpiper binds `*:22` on the sentinel for user-facing SSH. The tunnel server cannot also bind port 22 on loopback aliases. Instead, it uses port 20022:

- Tunnel proxy: `127.0.0.x:20022` → yamux → remote backend port 22
- sshpiper config for tunnel users: `host: 127.0.0.x:20022`
- sshpiper config for VPC users: `host: 10.x.x.x:22` (direct)

## GPU Passthrough

Containers can request GPU passthrough via the `gpu` field in `CreateContainerRequest`. The GPU device is passed through to the Incus container using the Incus GPU device type.

### System Info GPU Detection

The `/v1/system/info` endpoint (and per-backend `/v1/backends/{id}/system-info`) reports GPU devices using proto enums:

```protobuf
enum GPUVendor {
  GPU_VENDOR_UNSPECIFIED = 0;
  GPU_VENDOR_NVIDIA = 1;
  GPU_VENDOR_AMD = 2;
  GPU_VENDOR_INTEL = 3;
}

enum GPUModel {
  GPU_MODEL_UNSPECIFIED = 0;
  GPU_MODEL_NVIDIA_RTX_4090 = 100;
  GPU_MODEL_NVIDIA_A100 = 200;
  GPU_MODEL_NVIDIA_H100 = 203;
  // ... (see proto/containarium/v1/config.proto for full list)
}

message GPUInfo {
  GPUVendor vendor = 1;
  GPUModel model = 2;
  string model_name = 3;    // raw driver string for unknown models
  string pci_address = 4;
  string driver_version = 5;
  string cuda_version = 6;
  int64 vram_bytes = 7;
}
```

GPU info is populated from Incus `GetServerResources().GPU.Cards`, with NVIDIA-specific enrichment from the `Nvidia` sub-struct (driver version, CUDA version, model name).

## Web UI

### Node Filter

When containers span multiple backends, the UI shows:
- **Search box**: Filter by container name, username, or IP
- **Node dropdown**: Filter by backend (only appears with 2+ backends)
- **Backend chip**: Each container card shows its `backendId`

### System Resources Card

A toggle button group lets users switch between backends to view per-host CPU, memory, disk, and GPU stats. Data is fetched from `/v1/backends/{id}/system-info`.

## Adding a New Backend

1. **Install Containarium** on the new host
2. **Run in standalone mode**: `containariumd daemon --standalone --rest --jwt-secret-file /etc/containarium/jwt.secret`
3. **Run tunnel client**: `containarium tunnel --sentinel-addr sentinel:443 --token <token> --spot-id <id> --ports 22,8080`
4. **Install containarium-shell**: `sudo bash scripts/setup-ssh-container-proxy.sh`
5. The sentinel auto-discovers the new backend within 30 seconds
6. Containers created with `backend_id: "<id>"` will be placed on the new host
