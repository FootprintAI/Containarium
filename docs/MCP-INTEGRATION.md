# Containarium MCP Integration

Enable Claude to directly create and manage LXC containers through natural language using the Model Context Protocol (MCP).

## What is MCP?

The **Model Context Protocol (MCP)** allows AI assistants like Claude to connect to external tools and services. With Containarium's MCP server, you can manage containers directly through Claude Desktop or the Claude API.

## Quick Start

### 1. Build the MCP Server

```bash
# Build for your platform
make build-mcp

# Or build for Linux (for deployment)
make build-mcp-linux

# Install to system (optional)
make install-mcp
```

### 2. Generate a Scoped Token

First, create the signing secret and start the daemon with the REST API:

```bash
# On your Containarium server. The installer already creates this file; the
# `test -s` guard keeps it, because replacing a secret invalidates every token.
sudo mkdir -p /etc/containarium
sudo sh -c 'test -s /etc/containarium/jwt.secret ||
  (umask 077; openssl rand -base64 48 > /etc/containarium/jwt.secret)'

# Skip this if the daemon already runs as a service with this secret file.
sudo containariumd daemon --rest --jwt-secret-file /etc/containarium/jwt.secret
```

Then, in a second terminal on the same host, mint a token for the agent. This
one can manage the boxes of the user `alice` and nothing else:

```bash
mkdir -p ~/.containarium
(umask 077 && sudo containarium token generate \
  --username alice --roles user \
  --scopes containers:read,containers:write \
  --expiry 168h \
  --secret-file /etc/containarium/jwt.secret \
  --raw > ~/.containarium/mcp-token)
```

The token is written to `~/.containarium/mcp-token`, readable only by you. If
the host has only the daemon binary, `containariumd token generate` is the same
command. If your MCP client runs on another machine, copy the file there and
keep it mode `0600`. For an agent that watches or manages more than one user's
boxes, see [Token roles and scopes](#token-roles-and-scopes).

### 3. Configure Claude Desktop

Add the MCP server to your Claude Desktop configuration:

**Location:** `~/.config/claude/claude_desktop_config.json` (Linux/macOS)
or `%APPDATA%\Claude\claude_desktop_config.json` (Windows)

```json
{
  "mcpServers": {
    "containarium": {
      "command": "/usr/local/bin/mcp-server",
      "env": {
        "CONTAINARIUM_SERVER_URL": "http://your-containarium-server:8080",
        "CONTAINARIUM_JWT_TOKEN_FILE": "/home/<you>/.containarium/mcp-token"
      }
    }
  }
}
```

Use an absolute path: `~` is not expanded here. On Windows the server rejects
token files (its permission check needs Unix mode bits), so set
`CONTAINARIUM_JWT_TOKEN` to the token itself and replace it before it expires.

**For local testing:**
```json
{
  "mcpServers": {
    "containarium": {
      "command": "/Users/yourusername/Workspaces/Containarium/bin/mcp-server",
      "env": {
        "CONTAINARIUM_SERVER_URL": "http://localhost:8080",
        "CONTAINARIUM_JWT_TOKEN_FILE": "/Users/yourusername/.containarium/mcp-token",
        "CONTAINARIUM_DEBUG": "true"
      }
    }
  }
}
```

### 4. Restart Claude Desktop

Restart Claude Desktop to load the new MCP server configuration.

### 5. Test It!

Open Claude Desktop and try:

```
Create a container for user alice with 4 CPU cores and 8GB memory
```

Claude will use the MCP server to create the container!

## Available Tools

The MCP server provides the following tools that Claude can use:

### Container Management

#### `create_container`
Create a new LXC container with specified resources.

**Parameters:**
- `username` (required): Username for the container
- `cpu`: CPU limit (e.g., "4" for 4 cores, default: "4")
- `memory`: Memory limit (e.g., "4GB", "2048MB", default: "4GB")
- `disk`: Disk limit (e.g., "50GB", "100GB", default: "50GB")
- `ssh_keys`: Array of SSH public keys (optional)
- `image`: Container image (default: "images:ubuntu/24.04")
- `enable_podman`: Enable Podman support (default: false; makes the box privileged where the daemon allows it, admin-only by default)

**Example prompts:**
- "Create a container for alice"
- "Create a container for bob with 8 CPU cores and 16GB memory"
- "Set up a development container for charlie with 100GB disk"

#### `list_containers`
List all containers with their status and resources.

**Example prompts:**
- "List all containers"
- "Show me all running containers"
- "What containers exist?"

#### `get_container`
Get detailed information about a specific container.

**Parameters:**
- `username` (required): Username of the container

**Example prompts:**
- "Show me details for alice's container"
- "Get information about bob's container"
- "What's the status of charlie's container?"

#### `delete_container`
Delete a container permanently.

**Parameters:**
- `username` (required): Username of the container to delete
- `force`: Force delete even if running (default: false)
- `backend_id`: Delete the box on this backend only. Needed when the user has a box on more than one backend and the delete is refused; the error names the backends

**Example prompts:**
- "Delete alice's container"
- "Remove bob's container and force stop it"
- "Clean up charlie's container"

#### `start_container`
Start a stopped container.

**Parameters:**
- `username` (required): Username of the container to start

**Example prompts:**
- "Start alice's container"
- "Boot up bob's container"

#### `stop_container`
Stop a running container.

**Parameters:**
- `username` (required): Username of the container to stop
- `force`: Force stop (kill) instead of graceful shutdown (default: false)

**Example prompts:**
- "Stop alice's container"
- "Shut down bob's container gracefully"
- "Force stop charlie's container"

### Connecting & Running Code on a Box

> **You do not need to know a hostname or set `CONTAINARIUM_SENTINEL_HOST`.**
> The daemon stamps every container's reachable SSH target into its
> `ssh_host` field (the sentinel the container belongs to, or empty for a
> direct deployment). `create_container` reports it, `get_container` returns
> it, and the tools below resolve it for you automatically. An agent never
> has to discover the host or fall back to the env var — that variable is
> only a last-resort override.

After `create_container`, the canonical flow to get code running on the box is:

```
create_container  →  read ssh_host (or just use the tools below)
       │
       ├─ connect (exec mode)  — run a command inside the box
       ├─ push                 — ship committed git history into the box
       └─ sync                 — mirror the working directory into the box
```

#### `connect`
Connect to a box, or run a single command inside it. The agent-native half
of `containarium connect` — it resolves the SSH target from the box's
`ssh_host`, authorizes a managed key, and either hands back a ready
`ssh user@host` invocation (config mode) or runs one command and returns its
stdout / stderr / exit code (exec mode). No PTY, so interactive sessions stay
CLI-only.

**Parameters:**
- `box` (required): Container/username to connect to
- `exec`: A command to run inside the box (omit for config mode — returns the ready `ssh` invocation)
- `user`, `host`: Optional overrides (default: the box's username / `ssh_host`)
- `session`: Optional tmux session name for state that persists across calls

**Example prompts:**
- "Run `uname -a` inside alice's box"
- "Show me the SSH command to reach bob's container"

#### `push`
Ship committed git history from the local repo into the box via `git bundle`
(atomic per commit; refuses a dirty tree unless `include_wip` is set).

**Parameters:**
- `username` (required): Target container
- `branch`, `include_wip`, `deploy_cmd`, `local_path`, `remote_path`: Optional
- `sentinel`: SSH host override — **default: the box's `ssh_host`**, resolved automatically

**Example prompts:**
- "Push my current branch into alice's box and run `make test`"

#### `sync`
Mirror the local working directory (including uncommitted + untracked files)
into the box. Delta-only on subsequent calls.

**Parameters:**
- `username` (required): Target container
- `delete`, `exclude`, `local_path`, `remote_path`: Optional
- `sentinel`: SSH host override — **default: the box's `ssh_host`**, resolved automatically

**Example prompts:**
- "Sync my working directory into bob's box, then run the tests"

> **If a tool reports it "could not resolve the SSH target":** call
> `get_container` and read its `ssh_host` — that is the host to reach. Pass it
> as the `sentinel` argument, or use `connect`. An empty `ssh_host` means a
> direct / no-sentinel deployment, where you reach the container at its IP
> (or set up an alias with `sync_ssh_config`). Setting
> `CONTAINARIUM_SENTINEL_HOST` is **not** required.

### Monitoring

#### `get_metrics`
Get runtime metrics (CPU, memory, disk, network) for containers.

**Parameters:**
- `username`: Username of specific container (optional, empty for all)

**Example prompts:**
- "Show metrics for all containers"
- "Get resource usage for alice's container"
- "How much CPU is bob using?"

#### `get_system_info`
Get information about the Containarium host system.

**Example prompts:**
- "Show system information"
- "What's the host system status?"
- "How many containers are running?"

## Example Workflows

### Create Multiple Containers

These examples act on several users, so they need the
[box manager](#box-manager) token (plus `ssh:write` and `code:write` for
*Run Code on a New Box*).

```
Create containers for alice, bob, and charlie.
Alice needs 8GB memory, Bob needs 4 CPU cores,
and Charlie needs standard settings.
```

Claude will execute three `create_container` calls with appropriate parameters.

### Monitor Resources

```
Show me resource usage for all containers and
tell me which one is using the most memory.
```

Claude will call `get_metrics` and analyze the results.

### Run Code on a New Box

```
Create a container for atc-crawler, push my current branch into it,
and run scripts/run_tests.sh inside the box.
```

Claude calls `create_container` (which reports the box's `ssh_host`), then
`push` and `connect` — both resolve the SSH target from `ssh_host`
automatically. No hostname, env var, or manual SSH config is needed. This is
the path to reach for whenever you want to *build or run* code on a box you
just created, rather than only manage its lifecycle.

### Container Lifecycle

```
1. Create a container for testuser
2. Wait a moment
3. Show me its status
4. Stop it
5. Delete it
```

Claude will execute the full workflow sequentially.

## Architecture

```
┌─────────────────┐
│ Claude Desktop  │
│   or Claude API │
└────────┬────────┘
         │ MCP Protocol (JSON-RPC over stdio)
         ▼
┌─────────────────┐
│  MCP Server     │
│  (mcp-server)   │
└────────┬────────┘
         │ HTTP + JWT Bearer Token
         ▼
┌─────────────────┐
│ Containarium    │
│   REST API      │
│  (port 8080)    │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Container Mgr   │
│  → Incus/LXC    │
└─────────────────┘
```

**Protocol Flow:**
1. **Claude → MCP Server**: JSON-RPC over stdin/stdout
2. **MCP Server → REST API**: HTTP requests with JWT authentication
3. **REST API → Container Manager**: Internal Go function calls
4. **Container Manager → Incus**: LXC API calls

## Configuration

### Environment Variables

The MCP server is configured through environment variables:

| Variable | Required | Description | Example |
|----------|----------|-------------|---------|
| `CONTAINARIUM_SERVER_URL` | Yes* | REST API base URL | `http://localhost:8080` |
| `CONTAINARIUM_JWT_TOKEN` | Yes** | JWT authentication token, captured once at startup | `eyJhbGci...` |
| `CONTAINARIUM_JWT_TOKEN_FILE` | Yes** | Path to a file holding the JWT; re-read on every request, so rotating the token is `mv newtoken oldpath` — no restart needed. Alternative to `CONTAINARIUM_JWT_TOKEN`; set at most one. | `/etc/containarium/mcp-token` |
| `CONTAINARIUM_DEBUG` | No | Enable debug logging | `true` or `false` |
| `CONTAINARIUM_KEYS_DIR` | No | Directory the server writes ephemeral SSH private keys to (from container-creation tools). Defaults to `$HOME/.containarium/keys`. | `/home/mcp/.containarium/keys` |

\* Optional only when `~/.containarium/credentials.json` (written by
`containarium login`) has a `default_server`.
\*\* One of `CONTAINARIUM_JWT_TOKEN` / `CONTAINARIUM_JWT_TOKEN_FILE` is
required unless that same credentials file supplies a token for the
resolved server.

### Token roles and scopes

A **role** decides *whose* resources a token reaches: without `admin`, it reaches
only the boxes of its own `--username`. A **scope** decides *which actions* it
can take, and the MCP server offers only the tools the token's scopes cover.

Always pass `--scopes`. A token minted without it is unrestricted.

#### Read-only observer

```bash
(umask 077 && sudo containarium token generate \
  --username alice --roles user \
  --scopes containers:read,security:read,routes:read,backups:read,network-policy:read \
  --expiry 168h \
  --secret-file /etc/containarium/jwt.secret \
  --raw > ~/.containarium/mcp-token)
```

It reads `alice`'s boxes and cannot change anything through the MCP tools. To
observe every user's boxes, use `--roles admin` with the same scopes.
`network-policy:read` lets even a non-admin token read every network policy, so
drop it if the agent does not need that.

#### Box manager

```bash
(umask 077 && sudo containarium token generate \
  --username box-manager --roles admin \
  --scopes containers:read,containers:write,routes:read,routes:write \
  --expiry 168h \
  --secret-file /etc/containarium/jwt.secret \
  --raw > ~/.containarium/mcp-token)
```

It creates, resizes, stops and deletes any user's boxes and publishes their
ports, but gets no tools for secrets, backups or token revocation. The `admin`
role is what allows `expose_port` and acting for other users; for an agent that
works on one user's boxes and publishes nothing, use `--roles user` and drop the
`routes:` scopes. Add only what the workflow needs: `ssh:write` for `connect`,
`code:write` for `push` and `sync`.

#### Tools that also need the admin role

Some tools need `admin` on the daemon whatever the scopes say, including
`expose_port`, `delete_route`, the passthrough-route tools, `get_system_info`,
`list_backends`, `get_backend`, `move_container`, and pentest and ZAP findings.

#### Scope for each tool

<!-- scope-table:begin -->
| Scope | MCP tools |
|---|---|
| `containers:read` | `check_for_updates`, `code_hook`, `compose_discover`, `compose_status`, `debug_container`, `get_backend`, `get_container`, `get_metrics_export`, `get_metrics`, `get_system_info`, `get_upgrade_status`, `list_backends`, `list_collaborators`, `list_containers`, `list_recipes`, `list_runners`, `network_tenant_capabilities` |
| `containers:write` | `add_collaborator`, `apply_box_skill_sets`, `backend_validate_gpu`, `code_hook_refresh`, `compose_disable`, `compose_enable`, `create_container`, `delete_container`, `deploy_recipe`, `move_container`, `provision_runners`, `remove_collaborator`, `remove_runner`, `resize_container`, `set_metrics_export`, `start_container`, `stop_container`, `toggle_auto_sleep`, `toggle_monitoring`, `upgrade_backend` |
| `secrets:read` | `get_secret`, `list_secrets` |
| `secrets:write` | `delete_secret`, `refresh_secrets`, `set_secret` |
| `kms:admin` | `kms_envelope_coverage`, `kms_migrate_to_envelope`, `kms_status` |
| `backups:read` | `list_backups` |
| `backups:write` | `create_backup`, `restore_backup`, `restore_box_backup` |
| `backups:verify` | `verify_backup` |
| `routes:read` | `list_passthrough_routes`, `list_routes` |
| `routes:write` | `add_passthrough_route`, `delete_passthrough_route`, `delete_route`, `expose_port` |
| `security:read` | `guardrail_policy_get`, `list_bad_destinations`, `list_miner_signatures`, `list_security_sentry_findings`, `network_guard_status`, `query_flow_history`, `security_file_policy_get`, `security_findings`, `security_process_policy_get`, `security_sentry_status`, `security_workspace_watch_get`, `zap_status` |
| `security:write` | `add_bad_destination`, `add_miner_signature`, `guardrail_dropin_trace`, `install_clamav`, `install_zap`, `remove_bad_destination`, `remove_miner_signature`, `resolve_security_sentry_finding`, `security_file_policy_set`, `security_process_policy_release`, `security_process_policy_set`, `security_remediate`, `security_scan`, `security_workspace_watch_set` |
| `code:write` | `code_attach`, `code_run`, `code_status`, `code_stop`, `push`, `sync` |
| `ssh:write` | `code_logs`, `code_pending`, `code_runs`, `connect`, `put_file`, `set_ssh_keys`, `sync_ssh_config`, `terminate_user_sessions` |
| `code:answer` | `code_answer` |
| `logs:read` | `box_logs` |
| `tokens:write` | `revoke_token` |
| `agents:read` | `crew_logs`, `list_agent_engines`, `list_agent_skills` |
| `agents:run` | `run_agent_skill` |
| `agents:call` | `call_agent` |
| `crews:read` | `list_crews` |
| `crews:run` | `run_crew` |
| `audit:read` | `audit_trace` |
| `network-policy:read` | `get_network_policy`, `get_virtual_patch`, `get_waf_policy`, `get_waf_status`, `list_network_policies`, `list_virtual_patches`, `list_waf_policies` |
| `network-policy:write` | `create_virtual_patch`, `delete_waf_policy`, `patch_tenant_access`, `remove_virtual_patch`, `set_waf_policy` |
| `code-egress:read` | `code_egress_policy` |
| `tracker:read` | `sprint_board`, `sprint_list`, `tracker_get_change`, `tracker_get_issue`, `tracker_list_issues` |
| `tracker:write` | `tracker_claim`, `tracker_comment`, `tracker_create_issue`, `tracker_set_labels`, `tracker_submit_change` |
| `tracker:admin` | `tracker_route_list` |
| `gateway:mint` | `mint_gateway_token` |
<!-- scope-table:end -->

`box_logs` also accepts `ssh:write`.

Routes outside the MCP tool list:

- The web terminal (`/v1/containers/<user>/terminal`) and the VM serial
  console (`/v1/containers/<user>/console-attach`) need `containers:write`.
  `ssh:write` alone does not open them, and a run token never does.
- The model-gateway provider-key RPCs (`containarium gateway key set|delete|status`)
  need `gateway:admin`. A token with no scopes claim also needs the `admin`
  role.

In strict-scope mode a token with no scopes claim is refused on all of these.

### Expiry and rotation

The daemon caps token lifetime at 720h (30 days) by default, and
`token generate` refuses a longer `--expiry`. To keep an agent working, rotate
the token file instead of asking for a longer lifetime. The MCP server re-reads
`CONTAINARIUM_JWT_TOKEN_FILE` on every request, so replacing the file needs no
restart. Run this before the old token expires, for example from a scheduled
job on the host that holds the secret:

```bash
(umask 077 && sudo containarium token generate \
  --username alice --roles user \
  --scopes containers:read,containers:write \
  --expiry 168h \
  --secret-file /etc/containarium/jwt.secret \
  --raw > ~/.containarium/mcp-token.new) \
  && mv ~/.containarium/mcp-token.new ~/.containarium/mcp-token
```

Rotating does not revoke the old token; it stays valid until it expires. See the
[operator security runbook](security/OPERATOR-SECURITY-RUNBOOK.md) to revoke one.

### Further hardening

- **Tool allow-list**: set `CONTAINARIUM_MCP_TOOLS` in the MCP server's
  environment to a comma-separated list of tool names or `prefix_*` globs, for
  example `list_containers,get_container,compose_*`. Only those tools are
  registered, on top of the scope check. An entry that matches nothing stops the
  server at startup.
- **Strict scopes**: set `CONTAINARIUM_STRICT_SCOPES=true` on the daemon to make
  its scope-checked APIs reject tokens that carry no scopes at all. Run
  `containarium token unscoped-report` first to see who still uses one.
- **Token lifecycle and leak response**: see the
  [operator security runbook](security/OPERATOR-SECURITY-RUNBOOK.md).

## Serving over HTTP

By default `mcp-server` talks over stdio. Set `CONTAINARIUM_MCP_HTTP_ADDR` to serve
Streamable HTTP instead, so that each user's MCP client sends its own token in
`Authorization: Bearer <token>`. In this mode:

- `CONTAINARIUM_SERVER_URL` is required.
- `CONTAINARIUM_MCP_TOOLS` is required, and may name only read-only tools.
- The server refuses to start if `CONTAINARIUM_JWT_TOKEN`,
  `CONTAINARIUM_JWT_TOKEN_FILE` or `CONTAINARIUM_DEBUG` is set.

```bash
export CONTAINARIUM_SERVER_URL='https://containarium.example.com'
export CONTAINARIUM_MCP_TOOLS='list_containers,get_container'
export CONTAINARIUM_MCP_HTTP_ADDR='127.0.0.1:8090'
mcp-server
```

A bare port, or an address with no host, listens on loopback.

### TLS

`mcp-server` serves plain HTTP only. On a loopback address that traffic stays on
the machine. **On any other address, put TLS in front**, with a reverse proxy or
load balancer: every request carries a user's bearer token. A proxy on the same
machine can forward to the loopback address, which needs no further setting.

To listen beyond loopback, for example behind a load balancer or inside a
container, set `CONTAINARIUM_MCP_HTTP_ALLOW_PLAINTEXT=true`. Without it the server
refuses to start. Setting it does not encrypt anything: it states that the network
between the TLS terminator and `mcp-server` is one you trust.

The `Origin` header is not yet checked (#4726).

## Security Considerations

### Token Security

- **Never commit tokens to git**: Keep JWT tokens in environment variables or secure config
- **Rotate tokens regularly**: Generate new tokens periodically
- **Keep expiry short**: rotate the token file rather than lengthening the lifetime
- **Restrict token scope**: pass `--scopes`, and add the `admin` role only when needed ([Token roles and scopes](#token-roles-and-scopes))

### Tool Annotations

Both MCP servers (the platform server and agent-box) publish `readOnlyHint`,
`destructiveHint`, `idempotentHint` and `openWorldHint` for every tool, so a
client can offer a read-only mode or ask before a destructive call.

They are hints to the client, not a security control. A client may ignore them.
What a token can do is decided by its scopes, which the server enforces, so give
an unattended agent a read-scoped token rather than relying on its read-only
mode.

Some tools that change nothing are still not marked read-only, for example
`get_secret`, which returns a secret value. Read-only tools that return logs or
file contents (`box_logs`, `code_logs`, `crew_logs`, `read_file`, `tail_log`)
return whatever the workload wrote there, which can include sensitive data.

### Network Security

- **Use HTTPS in production**: Don't expose REST API over HTTP in production
- **Firewall rules**: Restrict API access to authorized IPs
- **VPN/Private network**: Run API on private network if possible
- **Rate limiting**: Enable rate limiting on REST API

### Claude Desktop Security

- **Config file permissions**: Ensure config file is only readable by you
  ```bash
  chmod 600 ~/.config/claude/claude_desktop_config.json
  ```
- **Don't share config**: Never share your Claude Desktop config (contains secrets)

## Troubleshooting

### MCP Server Not Starting

**Error:** `CONTAINARIUM_SERVER_URL environment variable is required`

**Solution:** Check your Claude Desktop config:
```json
{
  "mcpServers": {
    "containarium": {
      "command": "/usr/local/bin/mcp-server",
      "env": {
        "CONTAINARIUM_SERVER_URL": "http://localhost:8080",  // ← Check this
        "CONTAINARIUM_JWT_TOKEN_FILE": "/home/<you>/.containarium/mcp-token"
      }
    }
  }
}
```

### Authentication Errors

**Error:** `API error (status 401): {"error": "invalid token", "code": 401}`

**Solutions:**
1. **Token expired**: Generate a new token
2. **Wrong secret**: Ensure token was generated with same secret as daemon
3. **Wrong token format**: Token should start with `eyJ`

**Error:** `scope required: ...` or `role required: admin`

The token is valid but too narrow for that tool. See
[Token roles and scopes](#token-roles-and-scopes).

**Verify token:**
```bash
# Check token expiry
echo "YOUR_TOKEN" | cut -d'.' -f2 | base64 -d 2>/dev/null | jq .exp

# Compare with current time
date +%s
```

### Connection Errors

**Error:** `request failed: dial tcp: connection refused`

**Solutions:**
1. **Daemon not running**: Start the daemon
   ```bash
   containariumd daemon --rest --jwt-secret-file /etc/containarium/jwt.secret
   ```
2. **Wrong port**: Check URL in MCP config matches daemon port
3. **Firewall blocking**: Check firewall rules allow connections

### Debug Mode

Enable debug logging to see all MCP protocol messages:

```json
{
  "mcpServers": {
    "containarium": {
      "command": "/usr/local/bin/mcp-server",
      "env": {
        "CONTAINARIUM_SERVER_URL": "http://localhost:8080",
        "CONTAINARIUM_JWT_TOKEN_FILE": "/home/<you>/.containarium/mcp-token",
        "CONTAINARIUM_DEBUG": "true"  // ← Enable debug
      }
    }
  }
}
```

View logs:
- **macOS**: `~/Library/Logs/Claude/`
- **Linux**: `~/.local/state/claude/logs/`
- **Windows**: `%APPDATA%\Claude\logs\`

### Claude Not Seeing Tools

**Symptoms:** Claude says "I don't have access to container management tools"

**Solutions:**
1. **Restart Claude Desktop**: Configuration changes require restart
2. **Check config syntax**: Validate JSON with `jq`:
   ```bash
   cat ~/.config/claude/claude_desktop_config.json | jq .
   ```
3. **Check MCP server path**: Ensure binary exists and is executable
   ```bash
   ls -la /usr/local/bin/mcp-server
   # Should show: -rwxr-xr-x
   ```

## Development

### Building from Source

```bash
# Clone repository
git clone https://github.com/footprintai/containarium.git
cd containarium

# Build MCP server
make build-mcp

# Binary location: bin/mcp-server
```

### Testing the MCP Server

**Test with manual input:**
```bash
export CONTAINARIUM_SERVER_URL="http://localhost:8080"
export CONTAINARIUM_JWT_TOKEN="your-token"
export CONTAINARIUM_DEBUG="true"

# Start MCP server
./bin/mcp-server

# Send JSON-RPC request (type or paste, then Ctrl+D):
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}

# Should respond with server info
```

**Test with Claude Desktop:**
1. Point config to local binary
2. Enable debug mode
3. Check logs for errors

### Adding New Tools

Edit `internal/mcp/tools.go`:

```go
func (s *Server) registerTools() {
    s.tools = []Tool{
        // ... existing tools ...
        {
            Name:        "new_tool",
            Description: "Description of what the tool does",
            InputSchema: map[string]interface{}{
                "type": "object",
                "properties": map[string]interface{}{
                    "param_name": map[string]interface{}{
                        "type": "string",
                        "description": "Parameter description",
                    },
                },
                "required": []string{"param_name"},
            },
            Handler: handleNewTool,
        },
    }
}

func handleNewTool(client *Client, args map[string]interface{}) (string, error) {
    // Implementation
    return "result", nil
}
```

## Production Deployment

### Recommended Setup

1. **Dedicated API Server**: Run REST API on dedicated server
2. **Scoped, short-lived token**: one per agent, [rotated](#expiry-and-rotation) through a token file
3. **Secure Token Storage**: keep the token in a `0600` file, not in the client config
4. **HTTPS**: Use HTTPS for REST API
5. **Monitoring**: Monitor API usage and errors

### Example Production Setup

**Server side:**
```bash
# Start the daemon with a persistent secret file (see step 2 of the Quick Start)
containariumd daemon --rest --address 0.0.0.0 --http-port 8080 \
  --jwt-secret-file /etc/containarium/jwt.secret

# Mint the agent's token, in another terminal
(umask 077 && sudo containarium token generate \
  --username mcp-production --roles admin \
  --scopes containers:read,containers:write \
  --expiry 168h \
  --secret-file /etc/containarium/jwt.secret \
  --raw > ~/.containarium/mcp-token)
```

**Client side (Claude Desktop):**
```json
{
  "mcpServers": {
    "containarium": {
      "command": "/usr/local/bin/mcp-server",
      "env": {
        "CONTAINARIUM_SERVER_URL": "https://containarium.company.com",
        "CONTAINARIUM_JWT_TOKEN_FILE": "/home/<you>/.containarium/mcp-token"
      }
    }
  }
}
```

## Roadmap

Future enhancements:

- [ ] **SSH Key Management**: Add/remove SSH keys via MCP
- [ ] **Container Resize**: Resize container resources
- [ ] **Snapshot Management**: Create/restore snapshots
- [ ] **Log Streaming**: Stream container logs to Claude
- [ ] **Terminal Access**: Interactive terminal via Claude
- [ ] **Bulk Operations**: Create/delete multiple containers at once
- [ ] **Template Support**: Use container templates
- [ ] **Resource Quotas**: Enforce user/team quotas

## Contributing

Contributions welcome! See [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines.

## License

Apache 2.0 - See [LICENSE](../LICENSE)

## Support

- **Documentation**: [docs/](.)
- **Issues**: [GitHub Issues](https://github.com/footprintai/containarium/issues)
- **Discussions**: [GitHub Discussions](https://github.com/footprintai/containarium/discussions)
