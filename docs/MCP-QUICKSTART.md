# MCP Quick Start Guide

Get Claude Desktop controlling your Containarium containers in 5 minutes!

## Prerequisites

- Containarium installed and running
- Claude Desktop installed
- Basic terminal access

## Step 1: Start Containarium with REST API (2 min)

```bash
# On your Containarium server. The installer already creates this file; the
# `test -s` guard keeps it, because replacing a secret invalidates every token.
sudo mkdir -p /etc/containarium
sudo sh -c 'test -s /etc/containarium/jwt.secret ||
  (umask 077; openssl rand -base64 48 > /etc/containarium/jwt.secret)'

# Skip this if the daemon already runs as a service with this secret file.
sudo containariumd daemon --rest --jwt-secret-file /etc/containarium/jwt.secret
```

Keep this terminal open!

## Step 2: Generate a Scoped Token (1 min)

In a **new terminal** on the same host:

```bash
mkdir -p ~/.containarium
(umask 077 && sudo containarium token generate \
  --username testuser --roles user \
  --scopes containers:read,containers:write \
  --expiry 168h \
  --secret-file /etc/containarium/jwt.secret \
  --raw > ~/.containarium/mcp-token)
```

This token can create and manage the boxes of the user `testuser`, which is all
this guide needs, and expires after 7 days. For other recipes and for rotation,
see [Token roles and scopes](MCP-INTEGRATION.md#token-roles-and-scopes).

## Step 3: Build MCP Server (1 min)

```bash
# Build the MCP server
make build-mcp

# Install it (optional - or just use bin/mcp-server)
sudo make install-mcp
```

## Step 4: Configure Claude Desktop (1 min)

### Find your config file:

- **macOS/Linux**: `~/.config/claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

### Edit or create the file:

```json
{
  "mcpServers": {
    "containarium": {
      "command": "/usr/local/bin/mcp-server",
      "env": {
        "CONTAINARIUM_SERVER_URL": "http://localhost:8080",
        "CONTAINARIUM_JWT_TOKEN_FILE": "/home/yourname/.containarium/mcp-token"
      }
    }
  }
}
```

**Use the absolute path of the file from Step 2** (`~` is not expanded). On
Windows the server rejects token files, so set `CONTAINARIUM_JWT_TOKEN` to the
token itself instead.

**If using local build** (not installed):
```json
{
  "mcpServers": {
    "containarium": {
      "command": "/Users/yourname/path/to/Containarium/bin/mcp-server",
      "env": {
        "CONTAINARIUM_SERVER_URL": "http://localhost:8080",
        "CONTAINARIUM_JWT_TOKEN_FILE": "/Users/yourname/.containarium/mcp-token",
        "CONTAINARIUM_DEBUG": "true"
      }
    }
  }
}
```

## Step 5: Restart Claude Desktop

1. **Quit** Claude Desktop completely (Cmd+Q on Mac)
2. **Reopen** Claude Desktop
3. Wait for it to fully load

## Step 6: Test It! 🎉

Open Claude Desktop and try these commands:

### Test 1: Create a Container
```
Create a development container for user testuser with 4 CPU cores and 8GB of memory
```

Claude should respond with:
```
✅ Container created successfully!

Name: testuser-container
Username: testuser
State: Running
IP Address: 10.0.3.100
CPU: 4
Memory: 8GB
Disk: 50GB

Container testuser-container created successfully
```

### Test 2: List Containers
```
Show me all containers
```

Claude should list all your containers with details.

### Test 3: Get Container Details
```
Show me details about testuser's container
```

Claude will display complete container information.

### Test 4: Get Metrics
```
What are the resource metrics for all containers?
```

Claude will show CPU, memory, disk, and network usage.

### Test 5: Cleanup
```
Delete the testuser container
```

## Troubleshooting

### "I don't have tools to manage containers"

**Problem**: Claude doesn't see the MCP server

**Solutions**:
1. ✅ Did you **restart** Claude Desktop after editing config?
2. ✅ Check config file path is correct
3. ✅ Validate JSON syntax:
   ```bash
   cat ~/.config/claude/claude_desktop_config.json | jq .
   ```
4. ✅ Check MCP server binary exists:
   ```bash
   ls -la /usr/local/bin/mcp-server
   # or
   ls -la /path/to/your/bin/mcp-server
   ```

### "Connection refused"

**Problem**: Can't connect to Containarium REST API

**Solutions**:
1. ✅ Is the daemon running?
   ```bash
   ps aux | grep containarium
   ```
2. ✅ Is it listening on port 8080?
   ```bash
   curl http://localhost:8080/health
   # Should return: {"status":"healthy"}
   ```
3. ✅ Check firewall isn't blocking port 8080

### "Invalid token" / "Unauthorized"

**Problem**: JWT token authentication failed

**Solutions**:
1. ✅ Token and daemon using same secret?
   - Daemon: `--jwt-secret-file /etc/containarium/jwt.secret`
   - Token: `--secret-file /etc/containarium/jwt.secret`
   - `CONTAINARIUM_JWT_SECRET`, if set on the daemon, overrides the file
2. ✅ Token not expired?
   ```bash
   # Check expiry (should be a future timestamp)
   cut -d'.' -f2 ~/.containarium/mcp-token | base64 -d | jq .exp
   ```
3. ✅ Generate a fresh token with matching secret

### View Logs

Enable debug mode and check logs:

**Config with debug:**
```json
{
  "mcpServers": {
    "containarium": {
      "command": "/usr/local/bin/mcp-server",
      "env": {
        "CONTAINARIUM_SERVER_URL": "http://localhost:8080",
        "CONTAINARIUM_JWT_TOKEN_FILE": "/home/yourname/.containarium/mcp-token",
        "CONTAINARIUM_DEBUG": "true"
      }
    }
  }
}
```

**Find logs:**
- macOS: `~/Library/Logs/Claude/`
- Linux: `~/.local/state/claude/logs/`
- Windows: `%APPDATA%\Claude\logs\`

## What's Next?

### Try More Commands

```
Resize testuser's container to 100GB disk

How much CPU is testuser's container using?

Stop testuser's container

Start testuser's container again
```

Acting on other users, or asking for system information, needs a token with the
`admin` role. See [Token roles and scopes](MCP-INTEGRATION.md#token-roles-and-scopes).

### Production Setup

For production use:
1. Use strong JWT secret: `openssl rand -base64 48`, kept in a file
2. Use HTTPS for REST API
3. Mint a [scoped token](MCP-INTEGRATION.md#token-roles-and-scopes) and [rotate](MCP-INTEGRATION.md#expiry-and-rotation) it
4. Secure token storage (a `0600` token file, not the client config)
5. Enable rate limiting

See [MCP-INTEGRATION.md](MCP-INTEGRATION.md) for production deployment guide.

### Learn More

- **Full Documentation**: [MCP-INTEGRATION.md](MCP-INTEGRATION.md)
- **Available Tools**: See tool list in main docs
- **Security Best Practices**: See security section
- **Troubleshooting**: Comprehensive troubleshooting guide

## Need Help?

- **Issues**: [GitHub Issues](https://github.com/footprintai/containarium/issues)
- **Discussions**: [GitHub Discussions](https://github.com/footprintai/containarium/discussions)
- **Documentation**: [docs/](.)

---

**Enjoy managing containers with Claude! 🚀**
