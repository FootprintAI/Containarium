# Containarium MCP Server

> **Manage LXC containers directly from Claude Desktop using natural language**

Control your Containarium infrastructure through conversational AI. Create, manage, monitor, and delete containers without leaving Claude.

## 🎯 What is Containarium?

[Containarium](https://github.com/footprintai/containarium) is a production-ready platform for running isolated Linux development environments using LXC containers. It enables you to:

- Run 50-250 containers on a single VM
- Save up to 92% on cloud costs vs VM-per-user
- Provide full Linux environments with Docker support
- Manage containers via CLI, REST API, or now **Claude Desktop**

## 🚀 Features

This MCP server provides 8 powerful tools:

- **create_container** - Spin up new containers with custom CPU, memory, and disk
- **list_containers** - View all containers and their states
- **get_container** - Get detailed information about specific containers
- **delete_container** - Remove containers (with force option)
- **start_container** - Boot stopped containers
- **stop_container** - Gracefully shutdown containers
- **get_metrics** - Monitor CPU, memory, disk, and network usage
- **get_system_info** - Check host system resources

## 📦 Installation

### Quick Install (Recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/footprintai/containarium/main/scripts/install-mcp.sh | bash
```

### Manual Installation

**macOS (Intel):**
```bash
curl -L https://github.com/footprintai/containarium/releases/latest/download/mcp-server-darwin-amd64 -o /usr/local/bin/mcp-server
chmod +x /usr/local/bin/mcp-server
```

**macOS (Apple Silicon):**
```bash
curl -L https://github.com/footprintai/containarium/releases/latest/download/mcp-server-darwin-arm64 -o /usr/local/bin/mcp-server
chmod +x /usr/local/bin/mcp-server
```

**Linux:**
```bash
curl -L https://github.com/footprintai/containarium/releases/latest/download/mcp-server-linux-amd64 -o /usr/local/bin/mcp-server
chmod +x /usr/local/bin/mcp-server
```

## ⚙️ Configuration

### Prerequisites

**1. Containarium Server Running:**

```bash
# On your Containarium server. The installer already creates this file; the
# `test -s` guard keeps it, because replacing a secret invalidates every token.
sudo mkdir -p /etc/containarium
sudo sh -c 'test -s /etc/containarium/jwt.secret ||
  (umask 077; openssl rand -base64 48 > /etc/containarium/jwt.secret)'

# Skip this if the daemon already runs as a service with this secret file.
sudo containariumd daemon --rest --jwt-secret-file /etc/containarium/jwt.secret
```

**2. Generate a Scoped Token** (in another terminal on the server):
```bash
mkdir -p ~/.containarium
(umask 077 && sudo containarium token generate \
  --username mcp-client --roles admin \
  --scopes containers:read,containers:write \
  --expiry 168h \
  --secret-file /etc/containarium/jwt.secret \
  --raw > ~/.containarium/mcp-token)
```

This token can manage any user's containers, and the MCP server offers it no
tools beyond the two scopes. For one user's containers only, set
`--username` to that user and use `--roles user`. The daemon caps lifetime at
720h; see [roles, scopes and rotation](https://github.com/footprintai/containarium/blob/main/docs/MCP-INTEGRATION.md#token-roles-and-scopes).

### Claude Desktop Configuration

Add to `~/.config/claude/claude_desktop_config.json` (macOS/Linux) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows):

```json
{
  "mcpServers": {
    "containarium": {
      "command": "/usr/local/bin/mcp-server",
      "env": {
        "CONTAINARIUM_SERVER_URL": "http://localhost:8080",
        "CONTAINARIUM_JWT_TOKEN_FILE": "/home/<you>/.containarium/mcp-token"
      }
    }
  }
}
```

**For remote servers:**
```json
{
  "mcpServers": {
    "containarium": {
      "command": "/usr/local/bin/mcp-server",
      "env": {
        "CONTAINARIUM_SERVER_URL": "https://containarium.yourcompany.com",
        "CONTAINARIUM_JWT_TOKEN_FILE": "/home/<you>/.containarium/mcp-token"
      }
    }
  }
}
```

### Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `CONTAINARIUM_SERVER_URL` | Yes | URL of Containarium REST API |
| `CONTAINARIUM_JWT_TOKEN_FILE` | Yes* | Absolute path to a `0600` file holding a scoped token; re-read on every request |
| `CONTAINARIUM_JWT_TOKEN` | Yes* | The token itself, as an alternative (needed on Windows) |
| `CONTAINARIUM_DEBUG` | No | Enable debug logging (`true`/`false`) |

\* Set one of the two.

## 💬 Usage Examples

Once configured, interact with your containers through Claude:

**Create containers:**
- "Create a dev container for Alice with 8GB memory and 4 CPU cores"
- "Set up a container for Bob with 100GB disk space"

**List and monitor:**
- "Show me all running containers"
- "What's the CPU usage on Alice's container?"
- "List all containers and their resource usage"

**Manage lifecycle:**
- "Stop Bob's container"
- "Start Charlie's container"
- "Delete the testuser container"

**System info** (needs the `admin` role):
- "Show me system information"
- "How many containers are running?"
- "What's the host system status?"

## 🏗️ Architecture

```
Claude Desktop
      ↓ MCP Protocol (stdio)
  MCP Server
      ↓ HTTP + JWT
Containarium REST API
      ↓
Container Manager
      ↓
Incus/LXC
```

## 📚 Documentation

- **Quick Start**: [5-Minute Setup](https://github.com/footprintai/containarium/blob/main/docs/MCP-QUICKSTART.md)
- **Full Guide**: [MCP Integration](https://github.com/footprintai/containarium/blob/main/docs/MCP-INTEGRATION.md)
- **Main Docs**: [Containarium Documentation](https://github.com/footprintai/containarium)

## 🔒 Security

- **JWT Authentication**: Secure token-based authentication
- **HTTPS Support**: Works with TLS-enabled servers
- **Least privilege**: Token scopes limit the actions; the `admin` role is only needed for other users' containers and admin-only operations
- **No Hardcoded Secrets**: Credentials come from a token file or environment variables

## 🐛 Troubleshooting

**"Tools not showing in Claude":**
- Restart Claude Desktop after config changes
- Check config file path and JSON syntax
- Verify binary is executable: `ls -la /usr/local/bin/mcp-server`

**"Connection refused":**
- Ensure Containarium daemon is running
- Check server URL in config
- Test API: `curl http://localhost:8080/health`

**"Unauthorized":**
- Verify JWT token matches server secret
- Check token hasn't expired
- Check the token's scopes and role cover the operation

See [full troubleshooting guide](https://github.com/footprintai/containarium/blob/main/docs/MCP-INTEGRATION.md#troubleshooting).

## 🤝 Contributing

Contributions welcome! See [Contributing Guide](https://github.com/footprintai/containarium/blob/main/CONTRIBUTING.md).

## 📄 License

Apache 2.0 - See [LICENSE](https://github.com/footprintai/containarium/blob/main/LICENSE)

## 🙏 Support

- **Issues**: [GitHub Issues](https://github.com/footprintai/containarium/issues)
- **Discussions**: [GitHub Discussions](https://github.com/footprintai/containarium/discussions)
- **Documentation**: [docs/](https://github.com/footprintai/containarium/tree/main/docs)

---

**Built with ❤️ by [FootprintAI](https://github.com/footprintai)**

**Star us on GitHub!** ⭐ https://github.com/footprintai/containarium
