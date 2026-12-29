package main

import (
	"log"
	"os"

	"github.com/footprintai/containarium/internal/mcp"
	"github.com/footprintai/containarium/pkg/version"
)

func main() {
	// Log to stderr so stdout stays clean for the MCP protocol stream.
	// Set this BEFORE LoadConfig so any config-load logging lands on
	// stderr too (the printUsage path logs to whatever's wired up).
	log.SetOutput(os.Stderr)

	// Streamable HTTP mode is opted into by setting
	// CONTAINARIUM_MCP_HTTP_ADDR. It never reads credentials.json and takes
	// each user's token from that request's Authorization header.
	if addr, httpMode := mcp.HTTPListenAddr(); httpMode {
		config := mcp.LoadHTTPConfig()
		if config.ServerURL == "" {
			log.Fatal("no server URL found: set CONTAINARIUM_SERVER_URL")
		}
		server, err := mcp.NewHTTPServer(config)
		if err != nil {
			log.Fatalf("Failed to create MCP HTTP server: %v", err)
		}
		log.Printf("Starting Containarium MCP Server in Streamable HTTP mode (version %s, commit %s) on %s",
			version.GetVersion(), version.GetCommitHash(), addr)
		log.Printf("Server URL: %s", config.ServerURL)
		if err := server.ListenAndServe(addr); err != nil {
			log.Fatalf("MCP HTTP server error: %v", err)
		}
		return
	}

	// Read configuration from environment or config file
	config := mcp.LoadConfig()

	if config.ServerURL == "" {
		printUsage()
		log.Fatal("no server URL found: set CONTAINARIUM_SERVER_URL, or run `containarium login` (writes ~/.containarium/credentials.json with a default_server)")
	}
	if config.JWTToken == "" && config.JWTTokenFile == "" {
		printUsage()
		log.Fatal("no token found: set CONTAINARIUM_JWT_TOKEN or CONTAINARIUM_JWT_TOKEN_FILE, or run `containarium login` (writes ~/.containarium/credentials.json)")
	}

	// Create MCP server with protobuf-defined contracts
	// All message types defined in proto/containarium/v1/mcp.proto
	server, err := mcp.NewServer(config)
	if err != nil {
		log.Fatalf("Failed to create MCP server: %v", err)
	}

	log.Printf("Starting Containarium MCP Server (version %s, commit %s)",
		version.GetVersion(), version.GetCommitHash())
	log.Printf("Server URL: %s", config.ServerURL)
	log.Printf("Debug mode: %v", config.Debug)

	// Start MCP server (reads from stdin, writes to stdout)
	if err := server.Start(); err != nil {
		log.Fatalf("MCP server error: %v", err)
	}
}

// printUsage prints usage information and example configuration
func printUsage() {
	log.Println("")
	log.Println("=== Containarium MCP Server Configuration ===")
	log.Println("")
	log.Println("Required configuration:")
	log.Println("  CONTAINARIUM_SERVER_URL      - URL of the Containarium REST API (e.g., http://localhost:8080).")
	log.Println("                                 Optional when ~/.containarium/credentials.json has a")
	log.Println("                                 default_server (written by `containarium login`).")
	log.Println("")
	log.Println("Token resolution (highest precedence first):")
	log.Println("  CONTAINARIUM_JWT_TOKEN       - JWT token (static, captured at MCP start)")
	log.Println("  CONTAINARIUM_JWT_TOKEN_FILE  - Path to a file with the JWT — re-read on every request,")
	log.Println("                                 so rotating the token is `mv newtoken oldpath`. Prefer this")
	log.Println("                                 for long-running MCP processes that need to survive rotation.")
	log.Println("  ~/.containarium/credentials.json — fallback when neither env var is set.")
	log.Println("                                 Written by `containarium login`; looked up by server URL.")
	log.Println("")
	log.Println("Optional environment variables:")
	log.Println("  CONTAINARIUM_DEBUG           - Enable debug logging (true/false)")
	log.Println("  CONTAINARIUM_MCP_TOOLS       - Comma-separated tool allow-list (exact names")
	log.Println("                                 and/or \"prefix_*\" globs, e.g. \"tracker_*\").")
	log.Println("                                 Unset = every tool available (default).")
	log.Println("  CONTAINARIUM_MCP_HTTP_ADDR   - Serve Streamable HTTP on this address instead")
	log.Println("                                 of stdio (e.g. 127.0.0.1:8090). Requires an")
	log.Println("                                 allow-list of read-only tools; the token comes")
	log.Println("                                 from each request's Authorization: Bearer header.")
	log.Println("  CONTAINARIUM_MCP_HTTP_ALLOWED_ORIGINS")
	log.Println("                               - Comma-separated exact origins (e.g. https://app.example,https://admin.example:8443).")
	log.Println("                                 Unset or empty rejects every request with an Origin header.")
	log.Println("                                 Requests without Origin still require a bearer token.")
	log.Println("  CONTAINARIUM_MCP_HTTP_ALLOW_PLAINTEXT")
	log.Println("                               - HTTP mode serves plain HTTP and refuses a non-loopback")
	log.Println("                                 address unless this is true. Put TLS in front first.")
	log.Println("")
	log.Println("Example usage:")
	log.Println("  export CONTAINARIUM_SERVER_URL='http://localhost:8080'")
	log.Println("  export CONTAINARIUM_JWT_TOKEN='eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...'")
	log.Println("  /usr/local/bin/mcp-server")
	log.Println("")
	log.Println("Claude Desktop configuration (~/.config/claude/claude_desktop_config.json):")
	log.Println(`{`)
	log.Println(`  "mcpServers": {`)
	log.Println(`    "containarium": {`)
	log.Println(`      "command": "/usr/local/bin/mcp-server",`)
	log.Println(`      "env": {`)
	log.Println(`        "CONTAINARIUM_SERVER_URL": "http://your-server:8080",`)
	log.Println(`        "CONTAINARIUM_JWT_TOKEN": "your-jwt-token"`)
	log.Println(`      }`)
	log.Println(`    }`)
	log.Println(`  }`)
	log.Println(`}`)
	log.Println("")
}
