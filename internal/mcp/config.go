package mcp

import (
	"log"
	"os"
	"strconv"

	"github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/credentials"
)

// Config holds configuration for the MCP server
type Config struct {
	// ServerURL is the base URL of the Containarium REST API
	// Example: http://localhost:8080 or https://containarium.example.com
	ServerURL string

	// JWTToken is the JWT token for authentication. Either this or
	// JWTTokenFile must be set. JWTToken is captured once at MCP
	// server start; it can't reflect a rotation without a restart.
	// For long-running MCP processes that need to survive token
	// rotation, prefer JWTTokenFile.
	JWTToken string

	// JWTTokenFile, when set, points to a file containing the JWT
	// token. The file is re-read on every request to the Containarium
	// API, so rotating the token is a single `mv newtoken oldpath`
	// step — no MCP restart needed. Empty means use JWTToken instead.
	// Whitespace around the token in the file is trimmed.
	JWTTokenFile string

	// TokenSource records which of the three sources supplied the token,
	// for 401 messages and `containarium mcp doctor` (#3975). Never holds
	// the token value.
	TokenSource TokenSource

	// Debug enables debug logging
	Debug bool

	// HTTPAddr, when set, is the listen address for the Streamable HTTP
	// transport. Empty means stdio mode (the default, unchanged). It is
	// only populated by LoadHTTPConfig / the HTTP-mode entrypoint; the
	// HTTP server itself only uses it as the default listen address.
	HTTPAddr string

	// HTTPAllowedOrigins is a comma-separated list of exact Origin values.
	HTTPAllowedOrigins string

	// HTTPAllowPlaintext lets HTTP mode listen beyond loopback although it
	// serves plain HTTP, so bearer tokens cross that hop unencrypted.
	HTTPAllowPlaintext bool

	// MCPTools is the operator-facing tool allow-list (#1922 step 7):
	// a comma-separated list of exact tool names and/or "prefix_*"
	// globs. Empty (the default) means every registered tool is
	// available — today's behavior, unchanged. Set to curate what an
	// in-box agent sees when this MCP server is mounted with a
	// narrowly-scoped JWT (e.g. "tracker_*" for the tracker broker's
	// tools only) — on top of, not instead of, the existing per-tool
	// RequiredScope check. See filterToolsByAllowlist.
	MCPTools string
}

// LoadConfig loads configuration from environment variables, with a
// final fallback to ~/.containarium/credentials.json (the file
// `containarium login` writes — see internal/credentials). The
// precedence is, highest first:
//
//  1. CONTAINARIUM_JWT_TOKEN (static, in-process)
//  2. CONTAINARIUM_JWT_TOKEN_FILE (re-read per request — rotation-safe)
//  3. credentials.json lookup for ServerURL (or DefaultServer when
//     ServerURL is empty). Re-read on every request, like (2), so a
//     `containarium login` takes effect without restarting the MCP
//     server (#3975). A missing entry or malformed file is an error on
//     the call, never a silent fall-through to another source.
//
// Fallback (3) is best-effort at startup: any error reading
// credentials.json is logged + ignored, leaving JWTToken empty so the existing
// "missing token" message in cmd/mcp-server fires with full guidance.
// Logging lands on stderr (the MCP protocol owns stdout), so it
// never corrupts the JSON-RPC stream.
func LoadConfig() *Config {
	debug := false
	if debugStr := os.Getenv("CONTAINARIUM_DEBUG"); debugStr != "" {
		debug, _ = strconv.ParseBool(debugStr)
	}

	jwt := config.LoadJWT()
	cfg := &Config{
		ServerURL:    os.Getenv("CONTAINARIUM_SERVER_URL"),
		JWTToken:     jwt.Token,
		JWTTokenFile: jwt.TokenFile,
		Debug:        debug,
		MCPTools:     os.Getenv(EnvMCPTools),
	}

	switch {
	case cfg.JWTToken != "":
		cfg.TokenSource = TokenSource{Kind: TokenSourceEnv}
	case cfg.JWTTokenFile != "":
		cfg.TokenSource = TokenSource{Kind: TokenSourceFile, Path: cfg.JWTTokenFile}
	default:
		applyCredentialsFileFallback(cfg)
	}

	return cfg
}

// applyCredentialsFileFallback populates cfg.JWTToken (and ServerURL,
// when unset) from the user's ~/.containarium/credentials.json. A
// missing file or missing entry is silent — the existing env-var
// error message in cmd/mcp-server then surfaces with full guidance.
func applyCredentialsFileFallback(cfg *Config) {
	path, err := credentials.DefaultPath()
	if err != nil {
		// Home directory unresolvable — exotic env (no $HOME); leave
		// the env-var error to be the user's only signal.
		return
	}
	cf, err := credentials.Load(path)
	if err != nil {
		// Malformed / unreadable credentials file — log so the
		// operator sees it, but don't fail-stop; an explicit
		// env-var override may still be incoming via main.go's
		// startup check.
		log.Printf("[mcp-config] credentials.json at %s unreadable, ignoring: %v", path, err)
		return
	}
	key, creds, ok := cf.Lookup(cfg.ServerURL) // empty ServerURL → falls back to DefaultServer
	if !ok {
		return
	}
	cfg.JWTToken = creds.Token
	cfg.TokenSource = TokenSource{Kind: TokenSourceCredentials, Path: path, Server: key}
	if cfg.ServerURL == "" {
		// User didn't pin a server; credentials.json's DefaultServer
		// answered the lookup, so adopt it as ServerURL too. Required
		// in the file's schema (Save enforces it's a key in Servers).
		cfg.ServerURL = cf.DefaultServer
	}
}

// EnvMCPHTTPAddr enables Streamable HTTP mode and sets its listen address.
// Stdio mode is unchanged when it is unset.
const EnvMCPHTTPAddr = "CONTAINARIUM_MCP_HTTP_ADDR"

const EnvMCPHTTPAllowedOrigins = "CONTAINARIUM_MCP_HTTP_ALLOWED_ORIGINS"

// EnvMCPHTTPAllowPlaintext opts in to listening beyond loopback in HTTP mode.
const EnvMCPHTTPAllowPlaintext = "CONTAINARIUM_MCP_HTTP_ALLOW_PLAINTEXT"

// DefaultHTTPAddr is loopback so an HTTP-mode server is not exposed on the
// network unless the operator explicitly gives another host.
const DefaultHTTPAddr = "127.0.0.1:8090"

// LoadHTTPConfig loads configuration for the Streamable HTTP transport. Unlike
// LoadConfig it NEVER reads ~/.containarium/credentials.json and never captures
// an ambient token: HTTP mode authenticates each request from its own
// Authorization header. Ambient CONTAINARIUM_JWT_TOKEN/FILE are still read so
// NewHTTPServer can refuse to start when they are set.
func LoadHTTPConfig() *Config {
	debug := false
	if debugStr := os.Getenv("CONTAINARIUM_DEBUG"); debugStr != "" {
		debug, _ = strconv.ParseBool(debugStr)
	}
	jwt := config.LoadJWT()
	return &Config{
		ServerURL:    os.Getenv("CONTAINARIUM_SERVER_URL"),
		JWTToken:     jwt.Token,
		JWTTokenFile: jwt.TokenFile,
		Debug:        debug,
		MCPTools:     os.Getenv(EnvMCPTools),
		HTTPAddr:     os.Getenv(EnvMCPHTTPAddr),

		HTTPAllowPlaintext: envOptIn(EnvMCPHTTPAllowPlaintext),
		HTTPAllowedOrigins: os.Getenv(EnvMCPHTTPAllowedOrigins),
	}
}
