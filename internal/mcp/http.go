package mcp

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/credentials"
	"github.com/footprintai/containarium/pkg/version"
)

// httpProtocolVersion is the MCP revision that introduced Streamable HTTP.
// The HTTP transport is deliberately stateless and answers initialize with
// this version (stdio keeps its existing 2024-11-05 answer).
const httpProtocolVersion = "2025-03-26"

const maxHTTPRequestBody = 4 << 20

// HTTPServer is the stateless Streamable HTTP transport for the MCP server.
// The tool catalog is built once at startup and read-only; each request gets
// its own API client built from that request's bearer token and dropped when
// the request ends. No token is stored on the handler, in a cache or in a
// session.
type HTTPServer struct {
	config         *Config
	tools          []Tool
	toolNames      map[string]struct{}
	allowedOrigins map[string]bool
	logger         *log.Logger
}

// NewHTTPServer validates HTTP-mode configuration and builds the read-only
// tool catalog. It refuses to start if an ambient token is configured, if
// debug is on, if no allow-list was given, or if any allowed tool is not
// marked read-only.
func NewHTTPServer(config *Config) (*HTTPServer, error) {
	return NewHTTPServerWithLogger(config, nil)
}

// NewHTTPServerWithLogger is NewHTTPServer with an explicit logger; nil uses
// the standard logger (stderr in cmd/mcp-server).
func NewHTTPServerWithLogger(config *Config, logger *log.Logger) (*HTTPServer, error) {
	if config == nil {
		return nil, fmt.Errorf("nil MCP HTTP config")
	}
	if config.ServerURL == "" {
		return nil, fmt.Errorf("no server URL found: set CONTAINARIUM_SERVER_URL")
	}
	if config.JWTToken != "" || config.JWTTokenFile != "" || config.TokenSource.Kind != TokenSourceNone ||
		os.Getenv("CONTAINARIUM_JWT_TOKEN") != "" || os.Getenv("CONTAINARIUM_JWT_TOKEN_FILE") != "" {
		return nil, fmt.Errorf("HTTP mode takes the token from each request; unset CONTAINARIUM_JWT_TOKEN and CONTAINARIUM_JWT_TOKEN_FILE")
	}
	if config.Debug || envDebugEnabled() {
		return nil, fmt.Errorf("HTTP mode does not support debug logging; unset CONTAINARIUM_DEBUG")
	}
	if strings.TrimSpace(config.MCPTools) == "" {
		return nil, fmt.Errorf("HTTP mode requires a tool allow-list in %s", EnvMCPTools)
	}
	tools, err := buildToolCatalog(config)
	if err != nil {
		return nil, err
	}
	toolNames := make(map[string]struct{}, len(tools))
	for _, tool := range tools {
		if !tool.Annotations.ReadOnlyHint {
			return nil, fmt.Errorf("HTTP mode only allows read-only tools; %q is not marked read-only", tool.Name)
		}
		toolNames[tool.Name] = struct{}{}
	}
	if logger == nil {
		logger = log.Default()
	}
	allowedOrigins := make(map[string]bool)
	for raw := range strings.SplitSeq(config.HTTPAllowedOrigins, ",") {
		if origin := strings.TrimSpace(raw); origin != "" {
			allowedOrigins[origin] = true
		}
	}
	return &HTTPServer{config: config, tools: tools, toolNames: toolNames, allowedOrigins: allowedOrigins, logger: logger}, nil
}

func envDebugEnabled() bool {
	v := strings.TrimSpace(os.Getenv("CONTAINARIUM_DEBUG"))
	if v == "" {
		return false
	}
	on, err := strconv.ParseBool(v)
	return err == nil && on
}

// Tools returns the read-only tool catalog built for this HTTP server. The
// returned slice must be treated as read-only.
func (h *HTTPServer) Tools() []Tool { return h.tools }

// HTTPListenAddr resolves the listen address for HTTP mode. It only enables
// HTTP when CONTAINARIUM_MCP_HTTP_ADDR is set. A missing host is normalized
// to loopback, so an empty host cannot accidentally expose the server.
func HTTPListenAddr() (addr string, enabled bool) {
	raw := strings.TrimSpace(os.Getenv(EnvMCPHTTPAddr))
	if raw == "" {
		return "", false
	}
	return normalizeHTTPAddr(raw), true
}

func normalizeHTTPAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return DefaultHTTPAddr
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if host == "" {
			host = "127.0.0.1"
		}
		return net.JoinHostPort(host, port)
	}
	// A bare port (e.g. "8090") is a convenient loopback-only spelling.
	if _, err := strconv.Atoi(addr); err == nil {
		return net.JoinHostPort("127.0.0.1", addr)
	}
	return addr
}

// ListenAndServe starts the HTTP transport. An empty addr uses config.HTTPAddr
// or the loopback default.
func (h *HTTPServer) ListenAndServe(addr string) error {
	if addr == "" {
		addr = h.config.HTTPAddr
	}
	addr = normalizeHTTPAddr(addr)
	mux := http.NewServeMux()
	mux.Handle("/mcp", h)
	mux.Handle("/", h)
	l, err := h.listen(addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return srv.Serve(l)
}

// listen opens the HTTP-mode listener. The server speaks plain HTTP, so an
// address beyond loopback, where users' bearer tokens would cross the network
// unencrypted, is refused without the opt-in.
func (h *HTTPServer) listen(addr string) (net.Listener, error) {
	if !h.config.HTTPAllowPlaintext && !isLoopbackListenAddr(addr) {
		return nil, fmt.Errorf("HTTP mode serves plain HTTP, so it will not listen on %q: bearer tokens would cross the network unencrypted. "+
			"Listen on a loopback address, or put TLS in front and set %s=true", addr, EnvMCPHTTPAllowPlaintext)
	}
	return net.Listen("tcp", addr)
}

// isLoopbackListenAddr reports whether addr names only this machine. A host
// name other than localhost counts as reachable from elsewhere.
func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// ServeHTTP implements one stateless JSON-RPC exchange per POST.
func (h *HTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w}
	toolName := ""
	defer func() {
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		h.logger.Printf("mcp http method=%s tool=%q status=%d duration=%s",
			r.Method, toolName, status, time.Since(start).Round(time.Millisecond))
	}()

	if origins := r.Header.Values("Origin"); len(origins) > 0 && (len(origins) != 1 || !h.allowedOrigins[origins[0]]) {
		http.Error(sw, "forbidden origin", http.StatusForbidden)
		return
	}

	if r.Method != http.MethodPost {
		sw.Header().Set("Allow", "POST")
		http.Error(sw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok || credentials.IsCloudToken(token) {
		sw.Header().Set("WWW-Authenticate", `Bearer realm="containarium-mcp"`)
		http.Error(sw, "unauthorized", http.StatusUnauthorized)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPRequestBody+1))
	if err != nil {
		http.Error(sw, "failed to read request", http.StatusBadRequest)
		return
	}
	if len(body) > maxHTTPRequestBody {
		http.Error(sw, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}

	var request MCPRequest
	if err := json.Unmarshal(body, &request); err != nil {
		writeJSONResponse(sw, &MCPResponse{
			JSONRPC: "2.0",
			Error:   &MCPError{Code: -32700, Message: "Parse error", Data: err.Error()},
		})
		return
	}

	// Presence, not value: a missing id is a notification and gets 202 with
	// no body; "id": null is still a request.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err == nil {
		if _, hasID := members["id"]; !hasID {
			sw.WriteHeader(http.StatusAccepted)
			return
		}
	}

	if request.Method == "tools/call" {
		if raw, ok := request.Params.(map[string]interface{}); ok {
			if name, ok := raw["name"].(string); ok {
				if _, allowed := h.toolNames[name]; allowed {
					toolName = name
				} else {
					toolName = "<unknown>"
				}
			}
		}
	}

	// Per-request state only: copy the token-free config and build a fresh
	// API client that is dropped when this request returns. Close any idle
	// connections its per-request transport opened so a long-running server
	// cannot accumulate open sockets.
	reqCfg := *h.config
	reqCfg.JWTToken = token
	reqCfg.JWTTokenFile = ""
	reqCfg.TokenSource = TokenSource{}
	reqCfg.HTTPAddr = ""
	backend := newBackend(&reqCfg)
	if cl, ok := backend.(*Client); ok && cl.httpClient != nil {
		defer cl.httpClient.CloseIdleConnections()
	}
	reqServer := &Server{
		config: &reqCfg,
		client: backend,
		tools:  h.tools,
	}

	var response *MCPResponse
	switch request.Method {
	case "initialize":
		response = handleHTTPInitialize(&request)
	case "tools/list":
		response = reqServer.handleToolsList(&request)
	case "tools/call":
		response = handleHTTPToolsCall(reqServer, &request)
	case "ping":
		response = &MCPResponse{JSONRPC: "2.0", ID: request.ID, Result: map[string]interface{}{}}
	default:
		response = reqServer.handleRequest(&request)
	}
	writeJSONResponse(sw, response)
}

func bearerToken(header string) (string, bool) {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return "", false
	}
	token := strings.TrimSpace(strings.TrimPrefix(header, prefix))
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

func handleHTTPInitialize(req *MCPRequest) *MCPResponse {
	return &MCPResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]interface{}{
			"protocolVersion": httpProtocolVersion,
			"capabilities": map[string]interface{}{
				"tools": map[string]bool{},
			},
			"serverInfo": map[string]interface{}{
				"name":    "containarium-mcp-server",
				"version": version.GetVersion(),
			},
		},
	}
}

// handleHTTPToolsCall is the HTTP tools/call path. A tool that fails is
// returned as a successful JSON-RPC result carrying isError: true (MCP's
// tool-error shape), not a JSON-RPC error. Error text comes only from the
// request-scoped client, so it never names local token files.
func handleHTTPToolsCall(s *Server, req *MCPRequest) *MCPResponse {
	var params struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}
	paramsJSON, err := json.Marshal(req.Params)
	if err != nil {
		return s.createErrorResponse(req.ID, -32602, "Invalid params", err.Error())
	}
	if err := json.Unmarshal(paramsJSON, &params); err != nil {
		return s.createErrorResponse(req.ID, -32602, "Invalid params", err.Error())
	}

	var tool *Tool
	for i := range s.tools {
		if s.tools[i].Name == params.Name {
			tool = &s.tools[i]
			break
		}
	}
	if tool == nil {
		return s.createErrorResponse(req.ID, -32602, "Tool not found", fmt.Sprintf("Tool '%s' not found", params.Name))
	}
	if !toolAllowed(s.allowedScopes(), tool) {
		return s.createErrorResponse(req.ID, -32603,
			fmt.Sprintf("Tool '%s' requires scope %s which the current token does not grant", tool.Name, requiredScopeText(tool)),
			"insufficient scope")
	}

	result, err := tool.Handler(s.client, params.Arguments)
	if err != nil {
		return &MCPResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]interface{}{
				"isError": true,
				"content": []map[string]interface{}{
					{
						"type": "text",
						"text": "Tool execution failed: " + err.Error(),
					},
				},
			},
		}
	}
	return &MCPResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]interface{}{
			"content": []map[string]interface{}{
				{
					"type": "text",
					"text": result,
				},
			},
		},
	}
}

func writeJSONResponse(w http.ResponseWriter, response *MCPResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}
